# V8 JavaScript on Hermit Unikernel

This project runs the V8 JavaScript engine inside a [Hermit](https://github.com/hermit-os/hermit-rs) unikernel, executed in the [uhyve](https://github.com/hermit-os/uhyve) hypervisor using KVM.

Cold start (boot + V8 init + JS execution): **~150 ms**.

## Architecture

```
┌──────────────────────────────────┐
│  uhyve (KVM hypervisor)         │
│  ┌────────────────────────────┐ │
│  │  Hermit kernel (Rust)      │ │
│  │  ┌──────────────────────┐  │ │
│  │  │  Application         │  │ │
│  │  │  ├─ main.rs          │  │ │
│  │  │  ├─ hermit_shim.rs   │  │ │
│  │  │  └─ librusty_v8.a    │  │ │
│  │  └──────────────────────┘  │ │
│  └────────────────────────────┘ │
└──────────────────────────────────┘
```

- **hermit** crate — the runtime/kernel, linked via `use hermit as _`
- **uhyve** — minimal KVM-based hypervisor for Hermit
- **openworkers-v8** — rusty_v8 fork (`v145.0.5-hermit`) with HermitOS support
- **hermit_shim.rs** — POSIX libc shim bridging glibc symbols to Hermit's `sys_*` API

## The POSIX libc shim

V8 is compiled by Clang for Linux, so its object files reference glibc/POSIX symbols. Hermit provides its own syscall ABI (`sys_*` prefixed). The shim (`src/hermit_shim.rs`, ~1700 lines) bridges the two:

| Category | Symbols | Notes |
|----------|---------|-------|
| **Memory** | `malloc`, `free`, `calloc`, `realloc`, `posix_memalign` | 32-byte `AllocHeader` tracks size, original pointer, and alignment (Hermit's `sys_free` requires exact params) |
| **mmap/munmap** | `mmap`, `munmap`, `mprotect`, `madvise`, `mremap` | Backed by `sys_malloc`; tracks allocations in a registry; handles V8's allocate-then-trim pattern (prefix/suffix trimming via partial munmap) |
| **I/O** | `write`, `read`, `open`, `close`, `stat`, `fstat`, `lseek` | Direct mapping to `sys_*` equivalents |
| **printf** | `snprintf`, `vsnprintf`, `fprintf`, `vfprintf` | Full `vsnprintf` with `%d/%u/%x/%s/%p/%c`, width/precision, length modifiers. `snprintf` uses an x86_64 asm trampoline to build the `va_list` struct |
| **Locale/ctype** | `newlocale`, `freelocale`, `uselocale`, ctype tables | Fake glibc-compatible `__locale_struct` with 384-entry ctype/tolower/toupper tables |
| **Threads** | `pthread_create/join/self`, TLS, mutexes, condvars | Single-threaded but V8 needs the API; TLS via global array |
| **System** | `sysconf`, `clock_gettime`, `gettimeofday`, `exit` | Page size, CPU count, etc. |
| **Stack** | `pthread_attr_getstack` | Returns real stack bounds (required for V8's `IsOnCentralStack()` check) |

## V8 build configuration

The openworkers-v8 fork builds V8 with these critical GN args for Hermit:

```
v8_enable_sandbox = false
v8_enable_pointer_compression = false
v8_enable_trap_handler = false
cppgc_enable_caged_heap = false
```

### Why each flag matters

- **`v8_enable_sandbox=false`** — V8's sandbox requires signal-based memory protection, unavailable on Hermit
- **`v8_enable_pointer_compression=false`** — requires a 4 GB pointer compression cage
- **`v8_enable_trap_handler=false`** — trap handler uses OS signals for WebAssembly bounds checks
- **`cppgc_enable_caged_heap=false`** — **the most critical flag**. On x64 this defaults to `true`, which forces `CPPGC_POINTER_COMPRESSION` and a **48 GB virtual memory reservation** for alignment. Hermit has no demand paging, so this is impossible. Without this flag, V8 either OOMs or silently corrupts memory

### V8 runtime flags

```rust
v8::V8::set_flags_from_string("--single-threaded --max-old-space-size=128");
```

## Key lessons learned

### 1. munmap must handle sub-region trimming

V8's `VirtualMemory` allocates `size + alignment_overhead` via mmap, then trims the unaligned prefix and suffix with separate munmap calls. A naive munmap that matches on base address will free the **entire** allocation when V8 only meant to trim a few pages → overlapping allocations → heap corruption.

**Fix**: Track allocation regions and distinguish full unmaps from prefix/suffix trims.

### 2. cppgc caged heap is a hidden 48 GB requirement

Even with `v8_enable_sandbox=false` and `v8_enable_pointer_compression=false`, V8's C++ GC (Oilpan/cppgc) has its own pointer compression that defaults to on. It tries to reserve 48 GB (2×16 GB + 16 GB alignment), then falls back to 32 GB × 4 attempts. All fail on Hermit → fatal OOM.

**Fix**: Build V8 with `cppgc_enable_caged_heap=false`.

### 3. Alignment tracking in the allocator

Hermit's `sys_free(ptr, size, align)` requires the exact alignment used at allocation time. If `posix_memalign` allocates with alignment=4096 but `free` always passes alignment=16, the kernel's allocator corrupts its internal state.

**Fix**: Store alignment in every `AllocHeader`.

### 4. V8 teardown crashes on Hermit

`V8::dispose()` and isolate destructors touch memory in ways that trigger page faults on Hermit. Since the unikernel reclaims all memory on exit anyway, the workaround is `std::process::exit(0)` after JS execution.

### 5. vsnprintf is load-bearing

V8 uses `snprintf` to format its version string during snapshot initialization. A stub that returns empty strings causes a snapshot version mismatch → fatal error. The implementation must handle the x86_64 `va_list` ABI (struct with `gp_offset`, `fp_offset`, `overflow_arg_area`, `reg_save_area`).

### 6. Stack bounds must be real

`pthread_attr_getstack` returning null/0 causes V8's `IsOnCentralStack()` to fail. The shim must return a range that contains the current stack pointer.

### 7. uhyve memory limits

- **2 GiB**: works, enough for V8 Hello World (~1766 MB heap)
- **3 GiB**: works, more headroom
- **4 GiB**: crashes uhyve with "undefined mmio write"

## Build and run

```sh
# Build (requires nightly + rust-src + pre-built librusty_v8.a)
RUSTY_V8_ARCHIVE=/path/to/librusty_v8.a \
  cargo +nightly build --release --target x86_64-unknown-hermit \
  -Zbuild-std=std,panic_abort

# Run (requires KVM access)
sudo chmod 666 /dev/kvm  # if needed
uhyve --memory-size 2GiB target/x86_64-unknown-hermit/release/hermit-playground
```

## Prerequisites

- **Rust nightly** with `rust-src` component (handled by `rust-toolchain.toml`)
- **uhyve**: `cargo install --locked uhyve`
- **KVM access**: `/dev/kvm` must be readable/writable
- **librusty_v8.a**: pre-built from [openworkers/rusty-v8](https://github.com/openworkers/rusty-v8) hermit branch, or set `RUSTY_V8_ARCHIVE`
