# Hermit Unikernel Setup

This project runs a Rust application as a [Hermit](https://github.com/hermit-os/hermit-rs) unikernel, executed inside the [uhyve](https://github.com/hermit-os/uhyve) hypervisor using KVM.

## How it works

Hermit is a lightweight unikernel written in Rust. Instead of running on a full OS, the application is compiled together with the Hermit kernel into a single binary. That binary is then booted directly inside a minimal hypervisor (uhyve), which talks to KVM for hardware-accelerated virtualization.

The key pieces:

- **hermit** (crate) — the runtime/kernel, linked into the application via `use hermit as _`
- **uhyve** — a purpose-built hypervisor for Hermit, much lighter than QEMU
- **KVM** — Linux kernel module providing hardware virtualization (`/dev/kvm`)

## Project configuration

### `rust-toolchain.toml`

```toml
[toolchain]
channel = "nightly-2026-02-01"
components = [ "rust-src" ]
```

A nightly toolchain is required because building for `x86_64-unknown-hermit` uses `-Zbuild-std`, which recompiles `std` from source (hence `rust-src`).

### `Cargo.toml`

```toml
[target.'cfg(target_os = "hermit")'.dependencies]
hermit = { git = "https://github.com/hermit-os/hermit-rs.git", tag = "hermit-0.13.0" }
```

The `hermit` crate is only pulled in when targeting Hermit. This means `cargo build` (native) still works normally.

### `src/main.rs`

```rust
#[cfg(target_os = "hermit")]
use hermit as _;

fn main() {
    println!("Hello, world from Hermit!");
}
```

The `use hermit as _` import ensures the Hermit runtime is linked in. The `cfg` gate keeps the code compilable on the host as well.

## Build and run

```sh
# Build for Hermit (requires nightly + rust-src)
cargo build --target x86_64-unknown-hermit -Zbuild-std=std,panic_abort

# Run with uhyve (requires KVM access)
uhyve target/x86_64-unknown-hermit/debug/hermit-playground
```

## Prerequisites

- **Rust nightly** with `rust-src` component (handled by `rust-toolchain.toml`)
- **uhyve**: `cargo install --locked uhyve`
- **KVM access**: `/dev/kvm` must be readable/writable by the current user

## Reference repos

Cloned locally for code exploration:

- `/workspaces/hermit-rs` — Hermit kernel + runtime
- `/workspaces/uhyve` — uhyve hypervisor
