//! POSIX libc shim for V8 on HermitOS.
//!
//! V8 is compiled by GN using the host Linux/Clang toolchain, so its object
//! files reference standard glibc/POSIX symbols. HermitOS provides its own
//! syscall ABI (`sys_*` prefixed). This module bridges the two.

#![allow(non_camel_case_types, clippy::missing_safety_doc)]
#![allow(unsafe_op_in_unsafe_fn)]
#![allow(static_mut_refs)]

use core::ffi::{c_char, c_int, c_void};

// Re-export hermit_abi syscalls
unsafe extern "C" {
    // Hermit kernel syscalls (linked as sys_*)
    #[link_name = "sys_write"]
    fn hermit_write(fd: i32, buf: *const u8, len: usize) -> isize;
    #[link_name = "sys_read"]
    fn hermit_read(fd: i32, buf: *mut u8, len: usize) -> isize;
    #[link_name = "sys_open"]
    fn hermit_open(name: *const c_char, flags: i32, mode: i32) -> i32;
    #[link_name = "sys_close"]
    fn hermit_close(fd: i32) -> i32;
    #[link_name = "sys_stat"]
    fn hermit_stat(name: *const c_char, stat: *mut u8) -> i32;
    #[link_name = "sys_fstat"]
    fn hermit_fstat(fd: i32, stat: *mut u8) -> i32;
    #[link_name = "sys_lseek"]
    fn hermit_lseek(fd: i32, offset: isize, whence: i32) -> isize;
    #[link_name = "sys_unlink"]
    fn hermit_unlink(name: *const c_char) -> i32;
    #[link_name = "sys_malloc"]
    fn hermit_malloc(size: usize, align: usize) -> *mut u8;
    #[link_name = "sys_realloc"]
    fn hermit_realloc(ptr: *mut u8, size: usize, align: usize, new_size: usize) -> *mut u8;
    #[link_name = "sys_free"]
    fn hermit_free(ptr: *mut u8, size: usize, align: usize);
    #[link_name = "sys_alloc_zeroed"]
    fn hermit_alloc_zeroed(size: usize, align: usize) -> *mut u8;
    // Note: sys_mmap/sys_munmap/sys_mprotect are NOT implemented in Hermit kernel.
    // We provide our own implementations below using malloc/free.
    #[link_name = "sys_getpid"]
    fn hermit_getpid() -> u32;
    #[link_name = "sys_exit"]
    fn hermit_exit(status: i32) -> !;
    #[link_name = "sys_abort"]
    fn hermit_abort() -> !;
    #[link_name = "sys_usleep"]
    fn hermit_usleep(usecs: u64);
    #[link_name = "sys_nanosleep"]
    fn hermit_nanosleep(req: *const Timespec) -> i32;
    #[link_name = "sys_yield"]
    fn hermit_yield();
    #[link_name = "sys_clock_gettime"]
    fn hermit_clock_gettime(clockid: i32, tp: *mut Timespec) -> i32;
    #[link_name = "sys_spawn2"]
    fn hermit_spawn2(
        func: extern "C" fn(usize),
        arg: usize,
        prio: u8,
        stack_size: usize,
        core_id: isize,
    ) -> u32;
    #[link_name = "sys_join"]
    fn hermit_join(id: u32) -> i32;
    #[link_name = "sys_getpagesize"]
    fn hermit_getpagesize() -> i32;
    #[link_name = "sys_sem_init"]
    fn hermit_sem_init(sem: *mut *const c_void, pshared: i32, value: u32) -> i32;
    #[link_name = "sys_sem_destroy"]
    fn hermit_sem_destroy(sem: *const c_void) -> i32;
    #[link_name = "sys_sem_post"]
    fn hermit_sem_post(sem: *const c_void) -> i32;
    #[link_name = "sys_sem_timedwait"]
    fn hermit_sem_timedwait(sem: *const c_void, abs_timeout: *const Timespec) -> i32;
    #[link_name = "sys_futex_wait"]
    fn hermit_futex_wait(address: *mut u32, expected: u32, timeout: *const Timespec, flags: u32) -> i32;
    #[link_name = "sys_futex_wake"]
    fn hermit_futex_wake(address: *mut u32, count: i32) -> i32;
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i32,
}

// ===== Memory allocation =====
// V8 uses standard malloc/free which don't pass alignment or size on free.
// We store a small header before each allocation to track size and alignment.

#[repr(C)]
struct AllocHeader {
    size: usize,
    ptr: *mut u8, // original pointer from hermit_malloc
}

const HEADER_SIZE: usize = 16; // sizeof(AllocHeader), aligned to 16
const DEFAULT_ALIGN: usize = 16;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
    if size == 0 {
        return core::ptr::null_mut();
    }
    let total = size + HEADER_SIZE;
    let ptr = hermit_malloc(total, DEFAULT_ALIGN);
    if ptr.is_null() {
        return core::ptr::null_mut();
    }
    let header = ptr as *mut AllocHeader;
    (*header).size = total;
    (*header).ptr = ptr;
    ptr.add(HEADER_SIZE) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn free(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    let user_ptr = ptr as *mut u8;
    let header = user_ptr.sub(HEADER_SIZE) as *const AllocHeader;
    hermit_free((*header).ptr, (*header).size, DEFAULT_ALIGN);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn calloc(nmemb: usize, size: usize) -> *mut c_void {
    let total = nmemb.wrapping_mul(size);
    if total == 0 {
        return core::ptr::null_mut();
    }
    let alloc_total = total + HEADER_SIZE;
    let ptr = hermit_alloc_zeroed(alloc_total, DEFAULT_ALIGN);
    if ptr.is_null() {
        return core::ptr::null_mut();
    }
    let header = ptr as *mut AllocHeader;
    (*header).size = alloc_total;
    (*header).ptr = ptr;
    ptr.add(HEADER_SIZE) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn realloc(ptr: *mut c_void, new_size: usize) -> *mut c_void {
    if ptr.is_null() {
        return malloc(new_size);
    }
    if new_size == 0 {
        free(ptr);
        return core::ptr::null_mut();
    }
    let user_ptr = ptr as *mut u8;
    let header = user_ptr.sub(HEADER_SIZE) as *const AllocHeader;
    let old_total = (*header).size;
    let old_ptr = (*header).ptr;
    let new_total = new_size + HEADER_SIZE;
    let new_ptr = hermit_realloc(old_ptr, old_total, DEFAULT_ALIGN, new_total);
    if new_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let new_header = new_ptr as *mut AllocHeader;
    (*new_header).size = new_total;
    (*new_header).ptr = new_ptr;
    new_ptr.add(HEADER_SIZE) as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_memalign(memptr: *mut *mut c_void, align: usize, size: usize) -> c_int {
    let total = size + HEADER_SIZE.max(align);
    let ptr = hermit_malloc(total, align.max(DEFAULT_ALIGN));
    if ptr.is_null() {
        return 12; // ENOMEM
    }
    // Align the user pointer
    let user_start = ptr.add(HEADER_SIZE);
    let aligned = ((user_start as usize + align - 1) & !(align - 1)) as *mut u8;
    let header = aligned.sub(HEADER_SIZE) as *mut AllocHeader;
    // If header would overlap with ptr, shift forward
    let header_ptr = if (header as *mut u8) < ptr { aligned } else { header as *mut u8 };
    let h = header_ptr as *mut AllocHeader;
    // Actually just use the simple approach: waste a bit of space
    let h = aligned.sub(core::mem::size_of::<AllocHeader>()) as *mut AllocHeader;
    (*h).size = total;
    (*h).ptr = ptr;
    *memptr = aligned as *mut c_void;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn aligned_alloc(align: usize, size: usize) -> *mut c_void {
    let mut ptr: *mut c_void = core::ptr::null_mut();
    if posix_memalign(&mut ptr, align, size) == 0 {
        ptr
    } else {
        core::ptr::null_mut()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn malloc_usable_size(_ptr: *const c_void) -> usize {
    0
}

// ===== I/O =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn write(fd: c_int, buf: *const c_void, count: usize) -> isize {
    hermit_write(fd, buf as *const u8, count)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize {
    hermit_read(fd, buf as *mut u8, count)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn open(name: *const c_char, flags: c_int, mode: c_int) -> c_int {
    hermit_open(name, flags, mode)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn close(fd: c_int) -> c_int {
    hermit_close(fd)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stat(name: *const c_char, buf: *mut c_void) -> c_int {
    hermit_stat(name, buf as *mut u8)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fstat(fd: c_int, buf: *mut c_void) -> c_int {
    hermit_fstat(fd, buf as *mut u8)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn unlink(name: *const c_char) -> c_int {
    hermit_unlink(name)
}

// 64-bit aliases (identical on 64-bit)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn open64(name: *const c_char, flags: c_int, mode: c_int) -> c_int {
    open(name, flags, mode)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn stat64(name: *const c_char, buf: *mut c_void) -> c_int {
    stat(name, buf)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fstat64(fd: c_int, buf: *mut c_void) -> c_int {
    fstat(fd, buf)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mmap64(
    addr: *mut c_void, len: usize, prot: c_int, flags: c_int, fd: c_int, offset: i64,
) -> *mut c_void {
    mmap(addr, len, prot, flags, fd, offset)
}

// ===== Memory mapping =====

// Hermit doesn't have sys_mmap/sys_munmap/sys_mprotect.
// V8 uses mmap primarily for large memory allocations and code pages.
// We implement mmap via malloc (aligned to page boundaries).

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mmap(
    _addr: *mut c_void, len: usize, _prot: c_int, _flags: c_int, _fd: c_int, _offset: i64,
) -> *mut c_void {
    // Allocate page-aligned memory
    let page_size = 4096usize;
    let aligned_len = (len + page_size - 1) & !(page_size - 1);
    let ptr = hermit_malloc(aligned_len, page_size);
    if ptr.is_null() {
        return usize::MAX as *mut c_void; // MAP_FAILED
    }
    // Zero the memory (MAP_ANONYMOUS behavior)
    core::ptr::write_bytes(ptr, 0, aligned_len);
    ptr as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn munmap(addr: *mut c_void, len: usize) -> c_int {
    if addr.is_null() { return -1; }
    let page_size = 4096usize;
    let aligned_len = (len + page_size - 1) & !(page_size - 1);
    hermit_free(addr as *mut u8, aligned_len, page_size);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mprotect(_addr: *mut c_void, _len: usize, _prot: c_int) -> c_int {
    0 // no-op — Hermit doesn't support page protection changes
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn madvise(_addr: *mut c_void, _len: usize, _advice: c_int) -> c_int {
    0 // no-op
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mremap(
    _old: *mut c_void, _old_size: usize, _new_size: usize, _flags: c_int,
) -> *mut c_void {
    usize::MAX as *mut c_void // MAP_FAILED — not supported
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memfd_create(_name: *const c_char, _flags: c_int) -> c_int {
    -1
}

// ===== Process / system =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn getpid() -> c_int {
    hermit_getpid() as c_int
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _exit(status: c_int) -> ! {
    hermit_exit(status)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn abort() -> ! {
    let msg = b"abort() called\n";
    hermit_write(2, msg.as_ptr(), msg.len());
    hermit_exit(134)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn getpagesize() -> c_int {
    hermit_getpagesize()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn getenv(_name: *const c_char) -> *mut c_char {
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sysconf(_name: c_int) -> isize {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __sysconf(name: c_int) -> isize {
    sysconf(name)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn prctl(_option: c_int) -> c_int {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn uname(_buf: *mut c_void) -> c_int {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn setpriority(_which: c_int, _who: c_int, _prio: c_int) -> c_int {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn syscall(_number: isize) -> isize {
    -1
}

// ===== Time =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn clock_gettime(clockid: c_int, tp: *mut Timespec) -> c_int {
    hermit_clock_gettime(clockid, tp)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn gettimeofday(tv: *mut c_void, _tz: *mut c_void) -> c_int {
    // Get time via clock_gettime and convert
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    let ret = hermit_clock_gettime(1, &mut ts); // CLOCK_REALTIME = 1
    if ret == 0 && !tv.is_null() {
        let tv_ptr = tv as *mut [i64; 2];
        (*tv_ptr)[0] = ts.tv_sec;
        (*tv_ptr)[1] = (ts.tv_nsec as i64) / 1000; // nsec -> usec
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nanosleep(req: *const Timespec, _rem: *mut Timespec) -> c_int {
    hermit_nanosleep(req)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn usleep(usecs: c_int) -> c_int {
    hermit_usleep(usecs as u64);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn time(t: *mut i64) -> i64 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    hermit_clock_gettime(1, &mut ts);
    if !t.is_null() {
        *t = ts.tv_sec;
    }
    ts.tv_sec
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn localtime_r(_timep: *const i64, result: *mut u8) -> *mut u8 {
    // Zero out struct tm (56 bytes)
    core::ptr::write_bytes(result, 0, 56);
    result
}

#[unsafe(no_mangle)]
pub extern "C" fn tzset() {}

#[unsafe(no_mangle)]
pub static mut __timezone: i64 = 0;

#[unsafe(no_mangle)]
pub static mut tzname: [*const c_char; 2] = [b"UTC\0".as_ptr() as *const c_char, b"UTC\0".as_ptr() as *const c_char];

// ===== Scheduling =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sched_yield() -> c_int {
    hermit_yield();
    0
}

// ===== String functions =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memchr(s: *const c_void, c: c_int, n: usize) -> *mut c_void {
    let p = s as *const u8;
    for i in 0..n {
        if *p.add(i) == c as u8 {
            return p.add(i) as *mut c_void;
        }
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(s1: *const c_void, s2: *const c_void, n: usize) -> c_int {
    libc_memcmp(s1, s2, n)
}

unsafe fn c_strlen(s: *const c_char) -> usize {
    let mut len = 0;
    while *s.add(len) != 0 {
        len += 1;
    }
    len
}

// Use a different name internally to avoid conflicts
unsafe fn libc_memcmp(s1: *const c_void, s2: *const c_void, n: usize) -> c_int {
    let a = s1 as *const u8;
    let b = s2 as *const u8;
    for i in 0..n {
        let diff = *a.add(i) as i32 - *b.add(i) as i32;
        if diff != 0 {
            return diff;
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strchr(s: *const c_char, c: c_int) -> *mut c_char {
    let mut p = s;
    loop {
        if *p == c as c_char {
            return p as *mut c_char;
        }
        if *p == 0 {
            return if c == 0 { p as *mut c_char } else { core::ptr::null_mut() };
        }
        p = p.add(1);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strrchr(s: *const c_char, c: c_int) -> *mut c_char {
    let mut last: *mut c_char = core::ptr::null_mut();
    let mut p = s;
    loop {
        if *p == c as c_char {
            last = p as *mut c_char;
        }
        if *p == 0 {
            return if c == 0 { p as *mut c_char } else { last };
        }
        p = p.add(1);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcmp(s1: *const c_char, s2: *const c_char) -> c_int {
    let mut i = 0;
    loop {
        let a = *s1.add(i) as u8;
        let b = *s2.add(i) as u8;
        if a != b || a == 0 {
            return a as c_int - b as c_int;
        }
        i += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncmp(s1: *const c_char, s2: *const c_char, n: usize) -> c_int {
    for i in 0..n {
        let a = *s1.add(i) as u8;
        let b = *s2.add(i) as u8;
        if a != b || a == 0 {
            return a as c_int - b as c_int;
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcpy(dest: *mut c_char, src: *const c_char) -> *mut c_char {
    let mut i = 0;
    loop {
        *dest.add(i) = *src.add(i);
        if *src.add(i) == 0 { break; }
        i += 1;
    }
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncpy(dest: *mut c_char, src: *const c_char, n: usize) -> *mut c_char {
    let mut i = 0;
    while i < n && *src.add(i) != 0 {
        *dest.add(i) = *src.add(i);
        i += 1;
    }
    while i < n {
        *dest.add(i) = 0;
        i += 1;
    }
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strcat(dest: *mut c_char, src: *const c_char) -> *mut c_char {
    let dest_len = c_strlen(dest);
    strcpy(dest.add(dest_len), src);
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strncat(dest: *mut c_char, src: *const c_char, n: usize) -> *mut c_char {
    let dest_len = c_strlen(dest);
    let mut i = 0;
    while i < n && *src.add(i) != 0 {
        *dest.add(dest_len + i) = *src.add(i);
        i += 1;
    }
    *dest.add(dest_len + i) = 0;
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strstr(haystack: *const c_char, needle: *const c_char) -> *mut c_char {
    if *needle == 0 { return haystack as *mut c_char; }
    let nlen = c_strlen(needle);
    let hlen = c_strlen(haystack);
    if nlen > hlen { return core::ptr::null_mut(); }
    for i in 0..=(hlen - nlen) {
        if strncmp(haystack.add(i), needle, nlen) == 0 {
            return haystack.add(i) as *mut c_char;
        }
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strdup(s: *const c_char) -> *mut c_char {
    let len = c_strlen(s) + 1;
    let d = malloc(len) as *mut c_char;
    if !d.is_null() {
        core::ptr::copy_nonoverlapping(s, d, len);
    }
    d
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strerror_r(_errnum: c_int, buf: *mut c_char, buflen: usize) -> c_int {
    if buflen > 0 { *buf = 0; }
    0
}

// ===== Number parsing =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtol(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> isize {
    let mut p = nptr;
    let mut result: isize = 0;
    let mut sign: isize = 1;
    while *p == b' ' as c_char || *p == b'\t' as c_char { p = p.add(1); }
    if *p == b'-' as c_char { sign = -1; p = p.add(1); }
    else if *p == b'+' as c_char { p = p.add(1); }
    let base = if base == 0 {
        if *p == b'0' as c_char && (*p.add(1) == b'x' as c_char || *p.add(1) == b'X' as c_char) {
            p = p.add(2); 16
        } else if *p == b'0' as c_char { p = p.add(1); 8 }
        else { 10 }
    } else {
        if base == 16 && *p == b'0' as c_char && (*p.add(1) == b'x' as c_char || *p.add(1) == b'X' as c_char) {
            p = p.add(2);
        }
        base
    };
    loop {
        let c = *p as u8;
        let digit = if c >= b'0' && c <= b'9' { (c - b'0') as isize }
            else if c >= b'a' && c <= b'f' { (c - b'a' + 10) as isize }
            else if c >= b'A' && c <= b'F' { (c - b'A' + 10) as isize }
            else { break };
        if digit >= base as isize { break; }
        result = result * base as isize + digit;
        p = p.add(1);
    }
    if !endptr.is_null() { *endptr = p as *mut c_char; }
    result * sign
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtoul(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> usize {
    strtol(nptr, endptr, base) as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtoull(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> u64 {
    strtol(nptr, endptr, base) as u64
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __isoc23_strtol(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> isize {
    strtol(nptr, endptr, base)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __isoc23_strtoul(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> usize {
    strtoul(nptr, endptr, base)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __isoc23_strtoull(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> u64 {
    strtoull(nptr, endptr, base)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __isoc23_sscanf(_str: *const c_char, _fmt: *const c_char) -> c_int {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtod(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    let mut p = nptr;
    let mut result: f64 = 0.0;
    let mut sign: f64 = 1.0;
    while *p == b' ' as c_char || *p == b'\t' as c_char { p = p.add(1); }
    if *p == b'-' as c_char { sign = -1.0; p = p.add(1); }
    else if *p == b'+' as c_char { p = p.add(1); }
    while *p >= b'0' as c_char && *p <= b'9' as c_char {
        result = result * 10.0 + (*p as u8 - b'0') as f64;
        p = p.add(1);
    }
    if *p == b'.' as c_char {
        p = p.add(1);
        let mut frac = 0.1;
        while *p >= b'0' as c_char && *p <= b'9' as c_char {
            result += (*p as u8 - b'0') as f64 * frac;
            frac *= 0.1;
            p = p.add(1);
        }
    }
    if *p == b'e' as c_char || *p == b'E' as c_char {
        p = p.add(1);
        let mut exp_sign = 1i32;
        let mut exp = 0i32;
        if *p == b'-' as c_char { exp_sign = -1; p = p.add(1); }
        else if *p == b'+' as c_char { p = p.add(1); }
        while *p >= b'0' as c_char && *p <= b'9' as c_char {
            exp = exp * 10 + (*p as u8 - b'0') as i32;
            p = p.add(1);
        }
        let mut mul = 1.0f64;
        for _ in 0..exp { mul *= 10.0; }
        if exp_sign < 0 { result /= mul; } else { result *= mul; }
    }
    if !endptr.is_null() { *endptr = p as *mut c_char; }
    result * sign
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtof(nptr: *const c_char, endptr: *mut *mut c_char) -> f32 {
    strtod(nptr, endptr) as f32
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtod_l(nptr: *const c_char, endptr: *mut *mut c_char, _loc: *mut c_void) -> f64 {
    strtod(nptr, endptr)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtof_l(nptr: *const c_char, endptr: *mut *mut c_char, _loc: *mut c_void) -> f32 {
    strtof(nptr, endptr)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strtold_l(nptr: *const c_char, endptr: *mut *mut c_char, _loc: *mut c_void) -> f64 {
    strtod(nptr, endptr) // long double = f64 on x86_64
}

// ===== Math =====

#[unsafe(no_mangle)]
pub extern "C" fn nearbyint(x: f64) -> f64 {
    // Use rint semantics (round to nearest, ties to even)
    let rounded = x.round_ties_even();
    rounded
}

#[unsafe(no_mangle)]
pub extern "C" fn nearbyintf(x: f32) -> f32 {
    let rounded = x.round_ties_even();
    rounded
}

// ===== Compiler builtins =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __stack_chk_fail() -> ! {
    let msg = b"*** stack smashing detected ***\n";
    hermit_write(2, msg.as_ptr(), msg.len());
    hermit_exit(127)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __memcpy_chk(dest: *mut c_void, src: *const c_void, len: usize, _destlen: usize) -> *mut c_void {
    core::ptr::copy_nonoverlapping(src as *const u8, dest as *mut u8, len);
    dest
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vsnprintf_chk(
    str: *mut c_char, maxlen: usize, _flag: c_int, _slen: usize, _fmt: *const c_char, _ap: *mut c_void,
) -> c_int {
    if maxlen > 0 { *str = 0; }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __vfprintf_chk(_stream: *mut c_void, _flag: c_int, _fmt: *const c_char, _ap: *mut c_void) -> c_int {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __cxa_atexit(_dtor: *mut c_void, _arg: *mut c_void, _dso: *mut c_void) -> c_int {
    0 // In a unikernel we never dlclose, safe to ignore
}

// ===== errno =====

static mut ERRNO_VAL: c_int = 0;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __errno_location() -> *mut c_int {
    core::ptr::addr_of_mut!(ERRNO_VAL)
}

// ===== stdio (minimal) =====

#[repr(C)]
pub struct FILE {
    fd: c_int,
    eof: c_int,
    error: c_int,
}

static mut STDIN_FILE: FILE = FILE { fd: 0, eof: 0, error: 0 };
static mut STDOUT_FILE: FILE = FILE { fd: 1, eof: 0, error: 0 };
static mut STDERR_FILE: FILE = FILE { fd: 2, eof: 0, error: 0 };

#[unsafe(no_mangle)]
pub static mut stdin: *mut FILE = unsafe { core::ptr::addr_of_mut!(STDIN_FILE) };
#[unsafe(no_mangle)]
pub static mut stdout: *mut FILE = unsafe { core::ptr::addr_of_mut!(STDOUT_FILE) };
#[unsafe(no_mangle)]
pub static mut stderr: *mut FILE = unsafe { core::ptr::addr_of_mut!(STDERR_FILE) };

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fopen64(path: *const c_char, mode: *const c_char) -> *mut FILE {
    let flags = if *mode == b'w' as c_char { 0x241 } // O_WRONLY|O_CREAT|O_TRUNC
        else if *mode == b'a' as c_char { 0x441 } // O_WRONLY|O_CREAT|O_APPEND
        else { 0 }; // O_RDONLY
    let fd = hermit_open(path, flags, 0o644);
    if fd < 0 { return core::ptr::null_mut(); }
    let f = malloc(core::mem::size_of::<FILE>()) as *mut FILE;
    if f.is_null() { hermit_close(fd); return core::ptr::null_mut(); }
    (*f).fd = fd;
    (*f).eof = 0;
    (*f).error = 0;
    f
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fdopen(fd: c_int, _mode: *const c_char) -> *mut FILE {
    let f = malloc(core::mem::size_of::<FILE>()) as *mut FILE;
    if f.is_null() { return core::ptr::null_mut(); }
    (*f).fd = fd;
    (*f).eof = 0;
    (*f).error = 0;
    f
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fclose(f: *mut FILE) -> c_int {
    if f.is_null() { return -1; }
    let ret = hermit_close((*f).fd);
    free(f as *mut c_void);
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fread(ptr: *mut c_void, size: usize, nmemb: usize, f: *mut FILE) -> usize {
    let total = size * nmemb;
    let n = hermit_read((*f).fd, ptr as *mut u8, total);
    if n <= 0 { (*f).eof = 1; return 0; }
    n as usize / size
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fwrite(ptr: *const c_void, size: usize, nmemb: usize, f: *mut FILE) -> usize {
    let total = size * nmemb;
    let n = hermit_write((*f).fd, ptr as *const u8, total);
    if n < 0 { (*f).error = 1; return 0; }
    n as usize / size
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn feof(f: *mut FILE) -> c_int { (*f).eof }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ferror(f: *mut FILE) -> c_int { (*f).error }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fileno(f: *mut FILE) -> c_int { (*f).fd }

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fseek(f: *mut FILE, offset: isize, whence: c_int) -> c_int {
    let ret = hermit_lseek((*f).fd, offset, whence);
    if ret < 0 { -1 } else { 0 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fseeko64(f: *mut FILE, offset: i64, whence: c_int) -> c_int {
    fseek(f, offset as isize, whence)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftell(f: *mut FILE) -> isize {
    hermit_lseek((*f).fd, 0, 1) // SEEK_CUR
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftello64(f: *mut FILE) -> i64 {
    ftell(f) as i64
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftruncate64(_fd: c_int, _length: i64) -> c_int { -1 }

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rewind(f: *mut FILE) {
    fseek(f, 0, 0); // SEEK_SET
    (*f).error = 0;
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fflush(_f: *mut FILE) -> c_int { 0 }

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fputc(c: c_int, f: *mut FILE) -> c_int {
    let ch = c as u8;
    let n = hermit_write((*f).fd, &ch, 1);
    if n == 1 { c } else { -1 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fputs(s: *const c_char, f: *mut FILE) -> c_int {
    let len = c_strlen(s);
    let n = hermit_write((*f).fd, s as *const u8, len);
    if n >= 0 { n as c_int } else { -1 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fgets(s: *mut c_char, size: c_int, f: *mut FILE) -> *mut c_char {
    let mut i = 0;
    while i < size - 1 {
        let mut c: u8 = 0;
        let n = hermit_read((*f).fd, &mut c, 1);
        if n <= 0 { if i == 0 { return core::ptr::null_mut(); } break; }
        *s.add(i as usize) = c as c_char;
        i += 1;
        if c == b'\n' { break; }
    }
    *s.add(i as usize) = 0;
    s
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn getc(f: *mut FILE) -> c_int {
    let mut c: u8 = 0;
    let n = hermit_read((*f).fd, &mut c, 1);
    if n == 1 { c as c_int } else { -1 }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ungetc(_c: c_int, _f: *mut FILE) -> c_int { -1 }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tmpfile64() -> *mut FILE { core::ptr::null_mut() }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn setbuf(_f: *mut FILE, _buf: *mut c_char) {}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn setvbuf(_f: *mut FILE, _buf: *mut c_char, _mode: c_int, _size: usize) -> c_int { 0 }

// printf family — implemented via global_asm to avoid unstable C-variadic in Rust

// We define the printf stubs in assembly: they just return 0 (or write the format string).
// For a V8 hello world, these code paths are not hit at runtime.
// printf family stubs — V8 only uses these for debug/error output
core::arch::global_asm!(
    ".global printf",
    ".global fprintf",
    ".global snprintf",
    "printf:",
    "fprintf:",
    "snprintf:",
    "xorl %eax, %eax",
    "retq",
    options(att_syntax),
);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vsnprintf(str: *mut c_char, size: usize, _fmt: *const c_char, _ap: *mut c_void) -> c_int {
    if size > 0 { *str = 0; }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vfprintf(_f: *mut FILE, _fmt: *const c_char, _ap: *mut c_void) -> c_int { 0 }

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vasprintf(strp: *mut *mut c_char, _fmt: *const c_char, _ap: *mut c_void) -> c_int {
    *strp = malloc(1) as *mut c_char;
    if !(*strp).is_null() { **strp = 0; }
    0
}

// ===== Locale stubs =====

#[unsafe(no_mangle)]
pub extern "C" fn newlocale(_mask: c_int, _locale: *const c_char, _base: *mut c_void) -> *mut c_void {
    core::ptr::null_mut()
}
#[unsafe(no_mangle)]
pub extern "C" fn freelocale(_locale: *mut c_void) {}
#[unsafe(no_mangle)]
pub extern "C" fn uselocale(_locale: *mut c_void) -> *mut c_void { core::ptr::null_mut() }
#[unsafe(no_mangle)]
pub extern "C" fn setlocale(_category: c_int, _locale: *const c_char) -> *mut c_char {
    b"C\0".as_ptr() as *mut c_char
}
#[unsafe(no_mangle)]
pub extern "C" fn __ctype_get_mb_cur_max() -> usize { 1 }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn strftime_l(_s: *mut c_char, max: usize, _fmt: *const c_char, _tm: *const c_void, _loc: *mut c_void) -> usize {
    if max > 0 { *_s = 0; }
    0
}

// ===== ctype =====

static CTYPE_TABLE: [u16; 384] = [0u16; 384];
static mut CTYPE_PTR: *const u16 = unsafe { CTYPE_TABLE.as_ptr().add(128) };

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __ctype_b_loc() -> *const *const u16 {
    core::ptr::addr_of!(CTYPE_PTR)
}

static TOLOWER_TABLE: [i32; 384] = [0i32; 384];
static mut TOLOWER_PTR: *const i32 = unsafe { TOLOWER_TABLE.as_ptr().add(128) };

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __ctype_tolower_loc() -> *const *const i32 {
    core::ptr::addr_of!(TOLOWER_PTR)
}

static TOUPPER_TABLE: [i32; 384] = [0i32; 384];
static mut TOUPPER_PTR: *const i32 = unsafe { TOUPPER_TABLE.as_ptr().add(128) };

#[unsafe(no_mangle)]
pub unsafe extern "C" fn __ctype_toupper_loc() -> *const *const i32 {
    core::ptr::addr_of!(TOUPPER_PTR)
}

// ===== Wide char stubs =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn fputwc(wc: u32, f: *mut FILE) -> u32 { fputc(wc as c_int, f) as u32 }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getwc(f: *mut FILE) -> u32 { getc(f) as u32 }
#[unsafe(no_mangle)]
pub extern "C" fn ungetwc(_wc: u32, _f: *mut FILE) -> u32 { u32::MAX }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mbtowc(pwc: *mut u32, s: *const c_char, _n: usize) -> c_int {
    if s.is_null() { return 0; }
    if !pwc.is_null() { *pwc = *s as u8 as u32; }
    if *s == 0 { 0 } else { 1 }
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mbrtowc(pwc: *mut u32, s: *const c_char, n: usize, _ps: *mut c_void) -> usize {
    mbtowc(pwc, s, n) as usize
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __mbrlen(s: *const c_char, n: usize, ps: *mut c_void) -> usize {
    mbrtowc(core::ptr::null_mut(), s, n, ps)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcrtomb(s: *mut c_char, wc: u32, _ps: *mut c_void) -> usize {
    if !s.is_null() { *s = wc as c_char; }
    1
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcslen(s: *const u32) -> usize {
    let mut len = 0;
    while *s.add(len) != 0 { len += 1; }
    len
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mbsnrtowcs(dst: *mut u32, src: *const *const c_char, nms: usize, len: usize, _ps: *mut c_void) -> usize {
    let s = *src;
    let mut i = 0;
    while i < len && i < nms && *s.add(i) != 0 {
        if !dst.is_null() { *dst.add(i) = *s.add(i) as u8 as u32; }
        i += 1;
    }
    i
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mbsrtowcs(dst: *mut u32, src: *const *const c_char, len: usize, ps: *mut c_void) -> usize {
    mbsnrtowcs(dst, src, usize::MAX, len, ps)
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wcsnrtombs(dst: *mut c_char, src: *const *const u32, nwc: usize, len: usize, _ps: *mut c_void) -> usize {
    let s = *src;
    let mut i = 0;
    while i < len && i < nwc && *s.add(i) != 0 {
        if !dst.is_null() { *dst.add(i) = *s.add(i) as c_char; }
        i += 1;
    }
    i
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wmemchr(s: *const u32, c: u32, n: usize) -> *mut u32 {
    for i in 0..n {
        if *s.add(i) == c { return s.add(i) as *mut u32; }
    }
    core::ptr::null_mut()
}

// ===== Signals (no-ops in unikernel) =====

#[unsafe(no_mangle)]
pub extern "C" fn sigaction(_sig: c_int, _act: *const c_void, _oact: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn sigemptyset(_set: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn sigfillset(_set: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn signal(_sig: c_int, handler: usize) -> usize { handler }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_kill(_thread: usize, _sig: c_int) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_sigmask(_how: c_int, _set: *const c_void, _oset: *mut c_void) -> c_int { 0 }

// ===== pthreads =====

// Hermit uses sys_spawn2/sys_join, not POSIX pthreads.
// These wrappers adapt the POSIX API to Hermit's threading model.

// We need to wrap the pthread start routine (void* -> void*) to Hermit's (usize -> void)
struct ThreadArg {
    func: extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
}

extern "C" fn thread_wrapper(arg: usize) {
    unsafe {
        let targ = Box::from_raw(arg as *mut ThreadArg);
        (targ.func)(targ.arg);
    }
}

type pthread_t = usize;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_create(
    thread: *mut pthread_t,
    _attr: *const c_void,
    start_routine: extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
) -> c_int {
    let targ = Box::new(ThreadArg { func: start_routine, arg });
    let targ_ptr = Box::into_raw(targ) as usize;
    let tid = hermit_spawn2(thread_wrapper, targ_ptr, 2, 0x10000, -1); // NORMAL_PRIO=2, 64KB stack
    if !thread.is_null() {
        *thread = tid as usize;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_join(thread: pthread_t, _retval: *mut *mut c_void) -> c_int {
    hermit_join(thread as u32)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_self() -> pthread_t {
    hermit_getpid() as pthread_t
}

// TLS (Thread Local Storage) - simple global implementation
static mut TLS_KEYS: [*const c_void; 128] = [core::ptr::null(); 128];
static mut TLS_NEXT_KEY: u32 = 0;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_key_create(key: *mut u32, _destructor: *mut c_void) -> c_int {
    let k = TLS_NEXT_KEY;
    if k as usize >= TLS_KEYS.len() { return 11; } // EAGAIN
    TLS_NEXT_KEY += 1;
    *key = k;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_getspecific(key: u32) -> *mut c_void {
    if (key as usize) < TLS_KEYS.len() {
        TLS_KEYS[key as usize] as *mut c_void
    } else {
        core::ptr::null_mut()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_setspecific(key: u32, value: *const c_void) -> c_int {
    if (key as usize) < TLS_KEYS.len() {
        TLS_KEYS[key as usize] = value;
        0
    } else {
        22 // EINVAL
    }
}

// Mutex: use Hermit's futex for actual synchronization
#[repr(C)]
struct PthreadMutex {
    locked: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_mutex_lock(mutex: *mut c_void) -> c_int {
    let m = mutex as *mut PthreadMutex;
    loop {
        let old = core::sync::atomic::AtomicU32::from_ptr(&mut (*m).locked)
            .compare_exchange(0, 1, core::sync::atomic::Ordering::Acquire, core::sync::atomic::Ordering::Relaxed);
        if old.is_ok() {
            return 0;
        }
        hermit_yield();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_mutex_unlock(mutex: *mut c_void) -> c_int {
    let m = mutex as *mut PthreadMutex;
    core::sync::atomic::AtomicU32::from_ptr(&mut (*m).locked)
        .store(0, core::sync::atomic::Ordering::Release);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn pthread_attr_init(_attr: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_attr_destroy(_attr: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_attr_setstacksize(_attr: *mut c_void, _size: usize) -> c_int { 0 }
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pthread_attr_getstack(_attr: *const c_void, stackaddr: *mut *mut c_void, stacksize: *mut usize) -> c_int {
    *stackaddr = core::ptr::null_mut();
    *stacksize = 0;
    0
}
#[unsafe(no_mangle)]
pub extern "C" fn pthread_getattr_np(_thread: pthread_t, _attr: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_getschedparam(_thread: pthread_t, _policy: *mut c_int, _param: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_cond_wait(_cond: *mut c_void, _mutex: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_cond_broadcast(_cond: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn pthread_cond_destroy(_cond: *mut c_void) -> c_int { 0 }

// ===== Semaphores =====

#[unsafe(no_mangle)]
pub extern "C" fn sem_init(_sem: *mut c_void, _pshared: c_int, _value: u32) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn sem_destroy(_sem: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn sem_post(_sem: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn sem_wait(_sem: *mut c_void) -> c_int { 0 }

// ===== Filesystem stubs =====

#[unsafe(no_mangle)]
pub extern "C" fn opendir(_name: *const c_char) -> *mut c_void { core::ptr::null_mut() }
#[unsafe(no_mangle)]
pub extern "C" fn readdir64(_dirp: *mut c_void) -> *mut c_void { core::ptr::null_mut() }
#[unsafe(no_mangle)]
pub extern "C" fn closedir(_dirp: *mut c_void) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn readlink(_path: *const c_char, _buf: *mut c_char, _bufsiz: usize) -> isize { -1 }

// ===== qsort =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn qsort(base: *mut c_void, nmemb: usize, size: usize, compar: extern "C" fn(*const c_void, *const c_void) -> c_int) {
    // Simple insertion sort
    let b = base as *mut u8;
    let mut tmp = alloc::vec![0u8; size];
    for i in 1..nmemb {
        let mut j = i;
        while j > 0 && compar(b.add((j - 1) * size) as *const c_void, b.add(j * size) as *const c_void) > 0 {
            core::ptr::copy_nonoverlapping(b.add(j * size), tmp.as_mut_ptr(), size);
            core::ptr::copy_nonoverlapping(b.add((j - 1) * size), b.add(j * size), size);
            core::ptr::copy_nonoverlapping(tmp.as_ptr(), b.add((j - 1) * size), size);
            j -= 1;
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn div(numer: c_int, denom: c_int) -> i64 {
    // Returns quot in lower 32 bits, rem in upper 32 bits (struct { int quot, rem })
    let quot = numer / denom;
    let rem = numer % denom;
    (quot as i64) | ((rem as i64) << 32)
}

// ===== Backtrace stubs =====

#[unsafe(no_mangle)]
pub extern "C" fn backtrace(_buffer: *mut *mut c_void, _size: c_int) -> c_int { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn backtrace_symbols(_buffer: *const *mut c_void, _size: c_int) -> *mut *mut c_char { core::ptr::null_mut() }
#[unsafe(no_mangle)]
pub extern "C" fn backtrace_symbols_fd(_buffer: *const *mut c_void, _size: c_int, _fd: c_int) {}

// ===== Unwind (C++ exception support stubs) =====

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _Unwind_Resume(_exc: *mut c_void) -> ! { hermit_abort() }
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_RaiseException(_exc: *mut c_void) -> c_int { 1 }
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_DeleteException(_exc: *mut c_void) {}
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_GetIP(_ctx: *mut c_void) -> usize { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_SetIP(_ctx: *mut c_void, _ip: usize) {}
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_SetGR(_ctx: *mut c_void, _reg: c_int, _val: usize) {}
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_GetLanguageSpecificData(_ctx: *mut c_void) -> usize { 0 }
#[unsafe(no_mangle)]
pub extern "C" fn _Unwind_GetRegionStart(_ctx: *mut c_void) -> usize { 0 }

// ===== Misc =====

#[unsafe(no_mangle)]
pub static mut __libc_stack_end: *mut c_void = core::ptr::null_mut();

#[unsafe(no_mangle)]
pub extern "C" fn catopen(_name: *const c_char, _flag: c_int) -> isize { -1 }
#[unsafe(no_mangle)]
pub extern "C" fn catgets(_catalog: isize, _set: c_int, _msg: c_int, dflt: *const c_char) -> *const c_char { dflt }
#[unsafe(no_mangle)]
pub extern "C" fn catclose(_catalog: isize) -> c_int { 0 }
