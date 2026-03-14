#![feature(c_variadic)]

#[cfg(target_os = "hermit")]
use hermit as _;

#[cfg(target_os = "hermit")]
mod hermit_shim;

extern crate alloc;

fn main() {
    // Reduce V8 memory requirements for unikernel environment.
    // V8's sandbox tries to reserve 32-48 GB of virtual address space,
    // which isn't feasible without demand paging.
    v8::V8::set_flags_from_string("--single-threaded --max-old-space-size=128");

    // Initialize V8
    let platform = v8::new_default_platform(0, false).make_shared();
    v8::V8::initialize_platform(platform);
    v8::V8::initialize();
    eprintln!("[hermit] V8 initialized, creating isolate...");

    {
        let mut params = v8::CreateParams::default();
        // Limit heap sizes to fit in our constrained environment
        params = params.heap_limits(0, 128 * 1024 * 1024); // 128 MB max
        let isolate = &mut v8::Isolate::new(params);
        eprintln!("[hermit] Isolate created, creating scope...");
        v8::scope!(let handle_scope, isolate);

        let context = v8::Context::new(handle_scope, Default::default());
        let scope = &v8::ContextScope::new(handle_scope, context);

        let code = v8::String::new(scope, "'Hello, world from V8 on Hermit!'").unwrap();
        let script = v8::Script::compile(scope, code, None).unwrap();
        let result = script.run(scope).unwrap();

        let result = result.to_string(scope).unwrap();
        println!("{}", result.to_rust_string_lossy(scope));

        // Exit immediately — V8 teardown touches freed memory on Hermit.
        // The unikernel will reclaim everything on exit anyway.
        std::process::exit(0);
    }
}
