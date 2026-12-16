//! The panic stash on the host, compiling the module and its `#[cfg(test)]` tests directly since
//! `[lib] test = false`.
#[path = "../src/platform/panic_stash.rs"]
mod panic_stash;
