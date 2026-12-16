//! The board-config settings overlay on the host, compiling the module and its `#[cfg(test)]`
//! tests directly since `[lib] test = false`.

// The module uses `alloc::vec::Vec`, and the crate root that names `alloc` is not compiled here
extern crate alloc;

#[path = "../src/store/records/mod.rs"]
#[allow(dead_code, unused_imports)]
mod records;

#[path = "../src/node/config.rs"]
// Not every board-config field or public re-export has a caller here
#[allow(dead_code, unused_imports)]
mod config;
