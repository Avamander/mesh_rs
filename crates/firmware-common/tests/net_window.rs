//! The network window's sequencer on the host, compiling the module and its `#[cfg(test)]` tests
//! directly since `[lib] test = false`.
#[path = "../src/net/net_window.rs"]
#[allow(dead_code)] // only the sequencer is exercised here, not every close reason or knob
mod net_window;
