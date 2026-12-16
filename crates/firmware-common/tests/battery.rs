//! Battery math on the host, compiling the battery module directly since `[lib] test = false`
#[path = "../src/platform/battery.rs"]
// The snapshot API (`note_probe`, `snapshot`) has no caller in this standalone compile
#[allow(dead_code)]
mod battery;
