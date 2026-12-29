//! The engine driver's persistence gates on the host: what a contact change stores, and what an advert refresh of the
//! same content does not.
//! Compiled directly since `[lib] test = false`, with the store it writes through and stubs for the modules it only
//! reports to.
//! `defmt`'s logging macros need a global logger at link time, which this binary declares.

extern crate alloc;

/// Discards every log line, so a test can call code that logs.
/// A `defmt-serial` build links the library's logger instead.
#[cfg(not(feature = "defmt-serial"))]
#[defmt::global_logger]
struct HostSink;

// SAFETY: the sink does not store state and writes nothing, so there is no buffer to race over and
// no acquire/release pairing to get wrong.
#[cfg(not(feature = "defmt-serial"))]
#[allow(unsafe_code)]
unsafe impl defmt::Logger for HostSink {
    fn acquire() {}
    unsafe fn flush() {}
    unsafe fn release() {}
    unsafe fn write(_bytes: &[u8]) {}
}

defmt::timestamp!("{=u32}", 0);

/// A defmt panic in a dependency fails the test like any other
#[defmt::panic_handler]
fn defmt_panic() -> ! {
    panic!("defmt panic")
}

/// Bring-up diagnostics, off here as on a board that does not enable them
#[allow(unused_macros)]
macro_rules! diag {
    ($($arg:tt)*) => {{}};
}

// The channel actions the loop awaits and runs. The real module is host-safe, so it resolves here
pub use firmware_common::channel_scan;
pub use firmware_common::{
    BoardConfig, CadTune, CompanionCmdReceiver, EgressChannel, EgressSender, IngressChannel, IngressReceiver,
    RadioControl, RadioCtrlSender, RxFrame, TxDoneChannel, TxDoneReceiver, battery, client_repeat, config, discovery,
    durable, identity_key, maintenance, node_name, position, random, readings, sx1262, tz,
};

#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
pub mod records;

// The write queue the gates file into, so a test drains what the module just queued
#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
pub mod flash_store;

// The per-radio counters and wall clock are compiled here beside the loop because the library does not export them
#[path = "../src/lora/transport.rs"]
#[allow(dead_code)]
pub mod transport;

#[path = "../src/clock/wall_clock.rs"]
#[allow(dead_code)]
pub mod wall_clock;

// The ambient acquisition scheduler, compiled here because it reads this wall clock
#[path = "../src/clock/ambient.rs"]
#[allow(dead_code)]
pub mod ambient;
#[cfg(feature = "wifi-time")]
pub use firmware_common::wifi_time;

#[path = "../src/node/fanout.rs"]
#[allow(dead_code)]
pub mod fanout;

/// The console-over-BLE interface, which the loop only reports to
#[allow(dead_code)]
pub mod vendor {
    pub async fn wait_config_report() -> String {
        core::future::pending().await
    }

    pub async fn send_config_report(_collected: &str, _engine: &[String]) {}

    pub async fn wait_cli() -> heapless::Vec<u8, { mesh_core::proto::meshcore::companion::MAX_FRAME_SIZE }> {
        core::future::pending().await
    }

    pub fn config_line(_args: core::fmt::Arguments) {}

    pub fn log(_line: &str) -> bool {
        false
    }

    pub fn run_remote_setting(_line: &str) -> Option<String> {
        None
    }

    pub async fn push_cli_reply(_prefix: &[u8], _handled: bool, _engine_text: &[u8], _bare: &[u8]) {}

    /// The scan-stream push queue is drained by the link task, which is absent here
    pub fn try_emit(_encoded: &[u8]) -> bool {
        false
    }
}

/// The fan-out of delivered events to the companion transports, over this test's own fan-out
pub type CompanionEventSender = fanout::CompanionSinks<8>;

/// Stub power module of a board without supply sensing, a decoded reset cause or power-off
pub mod power {
    pub use mesh_core::power::{PowerSource, SupplySense};
    pub use mesh_core::reset::ResetCause;

    pub fn reset_cause() -> Option<ResetCause> {
        None
    }

    pub fn power_source() -> PowerSource {
        PowerSource::Unknown
    }

    #[cfg(feature = "battery-assume")]
    pub fn effective_source() -> PowerSource {
        PowerSource::Unknown
    }

    pub fn supply_sense() -> SupplySense {
        SupplySense::Unsensed
    }

    pub fn usb_host_attached() -> bool {
        false
    }

    pub fn request_power_off() -> bool {
        false
    }

    pub fn power_off_available() -> bool {
        false
    }
}

// Login credentials used when the `login` feature is enabled
#[cfg(feature = "login")]
#[path = "../src/node/login.rs"]
#[allow(dead_code)]
pub mod login;

/// Stub recent-advert sink fed by status-page builds, with no page to display it
#[cfg(feature = "status-pages")]
pub mod status_pages {
    pub fn note_advert(
        _public_key: &[u8; 32],
        _name: &mesh_core::proto::meshcore::state::ContactName,
        _at_secs: u32,
        _route: mesh_core::proto::meshcore::RxRoute,
        _snr: i8,
    ) {
    }
}

// Clock tower request scheduler run by the engine loop
#[path = "../src/clock/clock_tower.rs"]
#[allow(dead_code)]
pub mod clock_tower;

#[path = "../src/companion/dfu.rs"]
#[allow(dead_code)]
pub mod dfu;

// The add-ons, compiled beside the loop whose hooks they implement
#[path = "../src/node/addon/mod.rs"]
#[allow(dead_code)]
pub mod addon;

#[path = "../src/node/engine/mod.rs"]
// The loop and its channels run on a board, and the persistence gates under them run here
#[allow(dead_code)]
pub mod engine;
