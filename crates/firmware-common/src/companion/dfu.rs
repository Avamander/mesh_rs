//! Shared DFU entry constants and board acknowledgments
//!
//! Nordic bootloaders inspect `GPREGRET` after reset.
//! An application enters DFU mode by writing [`DFU_MAGIC`] and resetting.
//! This supports console requests, boot-time button entry, the phone's Buttonless DFU request, and recovery
//! from repeated panics.
//! Board-specific code performs the register write, and this module provides the shared value.
//!
//! `GPREGRET2` is reserved for bootloader configuration.
//! The Nordic Secure Bootloader may use it to disable application-image verification, so application code must not
//! modify it.
//!
//! The `identify` command reports the board, running version, bootloader and build type.
//! The host uses it to verify the selected firmware, choose the DFU protocol and pick the log table.
//! This is needed for ESP32-S3 boards because their ROM loaders do not report the board model.
//! The `dfu` command replies `ok` before resetting.

use embassy_sync::once_lock::OnceLock;
use mesh_core::DfuPhy;
use mesh_core::proto::meshcore::cli;

/// Nordic SDK `BOOTLOADER_DFU_START` value, recognised when the bootloader enables
/// `NRF_BL_DFU_ENTER_METHOD_GPREGRET`.
pub const DFU_MAGIC: u8 = 0xB1;

/// [`DFU_MAGIC`] with bit 1 set, which the fleet bootloader reads as DFU advertising on BLE Coded PHY.
/// Bit 2 (0xB5) is the value for a GFSK transport over the SX1262.
pub const DFU_MAGIC_CODED: u8 = 0xB3;

/// The reboot that writes [`DFU_MAGIC_CODED`], set at boot on boards with the Nordic Secure bootloader and a SoftDevice
static CODED_DFU: OnceLock<fn() -> !> = OnceLock::new();

/// Capacity in bytes of [`IDENTITY_DFU`], an identify line of up to 111 bytes plus 5 bytes of ` dfu=` and 12 hex digits
const IDENTITY_DFU_LEN: usize = 128;

/// The reboot that writes [`DFU_MAGIC`], set at boot on boards where a `dfu` line from the frame CLI can reset
static DFU: OnceLock<fn() -> !> = OnceLock::new();

/// The `identify` reply followed by ` dfu=` and the bootloader's BLE DFU address, set by [`set_coded_dfu`]
static IDENTITY_DFU: OnceLock<heapless::String<IDENTITY_DFU_LEN>> = OnceLock::new();

/// Set the board's reboot into DFU for a `dfu` line from the frame CLI, once at boot
pub fn set_dfu(enter: fn() -> !) {
    let _ = DFU.init(enter);
}

/// The board's reboot into DFU set by [`set_dfu`], `None` until a board task serves the reset
#[must_use]
pub fn dfu_entry() -> Option<fn() -> !> {
    DFU.try_get().copied().filter(|_| crate::maintenance::reboot_served())
}

/// Set the board's reboot into DFU on BLE Coded PHY and the address its bootloader advertises with, once at boot after
/// [`set_identity`].
/// `dfu_addr` is in wire order, least significant byte first.
pub fn set_coded_dfu(enter: fn() -> !, dfu_addr: [u8; 6]) {
    const HEX: [u8; 16] = *b"0123456789ABCDEF";

    let _ = CODED_DFU.init(enter);
    let mut line = heapless::String::<IDENTITY_DFU_LEN>::new();
    let mut fits = line.push_str(identity()).is_ok() && line.push_str(" dfu=").is_ok();
    for &byte in dfu_addr.iter().rev() {
        fits = fits
            && line.push(char::from(HEX[usize::from(byte >> 4)])).is_ok()
            && line.push(char::from(HEX[usize::from(byte & 0xF)])).is_ok();
    }
    if fits {
        let _ = IDENTITY_DFU.init(line);
    } else {
        defmt::warn!("identify: line too long for the dfu= address, so remote identify omits it");
    }
}

/// The board's reboot into DFU with the bootloader advertising on `phy`.
/// `Err` is the reply where the board has no Nordic Secure bootloader with BLE DFU.
pub fn ota_dfu_entry(phy: DfuPhy) -> Result<fn() -> !, &'static str> {
    // `CODED_DFU` is registered only where the bootloader has a BLE transport
    let coded = CODED_DFU
        .try_get()
        .copied()
        .filter(|_| crate::maintenance::reboot_served());
    match phy {
        DfuPhy::Coded => coded.ok_or(cli::OTA_CODED_UNSUPPORTED),
        DfuPhy::OneM => coded.and_then(|_| dfu_entry()).ok_or(cli::START_OTA_UNSUPPORTED),
    }
}

/// [`ota_dfu_entry`] without the entry, for the engine's check of `start ota` and `ota coded`
pub fn ota_dfu_ready(phy: DfuPhy) -> Result<(), &'static str> {
    ota_dfu_entry(phy).map(|_| ())
}

/// The kind of node an image runs, which distinguishes a board's images in `identify` and its OTA
/// channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Build {
    Companion,
    Repeater,
    Room,
    Sensor,
}

impl Build {
    /// The word `identify` reports after `build=`, also part of a second image's name
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Companion => "companion",
            Self::Repeater => "repeater",
            Self::Room => "room",
            Self::Sensor => "sensor",
        }
    }
}

/// Build the board's `identify` reply from its crate name, version and [`Build`] word, as
/// `identify: <slug> <version> [secure|legacy] build=<build>`.
/// The optional `"secure"` or `"legacy"` field identifies the DFU bootloader.
/// Boards using a chip ROM loader omit this field.
///
/// The version is `MESH_VERSION`, which the board's `build.rs` stamps through
/// `firmware_build::emit_version`, so a board that uses this macro has to call it.
#[macro_export]
macro_rules! identity {
    (companion $(, $bootloader:literal)?) => {
        $crate::identity!(@line "companion" $(, $bootloader)?)
    };
    (repeater $(, $bootloader:literal)?) => {
        $crate::identity!(@line "repeater" $(, $bootloader)?)
    };
    (room $(, $bootloader:literal)?) => {
        $crate::identity!(@line "room" $(, $bootloader)?)
    };
    (sensor $(, $bootloader:literal)?) => {
        $crate::identity!(@line "sensor" $(, $bootloader)?)
    };
    (@line $build:literal) => {
        concat!(
            "identify: ",
            env!("CARGO_PKG_NAME"),
            " ",
            env!("MESH_VERSION"),
            " build=",
            $build
        )
    };
    (@line $build:literal, $bootloader:literal) => {
        concat!(
            "identify: ",
            env!("CARGO_PKG_NAME"),
            " ",
            env!("MESH_VERSION"),
            " ",
            $bootloader,
            " build=",
            $build
        )
    };
}

/// The `identify` reply, configured once during boot
static IDENTITY: OnceLock<&'static str> = OnceLock::new();

/// Set the `identify` reply, the compile-time literal [`identity!`](crate::identity) builds
pub fn set_identity(line: &'static str) {
    let _ = IDENTITY.init(line);
}

/// Return the configured reply, or a bare prefix that the host treats as no identity response
#[must_use]
pub fn identity() -> &'static str {
    IDENTITY.try_get().copied().unwrap_or("identify:")
}

/// Return the [`identity`] line followed by ` dfu=<address>` once [`set_coded_dfu`] registered an address, or the plain
/// line otherwise.
/// The address is 12 upper-case hex digits, most significant byte first.
#[must_use]
pub fn identity_with_dfu() -> &'static str {
    IDENTITY_DFU.try_get().map_or_else(identity, |line| line.as_str())
}

/// The board's crate name, the slug the `identify` reply leads with, or `mesh-rs` before one is set
#[must_use]
pub fn board() -> &'static str {
    identity()
        .strip_prefix("identify: ")
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or("mesh-rs")
}

/// The bootloader word of the `identify` reply (`secure` or `legacy`), `None` on a board with a chip ROM loader
#[must_use]
pub fn bootloader() -> Option<&'static str> {
    identity()
        .strip_prefix("identify: ")?
        .split(' ')
        .nth(2)
        .filter(|word| !word.starts_with("build="))
}
