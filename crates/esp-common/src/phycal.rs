//! Persistence for ESP32-S3 RF PHY calibration data across reboots
//!
//! Initializing the first radio controller on a boot brings up the RF PHY.
//! Without saved calibration data, the PHY performs a full calibration (~100 ms and a current spike).
//! Providing the previous boot's calibration data allows a partial calibration instead,
//! or skips calibration entirely when waking from deep sleep.
//! Subsequent radio initializations during the same boot reuse the in-memory calibration data.
//!
//! Calibration records are stored in the dedicated `phy_init` flash partition so they can be read
//! before the main storage partition is mounted and are preserved across firmware updates.
//! The PHY validates the restored data and falls back to a full calibration if the data was produced by a
//! different chip or an incompatible radio driver version.
//!
//! [`crate::flash::take`] restores the saved calibration before any radio controller is created,
//! the BLE and Wi-Fi controller constructors call [`note_phy_up`] once the PHY is initialized, and
//! the flash storage task calls [`save_if_new`] to persist newly generated calibration data.

use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use esp_hal::rtc_cntl::{SocResetReason, reset_reason};
use esp_hal::system::Cpu;
use esp_storage::FlashStorage;
use firmware_common::phycal::Stored;

/// Offset of the `phy_init` partition reserved in ESP32-S3 partition tables
pub(crate) const FLASH_OFFSET: u32 = 0x0000_F000;

/// Size in bytes of the `esp-radio` PHY calibration buffer
const PAYLOAD_LEN: usize = 1904;

/// Whether `restore` has been called on this boot
static READ: AtomicBool = AtomicBool::new(false);
/// Whether valid calibration data was loaded and passed to `esp_radio` on this boot
static RESTORED: AtomicBool = AtomicBool::new(false);
/// Whether the flash partition already holds the active PHY calibration for this boot
static SETTLED: AtomicBool = AtomicBool::new(false);
/// Signaled when a radio controller initializes the PHY so the storage task can persist calibration
static DUE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Reads saved PHY calibration data from flash and provides it to `esp_radio` before radio startup
pub(crate) fn restore(flash: &mut FlashStorage<'static>, offset: u32) {
    let mut payload = [0u8; PAYLOAD_LEN];
    let stored = firmware_common::phycal::read(flash, offset, &mut payload);
    READ.store(true, Ordering::Relaxed);
    match stored {
        Stored::Valid => {
            esp_radio::set_phy_calibration_data(&payload);
            RESTORED.store(true, Ordering::Relaxed);
            if reset_reason(Cpu::ProCpu) == Some(SocResetReason::CoreDeepSleep) {
                defmt::info!("phy: calibration restored (deep-sleep wake)");
            } else {
                defmt::info!("phy: calibration restored");
            }
        }
        Stored::Absent => defmt::info!("phy: no stored calibration"),
        Stored::Corrupt => {
            defmt::warn!("phy: stored calibration invalid, running full calibration")
        }
    }
}

/// Notifies the storage task that a radio controller has initialized the PHY
pub fn note_phy_up() {
    if SETTLED.load(Ordering::Relaxed) {
        return;
    }
    if !READ.load(Ordering::Relaxed) {
        defmt::warn!("phy: radio started before calibration was read");
    }
    DUE.signal(());
}

/// Waits until the PHY has been initialized and calibration data may need to be saved
pub(crate) async fn wait_due() {
    DUE.wait().await;
}

/// Writes the active PHY calibration data to flash if a new full calibration was performed.
///
/// Does nothing if no radio has initialized the PHY yet, or if the restored calibration data was
/// accepted by the PHY.
/// If the restored data was rejected (`DataCheckFailed`), it is overwritten with the newly generated calibration data.
pub(crate) fn save_if_new(flash: &mut FlashStorage<'static>, offset: u32) {
    if SETTLED.load(Ordering::Relaxed) {
        return;
    }
    let Some(result) = esp_radio::last_calibration_result() else {
        return;
    };
    let rejected = matches!(result, esp_radio::CalibrationResult::DataCheckFailed);
    if RESTORED.load(Ordering::Relaxed) && !rejected {
        SETTLED.store(true, Ordering::Relaxed);
        defmt::info!("phy: using stored calibration");
        return;
    }
    let mut payload = [0u8; PAYLOAD_LEN];
    esp_radio::phy_calibration_data(&mut payload);
    if firmware_common::phycal::write(flash, offset, FlashStorage::SECTOR_SIZE, &payload) {
        SETTLED.store(true, Ordering::Relaxed);
        defmt::info!("phy: calibration saved");
    } else {
        defmt::warn!("phy: failed to save calibration");
    }
}
