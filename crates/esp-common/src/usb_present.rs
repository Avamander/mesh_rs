//! USB host-activity detection using the console peripheral's Start-of-Frame interrupt flag.
//!
//! The USB peripheral sets `int_raw.sof` when it receives a SoF packet.
//! Each sampling interval clears the flag and then checks whether another packet sets it.
//!
//! Activity indicates [`PowerSource::Plugged`], and no activity indicates `Unknown`.
//! Because neither a wall charger nor a suspended host sends frames, this method cannot detect battery power.
//! The result updates the battery indicator and companion power status.
//! Automatic power policy treats `Unknown` and `Plugged` alike, so switching to battery policy requires another
//! detector.
//!
//! Register access is shared with the console, which owns the peripheral.

use embassy_time::Timer;
use esp_hal::peripherals::USB_DEVICE;
use firmware_common::power::{Beat, Cadence, note_power_source, note_usb_host};
use mesh_core::power::PowerSource;

/// Sampling interval.
/// An active host sends frames every millisecond, so each interval
/// includes thousands of opportunities to detect activity.
const SAMPLE: Cadence = Cadence::new(2_000, 10_000, 10_000);

/// Sample host activity and publish power-source changes.
///
/// Publish only changes because [`note_power_source`] wakes the power task.
#[embassy_executor::task]
pub async fn watch_host() -> ! {
    watch(true).await
}

/// Sample host activity for the console only, on a board whose supply source is sensed by another task
#[embassy_executor::task]
pub async fn watch_host_activity() -> ! {
    watch(false).await
}

async fn watch(publish_source: bool) -> ! {
    let mut beat = Beat::new(SAMPLE);
    let mut reported: Option<PowerSource> = None;
    loop {
        // Clear the flag so the next reading covers only this sampling interval
        USB_DEVICE::regs().int_clr().write(|w| w.sof().clear_bit_by_one());
        beat.next().await;
        let attached = USB_DEVICE::regs().int_raw().read().sof().bit_is_set();

        // Keep the console active while a USB host is attached
        note_usb_host(attached);
        if !publish_source {
            continue;
        }

        let source = if attached {
            PowerSource::Plugged
        } else {
            PowerSource::Unknown
        };
        if reported != Some(source) {
            reported = Some(source);
            defmt::info!("usb: host attached {=bool}", attached);
            note_power_source(source);
        }
    }
}

/// Duration in milliseconds of a single USB Start-of-Frame probe window (100 frames at 1 ms per
/// frame).
const PROBE: u64 = 100;

/// Whether a USB host is driving the bus right now, sampled over a single [`PROBE`]-ms window.
///
/// Clear, wait, then read, the same as [`watch_host`]: a set bit means a host is attached and
/// sending frames.
/// The boot-time wait for the console to enumerate is taken only when a host is attached,
/// so a board on battery or a bare charger skips waiting for an unread console.
pub async fn host_attached() -> bool {
    USB_DEVICE::regs().int_clr().write(|w| w.sof().clear_bit_by_one());
    Timer::after_millis(PROBE).await;
    USB_DEVICE::regs().int_raw().read().sof().bit_is_set()
}
