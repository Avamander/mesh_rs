//! Power-source detection shared by nRF boards.
//!
//! `USBREGSTATUS.VBUSDETECT` indicates 5 V at the connector, regardless of host activity.
//! Once enabled, the SoftDevice owns `POWER`, so reads use `sd_power_usbregstatus_get`.
//! USB detection and removal events provide immediate updates, and periodic polling recovers
//! from missed events.
//!
//! Boards with charger-status pins register a callback through [`set_refine`] to distinguish
//! charging from other power states. Consumers read `firmware_common::power::power_source`.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use embassy_futures::select::select;
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::Timer;
use firmware_common::power::{Cadence, PowerSource};

/// Poll every 2 seconds at full power and every 10 seconds in reduced-power modes.
/// SoftDevice events provide immediate cable updates when available.
const CADENCE: Cadence = Cadence::new(2_000, 10_000, 10_000);

/// `USBREGSTATUS.VBUSDETECT`, bit 0: 5 V present at the connector
const VBUSDETECT: u32 = 1;
/// `USBREGSTATUS.OUTPUTRDY`, bit 1: the USB 3.3 V regulator settled and USBD free to pull up
const OUTPUTRDY: u32 = 1 << 1;

/// Last successful VBUS reading, retained when a register read fails
static VBUS: AtomicBool = AtomicBool::new(false);
/// Whether regulator readiness has been reported to the USB driver for this connection
#[cfg(feature = "softdevice")]
static READY: AtomicBool = AtomicBool::new(false);
/// Last published power source, used to suppress duplicate notifications
static LAST: AtomicU8 = AtomicU8::new(PowerSource::Unknown.as_u8());

/// Board callback that combines VBUS presence with charger-status inputs
pub type Refine = fn(bool) -> PowerSource;

/// Board callback applied to each VBUS reading
static REFINE: BlockingMutex<CriticalSectionRawMutex, Cell<Option<Refine>>> = BlockingMutex::new(Cell::new(None));

/// Register the board's charger-status callback once at boot, before detection starts
pub fn set_refine(refine: Refine) {
    REFINE.lock(|cell| cell.set(Some(refine)));
}

/// Return whether 5 V is present at the USB connector, using cached state if the read fails
#[must_use]
pub fn bus_powered() -> bool {
    match status() {
        Some(status) => {
            let vbus = status & VBUSDETECT != 0;
            VBUS.store(vbus, Ordering::Relaxed);
            vbus
        }
        None => VBUS.load(Ordering::Relaxed),
    }
}

/// Read and publish USB power status.
/// Also called after enabling the SoftDevice, because enabling it does not report a cable that was already connected,
/// and by the low-battery boot check.
pub(crate) fn refresh() {
    if let Some(status) = status() {
        apply(status);
    }
}

/// Apply VBUS presence from a SoftDevice power event
#[cfg(feature = "softdevice")]
pub(crate) fn verdict(present: bool) {
    apply(if present { VBUSDETECT } else { 0 });
}

/// Notify the USB driver that its 3.3 V regulator is ready for enumeration
#[cfg(feature = "softdevice")]
pub(crate) fn power_ready() {
    READY.store(true, Ordering::Relaxed);
    if crate::usb::stack_owns_power() {
        crate::usb::software_vbus().ready();
    }
}

/// Update USB driver state, publish the power source, and manage the USB clock from one reading
fn apply(status: u32) {
    let vbus = status & VBUSDETECT != 0;
    VBUS.store(vbus, Ordering::Relaxed);
    #[cfg(feature = "softdevice")]
    refresh_driver_view(status);
    let source = refine(vbus);
    if LAST.swap(source.as_u8(), Ordering::Relaxed) != source.as_u8() {
        firmware_common::power::note_power_source(source);
    }
    #[cfg(feature = "softdevice")]
    if through_stack() {
        crate::softdevice::hfclk_follow_vbus(vbus);
    }
}

/// Use the board's charger callback, or infer Plugged/Battery from VBUS alone
fn refine(vbus: bool) -> PowerSource {
    match REFINE.lock(Cell::get) {
        Some(refine) => refine(vbus),
        None if vbus => PowerSource::Plugged,
        None => PowerSource::Battery,
    }
}

/// Synchronize the USB driver's software VBUS state with the hardware register.
/// The driver waits for `OUTPUTRDY` before asserting D+.
#[cfg(feature = "softdevice")]
fn refresh_driver_view(status: u32) {
    use embassy_nrf::usb::vbus_detect::VbusDetect;

    if !crate::usb::stack_owns_power() {
        return;
    }
    let vbus = status & VBUSDETECT != 0;
    let view = crate::usb::software_vbus();
    if view.is_usb_detected() != vbus {
        // Updating detection clears readiness, so OUTPUTRDY is reported again when observed
        view.detected(vbus);
        READY.store(false, Ordering::Relaxed);
    }
    if vbus && status & OUTPUTRDY != 0 && !READY.swap(true, Ordering::Relaxed) {
        view.ready();
    }
}

/// Read `USBREGSTATUS` directly or through the SoftDevice, or `None` if its API fails
fn status() -> Option<u32> {
    #[cfg(feature = "softdevice")]
    if through_stack() {
        return svc_status();
    }
    let reg = embassy_nrf::pac::POWER.usbregstatus().read();
    let mut status = 0;
    if reg.vbusdetect() {
        status |= VBUSDETECT;
    }
    if reg.outputrdy() {
        status |= OUTPUTRDY;
    }
    Some(status)
}

/// Whether POWER register access must use the SoftDevice API
#[cfg(feature = "softdevice")]
fn through_stack() -> bool {
    crate::softdevice::present() && crate::reset::softdevice_enabled()
}

/// Read USB power status through `sd_power_usbregstatus_get`
#[cfg(feature = "softdevice")]
#[allow(unsafe_code)]
fn svc_status() -> Option<u32> {
    let mut status: u32 = 0;
    // SAFETY: an SVC into the enabled SoftDevice, writing one word through a pointer to a local
    let ret = unsafe { nrf_softdevice::raw::sd_power_usbregstatus_get(&raw mut status) };
    if ret != 0 {
        defmt::warn!("SoftDevice: reading USBREGSTATUS failed (error {})", ret);
        return None;
    }
    Some(status)
}

/// Poll power status at the current power mode's interval.
/// Boards can request an earlier reading through `firmware_common::power::request_supply_recheck`.
#[embassy_executor::task]
pub async fn task() -> ! {
    loop {
        refresh();
        select(
            Timer::after(firmware_common::power::period(CADENCE)),
            firmware_common::power::supply_recheck(),
        )
        .await;
    }
}
