//! Low-battery hold in timed deep sleep, for a board that cannot sense external power.
//!
//! The runtime cutoff requests a power-off, and [`power_off_task`] stores the hold request and enters deep sleep.
//! The RTC timer resets the chip every [`HOLD_RECHECK`], and [`check`] reads the cell before the console, the radio and
//! Wi-Fi start.
//! The hold ends when the cell reaches the wake voltage.
//! A press of the wake button clears the hold request, so the check compares the cell with the floor.
//!
//! The hold needs battery detection by cell voltage.
//! With `battery assume off` the node boots at every cell voltage.

use core::convert::Infallible;
use core::future::Future;
use core::pin::Pin;

use embassy_executor::{SpawnError, SpawnToken};
use embassy_time::{Duration, Instant, Timer};
use embedded_hal::digital::OutputPin;
use embedded_hal_async::spi::SpiDevice;
use esp_hal::gpio::{AnyPin, Event, Input, InputConfig, Level, Output, OutputConfig, Pull, WakeupConfig};
use esp_hal::peripherals::{ADC1, LPWR};
use esp_hal::rtc_cntl::sleep::LowPower;
use esp_rtos::sleep::DeepSleep;
use firmware_common::battery::{apply_multiplier, assume_mv, restore_adc_cal, restore_assume};
use firmware_common::battery_floor::{self, BootLockState, Limits};
use firmware_common::power_off::{NoHooks, prepare};
use firmware_common::store_task::Mounted;
use mesh_core::reset::ResetCause;

use crate::headless_node::RadioWiring;

/// Time in deep sleep between two cell readings of the hold
pub const HOLD_RECHECK: Duration = Duration::from_secs(600);

/// Longest wait for the wake button to be released before a timed deep sleep
const RELEASE_TIMEOUT: Duration = Duration::from_secs(10);
/// Polling interval of the wake button, longer than its contact bounce
const RELEASE_POLL: Duration = Duration::from_millis(50);

/// Longest wait for the panel task to show the power-off text and turn the panel off
#[cfg(feature = "status-panel")]
const DARK_TIMEOUT: Duration = Duration::from_secs(2);

/// Battery input of a board on ADC1
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait CellGauge {
    /// Default `battery floor` setting of the board
    const LIMITS: Limits;

    /// Take one sample for the boot check and return `(pin_mv, cell_mv)`, or `None` if it failed
    async fn read_once(&mut self, adc1: ADC1<'static>) -> Option<(i32, i32)>;

    /// The battery sampling task
    fn task(self, adc1: ADC1<'static>) -> Result<SpawnToken<impl Sized>, SpawnError>;
}

/// Wake button and pad levels of a board in deep sleep
#[derive(Clone, Copy)]
pub struct SleepPads {
    /// GPIO number of the active-low wake button, one of the RTC pads GPIO0 to GPIO21
    pub button: u8,
    /// GPIO numbers and levels of the pads driven through deep sleep, set in this order.
    /// A driver constructed on a held pad releases its hold.
    pub held: &'static [(u8, Level)],
}

/// Cell too low to boot
pub struct LowCell {
    cell_mv: i32,
    limits: Limits,
    /// Whether the RTC timer started this boot
    pub recheck: bool,
    /// Whether an earlier boot put the LoRa chip to sleep
    radio_asleep: bool,
}

/// Apply the battery settings in `store`, read the cell, and return the reading if the node must not boot.
/// Boxed in internal heap so the boot future stores only a pointer.
#[inline(never)]
pub fn check<'a, G: CellGauge>(
    store: &'a Mounted,
    gauge: &'a mut G,
    adc1: ADC1<'static>,
) -> Pin<alloc::boxed::Box<dyn Future<Output = Option<LowCell>> + 'a>> {
    crate::psram::internal_dyn(move || read_low_cell(store, gauge, adc1))
}

async fn read_low_cell<G: CellGauge>(store: &Mounted, gauge: &mut G, adc1: ADC1<'static>) -> Option<LowCell> {
    restore_adc_cal(store.adc_milli());
    restore_assume(store.settings());
    battery_floor::init(G::LIMITS, store.settings());

    let requested = request::stored();
    let Some((_, sampled_mv)) = gauge.read_once(adc1).await else {
        request::clear();
        defmt::warn!("battery: cell reading failed, booting without the low-battery check");
        return None;
    };
    let cell_mv = apply_multiplier(sampled_mv);

    let cause = crate::clock::reset_cause();
    if let Some(limits) = violated_limits(requested.is_some() && cause != ResetCause::WokeButton, cell_mv) {
        let recheck = cause == ResetCause::WokeAlarm;
        return Some(LowCell {
            cell_mv,
            limits,
            recheck,
            radio_asleep: recheck && requested == Some(Radio::Asleep),
        });
    }
    if requested.is_some() {
        request::clear();
        defmt::info!(
            "battery: low-battery hold ended, {=str}, cell {=i32} mV",
            cause.label(),
            cell_mv
        );
    }
    None
}

/// Limits that `cell_mv` is too low for, or `None` if the node boots.
/// Without a hold request, a cell at or above the `battery assume` voltage boots, because the runtime cutoff does not
/// run on it.
fn violated_limits(requested: bool, cell_mv: i32) -> Option<Limits> {
    let limits = battery_floor::limits()?;
    let assume_mv = assume_mv()?;
    if !requested && cell_mv >= i32::from(assume_mv) {
        return None;
    }
    (battery_floor::state(limits, requested, cell_mv, false) == BootLockState::Holds).then_some(limits)
}

/// Store the hold request, put the LoRa chip to sleep, and enter deep sleep, for a boot that [`check`] stopped.
/// `radio` wires the radio's bus and lines, and is not called on a timed recheck with the chip asleep.
/// Boxed in internal heap so the boot future stores only a pointer.
#[inline(never)]
pub fn hold<'a, S, Ctrl, Hold, WireFut>(
    low: LowCell,
    sleep: DeepSleep,
    pads: SleepPads,
    radio: impl FnOnce() -> WireFut + 'a,
) -> Pin<alloc::boxed::Box<dyn Future<Output = Infallible> + 'a>>
where
    S: SpiDevice + 'static,
    Ctrl: OutputPin + 'a,
    Hold: 'a,
    WireFut: Future<Output = RadioWiring<S, Ctrl, Hold>> + 'a,
{
    crate::psram::internal_dyn(move || enter_hold(low, sleep, pads, radio))
}

async fn enter_hold<S, Ctrl, Hold, WireFut>(
    low: LowCell,
    sleep: DeepSleep,
    pads: SleepPads,
    radio: impl FnOnce() -> WireFut,
) -> Infallible
where
    S: SpiDevice + 'static,
    Ctrl: OutputPin,
    WireFut: Future<Output = RadioWiring<S, Ctrl, Hold>>,
{
    if !low.radio_asleep {
        request::store(Radio::Awake);
    }
    defmt::warn!(
        "battery: low-battery hold entered, cell {=i32} mV, floor {=u16} mV, wake {=u16} mV",
        low.cell_mv,
        low.limits.floor_mv,
        low.limits.wake_mv,
    );
    // A chip that is asleep has its pad holds set
    if !low.radio_asleep {
        let RadioWiring {
            spi,
            mut reset,
            mut busy,
            ..
        } = radio().await;
        match firmware_common::sx1262::reset_and_sleep(spi.get_mut(), &mut reset, &mut busy).await {
            Ok(()) => request::store(Radio::Asleep),
            Err(err) => defmt::warn!("sx1262: SetSleep failed: {=?}", err),
        }
        // Turn the front end off before the waits for the console and the button
        hold_pads(pads);
    }
    // Wait for the console, which a timed recheck does not start, to send its last lines
    if !low.recheck {
        Timer::after_millis(250).await;
    }
    deep_sleep(sleep, pads, Some(HOLD_RECHECK)).await
}

/// Wait for a power-off request, turn the panel off, prepare the node, and enter deep sleep.
/// The low-battery cutoff ends in the hold, and every other request in a deep sleep that only the wake button ends.
#[embassy_executor::task]
pub async fn power_off_task(sleep: DeepSleep, pads: SleepPads) {
    firmware_common::power::serve_power_off().await;
    #[cfg(feature = "status-panel")]
    {
        use firmware_common::status_panel::{request_dark, wait_dark};

        request_dark();
        if embassy_time::with_timeout(DARK_TIMEOUT, wait_dark()).await.is_err() {
            defmt::warn!("power off: panel did not turn off within 2 s");
        }
    }
    let radio_asleep = prepare(Some(crate::headless::boot().radio_ctrl_sender()), None, NoHooks).await;

    let recheck = firmware_common::power::battery_empty().then_some(HOLD_RECHECK);
    if recheck.is_some() {
        request::store(if radio_asleep { Radio::Asleep } else { Radio::Awake });
        defmt::warn!(
            "battery: low-battery hold entered, next cell reading in {=u64} s",
            HOLD_RECHECK.as_secs()
        );
    }
    // Wait for the console to send its last lines
    Timer::after_millis(250).await;
    deep_sleep(sleep, pads, recheck).await
}

/// Drive and hold the pads, then enter deep sleep until a button press or until `recheck` has elapsed.
/// The wake resets the chip.
/// A button at its wake level ends the sleep at once, so the sleep starts after the button is released.
/// With `recheck`, a button that is still pressed after [`RELEASE_TIMEOUT`] is not armed.
async fn deep_sleep(mut sleep: DeepSleep, pads: SleepPads, recheck: Option<Duration>) -> ! {
    // SAFETY: the panel task stops waiting for the button at the power-off request, even during a press.
    // A boot that enters the hold does not spawn the panel task.
    #[allow(unsafe_code, reason = "the panel task owns the button's pin")]
    let button = unsafe { AnyPin::steal(pads.button) };
    let mut button = Input::new(button, InputConfig::default().with_pull(Pull::Up));
    let deadline = Instant::now() + RELEASE_TIMEOUT;
    let released = loop {
        Timer::after(RELEASE_POLL).await;
        if button.is_high() {
            break true;
        }
        if recheck.is_some() && Instant::now() >= deadline {
            break false;
        }
    };

    hold_pads(pads);
    if released {
        button
            .apply_wakeup_config(&WakeupConfig::default().with_low_power_path(true))
            .expect("wake pad reaches the low-power domain");
        // The interrupt trigger of the pin is the wake condition
        button.listen(Event::LowLevel);
    }
    match recheck {
        Some(after) => {
            // SAFETY: the idle hook, the other user of the wake timer, does not run while this core is busy
            #[allow(unsafe_code, reason = "the scheduler's idle hook owns LPWR")]
            LowPower::new(unsafe { LPWR::steal() }).set_wakeup_deadline(
                esp_hal::time::Instant::now() + esp_hal::time::Duration::from_micros(after.as_micros()),
            );
        }
        None => crate::power_off::clear_wake_timer(),
    }
    crate::watchdog::disarm();
    sleep.deep_sleep()
}

/// Drive each pin in `pads.held` to its sleep level and hold it through deep sleep.
/// Called once the drivers that own the pads have stopped.
fn hold_pads(pads: SleepPads) {
    for &(gpio, level) in pads.held {
        // SAFETY: the hold has dropped the drivers, and `deep_sleep` does not await between this call and the reset
        #[allow(unsafe_code, reason = "the radio and front end drivers own the pads")]
        let pad = unsafe { AnyPin::steal(gpio) };
        Output::new(pad, level, OutputConfig::default()).set_pad_hold(true);
    }
}

/// State of the LoRa chip in the hold, stored with the hold request.
/// A timed recheck repeats the sleep command until the chip is [`Radio::Asleep`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Radio {
    /// The chip received the sleep command
    Asleep,
    /// The sleep command failed or was not sent, as on a node without an identity
    Awake,
}

/// Hold request in `rtc_fast` memory, which is retained through deep sleep
#[allow(unsafe_code, reason = "volatile access to a persistent `rtc_fast` record")]
mod request {
    use super::Radio;

    /// Record length in bytes: magic (2) + request (1) + check (1)
    const LEN: usize = 4;

    /// `L H`, the request byte and its complement as the check byte
    const fn record(radio: Radio) -> [u8; LEN] {
        let request = match radio {
            Radio::Asleep => 0x01,
            Radio::Awake => 0x02,
        };
        [b'L', b'H', request, !request]
    }

    /// Low-battery hold request, validated by its magic and check byte
    #[esp_hal::ram(unstable(rtc_fast, persistent))]
    static mut RECORD: Record = Record { bytes: [0; LEN] };

    #[repr(C, align(4))]
    struct Record {
        bytes: [u8; LEN],
    }

    // SAFETY: `Record` contains only a byte array valid for any bit pattern
    unsafe impl esp_hal::Persistable for Record {}

    /// Request that the next boot holds until the cell reaches the wake voltage
    pub(super) fn store(radio: Radio) {
        write(record(radio));
    }

    /// Clear the request, so the next boot check compares the cell with the floor
    pub(super) fn clear() {
        write([0; LEN]);
    }

    /// The radio state of the stored request, or `None` without a valid request
    pub(super) fn stored() -> Option<Radio> {
        // SAFETY: the boot check and the power-off task access the record on one core, and never at the same time
        let bytes = unsafe { core::ptr::read_volatile(&raw const RECORD.bytes) };
        [Radio::Asleep, Radio::Awake]
            .into_iter()
            .find(|&radio| bytes == record(radio))
    }

    fn write(bytes: [u8; LEN]) {
        // SAFETY: same as in `stored`
        unsafe { core::ptr::write_volatile(&raw mut RECORD.bytes, bytes) };
    }
}
