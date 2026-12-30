//! The blue mesh LED on P0.19, shared by the radio's transmit blink and the power key.
//! On the cell the blink runs for the first minutes after boot only, long enough to see the first
//! adverts go out while the node is mounted, and while VBUS is present at any time.

use core::cell::RefCell;
use core::convert::Infallible;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::blocking_mutex::Mutex;
use embassy_time::Instant;
use embedded_hal::digital::{ErrorType, OutputPin};
use nrf52_common::led::Led;

/// Time after boot during which the blink runs on the cell
const BLINK_WINDOW_SECS: u64 = 5 * 60;

static LED: Mutex<CriticalSectionRawMutex, RefCell<Option<Led>>> = Mutex::new(RefCell::new(None));
/// Set once a power key hold passes its threshold, after which only the power-off path drives the
/// LED.
static HOLD_TAKEN: AtomicBool = AtomicBool::new(false);

/// Register-level handle of the LED for the low-battery hold, which runs before [`install`]
pub const EARLY: nrf52_common::gpio_early::EarlyLed = nrf52_common::gpio_early::EarlyLed::new(
    nrf52_common::gpio_early::EarlyPin::new(embassy_nrf::pac::P0, 19),
    nrf52_common::gpio_early::ActiveLevel::High,
);

/// Install the claimed LED, initially off
pub fn install(led: Led) {
    LED.lock(|slot| *slot.borrow_mut() = Some(led));
}

fn drive(lit: bool) {
    LED.lock(|led| {
        if let Some(led) = led.borrow_mut().as_mut() {
            if lit {
                led.on();
            } else {
                led.off();
            }
        }
    });
}

/// Light the LED for a power key hold that passed its threshold, until the node powers off
pub fn show_hold() {
    HOLD_TAKEN.store(true, Ordering::Relaxed);
    drive(true);
}

/// Turn the LED off before System OFF, which latches the level the pad last drove
pub fn dark() {
    drive(false);
}

/// The radio loop's transmit blink.
/// The lit write is dropped on the cell once the window after boot
/// has passed, and the off write always applies unless a power key hold controls the LED.
pub struct TxBlink;

impl ErrorType for TxBlink {
    type Error = Infallible;
}

impl OutputPin for TxBlink {
    fn set_high(&mut self) -> Result<(), Infallible> {
        let shown = nrf52_common::supply::bus_powered() || Instant::now().as_secs() < BLINK_WINDOW_SECS;
        if shown && !HOLD_TAKEN.load(Ordering::Relaxed) {
            drive(true);
        }
        Ok(())
    }

    fn set_low(&mut self) -> Result<(), Infallible> {
        if !HOLD_TAKEN.load(Ordering::Relaxed) {
            drive(false);
        }
        Ok(())
    }
}
