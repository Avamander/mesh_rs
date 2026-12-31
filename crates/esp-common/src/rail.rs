//! Reference-counted power rail shared by the display and GNSS tasks.
//!
//! The first claim enables the rail, and the last release disables it.
//! A mutex protects the enable pin and reference count.
//! The board supplies the pin and its active polarity.

use core::cell::RefCell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use esp_hal::gpio::{Level, Output, OutputConfig, OutputPin};
use static_cell::StaticCell;

/// The peripheral rail shared by the panel and the GNSS port, powered while at least one consumer
/// holds a claim.
pub struct Vext {
    pin: Output<'static>,
    on: Level,
    claims: u8,
}

/// Shared rail owner, which tasks briefly lock to update the reference count and enable pin
pub type SharedVext = Mutex<CriticalSectionRawMutex, RefCell<Vext>>;

/// The board's one peripheral rail
static VEXT: StaticCell<SharedVext> = StaticCell::new();

impl Vext {
    /// Initialize the rail in the off state, where `on` is the GPIO level that enables power
    #[must_use]
    pub fn new(pin: impl OutputPin + 'static, on: Level) -> Vext {
        Vext {
            pin: Output::new(pin, !on, OutputConfig::default()),
            on,
            claims: 0,
        }
    }

    /// Initialize the board's rail in the off state for its consumers to share.
    /// Called once at boot.
    pub fn shared(pin: impl OutputPin + 'static, on: Level) -> &'static SharedVext {
        VEXT.init(Mutex::new(RefCell::new(Vext::new(pin, on))))
    }

    /// Add a consumer, enabling the rail on the first claim
    pub fn claim(&mut self) {
        self.claims += 1;
        if self.claims == 1 {
            self.pin.set_level(self.on);
        }
    }

    /// Remove a consumer, disabling the rail after the last release.
    /// Do nothing if there are no outstanding claims.
    pub fn release(&mut self) {
        if self.claims == 0 {
            return;
        }
        self.claims -= 1;
        if self.claims == 0 {
            self.pin.set_level(!self.on);
        }
    }
}
