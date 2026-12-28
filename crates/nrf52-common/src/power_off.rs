//! System OFF entry and wake-pin configuration.
//!
//! System OFF is the nRF's deepest sleep state: the core stops, RAM is lost, and only a reset exits
//! it.
//! A pin with SENSE enabled can trigger that reset, after which normal boot restores state from
//! flash as it does after a power cut.
//!
//! This embassy-nrf version has no public SENSE API.
//! Its wait futures enable SENSE, but
//! [`PortInputFuture::drop`] and the GPIOTE PORT handler clear it, so a live `Input` does not keep
//! it enabled. This module therefore writes `PIN_CNF` directly.

// The SoftDevice's System OFF SVC has no safe wrapper
#![allow(unsafe_code)]

use core::cell::Cell;

use embassy_nrf::interrupt::InterruptExt;
use embassy_nrf::pac::gpio::vals;
use embassy_nrf::{interrupt, pac};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;

use crate::gpio_early::{EarlyPin, Pressed};

/// Arm the wake pin and enter System OFF. Never returns: waking resets the chip.
/// The pull opposes the pressed level, so a floating line reads as released and cannot wake the node at once.
/// With no wake pin, RESET, a VBUS rise and an armed comparator wake the chip.
/// Call with the node already prepared.
/// Every driven pin keeps its last level because System OFF latches pad state, keeping any
/// backup rail enabled.
/// After the low-battery cutoff, the hold request is stored and the chip resets instead, so the boot check holds the
/// node until the cell reaches the wake voltage.
pub fn system_off(wake: Option<(EarlyPin, Pressed)>) -> ! {
    #[cfg(feature = "battery-floor")]
    if firmware_common::power::battery_empty() {
        crate::retained::request_hold();
        cortex_m::peripheral::SCB::sys_reset();
    }
    silence_gpiote();
    if let Some((pin, pressed)) = wake {
        arm_sense(pin, pressed);
        // Enter with the button released, so its sense condition is unmet and DETECT is low.
        // Going down while the button is held wakes the chip at once.
        wait_released(pin, pressed);
    }
    match LEVEL_WAKE.lock(Cell::get) {
        Some((pin, LevelWake::Change)) => arm_level_change(pin),
        // A line that is low at entry wakes the chip at once
        Some((pin, LevelWake::Low)) => arm_sense(pin, Pressed::Low),
        None => {}
    }
    // LATCH is write-1-to-clear, cleared on both ports
    pac::P0.latch().write(|w| w.0 = 0xFFFF_FFFF);
    pac::P1.latch().write(|w| w.0 = 0xFFFF_FFFF);

    // Chosen at runtime, because the SoftDevice owns POWER only once enabled, which the bring-up
    // records at the enable. Before that, and where none is installed, the app owns the register.
    #[cfg(feature = "softdevice")]
    if crate::usb::stack_owns_power() {
        // The SoftDevice owns POWER once enabled, so this SVC is the only path, and it returns only
        // on rejection. The app must not write the register then, so log the failure and wait.
        // SAFETY: an SVC into the enabled SoftDevice (checked above), taking no arguments.
        unsafe {
            nrf_softdevice::raw::sd_power_system_off();
        }
        defmt::error!("power off: rejected by the SoftDevice");
        loop {
            cortex_m::asm::wfe();
        }
    }

    // Without an enabled SoftDevice, the register write performs the same operation as the SVC
    embassy_nrf::power::set_system_off();

    // `set_system_off` returns rather than diverging, and the chip enters System OFF shortly after.
    // An attached debugger also keeps the core running here, where the board appears hung.
    loop {
        cortex_m::asm::wfe();
    }
}

/// Pull and wake condition of the second wake pin
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LevelWake {
    /// Pull-down, with a wake when the level changes from the level at System OFF entry.
    /// A line held high at entry wakes the chip when it falls, so a held line does not wake it at once.
    Change,
    /// Pull-up, with a wake while the line is low, for an open-drain interrupt output
    Low,
}

/// Second wake pin, armed beside the wake button
static LEVEL_WAKE: Mutex<CriticalSectionRawMutex, Cell<Option<(EarlyPin, LevelWake)>>> = Mutex::new(Cell::new(None));

/// Register an input that wakes the chip from System OFF on `wake`
pub fn set_level_wake(pin: EarlyPin, wake: LevelWake) {
    LEVEL_WAKE.lock(|cell| cell.set(Some((pin, wake))));
}

/// Configure `pin` as a pulled-down input whose sense level is the opposite of the level it reads now
fn arm_level_change(pin: EarlyPin) {
    pin.port.pin_cnf(pin.pin as usize).write(|w| {
        w.set_dir(vals::Dir::Input);
        w.set_input(vals::Input::Connect);
        w.set_pull(vals::Pull::Pulldown);
    });
    // The pull settles a floating line within a pull time constant
    cortex_m::asm::delay(64_000);
    let high = pin.port.in_().read().0 & (1u32 << pin.pin) != 0;
    pin.port.pin_cnf(pin.pin as usize).write(|w| {
        w.set_dir(vals::Dir::Input);
        w.set_input(vals::Input::Connect);
        w.set_pull(vals::Pull::Pulldown);
        w.set_sense(if high { vals::Sense::Low } else { vals::Sense::High });
    });
}

/// Stop the GPIOTE PORT interrupt before enabling SENSE. embassy-nrf's PORT handler clears `SENSE`
/// on every latched pin, so a press occurring between the arm below and System OFF taking hold would
/// disable the wake source, and a board that wakes only by that press would not restart.
/// Masked at
/// the NVIC and disabled at the peripheral: the first stops the handler, the second the event.
pub(crate) fn silence_gpiote() {
    interrupt::GPIOTE.disable();
    pac::GPIOTE.intenclr(0).write(|w| w.set_port(true));
}

/// Spin until the wake button reads released.
/// `arm_sense` set the opposing pull, so a released line settles to the opposite level within a pull time constant,
/// sampled a millisecond apart.
fn wait_released(pin: EarlyPin, pressed: Pressed) {
    let mask = 1u32 << pin.pin;
    while (pin.port.in_().read().0 & mask != 0) == (pressed == Pressed::High) {
        cortex_m::asm::delay(64_000);
    }
}

/// Configure `pin` as an input whose sense level is the pressed one, which a System OFF chip wakes on.
/// The pull settles the line before SENSE is enabled (nRF52840 PS v1.11 §6.9), since a line at the sense level sets its
/// LATCH bit, and a bit that is set at System OFF entry wakes the chip at once.
pub(crate) fn arm_sense(pin: EarlyPin, pressed: Pressed) {
    let (pull, sense) = match pressed {
        Pressed::Low => (vals::Pull::Pullup, vals::Sense::Low),
        Pressed::High => (vals::Pull::Pulldown, vals::Sense::High),
    };
    let configure = |sense| {
        pin.port.pin_cnf(pin.pin as usize).write(|w| {
            w.set_dir(vals::Dir::Input);
            w.set_input(vals::Input::Connect);
            w.set_pull(pull);
            w.set_sense(sense);
        });
    };
    configure(vals::Sense::Disabled);
    cortex_m::asm::delay(64_000);
    configure(sense);
}
