//! Shared nRF52 boot sequence and board-specific parameters.
//!
//! Initialization is split around `embassy_nrf::init`.
//! [`before_hal`] accesses raw registers before other setup and returns the configuration accepted by `init`.
//! [`after_hal`] completes clock and power setup afterward.
//! Each board supplies schematic parameters in [`Board`], so the same boot steps run on every board.

use core::sync::atomic::{AtomicU8, Ordering};

use embassy_nrf::config::Config;
use firmware_common::wall_clock::Timebase;

use crate::config::LfclkSource;
use crate::gpio_early::{EarlyPin, Pressed};

/// The DFU entry button and its pressed level
pub struct DfuButton {
    pub pin: EarlyPin,
    pub pressed: Pressed,
}

/// The schematic-dependent boot parameters of one board
pub struct Board {
    /// The DFU entry button, on a board that has a button available for it
    pub dfu_button: Option<DfuButton>,
    /// Whether a 32.768 kHz crystal is fitted across XL1/XL2.
    /// Without one the internal RC is two orders of magnitude less accurate, and so is the RTC time driver's timing.
    pub lf_crystal: bool,
    /// Whether REG1's DC/DC inductor is fitted.
    /// Enabling the converter without one leaves the regulator output unstable.
    pub dcdc: bool,
    /// Constant-latency power mode, for a board that clocks SPIM3 while the CPU idles in a DMA
    /// wait. Low-power mode gates those clocks and the transfer silently drives nothing.
    pub constant_latency: bool,
    /// Whether a build that enables the SoftDevice cannot run without it.
    /// A board that uses it only for BLE continues and logs the absence on its console.
    /// A board whose store and console both depend on it reboots into the bootloader instead.
    pub requires_softdevice: bool,
    /// The REG0 output a board feeding VDDH from its cell needs.
    /// `embassy_nrf::init` writes `UICR.REGOUT0` while it is erased and resets once.
    /// `None` on a board feeding VDD directly, where REG0 is bypassed.
    pub regout0: Option<Reg0Voltage>,
}

/// `UICR.REGOUT0.VOUT`, the REG0 stage's output
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Reg0Voltage {
    _1V8,
    _2V1,
    _2V4,
    _2V7,
    _3V0,
    _3V3,
}

impl Reg0Voltage {
    /// The register's code for this output
    const fn vout(self) -> u8 {
        match self {
            Reg0Voltage::_1V8 => 0,
            Reg0Voltage::_2V1 => 1,
            Reg0Voltage::_2V4 => 2,
            Reg0Voltage::_2V7 => 3,
            Reg0Voltage::_3V0 => 4,
            Reg0Voltage::_3V3 => 5,
        }
    }

    /// The HAL's own name for it, which `init` writes
    const fn hal(self) -> embassy_nrf::config::Reg0Voltage {
        use embassy_nrf::config::Reg0Voltage as Hal;
        match self {
            Reg0Voltage::_1V8 => Hal::_1V8,
            Reg0Voltage::_2V1 => Hal::_2V1,
            Reg0Voltage::_2V4 => Hal::_2V4,
            Reg0Voltage::_2V7 => Hal::_2V7,
            Reg0Voltage::_3V0 => Hal::_3V0,
            Reg0Voltage::_3V3 => Hal::_3V3,
        }
    }
}

/// `VOUT`'s erased value, which the chip reads as 1.8 V
const VOUT_ERASED: u8 = 0b111;
/// `UICR.REGOUT0.VOUT` as [`hal_config`] found it, when already programmed to a different voltage
/// than the board setting, which only a UICR erase undoes.
/// Holds the erased value where it matched or no output was requested.
static REGOUT0_MISMATCH: AtomicU8 = AtomicU8::new(VOUT_ERASED);

/// The UICR REG0 output, when it differs from the board setting and the write was skipped.
/// The boot banner reports it once a console exists.
#[must_use]
pub fn regout0_mismatch() -> Option<u8> {
    let found = REGOUT0_MISMATCH.load(Ordering::Relaxed);
    (found != VOUT_ERASED).then_some(found)
}

/// The running build's relation to the resident SoftDevice, which selects three boot steps
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stack {
    /// This build enables the SoftDevice, and one is installed
    Present,
    /// This build enables it but none is installed.
    /// The app's vector table must handle exceptions,
    /// and the interrupt priorities must match the levels the SoftDevice requires.
    Absent,
    /// This build never enables one
    None,
}

/// The [`Stack`] case of the running build.
/// The `softdevice` feature selects whether a build enables the SoftDevice at all,
/// and a flash read detects whether one is installed.
#[must_use]
pub fn stack() -> Stack {
    #[cfg(feature = "softdevice")]
    return if crate::softdevice::present() {
        Stack::Present
    } else {
        Stack::Absent
    };
    #[cfg(not(feature = "softdevice"))]
    return Stack::None;
}

/// Reboot into DFU if the board's button is held.
/// This reads raw registers before any HAL or clock setup, so no later hang can lock the board out.
///
/// A wake from System OFF is a press of the same DFU button, and this check runs before the press
/// can be released, so acting on it here would send every hold-to-wake into DFU.
/// The check is skipped on that wake, and DFU is reachable by holding the button through a reset,
/// where the reset reason is a pin or power-on rather than the wake.
pub fn dfu_if_button_held(board: &Board) {
    if woke_from_system_off() {
        return;
    }
    if let Some(dfu) = &board.dfu_button
        && crate::gpio_early::button_held(dfu.pin, dfu.pressed)
    {
        // Record the reset reason, so a later boot can distinguish a misread reset from a real hold
        #[cfg(feature = "panic-stash")]
        {
            let reas = embassy_nrf::pac::POWER.resetreas().read().0;
            crate::retained::record_panic(format_args!("DFU button held, RESETREAS {reas:#010X}"));
        }
        crate::reset::into_dfu();
    }
}

/// Whether this boot woke from System OFF on a pin edge, the `OFF` bit of `RESETREAS`.
/// The register is not cleared, so the later reset-cause read reports the same bit.
fn woke_from_system_off() -> bool {
    // RESETREAS.OFF: wake from System OFF on a DETECT edge from a GPIO
    const OFF: u32 = 1 << 16;
    embassy_nrf::pac::POWER.resetreas().read().0 & OFF != 0
}

/// The config `embassy_nrf::init` takes, for a board that runs the rest of the sequence itself
#[must_use]
pub fn hal_config(board: &Board, stack: Stack) -> Config {
    let (lfclk, timebase) = if board.lf_crystal {
        (LfclkSource::ExternalXtal, Timebase::NrfRtcLfxo)
    } else {
        (LfclkSource::InternalRC, Timebase::NrfRtcLfrc)
    };
    // The embassy time driver runs on an RTC clocked from LFCLK
    firmware_common::wall_clock::note_timebase(timebase);
    let mut config = match stack {
        // `init` arms GPIOTE and the RTC time driver itself,
        // so a build that gives the SoftDevice its interrupt priority tiers must move them here, because no later
        // step can.
        Stack::Present | Stack::Absent => crate::config::config_under_softdevice(lfclk),
        Stack::None => crate::config::config(lfclk),
    };
    if let Some(want) = board.regout0 {
        // UICR bits only clear, so an output other than the board's could only be overwritten with a third output.
        // It is left unwritten and the boot banner reports it.
        let vout = (embassy_nrf::pac::UICR.regout0().read().0 & 0b111) as u8;
        if vout == VOUT_ERASED || vout == want.vout() {
            config.dcdc.reg0_voltage = Some(want.hal());
        } else {
            REGOUT0_MISMATCH.store(vout, Ordering::Relaxed);
        }
    }
    config
}

/// Everything before `embassy_nrf::init`, in the required order: the DFU button check first so a
/// board that hangs below is still reflashable, then the vector table, then [`hal_config`].
///
/// A build using the SoftDevice leaves VTOR where the bootloader pointed it, because the
/// SoftDevice's own table holds the SVC handler that is the only entry into it.
#[must_use]
pub fn before_hal(board: &Board, stack: Stack) -> Config {
    dfu_if_button_held(board);
    // An `svc` into the SoftDevice with none installed hard-faults rather than returning an error,
    // so a board that cannot run without one records the reason for the next boot to report and
    // reboots into DFU.
    if board.requires_softdevice && stack == Stack::Absent {
        #[cfg(feature = "panic-stash")]
        crate::retained::record_panic(format_args!("No SoftDevice installed, Bluetooth unavailable."));
        crate::reset::into_dfu();
    }
    if stack != Stack::Present {
        crate::reset::claim_vector_table();
    }
    hal_config(board, stack)
}

/// Everything `embassy_nrf::init` leaves undone: the 32 MHz crystal USBD needs, the power mode, and
/// the DC/DC converter. Runs after the board has lowered its own drivers' interrupt priorities.
///
/// Returns whether the crystal started, so a board with no console yet can report a failure.
/// Boot continues either way, because a failed bounded wait loses only the USB link,
/// while the HAL's unbounded wait would hang the board.
#[must_use]
pub fn after_hal(board: &Board, stack: Stack) -> bool {
    let hfxo = crate::config::start_hfxo_bounded();
    if board.constant_latency {
        crate::config::enable_constant_latency();
    }
    // The app owns `POWER` until the SoftDevice is enabled, and a build on an installed SoftDevice sets DC/DC through
    // the SoftDevice API once that happens.
    // A build whose SoftDevice is missing writes the register itself.
    if board.dcdc && stack != Stack::Present {
        crate::config::enable_dcdc();
    }
    hfxo
}
