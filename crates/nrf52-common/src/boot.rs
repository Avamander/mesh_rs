//! Shared nRF52 boot sequence and board-specific parameters.
//!
//! [`start`] runs every step from `main` to the first driver, and [`report`] logs the result once the console is up.
//! Initialization is split around `embassy_nrf::init`.
//! [`before_hal`] accesses raw registers before other setup and returns the configuration accepted by `init`.
//! [`after_hal`] completes clock and power setup afterward.
//! Each board supplies schematic parameters in [`Board`], so the same boot steps run on every board.

use core::sync::atomic::{AtomicU8, Ordering};

use embassy_nrf::config::Config;
use embassy_nrf::interrupt::Interrupt;
use firmware_common::BoardConfig;
use firmware_common::wall_clock::Timebase;

use crate::config::LfclkSource;
use crate::gpio_early::{EarlyLed, EarlyPin, Pressed, mark, slow_blink};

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
    /// Constant-latency power mode, needed when SPIM3 runs while the CPU idles in a DMA wait.
    /// Low-power mode gates the peripheral clocks and the transfer does not drive the bus.
    pub constant_latency: bool,
    /// Whether a build that enables the SoftDevice cannot run without it.
    /// A board that uses it only for BLE continues and logs the absence on its console.
    /// A board whose store and console both depend on it reboots into the bootloader instead.
    pub requires_softdevice: bool,
    /// REG0 output voltage required when the board feeds VDDH from its cell.
    /// `embassy_nrf::init` writes `UICR.REGOUT0` when the register is erased and resets once.
    /// `None` when the board feeds VDD directly and bypasses REG0.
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
    /// `UICR.REGOUT0.VOUT` field encoding for the selected voltage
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

    /// Convert to the `embassy_nrf::config::Reg0Voltage` variant written by `embassy_nrf::init`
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
/// Existing `UICR.REGOUT0.VOUT` value recorded by [`hal_config`] when it differs from the board setting.
/// Stores [`VOUT_ERASED`] when the register matches or when the board does not request a REG0 voltage.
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
    /// Firmware build enables the SoftDevice and a SoftDevice image is installed
    Present,
    /// Firmware build enables the SoftDevice but no SoftDevice image is installed.
    /// The application vector table handles exceptions, and interrupt priorities match the SoftDevice tiers.
    Absent,
    /// Firmware build does not enable the SoftDevice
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

/// Reboot into DFU when the board's DFU button is held at boot.
/// Reads raw GPIO registers before HAL or clock setup so a later hang cannot block DFU entry.
///
/// Skipped on a System OFF wake because the wake button is normally pressed during early boot.
/// Holding the button through a pin reset or power-on reset enters DFU.
pub fn dfu_if_button_held(board: &Board) {
    if woke_from_system_off() {
        return;
    }
    if let Some(dfu) = &board.dfu_button
        && !dfu.pin.latched()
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

/// True when the boot woke from System OFF on a pin edge (`RESETREAS.OFF`).
/// `RESETREAS` is not cleared so the later reset-cause read observes the same bit.
/// The fleet bootloader clears `RESETREAS.OFF` before the application starts,
/// while the wake pin's `LATCH` bit reports the wake.
fn woke_from_system_off() -> bool {
    // RESETREAS.OFF: wake from System OFF on a DETECT edge from a GPIO
    const OFF: u32 = 1 << 16;
    embassy_nrf::pac::POWER.resetreas().read().0 & OFF != 0
}

/// Build the `embassy_nrf::config::Config` passed to `embassy_nrf::init`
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
        // UICR bits can only clear from 1 to 0, so a mismatched voltage cannot be overwritten to the board setting.
        // Skip the write and record the existing value for the boot banner.
        let vout = (embassy_nrf::pac::UICR.regout0().read().0 & 0b111) as u8;
        if vout == VOUT_ERASED || vout == want.vout() {
            config.dcdc.reg0_voltage = Some(want.hal());
        } else {
            REGOUT0_MISMATCH.store(vout, Ordering::Relaxed);
        }
    }
    config
}

/// Run pre-HAL initialization in order: DFU button check, GPIO wake capture, vector table setup, and [`hal_config`].
/// Checking the DFU button first allows reflashing even if a later initialization step hangs.
///
/// When a SoftDevice is present, `VTOR` points to the SoftDevice vector table containing its SVC handler.
#[must_use]
pub fn before_hal(board: &Board, stack: Stack) -> Config {
    dfu_if_button_held(board);
    crate::clock::capture_gpio_wake();
    // An `svc` call without an installed SoftDevice triggers a hard fault.
    // Boards that require a SoftDevice record the panic message and reboot into DFU.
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

/// Start the 32 MHz crystal for USBD, configure constant-latency mode, and enable DC/DC after `embassy_nrf::init`.
/// Call after lowering driver interrupt priorities below SoftDevice tiers.
///
/// Returns whether the crystal started so the board can log a failure once a console is available.
/// Uses a bounded wait so a crystal failure disables only USB, without hanging boot.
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

/// HAL peripherals and boot state returned by [`start`]
pub struct Started {
    pub peripherals: embassy_nrf::Peripherals,
    pub stack: Stack,
    /// Whether the 32 MHz crystal oscillator started
    pub hfxo: bool,
}

/// Run the boot steps from `main` to the first driver.
/// Called once, after the raw-register writes of a board that sets pins before the DFU button check.
///
/// `marker` blinks boot stages 1 to 3 in a `boot-markers` build, and blinks once slowly when the 32 MHz crystal fails.
/// `app_interrupts` lists every interrupt the board's drivers use, and only a `softdevice` build reads it.
/// `embassy_nrf::init` resets the chip once when it has to write `UICR`.
pub fn start(board: &Board, marker: Option<EarlyLed>, app_interrupts: &[Interrupt], init_heap: fn()) -> Started {
    let stage = |n| {
        if let Some(led) = marker {
            mark(led, n);
        }
    };

    let stack = stack();
    let config = before_hal(board, stack);
    // Stage 1: `main` reached
    stage(1);
    init_heap();

    let peripherals = embassy_nrf::init(config);
    // Stage 2: HAL initialized and LFXO running
    stage(2);
    #[cfg(feature = "softdevice")]
    crate::softdevice::lower_app_priorities(app_interrupts);
    #[cfg(not(feature = "softdevice"))]
    let _ = app_interrupts;

    let hfxo = after_hal(board, stack);
    if !hfxo && let Some(led) = marker {
        slow_blink(led, 1);
    }
    // Register the CC310 backend before the identity load issues the first key operation
    firmware_common::install_hwcrypto();
    // Stage 3: HFXO and crypto initialized
    stage(3);

    Started {
        peripherals,
        stack,
        hfxo,
    }
}

/// Log the running build and every fault recorded before the console was up, then restore the wall clock.
/// Called once the console is up and before the SoftDevice is enabled, which reserves `POWER`.
///
/// Returns the previous boot's panic message for a board that also displays it.
/// Reading the message clears it, which re-arms the panic handler's repeated-panic check.
pub fn report(product: &str, cfg: &BoardConfig, hfxo: bool) -> Option<&'static str> {
    defmt::info!(
        "meshcore-rs {=str} {=str} v{=str} \"{=str}\", built at unix {=u32}",
        product,
        cfg.role.word(),
        mesh_core::proto::meshcore::FIRMWARE_VERSION_NUMBER,
        cfg.node_name,
        cfg.build_epoch,
    );
    if !hfxo {
        defmt::warn!("the 32 MHz crystal never started");
    }
    if let Some(found) = regout0_mismatch() {
        defmt::warn!(
            "UICR.REGOUT0 is set to output {=u8}, not this board's voltage, and only a UICR erase changes it",
            found
        );
    }
    #[cfg(feature = "panic-stash")]
    let panic = crate::retained::take_panic();
    #[cfg(not(feature = "panic-stash"))]
    let panic: Option<&'static str> = None;
    if let Some(panic) = panic {
        defmt::warn!("previous panic: {=str}", panic);
    }
    crate::clock::restore_and_log(cfg.build_epoch);
    // 0xB1 indicates that the bootloader requested DFU mode
    defmt::info!(
        "gpregret=0x{=u32:02x}",
        embassy_nrf::pac::POWER.gpregret().read().0 & 0xFF
    );
    panic
}
