//! Shared SX1262 initialization for supported boards.
//!
//! Board parameters describe the TCXO supply, regulator inductor, optional receive-path enable, the
//! reset, and HAL pin types.
//! Common initialization configures the private-network syncword, the shared SPI
//! handle used by diagnostic readers, and the scheduler driven by the radio task.
//!
//! The caller constructs the required readers ([`crate::noise::Sx126xRssi`], [`crate::freqcal::Sx126xFei`], and
//! [`crate::radiodiag::Sx126xDiag`]) according to the board's diagnostics.
//! All readers share the SPI handle supplied here.

use alloc::boxed::Box;
use core::future::Future;
use core::pin::Pin;

use embassy_time::{Delay, Duration, Timer, with_timeout};
use embedded_hal::digital::OutputPin;
use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use lora_phy::LoRa;
use lora_phy::mod_params::RadioError;
use lora_phy::mod_traits::InterfaceVariant;
use lora_phy::sx126x::{Config as Sx126xConfig, Sx126x, Sx1262, TcxoCtrlVoltage};
use mesh_core::RadioConfig;
use mesh_core::proto::meshcore::NodeSetting;
use portable_atomic::{AtomicBool, Ordering};

use crate::BoardConfig;
use crate::radio::{RadioSched, SharedSpiDev, TxPath, build_sched};

/// The future a board's reset function returns
pub type BoardResetFuture = Pin<Box<dyn Future<Output = ()>>>;

/// SetSleep opcode (SX1261/2 DS §13.1.1)
const SET_SLEEP: u8 = 0x84;
/// `sleepConfig` for a cold start with the RTC timeout disabled (DS table 13-2)
const SLEEP_COLD: u8 = 0x00;

/// Reset the chip and send SetSleep, for a boot that stops before the radio driver starts.
/// SetSleep is accepted only in STDBY (DS §13.1.1), and an NRESET pulse of 100 µs returns the chip to STDBY_RC from
/// every mode (DS §8.1).
///
/// # Errors
///
/// `Reset` if the NRST line cannot be driven, `Busy` if BUSY is not low within 100 ms, and `SPI` if the transfer fails
pub async fn reset_and_sleep(
    spi: &mut impl SpiDevice,
    reset: &mut impl OutputPin,
    busy: &mut impl Wait,
) -> Result<(), RadioError> {
    reset.set_low().map_err(|_| RadioError::Reset)?;
    Timer::after(Duration::from_millis(1)).await;
    reset.set_high().map_err(|_| RadioError::Reset)?;
    // BUSY is high during the start-up calibration and falls in STDBY_RC, 3.5 ms after a cold start (DS table 8-2)
    Timer::after(Duration::from_millis(5)).await;
    match with_timeout(Duration::from_millis(100), busy.wait_for_low()).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) | Err(_) => return Err(RadioError::Busy),
    }
    spi.write(&[SET_SLEEP, SLEEP_COLD]).await.map_err(|_| RadioError::SPI)?;
    // The chip accepts no command for 500 µs after SetSleep (DS §13.1.1)
    Timer::after(Duration::from_millis(1)).await;
    Ok(())
}

/// Reset method of the chip
pub enum Reset<CTRL> {
    /// An output wired to NRST, pulsed low for 20 ms
    Pin(CTRL),
    /// A board function that resets the chip without an NRST line, such as by cycling the module's supply.
    /// The chip is accessed 10 ms after the returned future completes and BUSY is low.
    Board(fn() -> BoardResetFuture),
}

/// The interface variant over whichever pin types the board's HAL provides
pub struct Iv<CTRL, WAIT> {
    reset: Reset<CTRL>,
    dio1: WAIT,
    busy: WAIT,
    rf_switch_rx: Option<CTRL>,
    rf_switch_tx: Option<CTRL>,
}

impl<CTRL: OutputPin, WAIT: Wait> InterfaceVariant for Iv<CTRL, WAIT> {
    async fn reset(&mut self, delay: &mut impl DelayNs) -> Result<(), RadioError> {
        match &mut self.reset {
            Reset::Pin(pin) => {
                delay.delay_ms(10).await;
                pin.set_low().map_err(|_| RadioError::Reset)?;
                delay.delay_ms(20).await;
                pin.set_high().map_err(|_| RadioError::Reset)?;
                delay.delay_ms(10).await;
            }
            Reset::Board(reset) => {
                reset().await;
                delay.delay_ms(10).await;
                self.busy.wait_for_low().await.map_err(|_| RadioError::Busy)?;
            }
        }
        Ok(())
    }

    async fn wait_on_busy(&mut self) -> Result<(), RadioError> {
        self.busy.wait_for_low().await.map_err(|_| RadioError::Busy)
    }

    async fn await_irq(&mut self) -> Result<(), RadioError> {
        self.dio1.wait_for_high().await.map_err(|_| RadioError::DIO1)
    }

    async fn enable_rf_switch_rx(&mut self) -> Result<(), RadioError> {
        if let Some(pin) = &mut self.rf_switch_tx {
            pin.set_low().map_err(|_| RadioError::RfSwitchTx)?;
        }
        match &mut self.rf_switch_rx {
            Some(pin) => pin.set_high().map_err(|_| RadioError::RfSwitchRx),
            None => Ok(()),
        }
    }

    async fn enable_rf_switch_tx(&mut self) -> Result<(), RadioError> {
        if let Some(pin) = &mut self.rf_switch_rx {
            pin.set_low().map_err(|_| RadioError::RfSwitchRx)?;
        }
        match &mut self.rf_switch_tx {
            Some(pin) => pin.set_high().map_err(|_| RadioError::RfSwitchTx),
            None => Ok(()),
        }
    }

    async fn disable_rf_switch(&mut self) -> Result<(), RadioError> {
        if let Some(pin) = &mut self.rf_switch_rx {
            pin.set_low().map_err(|_| RadioError::RfSwitchRx)?;
        }
        match &mut self.rf_switch_tx {
            Some(pin) => pin.set_low().map_err(|_| RadioError::RfSwitchTx),
            None => Ok(()),
        }
    }
}

/// The chip, on the shared SPI handle
pub type Radio<SPI, CTRL, WAIT> = Sx126x<SharedSpiDev<SPI>, Iv<CTRL, WAIT>, Sx1262>;
/// Scheduler the radio task runs
pub type Sched<SPI, CTRL, WAIT> = RadioSched<Radio<SPI, CTRL, WAIT>, Delay>;

/// The module around the chip: what boards actually disagree on
pub struct Module {
    /// The TCXO supply DIO3 switches, or `None` where the module has a plain crystal
    pub tcxo_ctrl: Option<TcxoCtrlVoltage>,
    /// Whether to enable the internal DC-DC switching regulator on modules fitted with the VREG inductor.
    /// Enabling it without the inductor causes a brown-out.
    pub use_dcdc: bool,
    /// The boosted-gain receive path, which buys sensitivity with current
    pub rx_boost: bool,
    /// Over-current protection limit in mA for modules with an external PA.
    /// `None` keeps the SX1262 default for modules using the internal PA.
    pub ocp_ma: Option<u8>,
    /// An external front end's transmit gain in dB, `0` where the chip's PA feeds the antenna.
    /// `tx_power_dbm` is the radiated power: the chip is set this much lower, after the
    /// request is limited to the 22 dBm radiated maximum of the chip class.
    pub pa_gain_db: i8,
}

/// Whether a switchable front end's receive LNA is in the path while the transmit switch rests low.
/// On by default, matching the FEM's natural receive route.
/// A static rather than a field because the pin that consumes it is owned by the radio driver while the admin CLI that
/// flips it (`set radio.fem.rxgain`) runs in the engine task.
static FEM_RX_GAIN: AtomicBool = AtomicBool::new(true);

/// Select the front end's receive-path gain, taking effect at the next receive turn
pub fn set_fem_rx_gain(on: bool) {
    FEM_RX_GAIN.store(on, Ordering::Relaxed);
}

/// The receive-path gain state a board's mode pin rests by
#[must_use]
pub fn fem_rx_gain() -> bool {
    FEM_RX_GAIN.load(Ordering::Relaxed)
}

/// Restore the persisted receive-gain state at boot, ahead of the radio build
pub fn apply_fem_settings(settings: &[NodeSetting]) {
    for setting in settings {
        if let NodeSetting::FemRxGain(on) = setting {
            set_fem_rx_gain(*on);
        }
    }
}

/// The chip's control lines.
///
/// `dio1` and `busy` are passed already wrapped, using [`crate::radio::BusyLine`] when sharing BUSY with
/// diagnostics or raw pins otherwise.
pub struct Pins<CTRL, WAIT> {
    pub reset: Reset<CTRL>,
    pub dio1: WAIT,
    pub busy: WAIT,
    /// Receive path enable, where the board gates it separately.
    /// `None` leaves the switching to the module's internal DIO2 line.
    pub rf_switch_rx: Option<CTRL>,
    /// Board-driven transmit-side switch, raised for transmission and returned low after it: the
    /// mode line of an external front end.
    /// `None` where DIO2 drives the switch.
    pub rf_switch_tx: Option<CTRL>,
}

/// Bring the chip up and return the scheduler the radio task drives
pub async fn build<SPI, CTRL, WAIT>(
    spi: SharedSpiDev<SPI>,
    pins: Pins<CTRL, WAIT>,
    module: Module,
    // Already overlaid with any persisted `RadioParams` by the caller
    preset: RadioConfig,
    cfg: &BoardConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> Result<Sched<SPI, CTRL, WAIT>, RadioError>
where
    SPI: SpiDevice + 'static,
    CTRL: OutputPin,
    WAIT: Wait,
{
    crate::radiodiag::set_reference(match module.tcxo_ctrl {
        Some(_) => crate::radiodiag::Reference::Tcxo,
        None => crate::radiodiag::Reference::Crystal,
    });
    let iv = Iv {
        reset: pins.reset,
        dio1: pins.dio1,
        busy: pins.busy,
        rf_switch_rx: pins.rf_switch_rx,
        rf_switch_tx: pins.rf_switch_tx,
    };
    let sx = Sx126x::new(
        spi,
        iv,
        Sx126xConfig {
            chip: Sx1262,
            tcxo_ctrl: module.tcxo_ctrl,
            // Same board constant the sniff plan uses for its wake time, so the chip and the plan use one allowance
            tcxo_wakeup_us: cfg.sniff_wake_us,
            use_dcdc: module.use_dcdc,
            rx_boost: module.rx_boost,
            ocp_ma: module.ocp_ma,
        },
    );
    // `false` picks the private-network syncword
    let lora = LoRa::new(sx, false, Delay).await?;
    let mut sched = build_sched(
        lora,
        preset,
        TxPath {
            pa_gain_db: module.pa_gain_db,
            ..TxPath::DIRECT
        },
        cfg.freq_hz,
        cfg.max_airtime_per_minute_ms,
        cfg.sniff_wake_us,
        jitter_seed,
        heap_stats,
    )
    .await?;
    sched.check_chip().await;
    Ok(sched)
}
