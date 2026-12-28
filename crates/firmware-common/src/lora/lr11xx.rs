//! Shared LR11xx bring-up for supported boards.
//!
//! A board supplies its SPI device, reset and wait lines, and a [`Module`] with the antenna-switch truth table, the
//! TCXO supply voltage, the sub-GHz PA selection, and the interrupt output pin.
//! The switch table and TCXO settings populate `lr11xx::Config`, which the driver reprograms on every cold start
//! because a chip reset clears them.
//! The carrier-sense reader reads RSSI through the driver, because a `GetRssiInst` reply is valid only after BUSY goes
//! low.

use ::lr11xx::{Config, IrqDio, Lr11xx, Lr11xxRadio, RfSwitchTable, SubGhzPa, Tcxo, ops};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Delay;
use embedded_hal::digital::{InputPin, OutputPin};
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use lora_phy::LoRa;
use lora_phy::mod_params::RadioError;
use mesh_core::RadioConfig;

use crate::BoardConfig;
use crate::noise::DriverRssi;
use crate::radio::{RadioSched, SharedSpiDev, TxPath, build_sched};

/// Radio SPI handle on the board's static SPI device
pub type RadioSpi<S> = SharedSpiDev<S>;
/// The device, its BUSY line `B` and the IRQ line `I` lora-phy waits on
pub type Radio<S, B, I> = Lr11xxRadio<RadioSpi<S>, B, I>;
/// Scheduler state
pub type Sched<S, B, I> = RadioSched<Radio<S, B, I>, Delay>;
/// Carrier-sense reader for idle-window RSSI read by the noise floor estimate and the LBT gate
pub type Rssi = DriverRssi;

/// RF front-end configuration of a board
pub struct Module {
    /// Antenna-switch truth table driven by the chip's DIO5 to DIO8
    pub rf_switch: RfSwitchTable,
    /// TCXO supply voltage on VTCXO
    pub tcxo: ops::TcxoTune,
    /// PA used in the sub-GHz band
    pub sub_ghz_pa: SubGhzPa,
    /// Interrupt output wired to the MCU
    pub irq_dio: IrqDio,
}

impl Module {
    /// Driver configuration with the TCXO start-up allowance set to `wake_us`
    fn config(&self, wake_us: u32) -> Config {
        Config {
            rf_switch: Some(self.rf_switch.config()),
            tcxo: Some(Tcxo {
                tune: self.tcxo,
                startup_steps: Tcxo::steps_from_us(wake_us),
            }),
            sub_ghz_pa: self.sub_ghz_pa,
            irq_dio: self.irq_dio,
            // No supported board feeds a 32 kHz part to the chip, and the sleeps are untimed
            lf_clock: ops::LfClkSel::Rc,
        }
    }
}

/// Pulse NRESET and wait for BUSY to go low, which signals that startup is complete.
/// Returns false when BUSY stays high, so the chip will not respond on SPI.
pub async fn hard_reset<O: OutputPin, B: InputPin>(reset: &mut O, busy: &mut B) -> bool {
    Lr11xx::<(), B>::reset(reset, busy, &mut Delay).await
}

/// Reset the chip, read its version, and build the scheduler state and the carrier-sense reader.
///
/// `spi` is a static cell holding the board's SPI device, because a `static` cannot be generic and the device is
/// either a handle on a shared bus or an exclusive device.
/// `reset` is left driven high, and a dropped `Output` releases the line, so the board stores it in a static.
/// The TCXO start-up allowance is `cfg.sniff_wake_us`, so the chip and the sniff plan use one wake time.
/// Returns the chip version for the boot log.
#[allow(
    clippy::too_many_arguments,
    reason = "the board's lines, front end and radio settings"
)]
pub async fn build<S, O, B, I>(
    spi: &'static Mutex<CriticalSectionRawMutex, S>,
    reset: &mut O,
    busy: B,
    irq: I,
    module: Module,
    // Modulation preset, overlaid with persisted params
    preset: RadioConfig,
    cfg: &BoardConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> Result<(Sched<S, B, I>, Rssi, ops::Version), RadioError>
where
    S: SpiDevice + 'static,
    O: OutputPin,
    B: InputPin + Wait,
    I: Wait,
{
    let dev = start(spi, reset, busy).await?;
    finish(dev, irq, module, preset, cfg, jitter_seed, heap_stats).await
}

/// Reset the chip and open the driver
async fn start<S, O, B>(
    spi: &'static Mutex<CriticalSectionRawMutex, S>,
    reset: &mut O,
    mut busy: B,
) -> Result<Lr11xx<RadioSpi<S>, B>, RadioError>
where
    S: SpiDevice + 'static,
    O: OutputPin,
    B: InputPin + Wait,
{
    if !hard_reset(reset, &mut busy).await {
        return Err(RadioError::Reset);
    }
    // Every `Module` drives a TCXO on VTCXO
    crate::radiodiag::set_reference(crate::radiodiag::Reference::Tcxo);
    Ok(Lr11xx::new(SharedSpiDev::new(spi), busy).await?)
}

/// Configure the opened chip and build the scheduler state
#[allow(
    clippy::too_many_arguments,
    reason = "the board's lines, front end and radio settings"
)]
async fn finish<S, B, I>(
    dev: Lr11xx<RadioSpi<S>, B>,
    irq: I,
    module: Module,
    preset: RadioConfig,
    cfg: &BoardConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> Result<(Sched<S, B, I>, Rssi, ops::Version), RadioError>
where
    S: SpiDevice + 'static,
    B: InputPin + Wait,
    I: Wait,
{
    let mut radio = Lr11xxRadio::new(dev, irq, module.config(cfg.sniff_wake_us));
    let version = radio.dev.version().await?;
    // `false` picks the private-network syncword
    let lora = LoRa::new(radio, false, Delay).await?;
    let sched = build_sched(
        lora,
        preset,
        TxPath::DIRECT,
        cfg.freq_hz,
        cfg.max_airtime_per_minute_ms,
        cfg.sniff_wake_us,
        jitter_seed,
        heap_stats,
    )
    .await?;
    Ok((sched, DriverRssi, version))
}

/// Bring-up result, with the service boot variant on a board with radio firmware updates
pub enum Bringup<S: SpiDevice + 'static, B: InputPin + Wait, I: Wait> {
    /// The chip is configured, so the board starts the radio task
    Radio(Sched<S, B, I>, Rssi, ops::Version),
    /// A radio service boot, so the board runs [`crate::lora::radio_service::serve`] instead of the radio task
    #[cfg(feature = "radio-update")]
    Service {
        dev: Lr11xx<RadioSpi<S>, B>,
        version: ops::Version,
        request: Option<crate::lora::radio_service::Request>,
    },
}

/// [`build`] for a board with radio firmware updates, returning the opened chip instead of configuring it when the
/// retained service request is set or the chip is in the bootloader.
/// Takes the service request, so call it once per boot after [`crate::lora::radio_service::install`].
#[cfg(feature = "radio-update")]
#[allow(
    clippy::too_many_arguments,
    reason = "the board's lines, front end and radio settings"
)]
pub async fn build_or_service<S, O, B, I>(
    spi: &'static Mutex<CriticalSectionRawMutex, S>,
    reset: &mut O,
    busy: B,
    irq: I,
    module: Module,
    preset: RadioConfig,
    cfg: &BoardConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> Result<Bringup<S, B, I>, RadioError>
where
    S: SpiDevice + 'static,
    O: OutputPin,
    B: InputPin + Wait,
    I: Wait,
{
    let request = crate::lora::radio_service::take_request();
    crate::lora::radio_service::log_outcome();
    let mut dev = start(spi, reset, busy).await?;
    let version = dev.version().await?;
    crate::lora::radio_service::set_radio_version(version);
    if request.is_some() || version.use_case() == Ok(ops::UseCase::Bootloader) {
        return Ok(Bringup::Service { dev, version, request });
    }
    let (sched, rssi, version) = finish(dev, irq, module, preset, cfg, jitter_seed, heap_stats).await?;
    Ok(Bringup::Radio(sched, rssi, version))
}
