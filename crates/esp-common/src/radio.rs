//! ESP32 board support for an SX1262.
//!
//! This module provides diagnostic readers, the shared BUSY line, and the radio scheduler task.
//! Shared initialization is implemented in `firmware_common::sx1262`.
//! Each board supplies the radio pins and a [`sx1262::Module`] describing its front-end configuration, including the
//! TCXO, regulator, and RX boost.

#![allow(
    clippy::too_many_arguments,
    reason = "`radio_task` takes each channel end and reader, and the task macro does not copy an item-level allow"
)]

use core::convert::Infallible;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embedded_hal::digital::OutputPin;
use esp_hal::gpio::{Input, Output};
use firmware_common::BoardConfig;
use firmware_common::freqcal::{MeasureOnly, Sx126xFei};
use firmware_common::noise::Sx126xRssi;
use firmware_common::radio::{BusyLine, SharedSpiDev};
use firmware_common::radiodiag::Sx126xDiag;
use firmware_common::sx1262;
use lora_phy::mod_params::RadioError;
use mesh_core::RadioConfig;
use static_cell::StaticCell;

use crate::bus::SpiDev;

/// Shared radio SPI handle allowing diagnostic readers (frequency error and RSSI) to share the chip.
/// Defaults to the board's shared SPI bus [`SpiDev`], or accepts a dedicated `ExclusiveDevice` type.
pub type RadioSpi<S = SpiDev> = SharedSpiDev<S>;
/// Scheduler state. DIO1 and BUSY are wrapped in `BusyLine` so the diagnostics reader shares them.
/// `CTRL` is a plain pin except where a board wraps its front end's mode line around one.
pub type Sched<S = SpiDev, CTRL = Output<'static>> = sx1262::Sched<S, CTRL, BusyLine<WaitPin>>;
/// Carrier-offset reader (measurement only on TCXO boards)
pub type Fei<S = SpiDev> = Sx126xFei<RadioSpi<S>>;
/// Idle-window RSSI reader
pub type Rssi<S = SpiDev> = Sx126xRssi<RadioSpi<S>>;
/// Self-diagnostics reader for the UI
pub type Diag<S = SpiDev> = Sx126xDiag<RadioSpi<S>, BusyLine<WaitPin>>;

/// One of the chip's wait lines, wrapped so lora-phy and the diagnostics reader share one handle.
///
/// A waiting pin ends a light sleep by itself, so DIO1 reaches a sleep-listening node without the wait taking a
/// `WakeLock` across the whole sniff, and the chip idles deeper between packets.
pub struct WaitPin {
    pin: Input<'static>,
}

impl WaitPin {
    /// Wrap a line the radio waits on
    #[must_use]
    pub fn new(pin: Input<'static>) -> WaitPin {
        WaitPin { pin }
    }
}

impl embedded_hal::digital::ErrorType for WaitPin {
    type Error = Infallible;
}

impl embedded_hal::digital::InputPin for WaitPin {
    fn is_high(&mut self) -> Result<bool, Infallible> {
        Ok(self.pin.is_high())
    }

    fn is_low(&mut self) -> Result<bool, Infallible> {
        Ok(self.pin.is_low())
    }
}

impl embedded_hal_async::digital::Wait for WaitPin {
    async fn wait_for_high(&mut self) -> Result<(), Infallible> {
        self.pin.wait_for_high().await;
        Ok(())
    }

    async fn wait_for_low(&mut self) -> Result<(), Infallible> {
        self.pin.wait_for_low().await;
        Ok(())
    }

    async fn wait_for_rising_edge(&mut self) -> Result<(), Infallible> {
        self.pin.wait_for_rising_edge().await;
        Ok(())
    }

    async fn wait_for_falling_edge(&mut self) -> Result<(), Infallible> {
        self.pin.wait_for_falling_edge().await;
        Ok(())
    }

    async fn wait_for_any_edge(&mut self) -> Result<(), Infallible> {
        self.pin.wait_for_any_edge().await;
        Ok(())
    }
}

/// Holds the BUSY pin for lora-phy and the diagnostics reader
static RADIO_BUSY: StaticCell<Mutex<CriticalSectionRawMutex, WaitPin>> = StaticCell::new();

/// Brings up the SX1262, assembles shared scheduler state, and returns the diagnostic readers.
///
/// The board passes in the cell that holds its SPI device, because a `static` cannot be generic and each board defines
/// its own device type (a handle on a shared bus, or an exclusive device on a dedicated bus).
/// `pins.reset` is NRST or a board function that cycles the module supply.
/// `pins.rf_switch_rx` is the receive-enable line that a module adds to the DIO2 antenna switch, and
/// `rf_switch_tx` is the transmit-side line driven by an external front end, either `None` when DIO2 is the entire
/// front end.
pub async fn build<S: embedded_hal_async::spi::SpiDevice + 'static, CTRL: OutputPin>(
    spi: &'static Mutex<CriticalSectionRawMutex, S>,
    pins: sx1262::Pins<CTRL, Input<'static>>,
    cfg: &BoardConfig,
    // Modulation preset, overlaid with persisted params
    preset: RadioConfig,
    jitter_seed: u64,
    module: sx1262::Module,
) -> Result<(Sched<S, CTRL>, Fei<S>, Rssi<S>, Diag<S>), RadioError> {
    let shared = SharedSpiDev::new(spi);
    // The BUSY line is shared, so nothing clocks the bus while BUSY is high
    let busy: &'static Mutex<CriticalSectionRawMutex, WaitPin> = RADIO_BUSY
        .try_init(Mutex::new(WaitPin::new(pins.busy)))
        .expect("the radio is built once, and holds its BUSY line for the whole boot");
    let sched = sx1262::build(
        shared,
        sx1262::Pins {
            reset: pins.reset,
            dio1: BusyLine::owned(WaitPin::new(pins.dio1)),
            busy: BusyLine::shared(busy),
            rf_switch_rx: pins.rf_switch_rx,
            rf_switch_tx: pins.rf_switch_tx,
        },
        module,
        preset,
        cfg,
        jitter_seed,
        crate::census::heap_stats,
    )
    .await?;
    Ok((
        sched,
        Sx126xFei::new(shared),
        Sx126xRssi::new(shared),
        Sx126xDiag::new(shared, BusyLine::shared(busy)),
    ))
}

/// The static cell containing the radio's bus handle for a board whose radio shares the chip's SPI bus.
/// It is concrete here, not a parameter of [`build`], because a static cannot be generic over the device.
static RADIO_SPI: StaticCell<Mutex<CriticalSectionRawMutex, SpiDev>> = StaticCell::new();

/// Bring up an SX1262 that shares the chip's SPI bus, owning the one static its handle needs.
/// A board still passes its own pins and [`sx1262::Module`].
/// `rf_switch_rx`/`rf_switch_tx` are `None` where DIO2 is the whole antenna switch.
/// Returns the same readers as [`build`].
pub async fn build_on_shared_bus(
    spi: SpiDev,
    pins: sx1262::Pins<Output<'static>, Input<'static>>,
    cfg: &BoardConfig,
    preset: RadioConfig,
    jitter_seed: u64,
    module: sx1262::Module,
) -> Result<(Sched, Fei, Rssi, Diag), RadioError> {
    build(RADIO_SPI.init(Mutex::new(spi)), pins, cfg, preset, jitter_seed, module).await
}

/// Radio task: receive in bounded windows and transmit queued frames
#[embassy_executor::task]
pub async fn radio_task(
    sched: Sched,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: Option<firmware_common::RadioCtrlReceiver>,
    fei: Fei,
    rssi: Rssi,
    diag: Diag,
) {
    run(
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        radio_ctrl,
        fei,
        rssi,
        diag,
        firmware_common::radio::NoLed,
        firmware_common::radio::NoHooks,
    )
    .await
}

/// Radio loop for [`radio_task`] with a transmit `led` and custom [`RadioHooks`].
/// Returns the radio loop future directly without an extra wrapper.
#[allow(
    clippy::too_many_arguments,
    reason = "the radio loop's channel ends and readers, plus the board's LED and the build's hooks"
)]
pub fn run<L: OutputPin, H: firmware_common::radio::RadioHooks>(
    sched: Sched,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    radio_ctrl: Option<firmware_common::RadioCtrlReceiver>,
    fei: Fei,
    rssi: Rssi,
    diag: Diag,
    led: L,
    hooks: H,
) -> impl core::future::Future<Output = ()> {
    firmware_common::radio::radio_loop_on(
        firmware_common::radio::PRIMARY,
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        MeasureOnly(fei),
        rssi,
        diag,
        radio_ctrl,
        hooks,
    )
}
