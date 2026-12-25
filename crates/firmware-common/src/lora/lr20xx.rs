//! LR2021 bring-up on the LF path, and the chip readers for the radio task.
//! A board supplies its SPI device, BUSY and IRQ lines, a `Reset` implementation and a [`Module`].
//! Each reader has a separate `Lr20xx` handle on the radio's SPI device and BUSY line, because lora-phy owns the
//! driver handle.

use core::ops::RangeInclusive;

use ::lr20xx::{
    Config, DioNum, Lr20xx, Lr20xxRadio, PaLfMode, PaSetting, RegMode, Reset, RfSwitch, RxBoost, StandbyMode, Tcxo,
    TcxoVoltage, TimestampIndex, TimestampSource,
};
pub use ::lr20xx::{TimestampEvents, timestamp_events};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::mutex::Mutex;
use embassy_time::Delay;
use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use lora_phy::LoRa;
use lora_phy::mod_params::RadioError;
use lora_phy::mod_traits::RadioKind;
use mesh_core::RadioConfig;
use mesh_core::proto::meshcore::NodeSetting;

use crate::noise::RssiSource;
use crate::radio::{BusyLine, RadioSched, SharedSpiDev, TxPath, build_sched, modulation_supported};
use crate::radiodiag::{
    self, ChipFamily, ChipRegs, ChipStats, ChipStatus, DeviceErrors, Ocp, Oscillator, RadioDiagSource, ResetSource,
    RxGain, SyncWord,
};
use crate::{BoardConfig, FreqErrorSource};

/// The radio driver on the board's static SPI device and BUSY line
pub type Radio<S, B, I, R> = Lr20xxRadio<SharedSpiDev<S>, BusyLine<B>, I, R>;
/// Scheduler state
pub type Sched<S, B, I, R> = RadioSched<Radio<S, B, I, R>, Delay>;
/// Chip readers on the board's static SPI device and BUSY line
pub type BoardReaders<S, B> = Readers<SharedSpiDev<S>, BusyLine<B>>;

/// Sub-GHz band of the supported boards in Hz
pub const BAND_HZ: RangeInclusive<u32> = 863_000_000..=928_000_000;

// RadioLib LR2021 paOptTableLf, as used by the upstream MeshCore radio.
// Integer target powers -9 through +22 dBm. Each tuple is (LF duty, slices, SetTxParams register).
#[rustfmt::skip]
const LF_PA: [(u8, u8, i8); 32] = [
    (1, 1, 8),  (2, 2, 1),  (2, 2, 3),  (2, 2, 5),  (1, 2, 13), (2, 1, 13), (2, 2, 11), (2, 2, 13),
    (3, 1, 12), (1, 1, 18), (1, 1, 20), (1, 1, 23), (1, 1, 27), (1, 1, 33), (1, 2, 26), (1, 2, 31),
    (1, 3, 27), (1, 1, 37), (1, 2, 40), (2, 1, 38), (2, 2, 39), (2, 4, 40), (2, 7, 41), (3, 2, 39),
    (3, 3, 39), (3, 6, 38), (4, 3, 37), (4, 5, 37), (4, 7, 38), (5, 3, 37), (5, 6, 37), (6, 7, 35),
];

/// `LF_PA` row for a TX power of `dbm`, `None` outside -9 to +22 dBm
#[must_use]
pub fn pa(dbm: i32) -> Option<PaSetting> {
    let index = usize::try_from(dbm.checked_add(9)?).ok()?;
    let &(duty_cycle, slices, power) = LF_PA.get(index)?;
    Some(PaSetting {
        mode: PaLfMode::LfPaFsm,
        duty_cycle,
        slices,
        power,
    })
}

/// Return whether `setting` fits `BAND_HZ`, the LR2021 LoRa bandwidths and the `LF_PA` power range
#[must_use]
pub fn supported_setting(setting: &NodeSetting) -> bool {
    match setting {
        NodeSetting::RadioParams {
            freq_khz,
            spreading_factor,
            bandwidth_khz,
            coding_rate,
        } => {
            BAND_HZ.contains(&freq_khz.saturating_mul(1000))
                && matches!(
                    bandwidth_khz,
                    31 | 41 | 62 | 125 | 250 | 500 | 200 | 203 | 400 | 406 | 800 | 812
                )
                && modulation_supported(*spreading_factor, *bandwidth_khz, *coding_rate)
        }
        NodeSetting::TxPower(dbm) => pa(i32::from(*dbm)).is_some(),
        _ => true,
    }
}

/// RF front-end and supply configuration of a board
pub struct Module {
    /// RF switch lines driven by the chip's DIOs, empty on a board without a switch
    pub switches: &'static [RfSwitch],
    /// TCXO supply voltage on VTCXO
    pub tcxo: TcxoVoltage,
    pub rx_boost: RxBoost,
    pub reg_mode: RegMode,
    /// Standby mode after bring-up.
    /// Standby XOSC powers the TCXO between operations and keeps the timestamp count on it.
    pub standby: StandbyMode,
}

impl Module {
    /// Driver configuration with the TCXO start-up allowance set to `startup_us`
    fn config(&self, startup_us: u32) -> Config {
        Config {
            band_hz: BAND_HZ,
            irq_dio: DioNum::Dio8,
            switches: self.switches,
            tcxo: Some(Tcxo {
                voltage: self.tcxo,
                startup_us,
            }),
            reg_mode: self.reg_mode,
            rx_boost: self.rx_boost,
            pa,
        }
    }
}

/// Reset the chip, check its ROM version, and build the scheduler state and the chip readers.
///
/// `spi` and `busy` are static cells, because the driver and the readers use the same SPI device and BUSY line.
/// `irq` is the MCU input on the chip's DIO8.
/// The TCXO start-up allowance is `cfg.sniff_wake_us`, so the chip and the sniff plan use one wake time.
/// `duty_cycle_rx` false selects normal RX windows in every power mode.
#[allow(
    clippy::too_many_arguments,
    reason = "the board's lines, front end and radio settings"
)]
pub async fn build<S, B, I, R>(
    spi: &'static Mutex<CriticalSectionRawMutex, S>,
    busy: &'static Mutex<CriticalSectionRawMutex, B>,
    irq: I,
    reset: R,
    module: Module,
    duty_cycle_rx: bool,
    // Modulation preset, overlaid with persisted params
    preset: RadioConfig,
    cfg: &BoardConfig,
    jitter_seed: u64,
    heap_stats: fn() -> (usize, usize),
) -> Result<(Sched<S, B, I, R>, BoardReaders<S, B>), RadioError>
where
    S: SpiDevice + 'static,
    B: Wait + 'static,
    I: Wait,
    R: Reset,
{
    let device = || Lr20xx::new(SharedSpiDev::new(spi), BusyLine::shared(busy));
    let mut radio = Lr20xxRadio::new(device(), irq, reset, module.config(cfg.sniff_wake_us));
    if module.standby == StandbyMode::Xosc {
        radio = radio.xosc_standby();
    }
    // `false` picks the private-network syncword
    let lora = LoRa::new(radio, false, Delay).await?;
    let mut sched = build_sched(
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
    if !duty_cycle_rx {
        sched.disable_duty_cycle_rx();
    }
    let readers = Readers::new(
        device,
        RxGain::Level(module.rx_boost as u8),
        SyncWord::Private,
        Oscillator::Tcxo,
    );
    Ok((sched, readers))
}

/// Instantaneous RSSI
pub struct Rssi<S, B>(Lr20xx<S, B>);

impl<S: SpiDevice, B: Wait> RssiSource for Rssi<S, B> {
    async fn rssi_dbm<RK: RadioKind, DLY: DelayNs>(&mut self, _lora: &mut LoRa<RK, DLY>) -> Option<i16> {
        self.0.rssi().await.ok()
    }
}

/// Frequency error of the last received packet
pub struct Fei<S, B>(Lr20xx<S, B>);

impl<S: SpiDevice, B: Wait> FreqErrorSource for Fei<S, B> {
    async fn freq_error_hz(&mut self, _bw_hz: u32) -> Option<i32> {
        self.0.freq_offset_hz().await.ok()
    }
}

/// Timestamp slot 0 on `LAST_BIT_SENT`, the end of the last transmission
pub struct Timestamp<S, B>(Lr20xx<S, B>);

/// Read of timestamp slot 0
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimestampRead {
    /// Uptime in microseconds after the BUSY check and before the request
    pub before_us: u64,
    /// Uptime in microseconds after the request, so the NSS falling edge lies between `before_us` and this
    pub after_us: u64,
    /// TCXO ticks at 32 MHz from the end of the last transmission to the NSS falling edge, wrapping at 2^32
    pub ticks: u32,
}

impl<S: SpiDevice, B: Wait> Timestamp<S, B> {
    /// Assign `LAST_BIT_SENT` to slot 0, returning whether the chip took the command
    pub async fn arm(&mut self) -> bool {
        self.0
            .set_timestamp_source(TimestampIndex::Ts0, TimestampSource::TxDone)
            .await
            .is_ok()
    }

    /// Read slot 0, `None` when the transaction failed
    pub async fn read(&mut self) -> Option<TimestampRead> {
        let now_us = || embassy_time::Instant::now().as_micros();
        let (before_us, after_us, ticks) = self
            .0
            .timestamp_value_bracketed(TimestampIndex::Ts0, now_us)
            .await
            .ok()?;
        Some(TimestampRead {
            before_us,
            after_us,
            ticks,
        })
    }
}

/// Status, error and packet counters.
/// The chip has no command that reads back the sync word or the RX boost, so `read_regs` returns the configured values.
pub struct Diag<S, B> {
    dev: Lr20xx<S, B>,
    /// Reset source decoded from the first status read after boot
    reset: Option<ResetSource>,
    rx_gain: RxGain,
    sync_word: SyncWord,
    oscillator: Oscillator,
}

impl<S: SpiDevice, B: Wait> RadioDiagSource for Diag<S, B> {
    async fn read_status(&mut self) -> Option<ChipStatus> {
        let (mode, cmd_status, reset) = radiodiag::decode_lr20xx_status(self.dev.status().await.ok()?);
        if self.reset.is_none() {
            self.reset = reset;
        }
        let bits = self.dev.errors().await.ok()?;
        let [received, crc, header, false_sync] = self.dev.lora_rx_stats().await.ok()?;
        Some(ChipStatus {
            mode,
            cmd_status,
            reset: self.reset,
            errors: DeviceErrors {
                family: ChipFamily::Lr20xx,
                bits,
            },
            stats: ChipStats {
                pkt_received: received,
                pkt_crc_error: crc,
                pkt_header_error: header,
                pkt_false_sync: Some(false_sync),
            },
        })
    }

    async fn read_regs(&mut self) -> Option<ChipRegs> {
        Some(ChipRegs {
            rx_gain: self.rx_gain,
            ocp: Some(Ocp::Level(self.dev.ocp_lf_level().await.ok()?)),
            oscillator: self.oscillator,
            sync_word: self.sync_word,
        })
    }
}

/// RSSI, frequency error, diagnostic and timestamp readers
pub struct Readers<S, B> {
    pub rssi: Rssi<S, B>,
    pub fei: Fei<S, B>,
    pub diag: Diag<S, B>,
    pub timestamp: Timestamp<S, B>,
}

impl<S: SpiDevice, B: Wait> Readers<S, B> {
    /// Build the readers on handles from `device`, with the RX boost, sync word and oscillator set at bring-up
    pub fn new(
        mut device: impl FnMut() -> Lr20xx<S, B>,
        rx_gain: RxGain,
        sync_word: SyncWord,
        oscillator: Oscillator,
    ) -> Readers<S, B> {
        radiodiag::set_reference(oscillator.reference());
        Readers {
            rssi: Rssi(device()),
            fei: Fei(device()),
            diag: Diag {
                dev: device(),
                reset: None,
                rx_gain,
                sync_word,
                oscillator,
            },
            timestamp: Timestamp(device()),
        }
    }
}
