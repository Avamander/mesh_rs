//! LR20xx chip readers for the radio task.
//! Each reader has a separate `Lr20xx` handle on the radio's SPI device and BUSY line, because lora-phy owns the
//! driver handle.

pub use ::lr20xx::{TimestampEvents, timestamp_events};
use ::lr20xx::{Lr20xx, TimestampIndex, TimestampSource};
use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use lora_phy::LoRa;
use lora_phy::mod_traits::RadioKind;

use crate::FreqErrorSource;
use crate::noise::RssiSource;
use crate::radiodiag::{
    self, ChipFamily, ChipRegs, ChipStats, ChipStatus, DeviceErrors, Ocp, Oscillator, RadioDiagSource, ResetSource,
    RxGain, SyncWord,
};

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
