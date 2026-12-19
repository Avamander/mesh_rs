//! LR20xx chip readers for the radio task.
//! Each reader has a separate `Lr20xx` handle on the radio's SPI device and BUSY line, because lora-phy owns the
//! driver handle.

use ::lr20xx::Lr20xx;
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

/// RSSI, frequency error and diagnostic readers
pub struct Readers<S, B> {
    pub rssi: Rssi<S, B>,
    pub fei: Fei<S, B>,
    pub diag: Diag<S, B>,
}

impl<S: SpiDevice, B: Wait> Readers<S, B> {
    /// Build the readers on handles from `device`, with the RX boost, sync word and oscillator set at bring-up
    pub fn new(
        mut device: impl FnMut() -> Lr20xx<S, B>,
        rx_gain: RxGain,
        sync_word: SyncWord,
        oscillator: Oscillator,
    ) -> Readers<S, B> {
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
        }
    }
}
