//! (G)FSK reception of fixed-length packets with the packet handler CRC and whitening off, which returns the raw
//! demodulated bits after each syncword match.

use embedded_hal_async::{digital::Wait, spi::SpiDevice};
use lora_phy::{
    mod_params::{FskCapture, FskFrame, FskStats, RadioError},
    mod_traits::RadioKind,
};
pub use lr2021::cmd::cmd_fsk::{PulseShape, RxBw};
use lr2021::{
    cmd::{cmd_common as rf, cmd_fsk as fsk, cmd_system as sys},
    status::{self, Intr},
};

use super::{Lr20xxRadio, Reset};

/// FSK receive parameters for a fixed-length capture after the syncword
pub struct FskRx {
    pub bitrate: u32,
    pub pulse_shape: PulseShape,
    pub rx_bw: RxBw,
    pub fdev_hz: u32,
    /// Syncword in its `sync_bits` least significant bits, matched MSB first
    pub sync: u64,
    /// Syncword length, 1 to 64 bits
    pub sync_bits: u8,
    /// Capture length after the syncword in bytes
    pub length: u16,
}

/// GetFskPacketStatus fields of the last packet (DS §11.3.8)
pub struct FskPacket {
    /// RSSI latched at the syncword in half-dB steps below 0 dBm
    pub rssi_sync: u16,
    /// RSSI averaged over the packet in half-dB steps below 0 dBm
    pub rssi_avg: u16,
    /// Bytes read from the RX FIFO
    pub len: usize,
}

/// GetFskRxStats counters since the last ResetRxStats (DS §11.3.7)
#[derive(Clone, Copy, Debug, Default)]
pub struct FskRxStats {
    pub received: u16,
    pub crc_error: u16,
    pub len_error: u16,
    pub preamble: u16,
    pub sync_ok: u16,
    pub sync_fail: u16,
    pub timeout: u16,
}

impl<S: SpiDevice, B: Wait, I: Wait, R: Reset> Lr20xxRadio<S, B, I, R> {
    /// Select the FSK packet type at `hz` and route RxDone, length error and timeout to the IRQ DIO.
    /// The chip must be initialized by `init_lora` first.
    pub async fn fsk_rx_config(&mut self, hz: u32, p: &FskRx) -> Result<(), RadioError> {
        if !(1..=64).contains(&p.sync_bits) || p.length == 0 {
            return Err(RadioError::InvalidConfiguration);
        }
        self.set_standby().await?;
        self.dev
            .write(&rf::set_packet_type_cmd(rf::PacketType::FskLegacy))
            .await?;
        self.dev
            .write(&fsk::set_fsk_modulation_params_cmd(
                p.bitrate,
                p.pulse_shape,
                p.rx_bw,
                p.fdev_hz,
            ))
            .await?;
        // lr2021 0.15.0 places long_preamble_mode on the pld_lenUnit bit, so it is left off
        self.dev
            .write(&fsk::set_fsk_packet_params_cmd(
                0,
                fsk::PblLenDetect::None,
                false,
                fsk::PldLenUnit::Bytes,
                fsk::AddrComp::Off,
                fsk::FskPktFormat::FixedLength,
                p.length,
                fsk::Crc::CrcOff,
                false,
            ))
            .await?;
        self.dev
            .write(&fsk::set_fsk_sync_word_cmd(p.sync, fsk::BitOrder::MsbFirst, p.sync_bits))
            .await?;
        self.tune_receive(hz).await?;
        let mask = status::IRQ_MASK_RX_DONE | status::IRQ_MASK_LEN_ERROR | status::IRQ_MASK_TIMEOUT;
        self.clear_irq_status().await?;
        self.dev
            .write(&sys::set_dio_irq_config_cmd(self.config.irq_dio, mask))
            .await
    }

    /// Clear the RX FIFO and the FSK statistics, then receive continuously
    pub async fn fsk_rx_start(&mut self) -> Result<(), RadioError> {
        self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
        self.dev.write(&rf::reset_rx_stats_cmd()).await?;
        self.dev.write(&rf::set_rx_adv_cmd(0xff_ffff)).await
    }

    /// Wait for the IRQ DIO, then read and clear the IRQ flags
    pub async fn fsk_wait(&mut self) -> Result<Intr, RadioError> {
        self.irq.wait_for_high().await.map_err(|_| RadioError::Irq)?;
        self.dev.take_interrupts().await
    }

    /// Read the packet status and up to `out.len()` bytes of the RX FIFO.
    /// Bytes past `out.len()` are cleared, so the next packet starts at the head of the FIFO.
    pub async fn fsk_read(&mut self, out: &mut [u8]) -> Result<FskPacket, RadioError> {
        let mut st = fsk::FskPacketStatusRsp::new();
        self.dev.read(&fsk::get_fsk_packet_status_req(), st.as_mut()).await?;
        let level = usize::from(self.dev.rx_fifo_level().await?);
        let len = level.min(out.len());
        if let Some(buf) = out.get_mut(..len).filter(|buf| !buf.is_empty()) {
            self.dev.read_fifo(buf).await?;
        }
        if level > len {
            self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
        }
        Ok(FskPacket {
            rssi_sync: st.rssi_sync(),
            rssi_avg: st.rssi_avg(),
            len,
        })
    }

    pub async fn fsk_rx_stats(&mut self) -> Result<FskRxStats, RadioError> {
        let mut rsp = [0; 16];
        self.dev.read(&fsk::get_fsk_rx_stats_req(), &mut rsp).await?;
        let word = |i: usize| u16::from_be_bytes([rsp[2 + 2 * i], rsp[3 + 2 * i]]);
        Ok(FskRxStats {
            received: word(0),
            crc_error: word(1),
            len_error: word(2),
            preamble: word(3),
            sync_ok: word(4),
            sync_fail: word(5),
            timeout: word(6),
        })
    }

    /// Calibrate the front end at `hz` and tune to it, for reception anywhere on the LF path.
    /// The board's transmit band does not apply to a receive-only capture.
    async fn tune_receive(&mut self, hz: u32) -> Result<(), RadioError> {
        if !LF_PATH_HZ.contains(&hz) {
            return Err(RadioError::InvalidConfiguration);
        }
        if self.calibrated_hz.is_none_or(|last| last.abs_diff(hz) > 10_000_000) {
            let bin = ((hz + 2_000_000) / 4_000_000) as u16;
            self.dev.write(&sys::calib_fe_cmd(bin, 0, 0)).await?;
            if self.dev.errors().await? != 0 {
                return Err(RadioError::InvalidConfiguration);
            }
            self.calibrated_hz = Some(hz);
        }
        self.dev.write(&rf::set_rf_frequency_cmd(hz)).await
    }

    pub(super) async fn capture_start(&mut self, hz: u32, p: &FskCapture) -> Result<(), RadioError> {
        let rx = FskRx {
            bitrate: p.bitrate,
            pulse_shape: pulse_shape(p.bt_tenths),
            rx_bw: rx_bw(p.rx_bw_hz),
            fdev_hz: p.fdev_hz,
            sync: p.sync,
            sync_bits: p.sync_bits,
            length: p.length,
        };
        self.fsk_rx_config(hz, &rx).await?;
        self.fsk_rx_start().await
    }

    pub(super) async fn capture_read(&mut self, out: &mut [u8]) -> Result<Option<FskFrame>, RadioError> {
        let flags = self.dev.take_interrupts().await?;
        if !flags.rx_done() {
            return Ok(None);
        }
        let packet = self.fsk_read(out).await?;
        Ok(Some(FskFrame {
            rssi_sync: -((packet.rssi_sync / 2) as i16),
            rssi_avg: -((packet.rssi_avg / 2) as i16),
            len: packet.len,
        }))
    }

    pub(super) async fn capture_stats(&mut self) -> Result<FskStats, RadioError> {
        let stats = self.fsk_rx_stats().await?;
        Ok(FskStats {
            received: stats.received,
            sync_ok: stats.sync_ok,
            sync_fail: stats.sync_fail,
            len_error: stats.len_error,
        })
    }

    pub(super) async fn capture_end(&mut self, sync_word: u8) -> Result<(), RadioError> {
        self.set_standby().await?;
        self.dev.write(&rf::set_packet_type_cmd(rf::PacketType::Lora)).await?;
        self.set_lora_sync_word(sync_word).await
    }
}

/// Frequencies tuned by the LF path in Hz (DS Table 3-8)
const LF_PATH_HZ: core::ops::RangeInclusive<u32> = 150_000_000..=960_000_000;

/// Receiver bandwidths in Hz offered for a capture, a subset of the chip's table
const RX_BW: [(u32, RxBw); 12] = [
    (12_000, RxBw::Bw12),
    (16_000, RxBw::Bw16),
    (20_000, RxBw::Bw20),
    (24_000, RxBw::Bw24),
    (32_000, RxBw::Bw32),
    (48_000, RxBw::Bw48),
    (64_000, RxBw::Bw64),
    (96_000, RxBw::Bw96),
    (128_000, RxBw::Bw128),
    (192_000, RxBw::Bw192),
    (256_000, RxBw::Bw256),
    (384_000, RxBw::Bw384),
];

/// Smallest listed receiver bandwidth of at least `hz`, the widest past the list
fn rx_bw(hz: u32) -> RxBw {
    RX_BW.iter().find(|(bw, _)| *bw >= hz).map_or(RxBw::Bw384, |&(_, bw)| bw)
}

/// Gaussian filter nearest to `bt_tenths` among the chip's 0.3, 0.5, 0.7, 1.0 and 2.0
fn pulse_shape(bt_tenths: u8) -> PulseShape {
    match bt_tenths {
        0 => PulseShape::None,
        1..=4 => PulseShape::Bt0p3,
        5 | 6 => PulseShape::Bt0p5,
        7 | 8 => PulseShape::Bt0p7,
        9..=14 => PulseShape::Bt1p0,
        _ => PulseShape::Bt2p0,
    }
}
