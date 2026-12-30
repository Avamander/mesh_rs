//! Voice channel of a call on the radio loop's chip.
//! [`VoiceChannel::open`] tunes the chip to the voice channel, and [`restore_mesh`] returns it to the mesh.
//! The voice and mesh carriers share the same band, so the mesh image calibration applies to both.

use core::cell::Cell;
use core::pin::pin;

use embassy_futures::select::{Either, select};
use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::{Duration, Instant, Timer, with_deadline};
use embedded_hal_async::delay::DelayNs;
use lora_phy::mod_params::RadioError;
use lora_phy::mod_traits::{IrqState, RadioKind};
use lora_phy::{LoRa, RxMode};
use mesh_core::RadioConfig;
use mesh_core::voice::packet::MAX_PACKET;
use mesh_core::voice::preset::VoiceConfig;
use mesh_lora_params::RfParams;

use crate::freqcal::FreqErrorSource;
use crate::radio::{CONSULT_CAD_SYMBOLS, TX_SLACK, channel_active};
use crate::transport::TxInProgress;

/// Sync word for the voice channel (symbols 24 and 8, distinct from the mesh sync word 0x12 symbols 8 and 16).
/// Each nibble is at most 3 because a sync symbol is 8 times the nibble and SF5 has 32 symbol values.
const SYNC_WORD: u8 = 0x31;
/// Time after a call for the radio to transmit the queued mesh frames before the engine timers resume
const MESH_RESUME: Duration = Duration::from_secs(5);

/// Largest shift in Hz of the voice carrier from its nominal frequency, 3 ppm at 869 MHz.
/// The reference oscillators of two radios differ by at most this much.
const CARRIER_SHIFT_MAX_HZ: i32 = 2_600;
/// Lowest bandwidth in Hz at which the frequency error of a packet shifts the carrier.
/// The LR2021 datasheet reserves the codes of lower bandwidths, so the scale of the error is not specified there.
const FREQ_ERROR_MIN_BW_HZ: u32 = 31_250;

/// Time from which the engine timers run.
/// It is `Instant::MAX` while the radio is on the voice channel.
static ENGINE_TIMERS_FROM: Mutex<CriticalSectionRawMutex, Cell<Instant>> = Mutex::new(Cell::new(Instant::MIN));

/// Wait until the radio has served the mesh for [`MESH_RESUME`] after a call.
/// Without this wait the engine retransmits direct messages that are queued for transmission.
pub(crate) async fn mesh_resumed() {
    while Instant::now() < ENGINE_TIMERS_FROM.lock(Cell::get) {
        Timer::after_secs(1).await;
    }
}

/// Length and signal of a packet read by [`VoiceChannel::read`]
#[derive(Clone, Copy, Debug)]
pub struct Reception {
    pub len: usize,
    pub rssi_dbm: i16,
    pub snr_db: i16,
}

/// Outcome of a receive interrupt
#[derive(Clone, Copy, Debug)]
pub enum Received {
    /// A preamble or header arrived, and reception is in progress
    Started,
    Packet(Reception),
    /// Interrupt without a packet, or a packet with a CRC or length error
    Nothing,
}

/// Parameters of the voice channel that the chip is on
pub struct VoiceChannel {
    rf: RfParams,
    radio: RadioConfig,
    /// Nominal carrier frequency in Hz
    carrier_hz: u32,
    /// Signed offset in Hz of the tuned carrier from `carrier_hz`
    shift_hz: i32,
    /// Chip output power in dBm
    chip_dbm: i32,
}

impl VoiceChannel {
    /// Tune the chip to `config` and start continuous reception.
    /// Call [`reset_to_mesh`] on error.
    pub async fn open<RK: RadioKind, DLY: DelayNs>(
        lora: &mut LoRa<RK, DLY>,
        config: &VoiceConfig,
        chip_dbm: i32,
    ) -> Result<VoiceChannel, RadioError> {
        VoiceChannel::tune(lora, config, chip_dbm, 0).await
    }

    async fn tune<RK: RadioKind, DLY: DelayNs>(
        lora: &mut LoRa<RK, DLY>,
        config: &VoiceConfig,
        chip_dbm: i32,
        shift_hz: i32,
    ) -> Result<VoiceChannel, RadioError> {
        let radio = config.radio();
        let rf = mesh_lora_params::create_rf_params(
            lora,
            radio.sf,
            radio.bw_hz,
            radio.cr_denom,
            config.carrier_hz.saturating_add_signed(shift_hz),
            radio.preamble,
            radio.explicit_header,
            radio.crc,
        )?;
        ENGINE_TIMERS_FROM.lock(|from| from.set(Instant::MAX));
        // A cold start in `prepare_for_rx` writes the mesh sync word, so the voice sync word is set afterward
        lora.prepare_for_rx(RxMode::Continuous, &rf.modulation, &rf.rx_packet)
            .await?;
        lora.use_sync_word(SYNC_WORD).await?;
        lora.start_rx().await?;
        Ok(VoiceChannel {
            rf,
            radio,
            carrier_hz: config.carrier_hz,
            shift_hz,
            chip_dbm,
        })
    }

    /// Retune the chip to `config` with the same output power and carrier shift.
    /// Call [`reset_to_mesh`] on error.
    pub async fn change_config<RK: RadioKind, DLY: DelayNs>(
        &mut self,
        lora: &mut LoRa<RK, DLY>,
        config: &VoiceConfig,
    ) -> Result<(), RadioError> {
        lora.abort().await?;
        *self = VoiceChannel::tune(lora, config, self.chip_dbm, self.shift_hz).await?;
        Ok(())
    }

    /// Move the carrier by half of the frequency error of the last received packet and start reception on it.
    /// The peer measures the same error with the opposite sign, so both nodes approach the middle.
    pub async fn follow_peer<RK: RadioKind, DLY: DelayNs>(
        &mut self,
        lora: &mut LoRa<RK, DLY>,
        source: &mut impl FreqErrorSource,
    ) -> Result<(), RadioError> {
        let Some(error_hz) = source.freq_error_hz(self.radio.bw_hz).await else {
            return Ok(());
        };
        if self.radio.bw_hz < FREQ_ERROR_MIN_BW_HZ {
            defmt::info!(
                "voice: peer carrier {=i32} Hz off, shift {=i32} Hz",
                error_hz,
                self.shift_hz
            );
            return Ok(());
        }
        let shift_hz = self
            .shift_hz
            .saturating_add(error_hz / 2)
            .max(-CARRIER_SHIFT_MAX_HZ)
            .min(CARRIER_SHIFT_MAX_HZ);
        // Starting the receiver again can miss a packet
        if shift_hz == self.shift_hz {
            return Ok(());
        }
        self.shift_hz = shift_hz;
        self.rf.modulation.frequency_in_hz = self.carrier_hz.saturating_add_signed(self.shift_hz);
        defmt::info!(
            "voice: peer carrier {=i32} Hz off, shift now {=i32} Hz",
            error_hz,
            self.shift_hz
        );
        self.listen(lora).await
    }

    /// Start continuous reception
    pub async fn listen<RK: RadioKind, DLY: DelayNs>(&self, lora: &mut LoRa<RK, DLY>) -> Result<(), RadioError> {
        lora.prepare_for_rx(RxMode::Continuous, &self.rf.modulation, &self.rf.rx_packet)
            .await?;
        lora.start_rx().await
    }

    /// Read a received packet into `buffer` after an RX interrupt
    pub async fn read<RK: RadioKind, DLY: DelayNs>(
        &self,
        lora: &mut LoRa<RK, DLY>,
        buffer: &mut [u8; MAX_PACKET],
    ) -> Result<Received, RadioError> {
        let read = match lora.process_irq_event_clearing().await {
            Ok(Some(IrqState::Done)) => lora.get_rx_result(&self.rf.rx_packet, buffer).await,
            Ok(Some(IrqState::PreambleReceived)) => return Ok(Received::Started),
            Ok(None) => return Ok(Received::Nothing),
            Err(error) => Err(error),
        };
        match read {
            Ok((len, status)) => Ok(Received::Packet(Reception {
                len: usize::from(len),
                rssi_dbm: status.rssi,
                snr_db: status.snr,
            })),
            Err(
                error @ (RadioError::CrcMismatch
                | RadioError::PayloadSizeMismatch(..)
                | RadioError::PayloadSizeUnexpected(_)),
            ) => {
                defmt::info!("voice: corrupt packet dropped: {}", error);
                Ok(Received::Nothing)
            }
            Err(error) => Err(error),
        }
    }

    /// Return whether CAD detects a LoRa signal on the channel, leaving the chip in standby
    pub async fn is_busy<RK: RadioKind, DLY: DelayNs>(&self, lora: &mut LoRa<RK, DLY>) -> Result<bool, RadioError> {
        channel_active(lora, &self.rf.modulation, self.radio, 0, CONSULT_CAD_SYMBOLS).await
    }

    /// Transmit `packet` with time on air `airtime_us`, leaving the chip in standby.
    /// Returns `false` when `stop` completed first, ending the transmission.
    pub async fn transmit<RK: RadioKind, DLY: DelayNs>(
        &mut self,
        lora: &mut LoRa<RK, DLY>,
        packet: &[u8],
        airtime_us: u32,
        stop: impl Future<Output = ()>,
    ) -> Result<bool, RadioError> {
        lora.prepare_for_tx(&self.rf.modulation, &mut self.rf.tx_packet, self.chip_dbm, packet)
            .await?;
        let _in_progress = TxInProgress::start();
        let deadline = Instant::now() + Duration::from_micros(u64::from(airtime_us)) + TX_SLACK;
        let mut stop = pin!(stop);
        lora.start_tx().await?;
        loop {
            // Only the interrupt wait is cancelled, because an SPI transfer must run to completion
            match select(with_deadline(deadline, lora.wait_for_irq()), stop.as_mut()).await {
                Either::First(irq) => irq.unwrap_or(Err(RadioError::TransmitTimeout))?,
                Either::Second(()) => {
                    lora.abort().await?;
                    return Ok(false);
                }
            }
            if lora.finish_tx().await? {
                return Ok(true);
            }
        }
    }
}

/// Return the chip to standby with the mesh sync word, resetting and reinitializing the chip if restoration fails.
/// The radio loop rewrites mesh modulation, packet parameters, carrier, and TX power before each operation.
pub async fn restore_mesh<RK: RadioKind, DLY: DelayNs>(lora: &mut LoRa<RK, DLY>) -> Result<(), RadioError> {
    let restored = match lora.abort().await {
        Ok(()) => lora.restore_sync_word().await,
        Err(error) => Err(error),
    };
    let restored = match restored {
        Ok(()) => Ok(()),
        Err(error) => {
            defmt::warn!("voice: mesh restore failed: {}. Resetting radio.", error);
            lora.init().await
        }
    };
    // Resume engine timers even if the radio reset fails
    resume_engine_timers();
    restored
}

/// Reset the chip to the mesh configuration after a voice-channel error and log any radio fault flags
pub async fn reset_to_mesh<RK: RadioKind, DLY: DelayNs>(lora: &mut LoRa<RK, DLY>) -> Result<(), RadioError> {
    if let Err(fault) = lora.check().await {
        defmt::warn!("voice: radio fault before reset: {}. Resetting radio.", fault);
    }
    let reset = lora.init().await;
    resume_engine_timers();
    reset
}

fn resume_engine_timers() {
    ENGINE_TIMERS_FROM.lock(|from| from.set(Instant::now() + MESH_RESUME));
}
