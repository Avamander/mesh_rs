//! LoRaWAN beacon reception on a radio loop's chip, shared by the Spectrum Decode tab and the beacon time source.
//! [`start`] moves the chip to the beacon channel and the public sync word, and [`stop`] restores the mesh
//! configuration.

use embassy_time::{Duration, Instant, with_timeout};
use embedded_hal_async::delay::DelayNs;
use lora_phy::mod_params::{PacketParams, RadioError};
use lora_phy::mod_traits::{IrqState, RadioKind};
use lora_phy::{LoRa, RxMode};

use crate::beacon::{self, Region};
use crate::freqcal::FreqErrorSource;

/// Frame read at an RxDone interrupt
#[derive(Debug, Clone, Copy)]
pub struct Received {
    /// Parsed beacon, or the reason the frame is not one
    pub frame: Result<beacon::Beacon, beacon::Reject>,
    /// Uptime in microseconds at which the radio task resumed on the interrupt
    pub rx_done_us: u64,
    pub rssi: i16,
    pub snr: i16,
    /// Carrier offset against the radio reference in Hz, `None` where the chip has no reading
    pub cfo_hz: Option<i32>,
}

/// Result of one wait for the receiver
#[derive(Debug, Clone, Copy)]
pub enum Event {
    Frame(Received),
    /// A preamble was detected, and the frame has not ended yet
    Preamble,
    /// The wait ended with no interrupt, or with an interrupt that carried no frame
    Nothing,
}

/// Configure the chip for `region`'s beacon and start continuous reception.
/// Returns the packet parameters [`wait`] reads frames with.
pub async fn start<RK: RadioKind, DLY: DelayNs>(
    lora: &mut LoRa<RK, DLY>,
    region: &Region,
) -> Result<PacketParams, RadioError> {
    let packet = prepare(lora, region).await?;
    lora.start_rx().await?;
    Ok(packet)
}

/// Configure the chip for `region`'s beacon in standby, for a later [`arm`].
/// Returns the packet parameters [`wait`] reads frames with.
pub async fn prepare<RK: RadioKind, DLY: DelayNs>(
    lora: &mut LoRa<RK, DLY>,
    region: &Region,
) -> Result<PacketParams, RadioError> {
    let (Some(sf), Some(bw), Some(cr)) = (
        mesh_lora_params::spreading_factor(region.sf),
        mesh_lora_params::bandwidth_khz(region.bw_hz / 1_000),
        mesh_lora_params::coding_rate(region.cr_denom),
    ) else {
        return Err(RadioError::InvalidConfiguration);
    };
    let modulation = lora.create_modulation_params(sf, bw, cr, region.beacon_hz)?;
    let len = u8::try_from(region.len).map_err(|_| RadioError::InvalidConfiguration)?;
    let packet = lora.create_rx_packet_params(region.preamble, true, len, false, false, &modulation)?;
    lora.recalibrate_image();
    lora.prepare_for_rx(RxMode::Continuous, &modulation, &packet).await?;
    lora.use_sync_word(beacon::SYNC_WORD).await?;
    Ok(packet)
}

/// Start reception on a chip configured by [`prepare`]
pub async fn arm<RK: RadioKind, DLY: DelayNs>(lora: &mut LoRa<RK, DLY>) -> Result<(), RadioError> {
    lora.start_rx().await
}

/// Wait up to `slice` for an interrupt and read the frame it signals.
/// The frequency error register describes the packet just received, so it is read before anything else.
pub async fn wait<RK: RadioKind, DLY: DelayNs, FE: FreqErrorSource>(
    lora: &mut LoRa<RK, DLY>,
    freq_error: &mut FE,
    packet: &PacketParams,
    bw_hz: u32,
    slice: Duration,
) -> Result<Event, RadioError> {
    match with_timeout(slice, lora.wait_for_irq()).await {
        Err(_) => return Ok(Event::Nothing),
        Ok(result) => result?,
    }
    let rx_done_us = Instant::now().as_micros();
    match lora.process_irq_event_clearing().await? {
        Some(IrqState::Done) => {}
        Some(IrqState::PreambleReceived) => return Ok(Event::Preamble),
        None => return Ok(Event::Nothing),
    }
    let mut buffer = [0u8; beacon::LEN];
    let (len, status) = lora.get_rx_result(packet, &mut buffer).await?;
    let cfo_hz = freq_error.freq_error_hz(bw_hz).await;
    Ok(Event::Frame(Received {
        frame: beacon::parse(buffer.get(..usize::from(len)).unwrap_or(&buffer)),
        rx_done_us,
        rssi: status.rssi,
        snr: status.snr,
        cfo_hz,
    }))
}

/// Restore the mesh sync word and recalibrate the image rejection at the mesh carrier
pub async fn stop<RK: RadioKind, DLY: DelayNs>(lora: &mut LoRa<RK, DLY>) -> Result<(), RadioError> {
    let result = lora.restore_sync_word().await;
    lora.recalibrate_image();
    result
}
