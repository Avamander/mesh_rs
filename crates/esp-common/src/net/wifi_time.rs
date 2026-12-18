//! Passive Wi-Fi beacon time sweep.
//!
//! Steps across channels 1 to 13 in promiscuous mode on an unassociated controller (trying the last
//! successful channel first), feeding management frames to [`wifi_time::offer`] until a time is accepted.

use embassy_time::{Duration, Timer};
use esp_hal::peripherals::WIFI;
use esp_radio::wifi::sniffer::PromiscuousPkt;
use esp_radio::wifi::{ControllerConfig, SecondaryChannel, WifiController};
use firmware_common::ambient::{self, Method};
use firmware_common::{power, wifi_time};

/// Dwell per channel, covering one 102.4 ms beacon interval
const DWELL: Duration = Duration::from_millis(110);

/// Highest channel swept
const LAST_CHANNEL: u8 = 13;

/// FCS length in bytes, included in `sig_len`
const FCS_LEN: usize = 4;

/// `WIFI_PKT_MGMT`, the promiscuous packet type of a management frame
const WIFI_PKT_MGMT: u32 = 0;

/// Pass a received management frame without its FCS to [`wifi_time::offer`]
pub fn on_frame(pkt: PromiscuousPkt<'_>) {
    let rx = &pkt.rx_cntl;
    if pkt.frame_type != WIFI_PKT_MGMT || rx.rx_state != 0 {
        return;
    }
    let len = pkt.len.saturating_sub(FCS_LEN);
    if let Some(frame) = pkt.data.get(..len) {
        wifi_time::offer(frame, rx.channel as u8, rx.rssi as i8);
    }
}

/// Sweep for an accepted Time Advertisement and claim it, returning whether it set or confirmed the clock
pub async fn sweep(controller: &mut WifiController<'_>) -> bool {
    let Some(recording) = wifi_time::begin_sweep() else {
        return false;
    };
    let first = wifi_time::first_channel();
    let order = first
        .into_iter()
        .chain((1..=LAST_CHANNEL).filter(|&channel| Some(channel) != first));
    for channel in order {
        if let Err(err) = controller.set_channel(channel, SecondaryChannel::None) {
            defmt::warn!("wifitime: failed to tune channel {=u8} ({})", channel, err);
            continue;
        }
        // Dropping the sniffer leaves promiscuous mode before the next retune
        let mut sniffer = controller.sniffer();
        sniffer.set_receive_cb(on_frame);
        if let Err(err) = sniffer.set_promiscuous_mode(true) {
            defmt::error!("wifitime: failed to start promiscuous receive ({})", err);
            return false;
        }
        Timer::after(DWELL).await;
        drop(sniffer);
        if wifi_time::accepted() {
            break;
        }
    }
    drop(recording);
    if !wifi_time::accepted() {
        defmt::info!("wifitime: no time advertisement on channels 1 to {=u8}", LAST_CHANNEL);
    }
    wifi_time::claim_accepted()
}

/// Run a beacon time sweep in a started [`Method::Wifi`] turn using `config`.
/// Ends the turn as unset if the sweep fails to claim a time.
pub async fn serve(wifi: &mut WIFI<'static>, config: ControllerConfig) {
    let awake = power::hold_awake();
    let set = match super::wifi::controller(wifi.reborrow(), config) {
        Ok(mut radio) => sweep(&mut radio).await,
        Err(err) => {
            defmt::error!("wifitime: failed to start controller ({})", err);
            false
        }
    };
    drop(awake);
    if !set {
        ambient::end_turn(Method::Wifi, false);
    }
}
