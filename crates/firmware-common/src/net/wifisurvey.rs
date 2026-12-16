//! Wi-Fi channel survey engine.
//!
//! The sniffer callback aggregates occupancy per channel, and airtime tables estimate frame
//! durations.
//! Signals coordinate requests, declines, and result publication between the panel and
//! Wi-Fi radio.
//!
//! Each pass measures decodable Wi-Fi traffic on the tuned channel and attributes frames to that
//! channel regardless of the sender's operating channel.
//! Non-Wi-Fi emitters contribute only to the
//! measured noise-floor increase.

use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;

/// The 2.4 GHz channels a pass can cover: 1 through 13 always, plus 14 when the JP pref enables it,
/// which is the width every pass table is sized to.
pub const WIFI_CHANNELS: usize = 14;

/// The channels every pass covers, before the optional Japan-only channel 14
pub const BASE_CHANNELS: usize = 13;

/// One channel's dwell, covering a whole 102.4 ms beacon interval
pub const DWELL_US: u32 = 110_000;

/// Modulation of one frame, derived from the radio metadata's `sig_mode`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modulation {
    /// 11b/g, the rate as `wifi_phy_rate_t` encodes it
    NonHt { rate: u8 },
    /// 11n at 20 MHz
    Ht { mcs: u8 },
    /// Protocol unsupported by the rate tables
    Other,
}

/// Fields the sniffer callback extracts from one received frame's radio metadata
#[derive(Debug, Clone, Copy)]
pub struct FrameMeta {
    /// The primary channel the radio was tuned to, 1 through 14
    pub channel: u8,
    /// The frame's RSSI in dBm
    pub rssi_dbm: i16,
    /// The noise floor the radio reported with the frame, in dBm
    pub noise_floor_dbm: i16,
    /// The frame's length including the FCS, in bytes
    pub sig_len: u32,
    pub modulation: Modulation,
}

/// One channel's published occupancy, as a finished pass reports it
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelStats {
    /// Frames credited to this channel during its dwell
    pub frames: u16,
    /// The strongest frame's RSSI in dBm
    pub max_rssi: i16,
    /// The mean frame RSSI in dBm
    pub mean_rssi: i16,
    /// Busy airtime over the dwell, per mille
    pub busy_permille: u16,
    /// The latest reported noise floor in dBm
    pub noise_floor: i16,
}

/// State of a survey request
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurveyState {
    /// No survey has been requested since boot, or the request was withdrawn
    #[default]
    Idle,
    /// The radio is hopping and passes are being published
    Running,
    /// The request is active and the radio cannot serve it
    Declined,
}

/// The time a frame's bits spent on the air, from its length and rate.
/// `None` for a rate the tables cannot time, and such a frame still counts toward occupancy by number.
#[must_use]
pub fn airtime_us(sig_len: u32, modulation: Modulation) -> Option<u32> {
    let kbps = match modulation {
        Modulation::NonHt { rate } => non_ht_kbps(rate)?,
        Modulation::Ht { mcs } => ht_kbps(mcs)?,
        Modulation::Other => return None,
    };
    Some(sig_len.saturating_mul(8_000) / kbps)
}

/// The 11b/g rate of a `wifi_phy_rate_t` code, in kb/s.
/// Long and short preamble codes have the same bit rate.
fn non_ht_kbps(rate: u8) -> Option<u32> {
    match rate {
        0x00 => Some(1_000),
        0x01 | 0x05 => Some(2_000),
        0x02 | 0x06 => Some(5_500),
        0x03 | 0x07 => Some(11_000),
        0x08 => Some(48_000),
        0x09 => Some(24_000),
        0x0A => Some(12_000),
        0x0B => Some(6_000),
        0x0C => Some(54_000),
        0x0D => Some(36_000),
        0x0E => Some(18_000),
        0x0F => Some(9_000),
        _ => None,
    }
}

/// An MCS at 20 MHz with the long guard interval, in kb/s
fn ht_kbps(mcs: u8) -> Option<u32> {
    match mcs {
        0 => Some(6_500),
        1 => Some(13_000),
        2 => Some(19_500),
        3 => Some(26_000),
        4 => Some(39_000),
        5 => Some(52_000),
        6 => Some(58_500),
        7 => Some(65_000),
        _ => None,
    }
}

/// One channel's fold state
#[derive(Debug, Clone, Copy)]
struct ChannelAccum {
    frames: u16,
    rssi_max: i16,
    rssi_sum: i32,
    busy_us: u32,
    noise_floor: i16,
}

impl ChannelAccum {
    const EMPTY: ChannelAccum = ChannelAccum {
        frames: 0,
        rssi_max: i16::MIN,
        rssi_sum: 0,
        busy_us: 0,
        noise_floor: 0,
    };
}

/// One pass being accumulated, a slot per channel
#[derive(Debug, Clone, Copy)]
pub struct SurveyAccum {
    channels: [ChannelAccum; WIFI_CHANNELS],
}

impl SurveyAccum {
    #[must_use]
    pub const fn new() -> SurveyAccum {
        SurveyAccum {
            channels: [ChannelAccum::EMPTY; WIFI_CHANNELS],
        }
    }

    /// Add one frame to its channel's accumulator.
    /// A frame on a channel outside 1 through 14 is not counted.
    /// A pass that never tuned 14 leaves its slot at zero.
    pub fn fold(&mut self, meta: &FrameMeta) {
        let Some(slot) = (meta.channel as usize)
            .checked_sub(1)
            .and_then(|slot| self.channels.get_mut(slot))
        else {
            return;
        };
        slot.frames = slot.frames.saturating_add(1);
        slot.rssi_max = slot.rssi_max.max(meta.rssi_dbm);
        slot.rssi_sum = slot.rssi_sum.saturating_add(i32::from(meta.rssi_dbm));
        if let Some(us) = airtime_us(meta.sig_len, meta.modulation) {
            slot.busy_us = slot.busy_us.saturating_add(us);
        }
        slot.noise_floor = meta.noise_floor_dbm;
    }

    /// The finished pass, with occupancy scaled to the dwell each channel was received for, and the accumulators
    /// cleared for the next pass.
    /// A channel that received no frame reports all-quiet zeros.
    pub fn finalize(&mut self, dwell_us: u32) -> [ChannelStats; WIFI_CHANNELS] {
        let mut pass = [ChannelStats::default(); WIFI_CHANNELS];
        for (stats, accum) in pass.iter_mut().zip(self.channels.iter()) {
            if accum.frames == 0 {
                continue;
            }
            let busy = u64::from(accum.busy_us).saturating_mul(1_000);
            *stats = ChannelStats {
                frames: accum.frames,
                max_rssi: accum.rssi_max,
                mean_rssi: (accum.rssi_sum / i32::from(accum.frames)) as i16,
                busy_permille: match dwell_us {
                    0 => 0,
                    dwell => (busy / u64::from(dwell)).min(1_000) as u16,
                },
                noise_floor: accum.noise_floor,
            };
        }
        self.channels = [ChannelAccum::EMPTY; WIFI_CHANNELS];
        pass
    }
}

impl Default for SurveyAccum {
    fn default() -> SurveyAccum {
        SurveyAccum::new()
    }
}

/// Raised while a UI requests the survey running
static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Raised while the requested survey should reach channel 14, with the JP pref on
static REQUEST_CH14: AtomicBool = AtomicBool::new(false);

/// Wakes the Wi-Fi task when the survey request changes
static REQUEST_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Whether the latest published pass reached channel 14, so a reader shows 14 only when the radio
/// scanned it.
static PASS_HAS_CH14: AtomicBool = AtomicBool::new(false);

/// The pass being accumulated, written from the sniffer callback
static ACCUM: BlockingMutex<CriticalSectionRawMutex, RefCell<SurveyAccum>> =
    BlockingMutex::new(RefCell::new(SurveyAccum::new()));

/// The latest finished pass
static PASS: BlockingMutex<CriticalSectionRawMutex, RefCell<[ChannelStats; WIFI_CHANNELS]>> =
    BlockingMutex::new(RefCell::new(
        [ChannelStats {
            frames: 0,
            max_rssi: 0,
            mean_rssi: 0,
            busy_permille: 0,
            noise_floor: 0,
        }; WIFI_CHANNELS],
    ));

static STATE: BlockingMutex<CriticalSectionRawMutex, Cell<SurveyState>> =
    BlockingMutex::new(Cell::new(SurveyState::Idle));

/// Bumped whenever the pass or the state changes, so a reader can detect an update without copying
/// the table.
static GENERATION: AtomicU32 = AtomicU32::new(0);

/// Publish whether the survey is requested, and whether it should reach channel 14.
/// Published every pump pass, and only a change to either signals.
pub fn set_requested(requested: bool, ch14: bool) {
    REQUEST_CH14.store(ch14, Ordering::Relaxed);
    if REQUESTED.swap(requested, Ordering::Relaxed) != requested {
        // A new request starts from Idle, so an earlier decline does not persist on a reopened tab
        if requested {
            set_state(SurveyState::Idle);
        }
        REQUEST_CHANGED.signal(());
    }
}

/// Whether the survey is requested right now
#[must_use]
pub fn requested() -> bool {
    REQUESTED.load(Ordering::Relaxed)
}

/// Whether the requested survey should reach channel 14
#[must_use]
pub fn ch14_requested() -> bool {
    REQUEST_CH14.load(Ordering::Relaxed)
}

/// Wait until the request changes
pub fn request_changed() -> impl Future<Output = ()> {
    REQUEST_CHANGED.wait()
}

/// Fold one frame into the pass being accumulated. Callable from the sniffer's plain `fn` callback
pub fn fold(meta: &FrameMeta) {
    ACCUM.lock(|cell| cell.borrow_mut().fold(meta));
}

/// Drop whatever a stopped or rejected pass had accumulated
pub fn reset() {
    ACCUM.lock(|cell| *cell.borrow_mut() = SurveyAccum::new());
}

/// Take the finished pass, scaled to the dwell, clearing the accumulators for the next one
#[must_use]
pub fn take_pass(dwell_us: u32) -> [ChannelStats; WIFI_CHANNELS] {
    ACCUM.lock(|cell| cell.borrow_mut().finalize(dwell_us))
}

/// Publish one finished pass, whether it reached channel 14, and report the survey running
pub fn publish(pass: [ChannelStats; WIFI_CHANNELS], has_ch14: bool) {
    PASS.lock(|cell| *cell.borrow_mut() = pass);
    PASS_HAS_CH14.store(has_ch14, Ordering::Relaxed);
    set_state(SurveyState::Running);
}

/// The request is active and the radio cannot serve it, most often during a Location hold
pub fn declined() {
    set_state(SurveyState::Declined);
}

/// The request was withdrawn and the radio returned to its normal operation
pub fn idle() {
    set_state(SurveyState::Idle);
}

/// Current state of the survey
#[must_use]
pub fn state() -> SurveyState {
    STATE.lock(Cell::get)
}

#[must_use]
pub fn generation() -> u32 {
    GENERATION.load(Ordering::Relaxed)
}

/// The latest finished pass, an entry per channel.
/// The entry for channel 14 is valid only when [`has_ch14`] reports the pass reached it.
#[must_use]
pub fn published() -> [ChannelStats; WIFI_CHANNELS] {
    PASS.lock(|cell| *cell.borrow())
}

/// Whether the latest published pass reached channel 14
#[must_use]
pub fn has_ch14() -> bool {
    PASS_HAS_CH14.load(Ordering::Relaxed)
}

fn set_state(state: SurveyState) {
    STATE.lock(|cell| cell.set(state));
    GENERATION.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(channel: u8, rssi_dbm: i16, noise_floor_dbm: i16, sig_len: u32, modulation: Modulation) -> FrameMeta {
        FrameMeta {
            channel,
            rssi_dbm,
            noise_floor_dbm,
            sig_len,
            modulation,
        }
    }

    #[test]
    fn airtime_durations() {
        // (bytes including the FCS, modulation, µs the bits spend on the air)
        let cases = [
            (250, Modulation::NonHt { rate: 0x00 }, Some(2_000)),
            (1_500, Modulation::NonHt { rate: 0x0C }, Some(222)),
            (1_500, Modulation::NonHt { rate: 0x0B }, Some(2_000)),
            (550, Modulation::NonHt { rate: 0x02 }, Some(800)),
            (1_500, Modulation::Ht { mcs: 0 }, Some(1_846)),
            (1_500, Modulation::Ht { mcs: 7 }, Some(184)),
        ];
        for (sig_len, modulation, want) in cases {
            assert_eq!(airtime_us(sig_len, modulation), want, "{sig_len} B {modulation:?}");
        }
    }

    #[test]
    fn per_mille_occupancy() {
        let mut accum = SurveyAccum::new();
        accum.fold(&frame(6, -40, -95, 1_500, Modulation::NonHt { rate: 0x0B }));
        accum.fold(&frame(6, -60, -92, 1_500, Modulation::NonHt { rate: 0x0C }));
        let pass = accum.finalize(DWELL_US);
        let channel = pass[5];
        assert_eq!(channel.frames, 2);
        assert_eq!(channel.max_rssi, -40);
        assert_eq!(channel.mean_rssi, -50);
        assert_eq!(channel.busy_permille, 20);
        assert_eq!(channel.noise_floor, -92, "the latest noise floor is kept");
        assert_eq!(
            accum.finalize(DWELL_US)[5],
            ChannelStats::default(),
            "finalize consumed the pass"
        );
    }

    #[test]
    fn unknown_rate_no_airtime() {
        let mut accum = SurveyAccum::new();
        accum.fold(&frame(1, -70, -90, 1_000, Modulation::NonHt { rate: 0x04 }));
        accum.fold(&frame(1, -70, -90, 1_000, Modulation::Ht { mcs: 9 }));
        accum.fold(&frame(1, -70, -90, 1_000, Modulation::Other));
        let channel = accum.finalize(DWELL_US)[0];
        assert_eq!(channel.frames, 3);
        assert_eq!(channel.busy_permille, 0);
    }

    #[test]
    fn channel_14_slot() {
        let mut accum = SurveyAccum::new();
        accum.fold(&frame(1, -50, -90, 500, Modulation::NonHt { rate: 0x00 }));
        accum.fold(&frame(13, -55, -91, 500, Modulation::NonHt { rate: 0x00 }));
        accum.fold(&frame(14, -60, -92, 500, Modulation::NonHt { rate: 0x00 }));
        // Outside 1 through 14 folds nowhere
        accum.fold(&frame(0, -50, -90, 500, Modulation::NonHt { rate: 0x00 }));
        accum.fold(&frame(15, -50, -90, 500, Modulation::NonHt { rate: 0x00 }));
        let pass = accum.finalize(DWELL_US);
        assert_eq!(pass[0].frames, 1);
        assert_eq!(pass[12].frames, 1);
        assert_eq!(pass[13].frames, 1, "channel 14 lands in the last slot");
        let total: u32 = pass.iter().map(|c| u32::from(c.frames)).sum();
        assert_eq!(
            total, 3,
            "channels 1, 13 and 14 received credit; out-of-range frames were not counted"
        );

        let before = generation();
        publish(pass, true);
        assert_ne!(generation(), before);
        assert_eq!(published()[13].frames, 1);
        assert!(has_ch14(), "the pass covered channel 14");
        assert_eq!(state(), SurveyState::Running);

        // A base pass reports no channel 14, so a reader shows 13 channels
        publish(accum.finalize(DWELL_US), false);
        assert!(!has_ch14());
    }
}
