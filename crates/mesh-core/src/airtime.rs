//! Integer LoRa time-on-air (Semtech ToA), a radio preset, and a rolling airtime counter.
//! Airtime scales the ACK-retransmit timeout, and the host radio task enforces the duty cycle.

use alloc::collections::VecDeque;

use crate::types::{Instant, ProtoError};

/// Hard cap on any contention-window delay
pub const MAX_DELAY_MS: u64 = 5_000;
/// Rolling airtime / duty-cycle averaging window
pub const WINDOW_MS: u64 = 60_000;

/// Displays a bandwidth in Hz as kHz, with one decimal only when it has a fraction (`62500` -> `62.5`)
#[derive(Copy, Clone, Debug)]
pub struct BandwidthKhz(pub u32);

impl core::fmt::Display for BandwidthKhz {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0 / 1000)?;
        match self.0 % 1000 / 100 {
            0 => Ok(()),
            tenths => write!(f, ".{tenths}"),
        }
    }
}

/// LoRa radio preset used to estimate a frame's time-on-air. Defaults to MeshCore's EU/UK Narrow
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RadioConfig {
    /// Spreading factor (5..=12)
    pub sf: u8,
    /// Bandwidth in Hz (125000/250000/500000 for exact integer math)
    pub bw_hz: u32,
    /// Coding-rate denominator (5..=8 for 4/5..=4/8)
    pub cr_denom: u8,
    /// Preamble length in symbols
    pub preamble: u16,
    /// Explicit header (true) vs implicit (false)
    pub explicit_header: bool,
    /// Payload CRC appended
    pub crc: bool,
}

impl Default for RadioConfig {
    /// MeshCore EU/UK Narrow, the network's build default
    fn default() -> RadioConfig {
        RadioConfig {
            sf: 8,
            bw_hz: 62_500,
            cr_denom: 8,
            preamble: 16,
            explicit_header: true,
            crc: true,
        }
    }
}

impl RadioConfig {
    /// Whether two presets modulate identically, by the three settings `SET_RADIO_PARAMS` can move.
    /// Framing (preamble, header, CRC) is not remotely settable, so it is not compared.
    #[must_use]
    pub fn same_modulation(&self, other: &RadioConfig) -> bool {
        self.sf == other.sf && self.bw_hz == other.bw_hz && self.cr_denom == other.cr_denom
    }

    /// Time-on-air (µs) of a `payload_len`-byte frame under this preset
    pub fn airtime_us(self, payload_len: usize) -> Result<u32, ProtoError> {
        lora_airtime_us(
            self.sf,
            self.bw_hz,
            self.cr_denom,
            self.preamble,
            payload_len,
            self.explicit_header,
            self.crc,
        )
    }

    /// Symbol time (µs), `2^SF / BW`. Zero for a zero SF or bandwidth
    #[must_use]
    pub fn symbol_us(self) -> u64 {
        if self.sf == 0 || self.bw_hz == 0 {
            0
        } else {
            (1u64 << self.sf) * 1_000_000 / u64::from(self.bw_hz)
        }
    }

    /// Time a channel-activity detection of `symbols` symbols occupies the receiver (µs): the
    /// symbols themselves plus about half a symbol of post-processing on the SX126x and LR11xx.
    #[must_use]
    pub fn cad_us(self, symbols: u8) -> u64 {
        self.symbol_us() * (u64::from(symbols) * 2 + 1) / 2
    }

    /// Timeout (ms) for a CAD of `symbols` symbols, after which the detector is treated as wedged
    #[must_use]
    pub fn cad_wait_ms(self, symbols: u8) -> u64 {
        (self.symbol_us() * (u64::from(symbols) + 1) / 1000 + 100).max(200)
    }

    /// Worst-case duration (µs) of a single-shot RX window of `window_symbols`: the window, a
    /// max-length (255-byte) frame still arriving at expiry, plus 2 s slack. Guards a wedged IRQ.
    #[must_use]
    pub fn rx_guard_us(self, window_symbols: u16) -> u64 {
        let window_us = self.symbol_us() * u64::from(window_symbols);
        let max_frame_us = u64::from(self.airtime_us(255).unwrap_or(0));
        window_us + max_frame_us + 2_000_000
    }

    /// True modulation width (Hz) for a nominal kHz bandwidth.
    /// The sub-125 kHz LoRa modes and the SX1280 2.4 GHz modes run at fractional widths
    /// (7.81..62.5 kHz sub-GHz, and 203.125/406.25/812.5/1625 kHz at 2.4 GHz), so a plain kHz*1000 mis-states the
    /// airtime.
    #[must_use]
    pub const fn bw_hz_from_khz(bw_khz: u32) -> u32 {
        match bw_khz {
            7 => 7_810,
            10 => 10_420,
            15 => 15_630,
            20 => 20_830,
            31 => 31_250,
            41 => 41_670,
            62 => 62_500,
            // 2.4 GHz LoRa widths, both spellings resolve the same since a preset reads back
            // truncated.
            200 | 203 => 203_125,
            400 | 406 => 406_250,
            800 | 812 => 812_500,
            1600 | 1625 => 1_625_000,
            other => other.saturating_mul(1_000),
        }
    }

    /// Build a preset from a nominal kHz bandwidth, MeshCore profile for the remaining fields
    #[must_use]
    pub fn from_khz(sf: u8, bw_khz: u32, cr_denom: u8, preamble: u16) -> RadioConfig {
        RadioConfig {
            sf,
            bw_hz: RadioConfig::bw_hz_from_khz(bw_khz),
            cr_denom,
            preamble,
            ..RadioConfig::default()
        }
    }
}

/// Modulation a transport uses, plus the airtime model for it
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Modem {
    Lora(RadioConfig),
}

impl Default for Modem {
    fn default() -> Modem {
        Modem::Lora(RadioConfig::default())
    }
}

impl From<RadioConfig> for Modem {
    fn from(lora: RadioConfig) -> Modem {
        Modem::Lora(lora)
    }
}

impl Modem {
    /// Time-on-air (µs) of a `payload_len`-byte frame under this modem
    pub fn airtime_us(self, payload_len: usize) -> Result<u32, ProtoError> {
        match self {
            Modem::Lora(lora) => lora.airtime_us(payload_len),
        }
    }
}

/// LoRa time-on-air in microseconds (Semtech reference formula).
/// Integer math is exact for the standard bandwidths (125/250/500 kHz), where `2^sf * 1e6` divides the bandwidth
/// cleanly.
/// `Err` if `sf` or `bw_hz` is 0, which has no defined time-on-air.
pub fn lora_airtime_us(
    sf: u8,
    bw_hz: u32,
    cr_denom: u8,
    preamble: u16,
    payload_len: usize,
    explicit_header: bool,
    crc: bool,
) -> Result<u32, ProtoError> {
    if sf == 0 || bw_hz == 0 {
        return Err(ProtoError::Other("zero radio parameter"));
    }
    let sf = i64::from(sf);
    let bw_hz = i64::from(bw_hz);
    let cr = i64::from(cr_denom);
    #[expect(clippy::cast_possible_wrap, reason = "payload_len is a small frame length")]
    let pl = payload_len as i64;
    let crc = i64::from(crc);
    let h = i64::from(!explicit_header); // H=0 explicit, H=1 implicit
    // LDRO turns on once the symbol reaches 16 ms, the auto rule the drivers share
    let de = i64::from((1i64 << sf) * 1000 >= 16 * bw_hz);

    let t_sym_us = ((1i64 << sf) * 1_000_000) / bw_hz;
    // Sync word and SFD span 6.25 symbols and the header block includes 8 more payload bits at SF5 and SF6,
    // compared to 4.25 symbols at SF7 and above.
    let (sync_quarter_symbols, header_bits) = if sf <= 6 { (25, 20) } else { (17, 28) };
    // Use quarter-symbols to represent the .25 fraction in integer math
    let t_preamble_us = ((4 * i64::from(preamble) + sync_quarter_symbols) * t_sym_us) / 4;

    let numerator = (8 * pl - 4 * sf + header_bits + 16 * crc - 20 * h).max(0);
    let denominator = 4 * (sf - 2 * de);
    let n_payload = 8 + ceil_div(numerator, denominator) * cr;
    let t_payload_us = n_payload * t_sym_us;

    // Saturate over wrap: an absurd preamble can push the true ToA past u32::MAX µs (~71 min)
    let total_us = (t_preamble_us + t_payload_us).max(0);
    Ok(u32::try_from(total_us).unwrap_or(u32::MAX))
}

/// Ceiling of `a / b` for non-negative `a` and positive `b`
fn ceil_div(a: i64, b: i64) -> i64 {
    (a + b - 1) / b
}

/// Rolling sum of transmitted airtime over the last [`WINDOW_MS`], advisory only
#[derive(Debug)]
pub struct AirtimeWindow {
    window_ms: u64,
    total_us: u64,
    history: VecDeque<(Instant, u32)>,
}

impl Default for AirtimeWindow {
    fn default() -> AirtimeWindow {
        AirtimeWindow::new(WINDOW_MS)
    }
}

impl AirtimeWindow {
    #[must_use]
    pub fn new(window_ms: u64) -> AirtimeWindow {
        AirtimeWindow {
            window_ms,
            total_us: 0,
            history: VecDeque::new(),
        }
    }

    /// Record a completed transmit at `now`, then drop entries older than the window.
    /// Independent transport pumps stamp their own key-up, so completions can arrive out of order and the entry
    /// is inserted by `now` to keep the deque oldest-first.
    pub fn record(&mut self, airtime_us: u32, now: Instant) {
        let at = self.history.iter().rposition(|&(ts, _)| ts <= now).map_or(0, |i| i + 1);
        self.history.insert(at, (now, airtime_us));
        self.total_us += u64::from(airtime_us);
        self.prune(now);
    }

    /// Airtime (µs) summed over the current window, as of the last [`record`](Self::record)
    #[must_use]
    pub fn used_us(&self) -> u64 {
        self.total_us
    }

    /// Airtime (µs) in the window as of `now`, pruning entries older than the window.
    /// Unlike [`used_us`](Self::used_us), this advances the window past the last transmit.
    pub fn used_within(&mut self, now: Instant) -> u64 {
        self.prune(now);
        self.total_us
    }

    /// Earliest instant at or after `now` when `airtime_us` fits within `max_airtime_us`, or `None` if it exceeds the
    /// cap.
    pub fn next_available_ms(&mut self, airtime_us: u32, max_airtime_us: u64, now: Instant) -> Option<Instant> {
        self.prune(now);
        let air = u64::from(airtime_us);
        if air > max_airtime_us {
            return None;
        }
        if self.total_us.saturating_add(air) <= max_airtime_us {
            return Some(now);
        }
        let need_to_free = self.total_us.saturating_add(air) - max_airtime_us;
        let mut freed = 0u64;
        for &(ts, entry_us) in &self.history {
            freed = freed.saturating_add(u64::from(entry_us));
            if freed >= need_to_free {
                return Some(ts.saturating_add(self.window_ms));
            }
        }
        None
    }

    /// Earliest instant at or after `now` when the rolling window becomes empty
    pub fn next_empty_ms(&mut self, now: Instant) -> Instant {
        self.prune(now);
        self.history
            .back()
            .map_or(now, |&(ts, _)| ts.saturating_add(self.window_ms))
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(ts, airtime)) = self.history.front() {
            if now.saturating_sub(ts) >= self.window_ms {
                self.total_us -= u64::from(airtime);
                self.history.pop_front();
            } else {
                break;
            }
        }
    }
}

/// Fixed-capacity 60-second rolling airtime ring using one bucket per second and zero heap allocation.
/// Used for ambient channel-utilization estimates so memory stays constant regardless of packet rate.
#[derive(Clone, Debug)]
pub struct ChUtilWindow {
    buckets: [u32; 60],
    head_sec: u64,
    initialized: bool,
    total_us: u64,
}

impl Default for ChUtilWindow {
    fn default() -> ChUtilWindow {
        ChUtilWindow {
            buckets: [0; 60],
            head_sec: 0,
            initialized: false,
            total_us: 0,
        }
    }
}

impl ChUtilWindow {
    /// Record `airtime_us` of observed RX or TX channel occupancy at `now_ms`
    pub fn record(&mut self, airtime_us: u32, now_ms: Instant) {
        if airtime_us == 0 {
            return;
        }
        let sec = now_ms / 1000;
        self.advance(sec);
        if self.head_sec.saturating_sub(sec) < 60 {
            let slot = (sec % 60) as usize;
            let prev = self.buckets[slot];
            let next = prev.saturating_add(airtime_us);
            self.buckets[slot] = next;
            self.total_us = self.total_us.saturating_add(u64::from(next - prev));
        }
    }

    /// Total channel airtime (µs) observed across the last 60 seconds as of `now_ms`
    pub fn used_within(&mut self, now_ms: Instant) -> u64 {
        self.advance(now_ms / 1000);
        self.total_us
    }

    /// Ambient channel utilization (`0..=1000` per-mille) over the last 60 seconds as of `now_ms`
    pub fn permille(&mut self, now_ms: Instant) -> u16 {
        u16::try_from((self.used_within(now_ms) / 60_000).min(1000)).unwrap_or(1000)
    }

    fn advance(&mut self, sec: u64) {
        if !self.initialized {
            self.head_sec = sec;
            self.initialized = true;
            return;
        }
        if sec <= self.head_sec {
            return;
        }
        let step = sec - self.head_sec;
        if step >= 60 {
            self.buckets = [0; 60];
            self.total_us = 0;
        } else {
            for s in (self.head_sec + 1)..=sec {
                let slot = (s % 60) as usize;
                self.total_us = self.total_us.saturating_sub(u64::from(self.buckets[slot]));
                self.buckets[slot] = 0;
            }
        }
        self.head_sec = sec;
    }
}

/// Hourly transmit limit of a frequency band, shared by mesh and voice
#[cfg(feature = "voice-call")]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct HourlyLimit {
    /// Airtime allowed in any continuous hour (ms)
    pub total_ms: u32,
    /// Portion of `total_ms` reserved for mesh traffic (ms)
    pub mesh_reserve_ms: u32,
}

/// Minute buckets of [`HourlyAirtime`].
/// The current minute is incomplete, so 60 prior complete minutes are also stored to cover every continuous hour.
#[cfg(feature = "voice-call")]
const HOUR_BUCKETS: usize = 61;

/// Transmit airtime of mesh and voice over the last hour, in one bucket per minute
#[cfg(feature = "voice-call")]
#[derive(Clone, Debug)]
pub struct HourlyAirtime {
    /// Airtime per minute (ms), each frame rounded up
    mesh_ms: [u16; HOUR_BUCKETS],
    voice_ms: [u16; HOUR_BUCKETS],
    /// Uptime minute of the newest bucket
    head_min: u64,
}

#[cfg(feature = "voice-call")]
impl Default for HourlyAirtime {
    fn default() -> HourlyAirtime {
        HourlyAirtime {
            mesh_ms: [0; HOUR_BUCKETS],
            voice_ms: [0; HOUR_BUCKETS],
            head_min: 0,
        }
    }
}

#[cfg(feature = "voice-call")]
impl HourlyAirtime {
    /// Record a mesh transmit of `airtime_us` that ended at `now`
    pub fn record_mesh(&mut self, airtime_us: u32, now: Instant) {
        let slot = self.advance(now);
        add_ms(&mut self.mesh_ms[slot], airtime_us);
    }

    /// Record a voice transmit of `airtime_us` that ended at `now`
    pub fn record_voice(&mut self, airtime_us: u32, now: Instant) {
        let slot = self.advance(now);
        add_ms(&mut self.voice_ms[slot], airtime_us);
    }

    /// Airtime (ms) available to voice at `now`.
    /// Mesh airtime from the last hour counts toward `mesh_reserve_ms`.
    pub fn voice_left_ms(&mut self, limit: HourlyLimit, now: Instant) -> u32 {
        self.advance(now);
        let mesh = sum_ms(&self.mesh_ms);
        let committed = sum_ms(&self.voice_ms) + mesh.max(limit.mesh_reserve_ms);
        limit.total_ms.saturating_sub(committed)
    }

    /// Airtime (ms) left of `total_ms` after the mesh and voice airtime of the last hour
    pub fn left_ms(&mut self, total_ms: u32, now: Instant) -> u32 {
        self.advance(now);
        total_ms.saturating_sub(sum_ms(&self.voice_ms) + sum_ms(&self.mesh_ms))
    }

    /// Earliest instant at or after `now` when `airtime_us` fits `total_ms`, or when all recorded frames expire.
    /// Returns `now` when zero voice airtime is in the last hour, since the per-minute limit bounds the mesh.
    pub fn mesh_available_at(&mut self, airtime_us: u32, total_ms: u32, now: Instant) -> Instant {
        self.advance(now);
        let voice = sum_ms(&self.voice_ms);
        if voice == 0 {
            return now;
        }
        let used = voice + sum_ms(&self.mesh_ms);
        let mut excess = (used + airtime_us.div_ceil(1000)).saturating_sub(total_ms);
        let oldest_min = (self.head_min + 1).saturating_sub(HOUR_BUCKETS as u64);
        let mut available = now;
        for minute in oldest_min..=self.head_min {
            if excess == 0 {
                break;
            }
            let slot = slot_of(minute);
            let expiring = u32::from(self.mesh_ms[slot]) + u32::from(self.voice_ms[slot]);
            if expiring > 0 {
                excess = excess.saturating_sub(expiring);
                available = (minute + HOUR_BUCKETS as u64) * 60_000;
            }
        }
        available
    }

    /// Clear the buckets that expired by `now` and return the bucket of the current minute.
    /// A `now` earlier than `head_min` is recorded in the newest bucket.
    fn advance(&mut self, now: Instant) -> usize {
        let minute = now / 60_000;
        if minute.saturating_sub(self.head_min) >= HOUR_BUCKETS as u64 {
            self.mesh_ms = [0; HOUR_BUCKETS];
            self.voice_ms = [0; HOUR_BUCKETS];
            self.head_min = minute;
        }
        while self.head_min < minute {
            self.head_min += 1;
            let slot = slot_of(self.head_min);
            self.mesh_ms[slot] = 0;
            self.voice_ms[slot] = 0;
        }
        slot_of(self.head_min)
    }
}

#[cfg(feature = "voice-call")]
fn slot_of(minute: u64) -> usize {
    (minute % HOUR_BUCKETS as u64) as usize
}

#[cfg(feature = "voice-call")]
fn add_ms(bucket: &mut u16, airtime_us: u32) {
    let ms = u16::try_from(airtime_us.div_ceil(1000)).unwrap_or(u16::MAX);
    *bucket = bucket.saturating_add(ms);
}

#[cfg(feature = "voice-call")]
fn sum_ms(buckets: &[u16; HOUR_BUCKETS]) -> u32 {
    buckets.iter().map(|&ms| u32::from(ms)).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Time-on-air matches the Semtech reference, LDRO follows the 16 ms rule, and an over-u32::MAX
    // result saturates.
    #[test]
    fn semtech_reference() {
        // (sf, bw_hz, cr, preamble, payload_len, expected µs)
        let cases = [
            (7, 125_000, 5, 8, 16, 51_456),
            (11, 250_000, 5, 16, 32, 477_184),
            // SF12 uses DE=1
            (12, 125_000, 8, 8, 10, 1_187_840),
            (7, 250_000, 5, 8, 0, 12_928),
            // SF12@250 kHz: LDRO on (DE=1)
            (12, 250_000, 5, 8, 16, 659_456),
            // SF11@62.5 kHz: 32.768 ms symbols, LDRO on
            (11, 62_500, 5, 8, 16, 1_318_912),
            // SF10@62.5 kHz sits exactly on the 16.384 ms boundary: LDRO on
            (10, 62_500, 5, 8, 16, 741_376),
            // SF9@62.5 kHz: 8.192 ms symbols are under the rule, LDRO off
            (9, 62_500, 5, 8, 16, 329_728),
            // SF5 and SF6 have a longer sync section and a smaller header term
            (5, 31_250, 5, 12, 60, 154_880),
            (6, 62_500, 5, 12, 60, 134_400),
            // A preamble pushing the true time-on-air past u32::MAX microseconds saturates
            (12, 62_500, 5, u16::MAX, 16, u32::MAX),
        ];
        for (sf, bw, cr, preamble, payload, want) in cases {
            assert_eq!(
                lora_airtime_us(sf, bw, cr, preamble, payload, true, true).unwrap(),
                want,
                "sf{sf} bw{bw} cr{cr} pre{preamble} len{payload}"
            );
        }
    }

    // Zero spreading factor or bandwidth has no defined time-on-air: an error, not a divide-by-zero
    #[test]
    fn zero_sf_or_bw_rejected() {
        assert!(lora_airtime_us(0, 125_000, 5, 8, 16, true, true).is_err());
        assert!(lora_airtime_us(7, 0, 5, 8, 16, true, true).is_err());
        assert!(
            RadioConfig {
                sf: 0,
                ..RadioConfig::default()
            }
            .airtime_us(16)
            .is_err()
        );
    }

    // The truncated kHz is read back off a preset
    #[test]
    fn bw_hz_from_khz() {
        for hz in [
            7_810, 10_420, 15_630, 20_830, 31_250, 41_670, 62_500, 125_000, 250_000, 500_000, 203_125, 406_250,
            812_500, 1_625_000,
        ] {
            assert_eq!(RadioConfig::bw_hz_from_khz(hz / 1000), hz, "{hz} Hz");
        }
        for (label, hz) in [(200, 203_125), (400, 406_250), (800, 812_500), (1600, 1_625_000)] {
            assert_eq!(RadioConfig::bw_hz_from_khz(label), hz, "{label} kHz label");
        }
    }

    // rx_guard_us exceeds the window it guards and grows for a slower preset
    #[test]
    fn rx_guard_bounds_window() {
        let r = RadioConfig::default();
        let window_us = (1u64 << r.sf) * 1_000_000 / u64::from(r.bw_hz) * 248;
        let guard = r.rx_guard_us(248);
        assert!(guard > window_us, "guard exceeds the window it protects");
        assert!(
            (4_000_000..8_000_000).contains(&guard),
            "sane magnitude for the default preset: {guard}"
        );
        let slow = RadioConfig {
            sf: 12,
            ..RadioConfig::default()
        };
        assert!(slow.rx_guard_us(248) > guard);
    }

    // used_within prunes at query time, so an entry ages out with no new transmit, unlike used_us
    #[test]
    fn used_within_prunes() {
        let mut w = AirtimeWindow::new(60_000);
        w.record(10_000, 0);
        assert_eq!(w.used_us(), 10_000, "cached total holds until re-queried");
        assert_eq!(w.used_within(30_000), 10_000, "still inside the window at 30 s");
        assert_eq!(
            w.used_within(60_000),
            0,
            "the ts-0 entry ages out at 60 s without any new record"
        );
    }

    // A later-arriving older record still ages out on its own timestamp, not behind a newer entry
    #[test]
    fn out_of_order_records_expire() {
        let mut w = AirtimeWindow::new(60_000);
        w.record(10_000, 50_000); // newest key-up recorded first
        w.record(20_000, 20_000); // an older key-up arrives afterwards, out of order
        assert_eq!(w.used_us(), 30_000, "both are within the window at ts 20 s");
        // At 85 s the ts-20 000 entry is 65 s old and gone, the ts-50 000 entry at 35 s old counts
        assert_eq!(
            w.used_within(85_000),
            10_000,
            "the stale older entry ages out despite arriving last"
        );
    }

    #[test]
    fn next_available_ms_empty_and_fits() {
        let mut w = AirtimeWindow::new(60_000);
        assert_eq!(w.next_available_ms(400_000, 600_000, 10_000), Some(10_000));
        w.record(200_000, 1_000);
        assert_eq!(w.next_available_ms(400_000, 600_000, 10_000), Some(10_000));
    }

    #[test]
    fn next_available_ms_waits_for_oldest_expiry() {
        let mut w = AirtimeWindow::new(60_000);
        w.record(400_000, 1_000);
        w.record(200_000, 5_000);
        assert_eq!(w.next_available_ms(300_000, 600_000, 10_000), Some(61_000));
        assert_eq!(w.next_available_ms(500_000, 600_000, 10_000), Some(65_000));
        assert_eq!(w.next_empty_ms(10_000), 65_000);
    }

    #[test]
    fn next_available_ms_impossible_returns_none() {
        let mut w = AirtimeWindow::new(60_000);
        assert_eq!(w.next_available_ms(600_001, 600_000, 10_000), None);
    }

    #[test]
    fn chutil_window_fixed_ring_ages_and_bounds_ram() {
        assert!(core::mem::size_of::<ChUtilWindow>() <= 272);
        let mut w = ChUtilWindow::default();
        // Record 6_000_000 µs (10% of 60 s) spread across seconds 0 and 1
        w.record(3_000_000, 100);
        w.record(3_000_000, 1_500);
        assert_eq!(w.used_within(2_000), 6_000_000);
        assert_eq!(w.permille(2_000), 100);
        // At 60.0 s, bucket 0 ages out while bucket 1 stays
        assert_eq!(w.used_within(60_000), 3_000_000);
        assert_eq!(w.permille(60_000), 50);
        // At 61.0 s, bucket 1 ages out too
        assert_eq!(w.used_within(61_000), 0);
        // Large idle jump clears cleanly
        w.record(1_200_000, 62_000);
        assert_eq!(w.used_within(500_000), 0);
    }

    #[cfg(feature = "voice-call")]
    const EU: HourlyLimit = HourlyLimit {
        total_ms: 360_000,
        mesh_reserve_ms: 120_000,
    };

    // Every continuous hour must fit within the limit, so a minute expires 60 minutes after it ends
    #[cfg(feature = "voice-call")]
    #[test]
    fn voice_airtime_expires_after_a_full_hour() {
        let mut hour = HourlyAirtime::default();
        for minute in 0..4 {
            hour.record_voice(60_000_000, minute * 60_000 + 59_999);
        }
        assert_eq!(hour.voice_left_ms(EU, 239_999), 0);
        assert_eq!(
            hour.voice_left_ms(EU, 59_999 + 3_600_000),
            0,
            "one hour after the first minute"
        );
        assert_eq!(hour.voice_left_ms(EU, 61 * 60_000), 60_000);
    }

    // Voice cannot use the mesh reserve, and mesh airtime beyond the reserve reduces the voice share
    #[cfg(feature = "voice-call")]
    #[test]
    fn mesh_reserve_limits_voice() {
        let mut hour = HourlyAirtime::default();
        assert_eq!(hour.voice_left_ms(EU, 0), 240_000);
        hour.record_mesh(50_000_000, 0);
        hour.record_mesh(50_000_000, 60_000);
        assert_eq!(hour.voice_left_ms(EU, 60_000), 240_000, "mesh use within its reserve");
        hour.record_mesh(50_000_000, 120_000);
        assert_eq!(
            hour.voice_left_ms(EU, 120_000),
            210_000,
            "30 s of mesh use beyond the reserve"
        );
    }

    #[test]
    fn same_modulation() {
        let base = RadioConfig::default();
        assert!(base.same_modulation(&base));
        assert!(
            base.same_modulation(&RadioConfig {
                preamble: base.preamble + 8,
                explicit_header: !base.explicit_header,
                crc: !base.crc,
                ..base
            }),
            "framing is not part of the modulation a retune moves"
        );
        for (moved, why) in [
            (
                RadioConfig {
                    sf: base.sf + 1,
                    ..base
                },
                "spreading factor",
            ),
            (
                RadioConfig {
                    bw_hz: base.bw_hz * 2,
                    ..base
                },
                "bandwidth",
            ),
            (
                RadioConfig {
                    cr_denom: base.cr_denom - 1,
                    ..base
                },
                "coding rate",
            ),
        ] {
            assert!(!base.same_modulation(&moved), "{why} moved");
        }
    }
}
