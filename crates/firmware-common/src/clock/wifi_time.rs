//! 802.11v Time Advertisement clock source.
//!
//! Parses Time Advertisement (ID 69, capability 2) and Time Zone (ID 98) elements from unassociated
//! beacons and probe responses, computing UTC as Time Value plus the frame's TSF timestamp.
//! Accepts one frame from a saved network or pinned BSSID, or two distinct BSSIDs agreeing within
//! [`STEP_THRESHOLD_SECS`], claiming it as [`ClockSource::Ambient`] ([`AmbientOrigin::Wifi`]).

use core::cell::RefCell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::Instant;
use mesh_core::civil::{civil_from_days, days_from_civil};
use mesh_core::tz::TzRule;
use portable_atomic::{AtomicBool, Ordering};

use crate::addr_fmt::Mac;
use crate::ambient::{self, Method};
use crate::netcfg::{self, LinkState, Ssid};
use crate::wall_clock::{AmbientOrigin, STEP_THRESHOLD_SECS, build_epoch, claim_or_confirm_ambient};

/// Offset of the BSSID in a management frame header
const BSSID_AT: usize = 16;

/// Offset of the beacon's Timestamp field, the TSF in microseconds
const TIMESTAMP_AT: usize = 24;

/// Offset of the first element: 24-byte header, then Timestamp, Beacon Interval and Capability Information
const ELEMENTS_AT: usize = 36;

/// Frame control byte 0 of a beacon: type management, subtype 8
const BEACON: u8 = 0x80;

/// Frame control byte 0 of a probe response (management subtype 5).
/// hostapd includes the Time Zone element only in probe responses, captured passively when another station probes.
const PROBE_RESPONSE: u8 = 0x50;

/// Frame control byte 1 bits that a beacon or probe response leaves clear: To DS, From DS and Protected Frame
const BEACON_CLEAR_FLAGS: u8 = 0x43;

const EID_SSID: u8 = 0;
const EID_TIME_ADVERTISEMENT: u8 = 69;
const EID_TIME_ZONE: u8 = 98;

/// Body length for capability 2: capabilities (1) + time value (10) + error (5) + update counter (1)
const TIME_ADVERTISEMENT_LEN: usize = 17;

/// Timing Capabilities value for UTC at TSF 0
const UTC_AT_TSF_ZERO: u8 = 2;

/// Time from a beacon or probe response that carries a Time Advertisement
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advert {
    pub bssid: [u8; 6],
    /// SSID element, empty for a hidden network
    pub ssid: Ssid,
    /// UTC at the beacon in microseconds since the Unix epoch
    pub utc_us: u64,
    /// POSIX rule of the Time Zone element
    pub tz: Option<TzRule>,
}

/// Parse a beacon or probe response (without FCS) into its advertised UTC time and optional timezone.
/// Rejects protected frames, group/zero BSSIDs, malformed or duplicate elements, and invalid dates.
#[must_use]
pub fn parse(frame: &[u8]) -> Option<Advert> {
    let (&fc0, &fc1) = (frame.first()?, frame.get(1)?);
    if !matches!(fc0, BEACON | PROBE_RESPONSE) || fc1 & BEACON_CLEAR_FLAGS != 0 || frame.len() < ELEMENTS_AT {
        return None;
    }
    let bssid: [u8; 6] = frame.get(BSSID_AT..BSSID_AT + 6)?.try_into().ok()?;
    if bssid == [0; 6] || bssid[0] & 1 != 0 {
        return None;
    }
    let tsf = u64::from_le_bytes(frame.get(TIMESTAMP_AT..TIMESTAMP_AT + 8)?.try_into().ok()?);
    let mut ssid = Ssid::new();
    let mut at_tsf_zero = None;
    let mut tz = None;
    let mut rest = frame.get(ELEMENTS_AT..)?;
    while !rest.is_empty() {
        let [id, len, tail @ ..] = rest else {
            return None;
        };
        let (body, next) = tail.split_at_checked(usize::from(*len))?;
        match *id {
            EID_SSID if body.iter().all(|&b| b == 0) => ssid = Ssid::new(),
            EID_SSID => ssid = Ssid::from_slice(body).ok()?,
            EID_TIME_ADVERTISEMENT if at_tsf_zero.is_some() => return None,
            EID_TIME_ADVERTISEMENT => at_tsf_zero = Some(time_value(body)?),
            EID_TIME_ZONE => tz = TzRule::parse(body).ok(),
            _ => {}
        }
        rest = next;
    }
    let utc_us = at_tsf_zero?.checked_add(tsf)?;
    Some(Advert {
        bssid,
        ssid,
        utc_us,
        tz,
    })
}

/// UTC at TSF 0 in microseconds since the Unix epoch from a Time Advertisement element body
fn time_value(body: &[u8]) -> Option<u64> {
    let &[
        capabilities,
        y0,
        y1,
        month,
        day,
        hour,
        minute,
        second,
        ms0,
        ms1,
        reserved,
        ..,
    ] = body
    else {
        return None;
    };
    let year = u16::from_le_bytes([y0, y1]);
    let ms = u16::from_le_bytes([ms0, ms1]);
    let valid = body.len() == TIME_ADVERTISEMENT_LEN
        && capabilities == UTC_AT_TSF_ZERO
        && reserved == 0
        && year >= 1970
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59
        && ms <= 999;
    if !valid {
        return None;
    }
    let days = days_from_civil(i32::from(year), u32::from(month), u32::from(day));
    // A day past the end of its month converts to a date in the next month
    if civil_from_days(days) != (i32::from(year), u32::from(month), u32::from(day)) {
        return None;
    }
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let secs = u64::try_from(secs).ok()?;
    secs.checked_mul(1_000_000)?.checked_add(u64::from(ms) * 1000)
}

/// Beacon time setting.
/// Saved networks and a pinned BSSID are trusted directly, while other APs require two agreeing BSSIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    pub on: bool,
    /// BSSID accepted immediately, kept while beacon time is off
    pub pinned: Option<[u8; 6]>,
}

impl Default for Setting {
    fn default() -> Setting {
        Setting { on: true, pinned: None }
    }
}

impl Setting {
    /// Stored form: byte 0 non-zero when on, then the pinned BSSID or six zero bytes
    #[must_use]
    pub fn to_bytes(self) -> [u8; 7] {
        let [a, b, c, d, e, f] = self.pinned.unwrap_or([0; 6]);
        [u8::from(self.on), a, b, c, d, e, f]
    }

    #[must_use]
    pub fn from_bytes([on, pinned @ ..]: [u8; 7]) -> Setting {
        Setting {
            on: on != 0,
            pinned: Some(pinned).filter(|bssid| *bssid != [0; 6]),
        }
    }
}

/// Console change to the beacon time setting
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Switch beacon time off, keeping the pinned BSSID
    Off,
    /// Switch beacon time on and clear the pinned BSSID
    Any,
    /// Switch beacon time on and pin a BSSID
    Pinned([u8; 6]),
}

/// Parse a unicast, non-zero BSSID written as six colon-separated hex bytes
#[must_use]
pub fn parse_bssid(text: &[u8]) -> Option<[u8; 6]> {
    let mut bssid = [0u8; 6];
    let mut parts = text.split(|&b| b == b':');
    for byte in &mut bssid {
        let part = core::str::from_utf8(parts.next()?).ok()?;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    (parts.next().is_none() && bssid != [0; 6] && bssid[0] & 1 == 0).then_some(bssid)
}

/// Current `wifi_time` setting
#[must_use]
pub fn setting() -> Setting {
    netcfg::wifi_time().map_or(Setting::default(), Setting::from_bytes)
}

/// Apply a console change to the `wifi_time` setting and persist it
pub fn set_mode(mode: Mode) {
    let current = setting();
    store(match mode {
        Mode::Off => Setting { on: false, ..current },
        Mode::Any => Setting { on: true, pinned: None },
        Mode::Pinned(bssid) => Setting {
            on: true,
            pinned: Some(bssid),
        },
    });
}

/// Switch beacon time on or off and persist it, keeping the pinned BSSID
pub fn set_enabled(on: bool) {
    store(Setting { on, ..setting() });
}

fn store(setting: Setting) {
    netcfg::set_wifi_time(setting.to_bytes());
    ambient::notify();
}

/// Whether beacon time is on and the Wi-Fi switch is on
fn allowed() -> bool {
    setting().on && netcfg::enabled()
}

/// Whether a sweep can run: beacon time and the Wi-Fi switch are on, no association is held and battery operation is
/// not assumed.
#[must_use]
pub fn ready() -> bool {
    #[cfg(feature = "battery-assume")]
    if crate::power::battery_assumed() {
        return false;
    }
    allowed() && !matches!(netcfg::link().state, LinkState::Joined | LinkState::Up)
}

/// One received advertisement
#[derive(Debug, Clone)]
struct Heard {
    bssid: [u8; 6],
    ssid: Ssid,
    utc_us: u64,
    /// Monotonic milliseconds at reception
    at_ms: u64,
    channel: u8,
    rssi: i8,
    tz: Option<TzRule>,
}

impl Heard {
    /// UTC in microseconds at monotonic time zero, which is equal for two beacons that agree
    fn base_us(&self) -> i64 {
        self.utc_us as i64 - (self.at_ms as i64) * 1000
    }

    /// Unix seconds at monotonic time `now_ms`
    fn unix_at(&self, now_ms: u64) -> Option<u32> {
        let us = self.utc_us.checked_add(now_ms.saturating_sub(self.at_ms) * 1000)?;
        u32::try_from(us / 1_000_000).ok()
    }
}

/// Two latest advertisements from distinct BSSIDs, and the accepted one
#[derive(Default)]
struct Table {
    slots: [Option<Heard>; 2],
    accepted: Option<Heard>,
    /// BSSIDs and difference in seconds of the latest pair that disagreed
    disagreed: Option<([u8; 6], [u8; 6], u32)>,
    /// BSSID of the latest advertisement before the build time or past the `u32` Unix seconds range
    out_of_range: Option<[u8; 6]>,
    /// BSSID and rule of the latest Time Zone element, which hostapd sends only in probe responses
    zone: Option<([u8; 6], TzRule)>,
    /// Pinned BSSID snapshotted at [`begin_sweep`]
    pinned: Option<[u8; 6]>,
}

impl Table {
    const fn new(pinned: Option<[u8; 6]>) -> Table {
        Table {
            slots: [None, None],
            accepted: None,
            disagreed: None,
            out_of_range: None,
            zone: None,
            pinned,
        }
    }

    /// Record `heard`, accepting it when it is from a `saved` network or the pinned BSSID.
    /// Otherwise accept it when the other slot's BSSID agrees with it.
    fn note(&mut self, heard: Heard, saved: bool) {
        if saved || self.pinned == Some(heard.bssid) {
            self.accepted = Some(heard);
            return;
        }
        let at = match &self.slots {
            [Some(a), _] if a.bssid == heard.bssid => 0,
            [_, Some(b)] if b.bssid == heard.bssid => 1,
            [None, _] => 0,
            [_, None] => 1,
            [Some(a), Some(b)] => usize::from(b.at_ms < a.at_ms),
        };
        self.slots[at] = Some(heard);
        if let [Some(a), Some(b)] = &self.slots {
            let diff_us = a.base_us().abs_diff(b.base_us());
            if diff_us <= u64::from(STEP_THRESHOLD_SECS) * 1_000_000 {
                self.accepted = self.slots[at].clone();
            } else {
                let diff_secs = u32::try_from(diff_us / 1_000_000).unwrap_or(u32::MAX);
                self.disagreed = Some((a.bssid, b.bssid, diff_secs));
            }
        }
    }
}

static TABLE: Mutex<CriticalSectionRawMutex, RefCell<Table>> = Mutex::new(RefCell::new(Table::new(None)));

/// Latest accepted advertisement, for the console and the first channel of the next sweep
static LAST: Mutex<CriticalSectionRawMutex, RefCell<Option<Heard>>> = Mutex::new(RefCell::new(None));

/// Set while a [`Sweep`] exists, so a frame outside a sweep is dropped before any lock
static SWEEPING: AtomicBool = AtomicBool::new(false);

/// Record a received management frame without its FCS during a sweep.
/// Called from the sniffer callback with the tuned channel and the frame's RSSI.
pub fn offer(frame: &[u8], channel: u8, rssi: i8) {
    if !SWEEPING.load(Ordering::Relaxed) || !matches!(frame.first(), Some(&(BEACON | PROBE_RESPONSE))) {
        return;
    }
    let Some(advert) = parse(frame) else {
        return;
    };
    if let Some(rule) = &advert.tz {
        TABLE.lock(|table| table.borrow_mut().zone = Some((advert.bssid, *rule)));
    }
    // An access point that started before its own clock was set advertises a time before this build
    let secs = advert.utc_us / 1_000_000;
    if secs > u64::from(u32::MAX) || build_epoch().is_some_and(|build| secs < u64::from(build)) {
        TABLE.lock(|table| table.borrow_mut().out_of_range = Some(advert.bssid));
        return;
    }
    let saved = !advert.ssid.is_empty() && netcfg::with(|saved| saved.iter().any(|net| net.ssid == advert.ssid));
    let heard = Heard {
        bssid: advert.bssid,
        ssid: advert.ssid,
        utc_us: advert.utc_us,
        at_ms: Instant::now().as_millis(),
        channel,
        rssi,
        tz: advert.tz,
    };
    TABLE.lock(|table| table.borrow_mut().note(heard, saved));
}

/// Recording of offered frames, which stops when the guard is dropped
#[must_use]
pub struct Sweep(());

impl Drop for Sweep {
    fn drop(&mut self) {
        SWEEPING.store(false, Ordering::Relaxed);
    }
}

/// Clear the advertisements of an earlier sweep and start recording offered frames.
/// Returns `None` when beacon time or the Wi-Fi switch is off.
pub fn begin_sweep() -> Option<Sweep> {
    if !allowed() {
        return None;
    }
    let pinned = setting().pinned;
    TABLE.lock(|table| *table.borrow_mut() = Table::new(pinned));
    SWEEPING.store(true, Ordering::Relaxed);
    Some(Sweep(()))
}

/// Channel to sweep first, the channel of the latest accepted advertisement
#[must_use]
pub fn first_channel() -> Option<u8> {
    LAST.lock(|last| last.borrow().as_ref().map(|heard| heard.channel))
}

/// Whether an advertisement was accepted in this sweep
#[must_use]
pub fn accepted() -> bool {
    TABLE.lock(|table| table.borrow().accepted.is_some())
}

/// Claim the accepted advertisement, returning whether it set or confirmed the clock.
/// When claimed, finishes the [`Method::Wifi`] turn and offers any Time Zone element from that BSSID.
pub fn claim_accepted() -> bool {
    let (accepted, disagreed, out_of_range, zone) = TABLE.lock(|table| {
        let mut table = table.borrow_mut();
        (
            table.accepted.take(),
            table.disagreed.take(),
            table.out_of_range.take(),
            table.zone,
        )
    });
    if !allowed() {
        return false;
    }
    if let Some((a, b, secs)) = disagreed {
        defmt::info!("wifitime: {} and {} disagree by {=u32} s", Mac(a), Mac(b), secs);
    }
    if let Some(bssid) = out_of_range {
        defmt::warn!(
            "wifitime: {} advertises a time before this build or after 2106",
            Mac(bssid)
        );
    }
    let Some(heard) = accepted else {
        return false;
    };
    let Some(unix) = heard.unix_at(Instant::now().as_millis()) else {
        return false;
    };
    let set = claim_or_confirm_ambient(unix, AmbientOrigin::Wifi);
    if set {
        defmt::info!("wifitime: clock set from {} ch {=u8}", Mac(heard.bssid), heard.channel);
        let zone = zone.filter(|(bssid, _)| *bssid == heard.bssid).map(|(_, rule)| rule);
        if let Some(rule) = heard.tz.or(zone) {
            crate::tz::offer_from_beacon(rule, &heard.ssid);
        }
        ambient::end_turn(Method::Wifi, true);
    }
    LAST.lock(|last| *last.borrow_mut() = Some(heard));
    set
}

/// Latest accepted advertisement for the console
#[derive(Debug, Clone)]
pub struct Last {
    pub bssid: [u8; 6],
    pub ssid: Ssid,
    pub channel: u8,
    pub rssi: i8,
    /// Seconds since reception
    pub age_secs: u32,
}

/// Latest accepted advertisement in this boot
#[must_use]
pub fn last() -> Option<Last> {
    let now = Instant::now().as_millis();
    LAST.lock(|last| {
        last.borrow().as_ref().map(|heard| Last {
            bssid: heard.bssid,
            ssid: heard.ssid.clone(),
            channel: heard.channel,
            rssi: heard.rssi,
            age_secs: u32::try_from(now.saturating_sub(heard.at_ms) / 1000).unwrap_or(u32::MAX),
        })
    })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// 2026-12-18T12:00:00Z
    const UNIX: u64 = 1_797_595_200;

    /// A beacon from `bssid` with an SSID and the given element 69 body and TSF
    fn beacon(bssid: [u8; 6], ssid: &[u8], tsf: u64, time_adv: &[u8]) -> Vec<u8> {
        let mut f = alloc::vec![BEACON, 0, 0, 0];
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&bssid);
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&tsf.to_le_bytes());
        f.extend_from_slice(&[0x64, 0, 0x01, 0x04]);
        f.extend_from_slice(&[EID_SSID, ssid.len() as u8]);
        f.extend_from_slice(ssid);
        f.extend_from_slice(&[EID_TIME_ADVERTISEMENT, time_adv.len() as u8]);
        f.extend_from_slice(time_adv);
        f
    }

    /// Element 69 body as hostapd writes it for 2026-12-18 12:00:00
    fn hostapd_body() -> Vec<u8> {
        let mut b = alloc::vec![UTC_AT_TSF_ZERO];
        b.extend_from_slice(&2026u16.to_le_bytes());
        b.extend_from_slice(&[12, 18, 12, 0, 0, 0, 0, 0]);
        b.extend_from_slice(&[0; 5]);
        b.push(0);
        b
    }

    const AP: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    /// The advertised time is the Time Value plus TSF, and each malformed or unsupported element is rejected
    #[test]
    fn parse_cases() {
        let ok = parse(&beacon(AP, b"home", 90_000_000, &hostapd_body())).expect("a hostapd beacon parses");
        assert_eq!(ok.utc_us, (UNIX + 90) * 1_000_000);
        assert_eq!(ok.ssid.as_slice(), b"home");
        let hidden = parse(&beacon(AP, &[0; 4], 0, &hostapd_body())).expect("a NUL-padded hidden SSID parses");
        assert!(hidden.ssid.is_empty());
        assert_eq!(parse_bssid(b"02:11:22:33:44:55"), Some(AP));
        assert_eq!(parse_bssid(b"+2:11:22:33:44:55"), None);

        let edit = |at: usize, value: u8| {
            let mut b = hostapd_body();
            b[at] = value;
            b
        };
        let mut long = hostapd_body();
        long.push(0);
        let mut twice = beacon(AP, b"home", 0, &hostapd_body());
        twice.extend_from_slice(&[EID_TIME_ADVERTISEMENT, 17]);
        twice.extend_from_slice(&hostapd_body());
        let mut protected = beacon(AP, b"home", 0, &hostapd_body());
        protected[1] = 0x40;
        let mut truncated = beacon(AP, b"home", 0, &hostapd_body());
        truncated.pop();
        let mut trailing = beacon(AP, b"home", 0, &hostapd_body());
        trailing.push(EID_SSID);
        let mut feb_31 = edit(3, 2);
        feb_31[4] = 31;
        let rejected = [
            ("trailing byte", trailing),
            ("February 31", beacon(AP, b"", 0, &feb_31)),
            ("capability 1", beacon(AP, b"", 0, &edit(0, 1))),
            ("month 13", beacon(AP, b"", 0, &edit(3, 13))),
            ("hour 24", beacon(AP, b"", 0, &edit(5, 24))),
            ("minute 60", beacon(AP, b"", 0, &edit(6, 60))),
            ("second 60", beacon(AP, b"", 0, &edit(7, 60))),
            ("reserved", beacon(AP, b"", 0, &edit(10, 1))),
            ("length 18", beacon(AP, b"", 0, &long)),
            ("group BSSID", beacon([0x01, 0, 0, 0, 0, 1], b"", 0, &hostapd_body())),
            ("TSF overflow", beacon(AP, b"", u64::MAX, &hostapd_body())),
            ("two elements", twice),
            ("protected", protected),
            ("truncated", truncated),
        ];
        for (case, frame) in rejected {
            assert_eq!(parse(&frame), None, "{case}");
        }
    }

    fn heard(bssid: u8, utc_secs: u64, at_ms: u64) -> Heard {
        Heard {
            bssid: [2, 0, 0, 0, 0, bssid],
            ssid: Ssid::new(),
            utc_us: utc_secs * 1_000_000,
            at_ms,
            channel: 1,
            rssi: -50,
            tz: None,
        }
    }

    /// A beacon of a saved network or the pinned BSSID is accepted alone.
    /// Two BSSIDs are accepted only when their times agree.
    #[test]
    fn agreement() {
        let mut t = Table::new(None);
        t.note(heard(1, UNIX, 0), false);
        t.note(heard(1, UNIX + 1, 1000), false);
        assert!(t.accepted.is_none(), "one BSSID twice is not an agreement");
        // BSSID 2 advertises a stale time
        t.note(heard(2, UNIX + 3600, 2000), false);
        assert!(t.accepted.is_none());
        assert_eq!(t.disagreed.map(|(.., secs)| secs), Some(3598));
        // BSSID 3 replaces the older slot and disagrees with BSSID 2
        t.note(heard(3, UNIX + 3 + u64::from(STEP_THRESHOLD_SECS), 3000), false);
        assert!(t.accepted.is_none());
        // BSSID 1 replaces BSSID 2 and agrees with BSSID 3 at the threshold
        t.note(heard(1, UNIX + 4, 4000), false);
        assert_eq!(t.accepted.as_ref().map(|h| h.bssid[5]), Some(1));

        let mut t = Table::new(None);
        t.note(heard(4, UNIX, 0), true);
        assert_eq!(t.accepted.as_ref().map(|h| h.bssid[5]), Some(4));

        let mut t = Table::new(Some([2, 0, 0, 0, 0, 5]));
        t.note(heard(5, UNIX, 0), false);
        assert_eq!(t.accepted.as_ref().map(|h| h.bssid[5]), Some(5));

        // The stored form keeps a pin while beacon time is off
        let pinned = Setting {
            on: false,
            pinned: Some(AP),
        };
        assert_eq!(Setting::from_bytes(pinned.to_bytes()), pinned);
        assert_eq!(
            Setting::from_bytes([0; 7]),
            Setting {
                on: false,
                pinned: None
            }
        );
    }
}
