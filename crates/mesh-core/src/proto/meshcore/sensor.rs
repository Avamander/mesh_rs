//! Telemetry subscriptions and threshold-triggered pushes, served by the sensor and repeater roles
//!
//! A logged-in client subscribes with a push tag, a lifetime and a CayenneLPP list of minimum
//! deltas.
//! On each read interval the node pushes its telemetry to every live subscriber for
//! which some monitored reading has moved past its minimum delta since the previous push.
//! A GPS entry in the list is a movement threshold in metres rather than a delta per coordinate.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::types::{Action, Instant, OutFrame, TxPriority};

use super::advert::Role;
use super::header::{Frame, PayloadType, RouteType};
use super::response::{self, LPP_GPS, Record};
use super::state::{Session, State};
use super::{Event, MeshCoreProto, PacketFilter};

/// Capacity (in bytes) for subscription minimum-delta lists and previous-reading snapshots
pub const MIN_DELTAS_CAP: usize = 14;

/// Interval at which the node re-reads its telemetry and checks subscribers for a push
pub const SENSOR_READ_INTERVAL_MS: Instant = 60_000;

/// Longest subscription lifetime in seconds, and a longer request is cut to it
pub const TELEM_SUBSCRIBE_MAX_SECS: u16 = 3600;

/// GPS value width in bytes: latitude, longitude and altitude, 3 bytes each
const GPS_LEN: usize = 9;

/// LPP distance value width in bytes, in units of 0.001 m
const DISTANCE_LEN: usize = 4;

/// Whether `role` serves SUBSCRIBE and UNSUBSCRIBE and pushes telemetry to its subscribers
#[must_use]
pub fn serves_subscriptions(role: Role) -> bool {
    matches!(role, Role::Sensor | Role::Repeater)
}

/// Client telemetry subscription state.
/// `prev_telem` stores the last pushed CayenneLPP `channel | type | value` records at the same offsets as the active
/// minimum-delta list and is retained across unsubscribes as the baseline for subsequent subscriptions.
#[derive(Debug, Default)]
pub struct Subscription {
    /// Tag prepended to each pushed telemetry frame
    pub push_tag: u32,
    /// Active subscription parameters, or `None` when unsubscribed
    pub terms: Option<SubscriptionTerms>,
    pub prev_telem: [u8; MIN_DELTAS_CAP],
}

/// Parameters of an active telemetry subscription
#[derive(Debug)]
pub struct SubscriptionTerms {
    /// Unix timestamp in seconds after which pushes stop
    pub expiry: u32,
    /// Transport key of the region for flooded pushes
    pub scope: [u8; 16],
    /// Byte length of `min_deltas` (`3..=MIN_DELTAS_CAP`)
    pub min_deltas_len: u8,
    pub min_deltas: [u8; MIN_DELTAS_CAP],
}

/// Comparison applied to a minimum-delta entry
#[derive(Clone, Copy)]
enum Check {
    /// A scalar reading against its minimum delta
    Scalar { signed: bool },
    /// The GPS position against a minimum distance, the entry's first 4 bytes read as an LPP distance
    Movement,
    /// A compound value other than GPS, which is stepped over
    Skipped,
}

/// One entry in a minimum-delta list: value byte offset, width and comparison
struct Entry {
    channel: u8,
    type_id: u8,
    at: usize,
    size: usize,
    check: Check,
}

/// Value width in bytes of a minimum-delta entry of `type_id`
fn value_width(type_id: u8) -> usize {
    // Widths follow CayenneLPP, so relative humidity is one byte in the telemetry
    response::lpp_spec(type_id).map_or_else(|| response::compound_width(type_id).unwrap_or(1), |(size, ..)| size)
}

/// Iterate a CayenneLPP minimum-delta list, stopping at a record cut short by the list's end
fn entries(list: &[u8]) -> impl Iterator<Item = Entry> + '_ {
    let mut i = 0;
    core::iter::from_fn(move || {
        let (&channel, &type_id) = (list.get(i)?, list.get(i + 1)?);
        let size = value_width(type_id);
        let check = match response::lpp_spec(type_id) {
            Some((_, _, signed)) => Check::Scalar { signed },
            None if type_id == LPP_GPS => Check::Movement,
            None => Check::Skipped,
        };
        let at = i + 2;
        if at + size > list.len() {
            return None;
        }
        i = at + size;
        Some(Entry {
            channel,
            type_id,
            at,
            size,
            check,
        })
    })
}

/// Whether a minimum-delta list has a GPS entry at any record start, a record cut short by the
/// list's end included.
fn has_gps_delta(list: &[u8]) -> bool {
    let mut i = 0;
    while i + 2 < list.len() {
        if list[i + 1] == LPP_GPS {
            return true;
        }
        i += 2 + value_width(list[i + 1]);
    }
    false
}

/// The current raw value of a scalar reading, 0 when the telemetry does not include it
fn current_raw(records: &[Record], channel: u8, type_id: u8) -> i64 {
    records
        .iter()
        .filter_map(Record::as_scalar)
        .find(|r| r.channel == channel && r.type_id == type_id)
        .map_or(0, |r| r.raw)
}

/// The current GPS value on `channel` as 9 wire bytes, zeros when the telemetry does not include it
fn current_gps(records: &[Record], channel: u8) -> [u8; GPS_LEN] {
    let mut out = [0; GPS_LEN];
    let fix = records.iter().find_map(|r| match r {
        Record::GpsLocation { channel: c, lat, lon, alt } if *c == channel => Some([lat, lon, alt]),
        _ => None,
    });
    if let Some(parts) = fix {
        for (dst, part) in out.as_chunks_mut::<3>().0.iter_mut().zip(parts) {
            dst.copy_from_slice(&part.raw.to_be_bytes()[5..]);
        }
    }
    out
}

/// `(lat, lon)` in 1e-6 degrees from 9 GPS wire bytes, whose unit is 1e-4 degrees
fn gps_position(gps: &[u8]) -> (i32, i32) {
    let coord = |b: &[u8]| i32::try_from(response::be_int(b, true) * 100).unwrap_or(0);
    (coord(&gps[0..3]), coord(&gps[3..6]))
}

/// Whether any monitored reading moved past its minimum delta since the last push.
/// When one did, every monitored reading is snapshotted as the baseline for the next comparison.
fn telem_has_changed(sub: &mut Subscription, records: &[Record]) -> bool {
    let Some(terms) = &sub.terms else {
        return false;
    };
    let len = usize::from(terms.min_deltas_len).min(MIN_DELTAS_CAP);
    let list = &terms.min_deltas[..len];
    let read = |buf: &[u8], e: &Entry, signed: bool| {
        buf.get(e.at..e.at + e.size)
            .map_or(0, |b| response::be_int(b, signed))
    };
    let changed = entries(list).any(|e| match e.check {
        Check::Scalar { signed } => {
            let min_delta = read(list, &e, signed);
            let prev = read(&sub.prev_telem, &e, signed);
            (current_raw(records, e.channel, e.type_id) - prev).abs() > min_delta
        }
        Check::Movement => {
            let min_mm = response::be_int(&list[e.at..e.at + DISTANCE_LEN], false);
            let prev = gps_position(&sub.prev_telem[e.at..e.at + GPS_LEN]);
            let now = gps_position(&current_gps(records, e.channel));
            // Divergence: an integer equirectangular distance in place of upstream's float haversine
            i64::from(crate::math::distance_m(prev, now)) * 1000 > min_mm
        }
        Check::Skipped => false,
    });
    if changed {
        for e in entries(list) {
            let value = &mut sub.prev_telem[e.at..e.at + e.size];
            match e.check {
                Check::Scalar { .. } => {
                    let v = current_raw(records, e.channel, e.type_id).to_be_bytes();
                    value.copy_from_slice(&v[v.len() - e.size..]);
                }
                Check::Movement => value.copy_from_slice(&current_gps(records, e.channel)),
                Check::Skipped => continue,
            }
            sub.prev_telem[e.at - 2] = e.channel;
            sub.prev_telem[e.at - 1] = e.type_id;
        }
    }
    changed
}

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Returns the transport region key for `s` if the session has a live, unexpired subscription
    /// in a currently served region.
    pub(super) fn live_subscription_scope(&self, s: &Session) -> Option<[u8; 16]> {
        let terms = s.subscription.as_deref()?.terms.as_ref()?;
        (s.perms != 0 && self.unix_time <= terms.expiry && self.cfg.regions.iter().any(|r| r.key == terms.scope))
            .then_some(terms.scope)
    }

    /// Respond to a SUBSCRIBE, `raw` being `timestamp(4) | type(1) | push_tag(4) |
    /// timeout_secs(2 LE) | reserved(1) | min_deltas_len(1) | min_deltas`.
    /// Pushes are scoped to the request's region, otherwise to the local node's default region.
    /// The timeout is cut to [`TELEM_SUBSCRIBE_MAX_SECS`].
    /// The reply contains the timeout and the region name, or a zero timeout when no region applies, the list is not
    /// 3 to 14 bytes, or a shared login asks for a GPS movement threshold.
    /// Returns `None` for a request too short to contain the header.
    pub(super) fn subscribe(
        &self,
        pkt: &Frame,
        from: &[u8; 32],
        raw: &[u8],
        perms: u8,
        st: &mut State,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let req = raw.get(5..).filter(|p| p.len() >= 8)?;
        let push_tag = u32::from_le_bytes(req[..4].try_into().ok()?);
        // Divergence: upstream caps the lifetime on the repeater only, and here the sensor caps it too
        let timeout_secs = u16::from_le_bytes([req[4], req[5]]).min(TELEM_SUBSCRIBE_MAX_SECS);
        let n = usize::from(req[7]);
        let list = req[8..].get(..n);
        // The request's own region when it allows flooding, else our default one
        let region = self.matching_region(pkt).filter(|r| !r.deny_flood).or_else(|| {
            let key = self.cfg.origin_scope?;
            self.cfg.regions.iter().find(|r| r.key == key)
        });

        // A provisioned client without a live session receives a new session for its subscription
        if st.session_perms(from).is_none() {
            let ts = u32::from_le_bytes(raw[..4].try_into().ok()?);
            if !st.upsert_session(from, perms, ts, now) {
                return None;
            }
        }
        let session = st.sessions.iter_mut().find(|s| &s.client == from)?;
        // A shared login has no location access, so it may not subscribe to movement
        let allowed = (3..=MIN_DELTAS_CAP).contains(&n) && !(session.shared_login && list.is_some_and(has_gps_delta));

        let mut body = Vec::with_capacity(8 + region.map_or(0, |r| r.name.len()));
        body.extend_from_slice(&raw[..4]);
        match (region, list) {
            (Some(region), Some(list)) if allowed => {
                let sub = session.subscription.get_or_insert_with(Box::default);
                sub.push_tag = push_tag;
                let mut min_deltas = [0; MIN_DELTAS_CAP];
                min_deltas[..n].copy_from_slice(list);
                sub.terms = Some(SubscriptionTerms {
                    expiry: self.unix_time.wrapping_add(u32::from(timeout_secs)),
                    scope: region.key,
                    min_deltas_len: req[7],
                    min_deltas,
                });
                body.extend_from_slice(&timeout_secs.to_le_bytes());
                body.extend_from_slice(&[0, 0]);
                body.extend_from_slice(&region.name);
            }
            _ => {
                // A rejected subscribe still moves the existing subscription to the new push tag
                if let Some(sub) = session.subscription.as_deref_mut() {
                    sub.push_tag = push_tag;
                }
                body.extend_from_slice(&[0; 4]);
            }
        }
        Some(body)
    }

    /// Respond to an UNSUBSCRIBE: terminate client pushes and reply with eight zero bytes plus two
    /// bytes of `blob`, so successive replies hash apart.
    pub(super) fn unsubscribe(from: &[u8; 32], raw: &[u8], st: &mut State, blob: [u8; 4]) -> Vec<u8> {
        // The snapshot is kept, so a later subscribe compares against the readings last pushed
        if let Some(sub) = st
            .sessions
            .iter_mut()
            .find(|s| &s.client == from)
            .and_then(|s| s.subscription.as_deref_mut())
        {
            sub.push_tag = 0;
            sub.terms = None;
        }
        let mut body = Vec::with_capacity(14);
        body.extend_from_slice(&raw[..4]);
        body.extend_from_slice(&[0; 8]);
        body.extend_from_slice(&blob[..2]);
        body
    }

    /// Push telemetry to each active subscriber whose monitored readings have changed, formatted
    /// as a RESPONSE `push_tag(4) | timestamp(4 LE) | CayenneLPP`.
    /// A shared login receives the telemetry without its location.
    /// Frames are sent DIRECT over a known path, or flooded with the subscription region as scope.
    pub(super) fn push_sensor_telemetry(&mut self, st: &mut State, out: &mut Vec<Action<Event>>) {
        let Some(records) = self.cfg.self_telemetry.as_ref().map(response::SelfTelemetry::records) else {
            return;
        };
        let mut lpp: Option<Vec<u8>> = None;
        let mut lpp_no_location: Option<Vec<u8>> = None;
        for i in 0..st.sessions.len() {
            let s = &mut st.sessions[i];
            let Some(scope) = self.live_subscription_scope(s) else {
                continue;
            };
            let (client, shared) = (s.client, s.shared_login);
            let Some(sub) = s.subscription.as_deref_mut() else {
                continue;
            };
            if !telem_has_changed(sub, &records) {
                continue;
            }
            let push_tag = sub.push_tag;
            let Ok(secret) = self.shared_with(st, &client) else {
                continue;
            };
            let readings = if shared {
                lpp_no_location.get_or_insert_with(|| response::encode_records_without_location(&records))
            } else {
                lpp.get_or_insert_with(|| response::encode_records(&records))
            };
            let mut body = Vec::with_capacity(8 + readings.len());
            body.extend_from_slice(&push_tag.to_le_bytes());
            body.extend_from_slice(&self.unique_time().to_le_bytes());
            body.extend_from_slice(readings);
            let Ok(mut frame) = self.build_dm(st, &client, PayloadType::Response, &secret, &body, false) else {
                continue;
            };
            if frame.route.is_flood() {
                frame.route = RouteType::Flood;
                frame.transport_codes = None;
                Self::apply_scope(&mut frame, Some(scope));
            }
            if let Ok(bytes) = frame.serialize() {
                out.push(Action::Reply(OutFrame::new(bytes, TxPriority::Data)));
            }
        }
    }
}
