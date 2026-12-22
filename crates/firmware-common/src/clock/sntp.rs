//! SNTP packet codec, DHCP server discovery, and synchronization status.
//!
//! Implements the RFC 4330 client request and converts a reply to a reference time with its uncertainty.
//! Transport is provided by the board.

use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use mesh_core::tz::TzRule;
use portable_atomic::{AtomicBool, Ordering};

use crate::wall_clock::{ClockSource, Phase, observe_phase};

/// Result of applying network time to the wall clock
pub use crate::wall_clock::Correction;

/// Signals a manual synchronization request
static SYNC_REQUEST: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Whether the next synchronization attempt was manually requested
static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Latest synchronization status for the UI and console
static STATUS: BlockingMutex<CriticalSectionRawMutex, Cell<Status>> = BlockingMutex::new(Cell::new(Status::idle()));

/// State of the latest synchronization attempt
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncState {
    /// No attempt has completed since boot
    #[default]
    Idle,
    Fetching,
    /// Network time initialized the clock
    Set,
    /// Network time corrected drift beyond the threshold
    Stepped,
    /// No correction was needed or a higher-priority source already set the time
    Held,
    NoServer,
    /// No server returned a usable response
    NoReply,
    NoLink,
}

impl SyncState {
    /// Text used by the console status report
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            SyncState::Idle => "not synchronized",
            SyncState::Fetching => "synchronizing",
            SyncState::Set => "synchronized",
            SyncState::Stepped => "corrected",
            SyncState::Held => "unchanged",
            SyncState::NoServer => "server unavailable",
            SyncState::NoReply => "server not responding",
            SyncState::NoLink => "offline",
        }
    }
}

impl From<Correction> for SyncState {
    fn from(correction: Correction) -> SyncState {
        match correction {
            Correction::Seed => SyncState::Set,
            Correction::Step => SyncState::Stepped,
            Correction::Hold => SyncState::Held,
        }
    }
}

/// Details of the latest synchronization attempt
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Status {
    pub state: SyncState,
    /// DHCP-provided server, or `None` when using `pool`
    pub server: Option<[u8; 4]>,
    /// Fallback pool used when DHCP provides no server
    pub pool: Option<&'static str>,
    /// Attempts completed since boot
    pub finished: u32,
    /// Whether this attempt was manually requested
    pub requested: bool,
    /// Timezone offer outcome from the most recent DHCPACK
    pub tz: TzOfferState,
}

/// Outcome of the timezone offer in the most recent DHCPACK
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TzOfferState {
    /// No DHCPACK has been received since boot
    #[default]
    Idle,
    /// The offered timezone rule was applied
    Applied(TzRule),
    /// A timezone rule was offered while network timezone following was disabled
    Held(TzRule),
    /// Only a TZ database name (option 101) was offered, which the node cannot resolve
    NameOnly,
    /// A POSIX rule (option 100) was offered but failed to parse
    Unreadable,
    /// The DHCPACK did not include a timezone option
    None,
}

impl Status {
    /// Initial status at boot
    #[must_use]
    pub const fn idle() -> Status {
        Status {
            state: SyncState::Idle,
            server: None,
            pool: None,
            finished: 0,
            requested: false,
            tz: TzOfferState::Idle,
        }
    }
}

/// Request immediate synchronization
pub fn request_sync() {
    REQUESTED.store(true, Ordering::Relaxed);
    // Show progress while a time-shared network connection is starting
    update(&|status| status.state = SyncState::Fetching);
    SYNC_REQUEST.signal(());
}

/// Wait for a manual synchronization request
pub fn wait_sync_request() -> impl Future<Output = ()> {
    SYNC_REQUEST.wait()
}

/// Record the start of an attempt using `pool` as the fallback server.
/// A request received after this is pending for the next attempt.
pub fn fetching(pool: &'static str) {
    let requested = REQUESTED.swap(false, Ordering::Relaxed);
    update(&|status| {
        status.state = SyncState::Fetching;
        status.pool = Some(pool);
        status.requested = requested;
    });
}

/// Record a completed attempt and its optional DHCP-provided server
pub fn fetched(state: SyncState, server: Option<[u8; 4]>) {
    update(&|status| {
        status.state = state;
        status.server = server;
        status.finished = status.finished.wrapping_add(1);
    });
}

/// Record a requested or active attempt that could not obtain a network connection.
/// An unrelated connection change does not alter the status.
pub fn abandoned() {
    let requested = REQUESTED.swap(false, Ordering::Relaxed);
    update(&|status| {
        if status.state == SyncState::Fetching || requested {
            status.state = SyncState::NoLink;
            status.requested |= requested;
            status.finished = status.finished.wrapping_add(1);
        }
    });
}

/// Record the outcome of a DHCPACK timezone offer
pub fn tz_offered(state: TzOfferState) {
    update(&|status| status.tz = state);
}

/// Return the latest synchronization status
#[must_use]
pub fn status() -> Status {
    STATUS.lock(Cell::get)
}

/// Taken as `dyn` and kept out of line so every caller shares one copy of the `Status` round trip
#[inline(never)]
fn update(change: &dyn Fn(&mut Status)) {
    STATUS.lock(|cell| {
        let mut status = cell.get();
        change(&mut status);
        cell.set(status);
    });
}

/// Standard NTP server port
pub const SERVER_PORT: u16 = 123;

/// Minimum SNTP request and response length
pub const MESSAGE_LEN: usize = 48;

/// Seconds between the NTP and Unix epochs
const NTP_UNIX_OFFSET: u32 = 2_208_988_800;

/// Microseconds per second
const US_PER_SEC: u64 = 1_000_000;

/// Mode of a server reply
const MODE_SERVER: u8 = 4;
/// Highest stratum of a synchronized server
const STRATUM_MAX: u8 = 15;

/// Byte offsets of the reply fields
const STRATUM: usize = 1;
const PRECISION: usize = 3;
const ROOT_DELAY: usize = 4;
const ROOT_DISPERSION: usize = 8;
const ORIGINATE: usize = 24;
const RECEIVE: usize = 32;
const TRANSMIT: usize = 40;

/// Build an SNTP client request (leap indicator 0, version 4, mode 3).
/// The server returns `nonce` in the originate field of its reply.
#[must_use]
pub fn request(nonce: u64) -> [u8; MESSAGE_LEN] {
    let mut message = [0u8; MESSAGE_LEN];
    message[0] = 0x23;
    message[TRANSMIT..].copy_from_slice(&nonce.to_be_bytes());
    message
}

fn field<const N: usize>(reply: &[u8], at: usize) -> Option<[u8; N]> {
    reply.get(at..at + N)?.try_into().ok()
}

/// Unix microseconds of the 64-bit NTP timestamp at `at`, `None` at or before the Unix epoch
fn timestamp_us(reply: &[u8], at: usize) -> Option<u64> {
    let ntp = u64::from_be_bytes(field(reply, at)?);
    let secs = (ntp >> 32)
        .checked_sub(u64::from(NTP_UNIX_OFFSET))
        .filter(|&secs| secs != 0)?;
    Some(secs * US_PER_SEC + (((ntp & 0xFFFF_FFFF) * US_PER_SEC) >> 32))
}

/// Microseconds of the 16.16 fixed-point seconds at `at`
fn short_us(reply: &[u8], at: usize) -> Option<u64> {
    Some((u64::from(u32::from_be_bytes(field(reply, at)?)) * US_PER_SEC) >> 16)
}

/// Microseconds of a clock precision in log2 seconds, at least 1
fn precision_us(log2_secs: i8) -> u64 {
    let shift = u32::from(log2_secs.unsigned_abs());
    if log2_secs < 0 {
        US_PER_SEC.checked_shr(shift).unwrap_or(0).max(1)
    } else {
        US_PER_SEC << shift.min(32)
    }
}

/// Convert the reply to `request(nonce)` to the reference time at its reception.
/// `sent_us` and `received_us` are the uptimes in microseconds before the request was sent and after the reply was
/// received.
///
/// The network delay is the round trip minus the time between reception and transmission at the server.
/// The reference time is the server's transmit time plus half of that delay.
/// Its uncertainty is half the delay, plus half the root delay, the root dispersion and the precision of the server.
///
/// Returns `None` for a truncated reply, a reply to another request, a server without a synchronized clock, and
/// timestamps that are invalid or exceed the round trip.
#[must_use]
pub fn reply_phase(reply: &[u8], nonce: u64, sent_us: u64, received_us: u64) -> Option<Phase> {
    if reply.len() < MESSAGE_LEN {
        return None;
    }
    // Leap indicator 3 means the server is unsynchronized, and stratum 0 is a request to stop querying
    if reply[0] >> 6 == 3 || reply[0] & 7 != MODE_SERVER || !(1..=STRATUM_MAX).contains(&reply[STRATUM]) {
        return None;
    }
    if u64::from_be_bytes(field(reply, ORIGINATE)?) != nonce {
        return None;
    }
    let transmit_us = timestamp_us(reply, TRANSMIT)?;
    let server_us = transmit_us.checked_sub(timestamp_us(reply, RECEIVE)?)?;
    let round_trip_us = received_us.checked_sub(sent_us)?;
    let precision_us = precision_us(i8::from_be_bytes([reply[PRECISION]]));
    if server_us > round_trip_us.saturating_add(precision_us) {
        return None;
    }
    let half_delay_us = round_trip_us.saturating_sub(server_us).div_ceil(2);
    let sigma_us = half_delay_us
        .saturating_add(short_us(reply, ROOT_DELAY)? / 2)
        .saturating_add(short_us(reply, ROOT_DISPERSION)?)
        .saturating_add(precision_us);
    Some(Phase {
        uptime_us: received_us,
        reference_unix_us: transmit_us.saturating_add(half_delay_us),
        sigma_us: u32::try_from(sigma_us).unwrap_or(u32::MAX),
    })
}

/// Apply network time according to wall-clock source priority
pub fn apply(phase: Phase) -> Correction {
    observe_phase(phase, ClockSource::Network).correction()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-01-02T03:04:05Z in Unix microseconds, away from epoch boundaries
    const NOW_US: u64 = 1_767_323_045 * US_PER_SEC;
    const NONCE: u64 = 0x0123_4567_89AB_CDEF;
    const SENT_US: u64 = 5_000_000;

    fn ntp(unix_us: u64) -> [u8; 8] {
        let secs = unix_us / US_PER_SEC + u64::from(NTP_UNIX_OFFSET);
        ((secs << 32) | ((unix_us % US_PER_SEC) << 32).div_ceil(US_PER_SEC)).to_be_bytes()
    }

    /// Stratum 2 reply with a precision of 1 us, received and transmitted at the given Unix microseconds
    fn reply(receive_us: u64, transmit_us: u64) -> [u8; MESSAGE_LEN] {
        let mut reply = [0u8; MESSAGE_LEN];
        // LI 0, VN 4, mode 4 (server)
        reply[0] = 0x24;
        reply[STRATUM] = 2;
        reply[PRECISION] = (-20i8).to_be_bytes()[0];
        reply[ORIGINATE..RECEIVE].copy_from_slice(&NONCE.to_be_bytes());
        reply[RECEIVE..TRANSMIT].copy_from_slice(&ntp(receive_us));
        reply[TRANSMIT..].copy_from_slice(&ntp(transmit_us));
        reply
    }

    /// The server's processing time is excluded from the delay, and its reported error is added to the uncertainty
    #[test]
    fn reply_converted() {
        // (server processing, round trip, root delay, root dispersion, precision) to (delay added, sigma)
        for (server_us, trip_us, root_delay, dispersion, precision, added_us, sigma_us) in [
            (0, 40_000, 0u32, 0u32, -20i8, 20_000, 20_001),
            (30_000, 40_000, 0, 0, -20, 5_000, 5_001),
            // 1/16 s of root delay and 1/64 s of root dispersion
            (0, 40_000, 0x1000, 0x0400, -20, 20_000, 66_876),
            // A whole-second server clock that advanced within the round trip
            (1_000_000, 40_000, 0, 0, 0, 0, 1_000_000),
            (0, 40_000, 0, u32::MAX, 127, 20_000, u32::MAX),
        ] {
            let transmit_us = NOW_US + 250_000;
            let mut reply = reply(transmit_us - server_us, transmit_us);
            reply[PRECISION] = precision.to_be_bytes()[0];
            reply[ROOT_DELAY..ROOT_DISPERSION].copy_from_slice(&root_delay.to_be_bytes());
            reply[ROOT_DISPERSION..ROOT_DISPERSION + 4].copy_from_slice(&dispersion.to_be_bytes());
            assert_eq!(
                reply_phase(&reply, NONCE, SENT_US, SENT_US + trip_us),
                Some(Phase {
                    uptime_us: SENT_US + trip_us,
                    reference_unix_us: transmit_us + added_us,
                    sigma_us,
                }),
                "{server_us} us at the server in a round trip of {trip_us} us"
            );
        }
    }

    #[test]
    fn invalid_reply_rejected() {
        let valid = reply(NOW_US, NOW_US);
        let accepts = |reply: &[u8]| reply_phase(reply, NONCE, SENT_US, SENT_US + 40_000).is_some();
        assert!(accepts(&valid));
        assert!(!accepts(&valid[..MESSAGE_LEN - 1]), "truncated");

        for (at, byte, why) in [
            (0, 0xE4, "leap indicator 3"),
            (0, 0x23, "client mode"),
            (STRATUM, 0, "stratum 0"),
            (STRATUM, 16, "unsynchronized stratum"),
            (ORIGINATE + 7, 0, "reply to another request"),
            (TRANSMIT, 0, "transmit time before the Unix epoch"),
            (RECEIVE, 0, "receive time before the Unix epoch"),
        ] {
            let mut reply = valid;
            reply[at] = byte;
            assert!(!accepts(&reply), "{why}");
        }
        assert!(!accepts(&reply(NOW_US + 1_000, NOW_US)), "transmitted before reception");
        assert!(
            !accepts(&reply(NOW_US - 50_000, NOW_US)),
            "longer at the server than the round trip"
        );
        assert_eq!(
            reply_phase(&valid, NONCE, SENT_US, SENT_US - 1),
            None,
            "received before sending"
        );
    }
}

// DHCP discovery of NTP servers (option 42) and the timezone (options 100, 101, and 2).
// Because embassy-net's DHCP client does not request these options, the node sends a separate DHCPINFORM
// after acquiring an IPv4 lease.
// The raw socket sends and receives complete IPv4 datagrams because replies use the DHCP client port.

/// DHCP client port
const DHCP_CLIENT_PORT: u16 = 68;
/// DHCP server port
const DHCP_SERVER_PORT: u16 = 67;

/// IPv4 header length without options
const IP_HEADER: usize = 20;
/// UDP header length
const UDP_HEADER: usize = 8;
/// BOOTP fixed header length through the boot-file field
const BOOTP_FIXED: usize = 236;
/// Minimum BOOTP message length accepted by a server
const BOOTP_MIN: usize = 300;

/// Complete IPv4/UDP DHCPINFORM datagram length
pub const INFORM_LEN: usize = IP_HEADER + UDP_HEADER + BOOTP_MIN;

/// IPv4 protocol number for UDP
const PROTO_UDP: u8 = 17;
/// Hop limit sufficient for a local DHCP relay
const TTL: u8 = 16;
/// DHCP options magic cookie
const MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

const OP_REQUEST: u8 = 1;
const OP_REPLY: u8 = 2;
/// BOOTP Ethernet hardware type and address length
const HTYPE_ETHERNET: u8 = 1;
const HLEN_ETHERNET: u8 = 6;

const OPT_PAD: u8 = 0;
/// RFC 2132 Time Offset (signed seconds east of UTC)
const OPT_TIME_OFFSET: u8 = 2;
const OPT_NTP_SERVERS: u8 = 42;
/// RFC 4833 PCode (POSIX `TZ` rule string)
const OPT_PCODE: u8 = 100;
/// RFC 4833 TCode (IANA timezone database name)
const OPT_TCODE: u8 = 101;
const OPT_MESSAGE_TYPE: u8 = 53;
const OPT_PARAMETER_LIST: u8 = 55;
const OPT_END: u8 = 255;

/// DHCPINFORM message type
const DHCP_INFORM: u8 = 8;
/// DHCPACK message type
const DHCP_ACK: u8 = 5;

/// BOOTP field offsets
const XID: usize = 4;
const CIADDR: usize = 12;
const CHADDR: usize = 28;
/// Offset of the first DHCP option
const OPTIONS: usize = BOOTP_FIXED + 4;

/// DHCP options requested in the DHCPINFORM parameter request list
const PARAMETERS: [u8; 4] = [OPT_NTP_SERVERS, OPT_PCODE, OPT_TCODE, OPT_TIME_OFFSET];

/// Write a broadcast DHCPINFORM datagram requesting NTP servers and timezone options.
/// `xid` must differ from the network stack's DHCP transaction ID.
pub fn inform(buf: &mut [u8; INFORM_LEN], mac: [u8; 6], client_ip: [u8; 4], xid: u32) {
    buf.fill(0);

    let bootp = &mut buf[IP_HEADER + UDP_HEADER..];
    bootp[0] = OP_REQUEST;
    bootp[1] = HTYPE_ETHERNET;
    bootp[2] = HLEN_ETHERNET;
    bootp[XID..XID + 4].copy_from_slice(&xid.to_be_bytes());
    // DHCPINFORM includes the client's assigned IPv4 address
    bootp[CIADDR..CIADDR + 4].copy_from_slice(&client_ip);
    bootp[CHADDR..CHADDR + 6].copy_from_slice(&mac);
    bootp[BOOTP_FIXED..OPTIONS].copy_from_slice(&MAGIC_COOKIE);
    let [a, b, c, d] = PARAMETERS;
    bootp[OPTIONS..OPTIONS + 10].copy_from_slice(&[
        OPT_MESSAGE_TYPE,
        1,
        DHCP_INFORM,
        OPT_PARAMETER_LIST,
        PARAMETERS.len() as u8,
        a,
        b,
        c,
        d,
        OPT_END,
    ]);

    // The raw socket fills the IPv4 header checksum
    buf[0] = 0x45;
    let total = u16::try_from(INFORM_LEN).unwrap_or(u16::MAX);
    buf[2..4].copy_from_slice(&total.to_be_bytes());
    buf[8] = TTL;
    buf[9] = PROTO_UDP;
    buf[12..16].copy_from_slice(&client_ip);
    buf[16..20].copy_from_slice(&[255, 255, 255, 255]);

    let udp_len = u16::try_from(UDP_HEADER + BOOTP_MIN).unwrap_or(u16::MAX);
    buf[20..22].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    buf[22..24].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
    buf[24..26].copy_from_slice(&udp_len.to_be_bytes());
    let checksum = udp_checksum(buf);
    buf[26..28].copy_from_slice(&checksum.to_be_bytes());
}

/// Maximum number of NTP server addresses retained from a DHCPACK, in server order
pub const ACK_SERVERS: usize = 3;

/// Parsed NTP servers and timezone offer from a DHCPACK response to DHCPINFORM
#[derive(Debug, PartialEq, Eq)]
pub struct DhcpOffer {
    pub ntp: heapless::Vec<[u8; 4], ACK_SERVERS>,
    pub tz: TzOffer,
}

/// Timezone option parsed from a DHCPACK
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TzOffer {
    /// Valid POSIX `TZ` rule from option 100 or fixed offset from option 2
    Rule(TzRule),
    /// Only a TZ database name (option 101) was present, which the node cannot resolve
    NameOnly,
    /// Option 100 failed to parse and no fallback option 2 was present
    Unreadable,
    None,
}

/// Parse a DHCPACK matching `xid` and `mac`, returning `None` for unrelated or malformed datagrams
/// or other DHCP message types.
pub fn parse_ack(datagram: &[u8], mac: [u8; 6], xid: u32) -> Option<DhcpOffer> {
    let bootp = reply_body(datagram, mac, xid)?;

    let mut ntp = heapless::Vec::new();
    let mut acknowledged = false;
    let mut pcode: Option<&[u8]> = None;
    let mut time_offset: Option<&[u8]> = None;
    let mut tcode = false;
    let mut at = OPTIONS;
    while let Some(&code) = bootp.get(at) {
        if code == OPT_END {
            break;
        }
        if code == OPT_PAD {
            at += 1;
            continue;
        }
        // Reject the message if an option length extends past the end of the datagram
        let len = usize::from(*bootp.get(at + 1)?);
        let value = bootp.get(at + 2..at + 2 + len)?;
        match code {
            OPT_MESSAGE_TYPE => acknowledged = value.first() == Some(&DHCP_ACK),
            OPT_NTP_SERVERS => {
                ntp.clear();
                for address in value.as_chunks::<4>().0.iter().take(ACK_SERVERS) {
                    let _ = ntp.push(*address);
                }
            }
            OPT_PCODE => pcode = Some(value),
            OPT_TCODE => tcode = true,
            OPT_TIME_OFFSET => time_offset = Some(value),
            _ => {}
        }
        at += 2 + len;
    }
    if !acknowledged {
        return None;
    }

    // Strip trailing NUL bytes from text options per RFC 2132
    let rule = pcode.and_then(|mut text| {
        while let [rest @ .., 0] = text {
            text = rest;
        }
        TzRule::parse(text).ok()
    });
    let fixed = time_offset
        .and_then(|value| <[u8; 4]>::try_from(value).ok())
        .map(|bytes| TzRule::fixed(i32::from_be_bytes(bytes)));
    // Prefer a valid PCode (option 100) over Time Offset (option 2), which is the fallback
    let tz = match (rule.or(fixed), tcode, pcode) {
        (Some(rule), _, _) => TzOffer::Rule(rule),
        (None, true, _) => TzOffer::NameOnly,
        (None, false, Some(_)) => TzOffer::Unreadable,
        (None, false, None) => TzOffer::None,
    };
    Some(DhcpOffer { ntp, tz })
}

/// Return the BOOTP payload for a matching DHCP server response
fn reply_body(datagram: &[u8], mac: [u8; 6], xid: u32) -> Option<&[u8]> {
    let version_ihl = *datagram.first()?;
    let header_len = usize::from(version_ihl & 0x0F) * 4;
    if version_ihl >> 4 != 4 || header_len < IP_HEADER || *datagram.get(9)? != PROTO_UDP {
        return None;
    }

    let udp = datagram.get(header_len..)?;
    if be16(udp, 0)? != DHCP_SERVER_PORT || be16(udp, 2)? != DHCP_CLIENT_PORT {
        return None;
    }

    let bootp = udp.get(UDP_HEADER..)?;
    if *bootp.first()? != OP_REPLY
        || bootp.get(XID..XID + 4)? != xid.to_be_bytes()
        || bootp.get(CHADDR..CHADDR + 6)? != mac
        || bootp.get(BOOTP_FIXED..OPTIONS)? != MAGIC_COOKIE
    {
        return None;
    }
    Some(bootp)
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]))
}

/// Compute the UDP checksum including the IPv4 pseudo-header
fn udp_checksum(datagram: &[u8; INFORM_LEN]) -> u16 {
    let udp = &datagram[IP_HEADER..];
    let mut sum: u32 = 0;
    for at in (12..20).step_by(2) {
        sum += u32::from(u16::from_be_bytes([datagram[at], datagram[at + 1]]));
    }
    sum += u32::from(PROTO_UDP);
    sum += udp.len() as u32;
    for word in udp.chunks(2) {
        sum += u32::from(match word {
            [high, low] => u16::from_be_bytes([*high, *low]),
            [high] => u16::from_be_bytes([*high, 0]),
            _ => 0,
        });
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    // Encode a computed zero checksum as all ones
    match !(sum as u16) {
        0 => 0xFFFF,
        checksum => checksum,
    }
}

#[cfg(test)]
mod dhcp_tests {
    use super::*;

    const MAC: [u8; 6] = [0x24, 0x6f, 0x28, 0x01, 0x02, 0x03];
    const CLIENT: [u8; 4] = [192, 168, 1, 50];
    const XID_VALUE: u32 = 0xDEAD_BEEF;

    /// Fold a datagram and pseudo-header for checksum verification
    fn folded_sum(bytes: &[u8], pseudo: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for word in pseudo.chunks(2).chain(bytes.chunks(2)) {
            sum += u32::from(match word {
                [high, low] => u16::from_be_bytes([*high, *low]),
                [high] => u16::from_be_bytes([*high, 0]),
                _ => 0,
            });
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum as u16
    }

    /// Capacity for test responses
    const REPLY_MAX: usize = IP_HEADER + UDP_HEADER + OPTIONS + 64;

    /// Build a DHCP response containing `options`
    fn reply(options: &[u8], mac: [u8; 6], xid: u32) -> ([u8; REPLY_MAX], usize) {
        let mut datagram = [0u8; REPLY_MAX];
        let len = IP_HEADER + UDP_HEADER + OPTIONS + options.len();
        datagram[0] = 0x45;
        datagram[9] = PROTO_UDP;
        datagram[20..22].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        datagram[22..24].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());

        let bootp = &mut datagram[IP_HEADER + UDP_HEADER..len];
        bootp[0] = OP_REPLY;
        bootp[XID..XID + 4].copy_from_slice(&xid.to_be_bytes());
        bootp[CHADDR..CHADDR + 6].copy_from_slice(&mac);
        bootp[BOOTP_FIXED..OPTIONS].copy_from_slice(&MAGIC_COOKIE);
        bootp[OPTIONS..].copy_from_slice(options);
        (datagram, len)
    }

    #[test]
    fn inform_headers_valid() {
        let mut buf = [0u8; INFORM_LEN];
        inform(&mut buf, MAC, CLIENT, XID_VALUE);

        assert_eq!(buf[0] >> 4, 4);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), INFORM_LEN as u16);
        assert_eq!(buf[9], PROTO_UDP);
        assert_eq!(&buf[12..16], &CLIENT);
        assert_eq!(&buf[16..20], &[255, 255, 255, 255]);
        assert_eq!(u16::from_be_bytes([buf[20], buf[21]]), DHCP_CLIENT_PORT);
        assert_eq!(u16::from_be_bytes([buf[22], buf[23]]), DHCP_SERVER_PORT);
        assert_eq!(u16::from_be_bytes([buf[24], buf[25]]), (UDP_HEADER + BOOTP_MIN) as u16);

        // Build the IPv4 pseudo-header used by UDP checksum validation
        let mut pseudo = [0u8; 12];
        pseudo[..8].copy_from_slice(&buf[12..20]);
        pseudo[9] = PROTO_UDP;
        pseudo[10..12].copy_from_slice(&buf[24..26]);
        assert_eq!(folded_sum(&buf[IP_HEADER..], &pseudo), 0xFFFF);
    }

    /// The timezone options are PCode, TCode, and Time Offset
    #[test]
    fn inform_option_list() {
        let mut buf = [0u8; INFORM_LEN];
        inform(&mut buf, MAC, CLIENT, XID_VALUE);
        let bootp = &buf[IP_HEADER + UDP_HEADER..];

        assert_eq!(bootp[0], OP_REQUEST);
        assert_eq!(bootp[XID..XID + 4], XID_VALUE.to_be_bytes());
        assert_eq!(bootp[CIADDR..CIADDR + 4], CLIENT);
        assert_eq!(bootp[CHADDR..CHADDR + 6], MAC);
        assert_eq!(bootp[BOOTP_FIXED..OPTIONS], MAGIC_COOKIE);
        assert_eq!(
            &bootp[OPTIONS..OPTIONS + 10],
            &[
                OPT_MESSAGE_TYPE,
                1,
                DHCP_INFORM,
                OPT_PARAMETER_LIST,
                4,
                42,
                100,
                101,
                2,
                OPT_END
            ]
        );
    }

    /// Parses ordered servers across padding and unknown options, bounded by [`ACK_SERVERS`], from
    /// an ACK that does not include a timezone.
    #[test]
    fn ack_servers_in_order() {
        let options = [
            OPT_PAD,
            OPT_MESSAGE_TYPE,
            1,
            DHCP_ACK,
            1,
            4,
            255,
            255,
            255,
            0,
            OPT_NTP_SERVERS,
            16,
            192,
            168,
            1,
            1,
            10,
            0,
            0,
            9,
            10,
            0,
            0,
            10,
            10,
            0,
            0,
            11,
            OPT_END,
        ];
        let (datagram, len) = reply(&options, MAC, XID_VALUE);

        let offer = parse_ack(&datagram[..len], MAC, XID_VALUE).expect("an ack");
        assert_eq!(offer.ntp.as_slice(), &[[192, 168, 1, 1], [10, 0, 0, 9], [10, 0, 0, 10]]);
        assert_eq!(offer.tz, TzOffer::None);
    }

    /// A valid PCode takes precedence over Time Offset, which takes precedence over an unreadable
    /// PCode and a TCode.
    #[test]
    fn timezone_option_precedence() {
        const PCODE: &[u8] = b"EET-2EEST,M3.5.0/3,M10.5.0/4";
        const TCODE: &[u8] = b"Europe/Tallinn";
        // RFC 2132 counts seconds east of UTC, so -18_000 is UTC-5
        const UTC_MINUS_5: [u8; 4] = (-18_000i32).to_be_bytes();

        let ack = |parts: &[(u8, &[u8])]| {
            let mut options = heapless::Vec::<u8, 64>::new();
            options.extend_from_slice(&[OPT_MESSAGE_TYPE, 1, DHCP_ACK]).unwrap();
            for (code, value) in parts {
                options.extend_from_slice(&[*code, value.len() as u8]).unwrap();
                options.extend_from_slice(value).unwrap();
            }
            options.push(OPT_END).unwrap();
            let (datagram, len) = reply(&options, MAC, XID_VALUE);
            parse_ack(&datagram[..len], MAC, XID_VALUE).expect("an ack").tz
        };

        type Case<'a> = (&'a str, &'a [(u8, &'a [u8])], TzOffer);
        let cases: [Case<'_>; 3] = [
            (
                "all three",
                &[(OPT_TIME_OFFSET, &UTC_MINUS_5), (OPT_TCODE, TCODE), (OPT_PCODE, PCODE)],
                TzOffer::Rule(TzRule::parse(PCODE).unwrap()),
            ),
            (
                "an unreadable pcode beside an offset",
                &[(OPT_PCODE, TCODE), (OPT_TIME_OFFSET, &UTC_MINUS_5)],
                TzOffer::Rule(TzRule::parse(b"<-05>5").unwrap()),
            ),
            ("a tcode alone", &[(OPT_TCODE, TCODE)], TzOffer::NameOnly),
        ];
        for (what, parts, expected) in cases {
            assert_eq!(ack(parts), expected, "{what}");
        }
    }

    #[test]
    fn foreign_or_malformed_rejected() {
        let good = [
            OPT_MESSAGE_TYPE,
            1,
            DHCP_ACK,
            OPT_NTP_SERVERS,
            4,
            192,
            168,
            1,
            1,
            OPT_END,
        ];
        let other_mac = [0x24, 0x6f, 0x28, 0x09, 0x09, 0x09];

        let truncated_option = [OPT_MESSAGE_TYPE, 1, DHCP_ACK, OPT_NTP_SERVERS, 4, 192, 168];
        let offer_not_ack = [OPT_MESSAGE_TYPE, 1, 2, OPT_NTP_SERVERS, 4, 192, 168, 1, 1, OPT_END];
        let no_message_type = [OPT_NTP_SERVERS, 4, 192, 168, 1, 1, OPT_END];

        let cases: [(&str, ([u8; REPLY_MAX], usize)); 7] = [
            ("another client's transaction", reply(&good, MAC, XID_VALUE ^ 1)),
            ("another client's hardware", reply(&good, other_mac, XID_VALUE)),
            (
                "an option that runs off the end",
                reply(&truncated_option, MAC, XID_VALUE),
            ),
            ("an offer rather than an ack", reply(&offer_not_ack, MAC, XID_VALUE)),
            ("no message type at all", reply(&no_message_type, MAC, XID_VALUE)),
            ("a request, not a reply", {
                let (mut datagram, len) = reply(&good, MAC, XID_VALUE);
                datagram[IP_HEADER + UDP_HEADER] = OP_REQUEST;
                (datagram, len)
            }),
            ("someone else's udp", {
                let (mut datagram, len) = reply(&good, MAC, XID_VALUE);
                datagram[20..22].copy_from_slice(&53u16.to_be_bytes());
                (datagram, len)
            }),
        ];

        for (what, (datagram, len)) in cases {
            assert_eq!(
                parse_ack(&datagram[..len], MAC, XID_VALUE),
                None,
                "{what} parsed as this client's lease"
            );
        }
    }

    /// Every truncated prefix parses without a panic, and a complete option needs no end marker
    #[test]
    fn truncated_prefixes() {
        let options = [
            OPT_MESSAGE_TYPE,
            1,
            DHCP_ACK,
            OPT_NTP_SERVERS,
            4,
            192,
            168,
            1,
            1,
            OPT_END,
        ];
        let (datagram, whole) = reply(&options, MAC, XID_VALUE);
        // The option is complete before the optional end marker
        let unterminated = whole - 1;
        for len in 0..=whole {
            let servers = parse_ack(&datagram[..len], MAC, XID_VALUE).map(|offer| offer.ntp);
            let expected: &[[u8; 4]] = if len >= unterminated { &[[192, 168, 1, 1]] } else { &[] };
            assert_eq!(servers.as_deref().unwrap_or_default(), expected, "a {len}-byte prefix");
        }
    }
}
