//! LoRaWAN Class B beacon frames (EU868): GPS time every 128 s from gateways with a GPS receiver.
//!
//! The EU868 beacon is 17 bytes at SF9, BW 125 kHz, CR 4/5, a 10-symbol preamble, implicit header, no PHY CRC and the
//! public sync word: RFU (2), Time (4, little-endian GPS seconds), CRC (2), GwSpecific (7), CRC (2).
//! Each CRC is CRC-16 with polynomial 0x1021 and initial value 0, stored little-endian.

/// EU868 beacon channel in Hz
pub const EU868_HZ: u32 = 869_525_000;
/// Beacon frame length in bytes
pub const LEN: usize = 17;
/// Beacon preamble length in symbols
pub const PREAMBLE: u16 = 10;
/// LoRaWAN public sync word
pub const SYNC_WORD: u8 = 0x34;
/// Beacon period in seconds, and every beacon's GPS time is a multiple of it
pub const PERIOD_S: u32 = 128;
/// GPS epoch (1980-01-06) in Unix seconds
const GPS_EPOCH_UNIX: i64 = 315_964_800;
/// GPS time ahead of UTC in seconds since 2017-01-01
const GPS_UTC_LEAP_S: i64 = 18;
/// Delay in microseconds from the beacon period start to the start of the beacon transmission, `TBeaconDelay` of the
/// LoRaWAN L2 1.0.4 specification (TS001-1.0.4) Class B beaconing section, also cited by the Semtech packet forwarder.
pub const T_BEACON_DELAY_US: u64 = 1_500;
/// Listening time of an acquisition in milliseconds, one beacon period plus 2 s
pub const ACQUISITION_MS: u64 = 130_000;
/// Time in microseconds a window opens before the predicted beacon and closes after its airtime
pub const WINDOW_MARGIN_US: u64 = 20_000;
/// Window margin in microseconds past which the prediction is dropped and the next beacon is acquired again
pub const LOCK_MARGIN_MAX_US: u64 = 1_000_000;
/// Beacon period in microseconds
pub const PERIOD_US: u64 = PERIOD_S as u64 * 1_000_000;

/// Beacon channel and PHY of a LoRaWAN region
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub name: &'static str,
    /// Lowest and highest mesh carrier in Hz of the band whose nodes listen for this region's beacon
    pub band_hz: (u32, u32),
    /// Beacon channel in Hz
    pub beacon_hz: u32,
    pub sf: u8,
    pub bw_hz: u32,
    pub cr_denom: u8,
    /// Preamble length in symbols
    pub preamble: u16,
    /// Beacon frame length in bytes
    pub len: usize,
}

/// EU863-870 beacon, from the LoRaWAN Regional Parameters (RP002-1.0.4) EU863-870 Class B section
pub const EU868: Region = Region {
    name: "EU868",
    band_hz: (863_000_000, 870_000_000),
    beacon_hz: EU868_HZ,
    sf: 9,
    bw_hz: 125_000,
    cr_denom: 5,
    preamble: PREAMBLE,
    len: LEN,
};

/// Regions whose beacon [`parse`] decodes
pub const REGIONS: [Region; 1] = [EU868];

/// Beacon region of a node on the mesh carrier `mesh_hz`, `None` outside every region's band
#[must_use]
pub fn region_for(mesh_hz: u32) -> Option<&'static Region> {
    REGIONS
        .iter()
        .find(|region| (region.band_hz.0..=region.band_hz.1).contains(&mesh_hz))
}

impl Region {
    /// Airtime of the beacon frame in microseconds, with an implicit header and no PHY CRC
    #[must_use]
    pub fn airtime_us(&self) -> u64 {
        mesh_core::airtime::lora_airtime_us(
            self.sf,
            self.bw_hz,
            self.cr_denom,
            self.preamble,
            self.len,
            false,
            false,
        )
        .map_or(0, u64::from)
    }
}

/// Receive window around a predicted beacon, in uptime microseconds
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    pub open_us: u64,
    pub close_us: u64,
}

/// Window for the beacon whose RxDone is predicted at uptime `due_us`, with the prediction made from a beacon received
/// at uptime `locked_us`.
/// The margin grows by the uptime timebase uncertainty `drift_ppb` over the time since `locked_us`, and `None` past
/// [`LOCK_MARGIN_MAX_US`].
#[must_use]
pub fn window(region: &Region, locked_us: u64, due_us: u64, drift_ppb: u32) -> Option<Window> {
    let elapsed = due_us.saturating_sub(locked_us);
    let drift_us = elapsed / 1_000 * u64::from(drift_ppb) / 1_000_000;
    let margin = WINDOW_MARGIN_US + drift_us;
    if margin > LOCK_MARGIN_MAX_US {
        return None;
    }
    Some(Window {
        open_us: due_us.saturating_sub(region.airtime_us() + margin),
        close_us: due_us + margin,
    })
}

/// Uptime of the RxDone of the beacon one period after the RxDone at uptime `rx_done_us`
#[must_use]
pub fn next_due(rx_done_us: u64) -> u64 {
    rx_done_us + PERIOD_US
}

/// One beacon frame with both CRCs checked
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Beacon {
    /// GPS seconds at the beacon period start
    pub gps: u32,
    /// GwSpecific InfoDesc byte: 0 to 2 for the coordinates of antenna 0 to 2
    pub info_desc: u8,
    /// GwSpecific Info bytes, latitude and longitude as 24-bit values for InfoDesc 0 to 2
    pub info: [u8; 6],
    /// Whether the GwSpecific CRC matched
    pub gw_ok: bool,
}

impl Beacon {
    /// UTC Unix seconds at the beacon period start
    #[must_use]
    pub fn unix(&self) -> i64 {
        i64::from(self.gps) + GPS_EPOCH_UNIX - GPS_UTC_LEAP_S
    }

    /// UTC Unix microseconds at the end of the frame received in `region`, the sum of the period start,
    /// [`T_BEACON_DELAY_US`] and the frame airtime.
    #[must_use]
    pub fn rx_done_unix_us(&self, region: &Region) -> u64 {
        u64::try_from(self.unix()).unwrap_or(0) * 1_000_000 + T_BEACON_DELAY_US + region.airtime_us()
    }

    /// Gateway antenna latitude and longitude in degrees, for InfoDesc 0 to 2 with a valid GwSpecific CRC.
    /// A gateway that publishes no position sends zero for both.
    #[must_use]
    pub fn position(&self) -> Option<(f32, f32)> {
        if !self.gw_ok || self.info_desc > 2 {
            return None;
        }
        let lat = i24(&self.info[0..3]);
        let lon = i24(&self.info[3..6]);
        if lat == 0 && lon == 0 {
            return None;
        }
        Some((lat as f32 * 90.0 / 8_388_608.0, lon as f32 * 180.0 / 8_388_608.0))
    }
}

/// Reason a frame is not a beacon
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// The frame is not 17 bytes long
    Length,
    /// The CRC over RFU and Time failed
    TimeCrc,
    /// The GPS time is not a multiple of the beacon period
    Period,
    /// The GPS time differs from the time predicted from the last accepted beacon by a period or more
    Prediction,
}

/// CRC-16 with polynomial 0x1021 and initial value 0, MSB first
fn crc16(data: &[u8]) -> u16 {
    data.iter().fold(0, |crc: u16, &byte| {
        // Eight steps at once, where `x >> 4` is the part of the x^12 term that falls back into the byte
        let mut x = (crc >> 8) ^ u16::from(byte);
        x ^= x >> 4;
        (crc << 8) ^ (x << 12) ^ (x << 5) ^ x
    })
}

/// 24-bit little-endian two's complement value
fn i24(bytes: &[u8]) -> i32 {
    let raw = u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16);
    ((raw << 8) as i32) >> 8
}

/// Parse `frame` and check its time CRC and period
pub fn parse(frame: &[u8]) -> Result<Beacon, Reject> {
    let frame: &[u8; LEN] = frame.try_into().map_err(|_| Reject::Length)?;
    if crc16(&frame[0..6]) != u16::from_le_bytes([frame[6], frame[7]]) {
        return Err(Reject::TimeCrc);
    }
    let gps = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
    if !gps.is_multiple_of(PERIOD_S) {
        return Err(Reject::Period);
    }
    let mut info = [0u8; 6];
    info.copy_from_slice(&frame[9..15]);
    Ok(Beacon {
        gps,
        info_desc: frame[8],
        info,
        gw_ok: crc16(&frame[8..15]) == u16::from_le_bytes([frame[15], frame[16]]),
    })
}

/// Beacon acceptance against the last accepted beacon
#[derive(Debug, Default, Clone, Copy)]
pub struct Tracker {
    /// GPS seconds and uptime in milliseconds of the last accepted beacon
    last: Option<(u32, u64)>,
}

impl Tracker {
    /// Accept `beacon` received at `uptime_ms` when its time is within one period of the prediction from the last
    /// accepted beacon, or when it is the first.
    /// A prediction miss forgets the last beacon, so the next valid beacon is accepted as a first.
    pub fn accept(&mut self, beacon: &Beacon, uptime_ms: u64) -> Result<(), Reject> {
        if let Some((gps, at_ms)) = self.last {
            let predicted = i64::from(gps) + (uptime_ms.saturating_sub(at_ms) / 1_000) as i64;
            if (i64::from(beacon.gps) - predicted).abs() >= i64::from(PERIOD_S) {
                self.last = None;
                return Err(Reject::Prediction);
            }
        }
        self.last = Some((beacon.gps, uptime_ms));
        Ok(())
    }

    /// Forget the last accepted beacon
    pub fn reset(&mut self) {
        self.last = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Beacon received at the bench on 2026-12-19
    const BENCH: [u8; LEN] = [
        0x00, 0x00, 0x80, 0x6f, 0x51, 0x58, 0x11, 0x8c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn bench_beacon_and_rejections() {
        let beacon = parse(&BENCH).expect("bench beacon");
        assert_eq!(beacon.gps, 1_481_731_968);
        assert_eq!(beacon.unix(), 1_797_696_750);
        assert!(beacon.gw_ok);
        assert_eq!(beacon.position(), None);
        // 14.25 preamble symbols plus 23 payload symbols of 4.096 ms
        assert_eq!(EU868.airtime_us(), 152_576);
        assert_eq!(beacon.rx_done_unix_us(&EU868), 1_797_696_750_154_076);
        // Three corrupted bytes of the following beacon at SNR -16 dB
        let corrupted = [
            0x00, 0x07, 0x07, 0x70, 0x51, 0x58, 0x7b, 0x3e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a,
        ];
        assert_eq!(parse(&corrupted), Err(Reject::TimeCrc));
        assert_eq!(parse(&BENCH[..16]), Err(Reject::Length));
    }

    #[test]
    fn tracker_prediction() {
        let first = parse(&BENCH).unwrap();
        let mut next = first;
        next.gps += PERIOD_S;
        let mut far = first;
        far.gps += 10 * PERIOD_S;
        let mut tracker = Tracker::default();
        assert_eq!(tracker.accept(&first, 1_000), Ok(()));
        assert_eq!(tracker.accept(&next, 129_000), Ok(()));
        // A valid frame ten periods ahead after one period of uptime is rejected, then accepted as a new first
        assert_eq!(tracker.accept(&far, 257_000), Err(Reject::Prediction));
        assert_eq!(tracker.accept(&far, 258_000), Ok(()));
    }
}
