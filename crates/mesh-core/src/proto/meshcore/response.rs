//! ProtocolResponse payload (PayloadType RESPONSE = 0x01): CayenneLPP sensor telemetry.
//!
//! A RESPONSE is DM-framed (`[dest(1) || src(1) || mac(2) || ciphertext]`), and its decrypted body is `[
//! reflected_timestamp(4 LE) ][ CayenneLPP records ]`, the records opening with the self battery voltage (channel 1,
//! type 0x74).
//! A RESPONSE only ever contains telemetry, keyed on the payload type: a learned return path arrives instead as a PATH
//! frame (see [`super::path`]).
//!
//! Each CayenneLPP record is `channel(1) + type(1) + big-endian value(N)`, `N` and the divisor fixed per type.
//! Values are kept as the raw integer plus its divisor, so the code is `no_std` and float-free.

use alloc::vec::Vec;

use super::reader::Reader;
use crate::types::ProtoError;

mod history;
pub use history::{MAX_TELEMETRY_HISTORY, TelemetryHistory};

/// MeshCore self/battery channel: telemetry always opens with addVoltage(1, batt)
pub const TELEM_CHANNEL_SELF: u8 = 0x01;
/// Telemetry permission classes.
/// A GET_TELEMETRY_DATA request has an inverse permission mask, and a responder gates each reading: `BASE`
/// self/battery, `LOCATION` the GPS fix, `ENVIRONMENT` the rest.
/// No `BASE`, no reply.
pub const TELEM_PERM_BASE: u8 = 0x01;
pub const TELEM_PERM_LOCATION: u8 = 0x02;
pub const TELEM_PERM_ENVIRONMENT: u8 = 0x04;
/// CayenneLPP voltage type (2-byte, 0.01 V), the mandatory first telemetry record
pub const LPP_VOLTAGE: u8 = 0x74;
/// CayenneLPP temperature: big-endian int16, 0.1 °C
pub const LPP_TEMPERATURE: u8 = 0x67;
/// CayenneLPP relative humidity: uint8, 0.5 %
pub const LPP_RELATIVE_HUMIDITY: u8 = 0x68;
/// CayenneLPP barometric pressure: big-endian uint16, 0.1 hPa
pub const LPP_BAROMETER: u8 = 0x73;
/// CayenneLPP accelerometer: 3x big-endian int16, 0.001 g per axis
const LPP_ACCELEROMETER: u8 = 0x71;
/// CayenneLPP gyrometer: 3x big-endian int16, 0.01 deg/s per axis
const LPP_GYROMETER: u8 = 0x86;
/// CayenneLPP colour: one byte per R/G/B channel
const LPP_COLOUR: u8 = 0x87;
/// CayenneLPP GPS: lat(3) + lon(3) + alt(3), big-endian signed
pub(super) const LPP_GPS: u8 = 0x88;
/// CayenneLPP polyline: length-prefixed `size(1)+factor(1)+lon(3)+lat(3)` base then `size-8` deltas
const LPP_POLYLINE: u8 = 0xF0;
/// Polyline minimum value width: the 8-byte base (size + factor + lon + lat) with no delta points
const POLYLINE_MIN: usize = 8;
/// GPS latitude / longitude divisor: on-wire unit is 1e-4 deg
const GPS_LATLON_DIV: u16 = 10_000;
/// GPS altitude divisor: on-wire unit is 1e-2 m
const GPS_ALT_DIV: u16 = 100;
/// Accelerometer axis divisor: on-wire unit is 0.001 g
const ACCEL_DIV: u16 = 1000;
/// Gyrometer axis divisor: on-wire unit is 0.01 deg/s
const GYRO_DIV: u16 = 100;
/// Bytes before the CayenneLPP records: the 4-byte reflected request timestamp
const TAG_LEN: usize = 4;

/// One decoded CayenneLPP reading.
/// The engineering value is the fixed-point quotient `raw / divisor` in the type's natural unit (e.g. voltage `370 /
/// 100 = 3.70 V`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Reading {
    pub channel: u8,
    pub type_id: u8,
    /// On-wire value as a big-endian integer, sign-extended for signed types
    pub raw: i64,
    /// Fixed-point divisor
    pub divisor: u16,
}

/// Reason [`Reading::new`] rejects a value
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum InvalidReading {
    /// The type is not a known scalar CayenneLPP type
    UnknownType,
    /// The value does not fit the wire width of its type
    OutOfRange,
}

impl Reading {
    /// Reading of a scalar CayenneLPP type, with `raw` in the type's wire unit (0.1 °C for a temperature).
    ///
    /// # Errors
    /// [`InvalidReading`] for an unknown or compound type, or a `raw` outside the range of the type.
    pub fn new(channel: u8, type_id: u8, raw: i64) -> Result<Reading, InvalidReading> {
        let (size, divisor, signed) = lpp_spec(type_id).ok_or(InvalidReading::UnknownType)?;
        let values = 1i64 << (size * 8);
        let min = if signed { -(values / 2) } else { 0 };
        if !(min..min + values).contains(&raw) {
            return Err(InvalidReading::OutOfRange);
        }
        Ok(Reading {
            channel,
            type_id,
            raw,
            divisor,
        })
    }

    /// Value in milli-units (`raw * 1000 / divisor`), float-free for `no_std` (3.70 V -> 3700)
    #[must_use]
    pub fn milli(&self) -> i64 {
        self.raw * 1000 / i64::from(self.divisor)
    }
}

/// One fixed-point component of a compound reading (GPS latitude, accelerometer axis)
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Component {
    /// On-wire value as a big-endian integer, sign-extended
    pub raw: i64,
    /// Fixed-point divisor
    pub divisor: u16,
}

impl Component {
    /// Value scaled to milli-units (`raw * 1000 / divisor`), float-free for `no_std` callers
    #[must_use]
    pub fn milli(&self) -> i64 {
        self.raw * 1000 / i64::from(self.divisor)
    }
}

/// One decoded CayenneLPP record: a scalar reading or a typed compound value
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Record {
    Scalar(Reading),
    /// GPS location: `lat`/`lon` in 1e-4 deg, `alt` in 1e-2 m
    GpsLocation {
        channel: u8,
        lat: Component,
        lon: Component,
        alt: Component,
    },
    /// 3-axis acceleration, 0.001 g per axis
    Accel {
        channel: u8,
        x: Component,
        y: Component,
        z: Component,
    },
    /// 3-axis angular rate, 0.01 deg/s per axis
    Gyro {
        channel: u8,
        x: Component,
        y: Component,
        z: Component,
    },
    /// RGB colour, one byte per channel
    Colour {
        channel: u8,
        r: u8,
        g: u8,
        b: u8,
    },
    /// Polyline: a base `lon`/`lat` in 1e-4 deg plus a delta factor and the trailing delta points
    Polyline {
        channel: u8,
        /// Scaling factor for the delta points (the base lon/lat keep the plain 1e-4 deg unit)
        factor: u8,
        lon: Component,
        lat: Component,
        /// Raw delta bytes (`size - 8`), kept verbatim because the per-point encoding is undefined
        deltas: Vec<u8>,
    },
}

impl Record {
    #[must_use]
    pub fn as_scalar(&self) -> Option<&Reading> {
        match self {
            Record::Scalar(reading) => Some(reading),
            _ => None,
        }
    }
}

/// A decoded telemetry body: the echoed request tag plus its sensor records
#[derive(PartialEq, Eq, Debug)]
pub struct Telemetry {
    /// The request timestamp the responder reflected back (correlates request and reply)
    pub reflected_timestamp: u32,
    pub readings: Vec<Record>,
}

/// Local telemetry source: battery voltage (millivolts) plus optional extra CayenneLPP records,
/// providing readings for a GET_TELEMETRY_DATA request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelfTelemetry {
    /// Battery voltage in millivolts, encoded as the mandatory first record at 0.01 V resolution
    pub battery_mv: u16,
    /// Extra sensor records appended after the self-voltage record
    pub extra: Vec<Record>,
}

impl SelfTelemetry {
    #[must_use]
    pub fn from_battery_mv(battery_mv: u16) -> Self {
        Self {
            battery_mv,
            extra: Vec::new(),
        }
    }

    /// Append the receiver location as a GPS record, returned only to a request with the `LOCATION` permission.
    /// Input units are 1e-6 degrees and metres.
    /// The wire encoding uses 1e-4 degrees, so the two least significant digits are rounded away.
    #[must_use]
    pub fn with_location(mut self, lat_e6: i32, lon_e6: i32, alt_m: i16) -> Self {
        // Rounds away from zero to prevent systematic bias toward the equator
        let to_wire = |deg_e6: i32| {
            let deg_e6 = i64::from(deg_e6);
            Component {
                raw: (deg_e6 + deg_e6.signum() * 50) / 100,
                divisor: GPS_LATLON_DIV,
            }
        };
        self.extra.push(Record::GpsLocation {
            channel: TELEM_CHANNEL_SELF,
            lat: to_wire(lat_e6),
            lon: to_wire(lon_e6),
            alt: Component {
                raw: i64::from(alt_m) * i64::from(GPS_ALT_DIV),
                divisor: GPS_ALT_DIV,
            },
        });
        self
    }

    /// Append accelerometer measurements, returned only to a request with the `ENVIRONMENT` permission.
    /// Wire encoding uses 0.001 g per axis (milli-g), matching the input unit.
    #[must_use]
    pub fn with_accelerometer(mut self, x_mg: i16, y_mg: i16, z_mg: i16) -> Self {
        let axis = |mg: i16| Component {
            raw: i64::from(mg),
            divisor: ACCEL_DIV,
        };
        self.extra.push(Record::Accel {
            channel: TELEM_CHANNEL_SELF,
            x: axis(x_mg),
            y: axis(y_mg),
            z: axis(z_mg),
        });
        self
    }

    /// Append gyroscope measurements, returned only to a request with the `ENVIRONMENT` permission.
    /// Wire encoding uses 0.01 deg/s per axis (centi-degrees per second), matching the input unit.
    #[must_use]
    pub fn with_gyrometer(mut self, x_cdps: i16, y_cdps: i16, z_cdps: i16) -> Self {
        let axis = |cdps: i16| Component {
            raw: i64::from(cdps),
            divisor: GYRO_DIV,
        };
        self.extra.push(Record::Gyro {
            channel: TELEM_CHANNEL_SELF,
            x: axis(x_cdps),
            y: axis(y_cdps),
            z: axis(z_cdps),
        });
        self
    }

    /// Append one scalar reading, returned only to a request with the `ENVIRONMENT` permission
    #[must_use]
    pub fn with_scalar(mut self, reading: Reading) -> Self {
        self.extra.push(Record::Scalar(reading));
        self
    }

    /// CayenneLPP records for this source: the self-voltage record first, then any extras
    #[must_use]
    pub fn records(&self) -> Vec<Record> {
        let mut recs = Vec::with_capacity(1 + self.extra.len());
        recs.push(Record::Scalar(self_voltage(self.battery_mv / 10)));
        recs.extend_from_slice(&self.extra);
        recs
    }

    /// The records a requester with `perm_mask` (a `TELEM_PERM_*` bitmask) may read, filtered by
    /// each record's permission class. `None` when `BASE` is clear, so no reply is sent.
    #[must_use]
    pub fn records_for(&self, perm_mask: u8) -> Option<Vec<Record>> {
        if perm_mask & TELEM_PERM_BASE == 0 {
            return None;
        }
        Some(
            self.records()
                .into_iter()
                .filter(|r| perm_mask & record_perm(r) != 0)
                .collect(),
        )
    }
}

/// The self-voltage reading, `raw` being in the wire unit of 0.01 V
fn self_voltage(raw: u16) -> Reading {
    Reading {
        channel: TELEM_CHANNEL_SELF,
        type_id: LPP_VOLTAGE,
        raw: i64::from(raw),
        divisor: 100,
    }
}

/// The `TELEM_PERM_*` class a record belongs to
fn record_perm(record: &Record) -> u8 {
    match record {
        Record::Scalar(r) if r.channel == TELEM_CHANNEL_SELF && r.type_id == LPP_VOLTAGE => TELEM_PERM_BASE,
        Record::GpsLocation { .. } => TELEM_PERM_LOCATION,
        _ => TELEM_PERM_ENVIRONMENT,
    }
}

/// Encode a telemetry body: `reflected_timestamp(4 LE)` then each record as CayenneLPP.
/// To parse back as telemetry, `readings` must open with the self-voltage record (channel 1, type 0x74).
#[must_use]
pub fn build_telemetry(reflected_timestamp: u32, readings: &[Record]) -> Vec<u8> {
    let mut out = reflected_timestamp.to_le_bytes().to_vec();
    out.extend_from_slice(&encode_records(readings));
    out
}

/// Encode `readings` as bare CayenneLPP bytes (no timestamp), unknown scalar types skipped
#[must_use]
pub fn encode_records(readings: &[Record]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in readings {
        encode_record(&mut out, record);
    }
    out
}

/// Encode `readings` as bare CayenneLPP bytes, skipping the `LOCATION` class
#[must_use]
pub fn encode_records_without_location(readings: &[Record]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in readings.iter().filter(|r| record_perm(r) != TELEM_PERM_LOCATION) {
        encode_record(&mut out, record);
    }
    out
}

/// Append one CayenneLPP record (`channel || type || big-endian value`), compound types by fixed
/// width.
fn encode_record(out: &mut Vec<u8>, record: &Record) {
    match record {
        Record::Scalar(r) => {
            let Some((size, _divisor, _signed)) = lpp_spec(r.type_id) else {
                return; // unknown scalar type: nothing to encode
            };
            out.push(r.channel);
            out.push(r.type_id);
            put_be(out, r.raw, size);
        }
        Record::GpsLocation { channel, lat, lon, alt } => {
            out.push(*channel);
            out.push(LPP_GPS);
            put_be(out, lat.raw, 3);
            put_be(out, lon.raw, 3);
            put_be(out, alt.raw, 3);
        }
        Record::Accel { channel, x, y, z } => {
            out.push(*channel);
            out.push(LPP_ACCELEROMETER);
            put_axes(out, [x, y, z]);
        }
        Record::Gyro { channel, x, y, z } => {
            out.push(*channel);
            out.push(LPP_GYROMETER);
            put_axes(out, [x, y, z]);
        }
        Record::Colour { channel, r, g, b } => {
            out.push(*channel);
            out.push(LPP_COLOUR);
            out.extend_from_slice(&[*r, *g, *b]);
        }
        Record::Polyline {
            channel,
            factor,
            lon,
            lat,
            deltas,
        } => {
            // size is the 1-byte total value width (8-byte base + deltas), dropped on overflow
            let Ok(size) = u8::try_from(POLYLINE_MIN + deltas.len()) else {
                return;
            };
            out.push(*channel);
            out.push(LPP_POLYLINE);
            out.push(size);
            out.push(*factor);
            put_be(out, lon.raw, 3);
            put_be(out, lat.raw, 3);
            out.extend_from_slice(deltas);
        }
    }
}

/// Append three big-endian int16 axes (x, y, z) sharing one width
fn put_axes(out: &mut Vec<u8>, axes: [&Component; 3]) {
    for axis in axes {
        put_be(out, axis.raw, 2);
    }
}

/// Append `value` as its low `size` bytes, big-endian (two's-complement for signed types)
fn put_be(out: &mut Vec<u8>, value: i64, size: usize) {
    let bytes = value.to_be_bytes();
    out.extend_from_slice(&bytes[bytes.len() - size..]);
}

/// True if `body` opens like a telemetry body: a 4-byte tag then the mandatory self-voltage record
fn is_telemetry(body: &[u8]) -> bool {
    // tag(4) + channel(1) + type(1) + a 2-byte voltage value = 8 bytes minimum
    body.len() >= TAG_LEN + 4 && body[TAG_LEN] == TELEM_CHANNEL_SELF && body[TAG_LEN + 1] == LPP_VOLTAGE
}

/// Parse a decrypted RESPONSE body as CayenneLPP telemetry: `reflected_timestamp(4 LE)` then the
/// records, recognized by the mandatory self-voltage record (channel 1, type 0x74).
///
/// # Errors
/// [`ProtoError::Unsupported`] if the body is not a telemetry body.
pub fn parse(body: &[u8]) -> Result<Telemetry, ProtoError> {
    if !is_telemetry(body) {
        return Err(ProtoError::Unsupported);
    }
    let mut r = Reader::new(body);
    let reflected_timestamp = r.u32_le()?;
    let readings = decode_lpp(r.rest());
    if readings.is_empty() {
        return Err(ProtoError::Unsupported);
    }
    Ok(Telemetry {
        reflected_timestamp,
        readings,
    })
}

/// Decode a CayenneLPP record stream into scalar and compound records.
/// Stops at a channel-0 byte (zero-pad / end), an unknown type, or a value past the buffer.
/// Compound and polyline types decode their components.
#[must_use]
pub fn decode_lpp(data: &[u8]) -> Vec<Record> {
    let mut records = Vec::new();
    let mut r = Reader::new(data);
    while let Ok(channel) = r.u8() {
        if channel == 0 {
            break; // channel 0 is the end-of-data / zero-pad marker
        }
        let Ok(type_id) = r.u8() else { break };
        if type_id == LPP_POLYLINE {
            // length-prefixed: a bad size stops the stream, and a valid one advances exactly
            // `size` bytes.
            let Ok(record) = decode_polyline(channel, &mut r) else {
                break;
            };
            records.push(record);
            continue;
        }
        if let Some(width) = compound_width(type_id) {
            // a bad compound stops the stream, otherwise its width is consumed and later records
            // still parse.
            let Ok(value) = r.take(width) else { break };
            if let Some(record) = decode_compound(channel, type_id, value) {
                records.push(record);
            }
            continue;
        }
        let Some((size, divisor, signed)) = lpp_spec(type_id) else {
            break; // unknown type: remaining bytes may be padding
        };
        let Ok(value) = r.take(size) else { break };
        records.push(Record::Scalar(Reading {
            channel,
            type_id,
            raw: be_int(value, signed),
            divisor,
        }));
    }
    records
}

/// One min/max/avg summary from a GET_AVG_MIN_MAX reply: a sensor's channel, type, and aggregates
#[derive(PartialEq, Eq, Debug)]
pub struct MmaRecord {
    pub channel: u8,
    pub type_id: u8,
    pub min: Component,
    pub max: Component,
    pub avg: Component,
}

/// GET_AVG_MIN_MAX record stream limit in bytes, 17 records of a 2-byte type.
/// With the 8 bytes before the records, a flooded PATH reply has 30 bytes left for the return path.
const MMA_RECORDS_MAX: usize = 136;

/// Encode a GET_AVG_MIN_MAX record stream, ending before the first record that would exceed [`MMA_RECORDS_MAX`].
/// Divergence: upstream limits the stream to 8 records instead.
#[must_use]
pub fn encode_mma(records: &[MmaRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in records {
        let Some((size, _divisor, _signed)) = lpp_spec(r.type_id) else {
            continue;
        };
        if out.len() + 2 + 3 * size > MMA_RECORDS_MAX {
            break;
        }
        out.push(r.channel);
        out.push(r.type_id);
        put_be(&mut out, r.min.raw, size);
        put_be(&mut out, r.max.raw, size);
        put_be(&mut out, r.avg.raw, size);
    }
    out
}

/// Decode a GET_AVG_MIN_MAX record stream: `channel(1) | lpp_type(1) | min | max | avg` per record.
/// Stops at a channel-0 byte, an unknown type, or a truncated value.
#[must_use]
pub fn decode_mma(data: &[u8]) -> Vec<MmaRecord> {
    let mut records = Vec::new();
    let mut r = Reader::new(data);
    while let Ok(channel) = r.u8() {
        if channel == 0 {
            break;
        }
        let Ok(type_id) = r.u8() else { break };
        let Some((size, divisor, signed)) = lpp_spec(type_id) else {
            break;
        };
        let (Ok(min), Ok(max), Ok(avg)) = (r.take(size), r.take(size), r.take(size)) else {
            break;
        };
        let comp = |value: &[u8]| Component {
            raw: be_int(value, signed),
            divisor,
        };
        records.push(MmaRecord {
            channel,
            type_id,
            min: comp(min),
            max: comp(max),
            avg: comp(avg),
        });
    }
    records
}

/// On-wire width of a known fixed-width compound CayenneLPP type, or `None` for scalar/unknown
/// types and for the length-prefixed polyline (which has its own size byte).
pub(super) fn compound_width(type_id: u8) -> Option<usize> {
    Some(match type_id {
        LPP_GPS => 9,
        LPP_ACCELEROMETER | LPP_GYROMETER => 6,
        LPP_COLOUR => 3,
        _ => return None,
    })
}

/// Decode a fixed-width compound value into a typed record.
/// `value` is exactly `compound_width(type_id)` bytes.
fn decode_compound(channel: u8, type_id: u8, value: &[u8]) -> Option<Record> {
    match type_id {
        LPP_GPS => Some(Record::GpsLocation {
            channel,
            lat: Component {
                raw: be_int(&value[0..3], true),
                divisor: GPS_LATLON_DIV,
            },
            lon: Component {
                raw: be_int(&value[3..6], true),
                divisor: GPS_LATLON_DIV,
            },
            alt: Component {
                raw: be_int(&value[6..9], true),
                divisor: GPS_ALT_DIV,
            },
        }),
        LPP_ACCELEROMETER => {
            let [x, y, z] = three_axis(value, ACCEL_DIV);
            Some(Record::Accel { channel, x, y, z })
        }
        LPP_GYROMETER => {
            let [x, y, z] = three_axis(value, GYRO_DIV);
            Some(Record::Gyro { channel, x, y, z })
        }
        LPP_COLOUR => Some(Record::Colour {
            channel,
            r: value[0],
            g: value[1],
            b: value[2],
        }),
        _ => None, // only the four compound types above reach here
    }
}

/// Decode the length-prefixed polyline value `size(1) || factor(1) || lon(3) || lat(3) || deltas`.
/// `size` covers its own byte, so the cursor advances exactly `size`.
/// Base lon/lat 1e-4 deg signed, deltas raw.
fn decode_polyline(channel: u8, r: &mut Reader<'_>) -> Result<Record, ProtoError> {
    let size = usize::from(r.u8()?);
    if size < POLYLINE_MIN {
        return Err(ProtoError::BadHeader); // smaller than the mandatory 8-byte base
    }
    // The size byte is consumed, so `size - 1` value bytes remain: factor(1) + lon(3) + lat(3) +
    // deltas.
    let value = r.take(size - 1)?;
    Ok(Record::Polyline {
        channel,
        factor: value[0],
        lon: Component {
            raw: be_int(&value[1..4], true),
            divisor: GPS_LATLON_DIV,
        },
        lat: Component {
            raw: be_int(&value[4..7], true),
            divisor: GPS_LATLON_DIV,
        },
        deltas: value[7..].to_vec(),
    })
}

/// Decode three big-endian signed int16 axes (x, y, z) sharing one divisor, `value` exactly 6 bytes
fn three_axis(value: &[u8], divisor: u16) -> [Component; 3] {
    [
        Component {
            raw: be_int(&value[0..2], true),
            divisor,
        },
        Component {
            raw: be_int(&value[2..4], true),
            divisor,
        },
        Component {
            raw: be_int(&value[4..6], true),
            divisor,
        },
    ]
}

/// CayenneLPP scalar type spec: `(value_size, divisor, signed)`.
/// `None` for compound types (decoded via [`compound_width`]) and unrecognized types.
pub(super) fn lpp_spec(type_id: u8) -> Option<(usize, u16, bool)> {
    Some(match type_id {
        0x00 | 0x01 => (1, 1, false),  // digital input / output
        0x02 | 0x03 => (2, 100, true), // analog input / output, 0.01 signed
        0x64 => (4, 1, false),         // generic sensor
        0x65 => (2, 1, false),         // luminosity, lux
        0x66 => (1, 1, false),         // presence
        0x67 => (2, 10, true),         // temperature, 0.1 C signed
        0x68 => (1, 2, false),         // relative humidity, 0.5%
        0x73 => (2, 10, false),        // barometric pressure, 0.1 hPa
        0x74 => (2, 100, false),       // voltage, 0.01 V
        // Unsigned per the CayenneLPP table, where stock MeshCore wrongly reads it signed
        0x75 => (2, 1000, false), // current, 0.001 A
        0x76 => (4, 1, false),    // frequency, Hz
        0x78 => (1, 1, false),    // percentage
        0x79 => (2, 1, true),     // altitude, m signed
        0x7D => (2, 1, false),    // concentration, ppm
        0x80 => (2, 1, false),    // power, W
        0x82 => (4, 1000, false), // distance, 0.001 m
        0x83 => (4, 1000, false), // energy, 0.001 kWh
        0x84 => (2, 1, false),    // direction, deg
        0x85 => (4, 1, false),    // unix time
        0x8E => (1, 1, false),    // switch, 0/1
        _ => return None,
    })
}

/// Read a big-endian integer of `bytes.len()` bytes, two's-complement sign-extended when `signed`.
/// Only called for scalar types (<= 4 bytes), so the value always fits an `i64`.
pub(super) fn be_int(bytes: &[u8], signed: bool) -> i64 {
    let mut v: i64 = 0;
    for &b in bytes {
        v = (v << 8) | i64::from(b);
    }
    let bits = bytes.len() * 8;
    if signed && bits > 0 && bits < 64 && ((v >> (bits - 1)) & 1) == 1 {
        v -= 1i64 << bits; // two's-complement: subtract 2^bits when the sign bit is set
    }
    v
}

#[cfg(test)]
mod tests;
