//! Voice presets per band: carrier, modulation, codec mode and audio per packet

use super::packet::{OVERHEAD, SIGNAL_BODY_MAX};
use crate::airtime::RadioConfig;
use crate::types::ProtoError;

/// Speech codec and bit rate of a preset, sent as the codec byte of every voice packet
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecMode {
    /// Codec2 at 1200 bit/s, in frames of 40 ms
    Codec2_1200,
    /// Codec2 at 3200 bit/s, in frames of 20 ms
    Codec2_3200,
}

impl CodecMode {
    /// Codec byte of a voice packet
    #[must_use]
    pub const fn wire(self) -> u8 {
        match self {
            CodecMode::Codec2_1200 => 1,
            CodecMode::Codec2_3200 => 2,
        }
    }

    fn from_wire(v: u8) -> Option<CodecMode> {
        match v {
            1 => Some(CodecMode::Codec2_1200),
            2 => Some(CodecMode::Codec2_3200),
            _ => None,
        }
    }

    /// Bit rate in bit/s
    #[must_use]
    pub const fn bit_rate(self) -> u32 {
        match self {
            CodecMode::Codec2_1200 => 1200,
            CodecMode::Codec2_3200 => 3200,
        }
    }
}

/// LoRa bandwidth of a voice channel, with its code in [`VoiceConfig::code`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Bandwidth {
    Khz7_81 = 0,
    Khz10_42 = 1,
    Khz15_63 = 2,
    Khz20_83 = 3,
    Khz31_25 = 4,
    Khz41_67 = 5,
    Khz62_5 = 6,
}

impl Bandwidth {
    /// Bandwidths of the build, narrowest first.
    /// The LR2021 datasheet lists the codes below 31.25 kHz as reserved.
    pub const ALL: &'static [Bandwidth] = &[
        #[cfg(feature = "voice-trial")]
        Bandwidth::Khz7_81,
        #[cfg(feature = "voice-trial")]
        Bandwidth::Khz10_42,
        #[cfg(feature = "voice-trial")]
        Bandwidth::Khz15_63,
        #[cfg(feature = "voice-trial")]
        Bandwidth::Khz20_83,
        Bandwidth::Khz31_25,
        Bandwidth::Khz41_67,
        Bandwidth::Khz62_5,
    ];

    /// Bandwidth in Hz
    #[must_use]
    pub const fn hz(self) -> u32 {
        RadioConfig::bw_hz_from_khz(match self {
            Bandwidth::Khz7_81 => 7,
            Bandwidth::Khz10_42 => 10,
            Bandwidth::Khz15_63 => 15,
            Bandwidth::Khz20_83 => 20,
            Bandwidth::Khz31_25 => 31,
            Bandwidth::Khz41_67 => 41,
            Bandwidth::Khz62_5 => 62,
        })
    }
}

/// Lowest spreading factor of a voice channel
const SF_MIN: u8 = 5;
/// Lowest coding rate denominator of a voice channel
const CR_MIN: u8 = 5;
/// Shortest audio duration per packet in milliseconds, doubled by each step
const AUDIO_MIN_MS: u16 = 160;
/// Longest body in bytes of an audio packet, 1280 ms at 1200 bit/s
pub const MAX_AUDIO_BODY: usize = 192;
/// Highest airtime of an audio packet for live speech, in percent of the audio in it.
/// The rest is time for the channel check and the packets of the peer.
const LIVE_PERCENT: u64 = 85;

/// Setting of a [`VoiceConfig`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigField {
    SpreadingFactor,
    Bandwidth,
    CodingRate,
    Codec,
    PacketAudio,
}

impl ConfigField {
    pub const ALL: [ConfigField; 5] = [
        ConfigField::Bandwidth,
        ConfigField::SpreadingFactor,
        ConfigField::CodingRate,
        ConfigField::Codec,
        ConfigField::PacketAudio,
    ];
}

/// Configuration of a voice channel
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceConfig {
    /// Carrier frequency in Hz
    pub carrier_hz: u32,
    /// Spreading factor, 5 to 12
    pub sf: u8,
    pub bandwidth: Bandwidth,
    /// Coding rate denominator, 5 to 8
    pub cr_denom: u8,
    pub codec: CodecMode,
    /// Duration in milliseconds of the audio in one packet
    pub audio_ms: u16,
}

impl VoiceConfig {
    /// LoRa parameters with explicit header, CRC and the shortest preamble that the datasheet recommends for the
    /// spreading factor.
    #[must_use]
    pub const fn radio(&self) -> RadioConfig {
        RadioConfig {
            sf: self.sf,
            bw_hz: self.bandwidth.hz(),
            cr_denom: self.cr_denom,
            preamble: if self.sf <= 6 { 12 } else { 8 },
            explicit_header: true,
            crc: true,
        }
    }

    /// Length in bytes of the codec frames in one audio packet
    #[must_use]
    pub const fn body_len(&self) -> usize {
        self.codec.bit_rate() as usize * self.audio_ms as usize / 8000
    }

    /// Length in bytes of one audio packet
    #[must_use]
    pub const fn audio_packet_len(&self) -> usize {
        OVERHEAD + self.body_len()
    }

    /// Time on air in microseconds of a voice packet of `packet_len` bytes.
    ///
    /// # Errors
    /// The error of [`RadioConfig::airtime_us`].
    pub fn airtime_us(&self, packet_len: usize) -> Result<u32, ProtoError> {
        self.radio().airtime_us(packet_len)
    }

    fn airtime_ms(&self, packet_len: usize) -> u64 {
        self.airtime_us(packet_len)
            .map_or(0, |us| u64::from(us.div_ceil(1_000)))
    }

    /// Time on air in milliseconds of a packet with the longest body of a [`Signal`](super::Signal)
    #[must_use]
    pub fn signal_ms(&self) -> u64 {
        self.airtime_ms(OVERHEAD + SIGNAL_BODY_MAX)
    }

    /// Whether the channel is fast enough for live speech.
    /// On a slower channel the receiver plays a transmission after its last packet.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.airtime_ms(self.audio_packet_len()) * 100 <= u64::from(self.audio_ms) * LIVE_PERCENT
    }

    /// Time in milliseconds between the audio packets of a transmission
    #[must_use]
    pub fn packet_interval_ms(&self) -> u64 {
        u64::from(self.audio_ms).max(self.airtime_ms(self.audio_packet_len()))
    }

    /// Duration in milliseconds of the speech that `airtime_ms` of airtime transmits in full packets
    #[must_use]
    pub fn speech_ms(&self, airtime_ms: u32) -> u64 {
        let packet_ms = self.airtime_ms(self.audio_packet_len()).max(1);
        u64::from(airtime_ms) / packet_ms * u64::from(self.audio_ms)
    }

    /// Settings without the carrier as sent in a [`PacketKind::Config`](super::PacketKind::Config) packet.
    /// Bits 0 to 2 are the spreading factor minus 5, bits 3 to 5 the [`Bandwidth`], and bits 6 and 7 the coding rate
    /// denominator minus 5.
    /// Bits 8 and 9 are the binary logarithm of the audio length in units of 160 ms, and bits 10 to 15 the codec byte.
    #[must_use]
    pub const fn code(&self) -> u16 {
        let audio = (self.audio_ms / AUDIO_MIN_MS).trailing_zeros() as u16;
        (self.sf - SF_MIN) as u16
            | (self.bandwidth as u16) << 3
            | ((self.cr_denom - CR_MIN) as u16) << 6
            | (audio & 3) << 8
            | (self.codec.wire() as u16) << 10
    }

    /// Configuration on `carrier_hz` with the settings of `code`, `None` if this build does not support them
    #[must_use]
    pub fn from_code(carrier_hz: u32, code: u16) -> Option<VoiceConfig> {
        let bits = |shift: u16, mask: u16| (code >> shift & mask) as u8;
        let bandwidth = bits(3, 7);
        let config = VoiceConfig {
            carrier_hz,
            sf: SF_MIN + bits(0, 7),
            bandwidth: Bandwidth::ALL.iter().copied().find(|b| *b as u8 == bandwidth)?,
            cr_denom: CR_MIN + bits(6, 3),
            codec: CodecMode::from_wire(bits(10, 63))?,
            audio_ms: AUDIO_MIN_MS << bits(8, 3),
        };
        (config.body_len() <= MAX_AUDIO_BODY).then_some(config)
    }

    /// Change `field` to its next higher or lower value, or leave it at the end of its range.
    /// The audio length is halved until the packet of a new codec is short enough.
    pub fn step(&mut self, field: ConfigField, up: bool) {
        let stepped = |value: u8, min: u8, max: u8| {
            if up {
                value.saturating_add(1).min(max)
            } else {
                value.saturating_sub(1).max(min)
            }
        };
        match field {
            ConfigField::SpreadingFactor => self.sf = stepped(self.sf, SF_MIN, 12),
            ConfigField::Bandwidth => {
                let mut all = Bandwidth::ALL.iter();
                let next = if up {
                    all.find(|b| b.hz() > self.bandwidth.hz())
                } else {
                    all.rfind(|b| b.hz() < self.bandwidth.hz())
                };
                self.bandwidth = next.copied().unwrap_or(self.bandwidth);
            }
            ConfigField::CodingRate => self.cr_denom = stepped(self.cr_denom, CR_MIN, 8),
            ConfigField::Codec => {
                self.codec = if up {
                    CodecMode::Codec2_3200
                } else {
                    CodecMode::Codec2_1200
                };
                while self.body_len() > MAX_AUDIO_BODY {
                    self.audio_ms /= 2;
                }
            }
            ConfigField::PacketAudio => {
                let audio_ms = self.audio_ms;
                self.audio_ms = if up {
                    audio_ms * 2
                } else {
                    (audio_ms / 2).max(AUDIO_MIN_MS)
                };
                if self.audio_ms > AUDIO_MIN_MS << 3 || self.body_len() > MAX_AUDIO_BODY {
                    self.audio_ms = audio_ms;
                }
            }
        }
    }
}

/// Voice channel configuration selected by the preset ID of an invite
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preset {
    /// Preset ID byte of an invite
    pub id: u8,
    /// Display name shown on screen
    pub name: &'static str,
    pub config: VoiceConfig,
}

/// Voice rules of one band
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoiceBand {
    /// Lowest mesh carrier in Hz for which calls are offered
    pub mesh_min_hz: u32,
    /// Highest mesh carrier in Hz for which calls are offered
    pub mesh_max_hz: u32,
    /// Highest TX power in dBm
    pub max_tx_dbm: i8,
    /// Airtime limit in milliseconds per hour for mesh and voice together
    pub airtime_ms_per_hour: u32,
    /// Portion of `airtime_ms_per_hour` reserved for mesh traffic in milliseconds
    pub mesh_reserve_ms: u32,
    /// Longest time on air of one packet in milliseconds, or `None` when the band does not cap packet duration
    pub max_packet_ms: Option<u16>,
    /// Presets in the order of their range, shortest first
    pub presets: &'static [Preset],
    /// Default preset ID used when the user does not choose one
    pub default_preset: u8,
}

impl VoiceBand {
    /// Return the preset with ID `id`, or `None` when `id` is not in the band
    #[must_use]
    pub fn preset(&self, id: u8) -> Option<&'static Preset> {
        let presets: &'static [Preset] = self.presets;
        presets.iter().find(|p| p.id == id)
    }

    /// Index of the preset next to `config` in the direction of longer or shorter range.
    /// For settings without a preset the airtime of a control packet is compared.
    #[must_use]
    pub fn neighbour(&self, config: &VoiceConfig, longer: bool) -> usize {
        let last = self.presets.len().saturating_sub(1);
        let signal_ms = config.signal_ms();
        match self.presets.iter().position(|p| p.config == *config) {
            Some(at) if longer => (at + 1).min(last),
            Some(at) => at.saturating_sub(1),
            None if longer => self
                .presets
                .iter()
                .position(|p| p.config.signal_ms() > signal_ms)
                .unwrap_or(last),
            None => self
                .presets
                .iter()
                .rposition(|p| p.config.signal_ms() < signal_ms)
                .unwrap_or(0),
        }
    }
}

pub const PRESET_STANDARD: u8 = 1;
pub const PRESET_BEST_VOICE: u8 = 2;
pub const PRESET_EXTENDED: u8 = 4;
pub const PRESET_MAX_TALK_TIME: u8 = 5;
pub const PRESET_FAR: u8 = 6;
pub const PRESET_VERY_FAR: u8 = 7;
#[cfg(feature = "voice-trial")]
pub const PRESET_MAX_RANGE: u8 = 8;

/// EU voice carrier in Hz, between the client-repeat carrier at 869.495 MHz and the mesh preset at 869.618 MHz
const EU_CARRIER_HZ: u32 = 869_556_000;

/// EU preset with CR 4/5
const fn eu_preset(
    id: u8,
    name: &'static str,
    sf: u8,
    bandwidth: Bandwidth,
    codec: CodecMode,
    audio_ms: u16,
) -> Preset {
    Preset {
        id,
        name,
        config: VoiceConfig {
            carrier_hz: EU_CARRIER_HZ,
            sf,
            bandwidth,
            cr_denom: 5,
            codec,
            audio_ms,
        },
    }
}

/// Voice presets for 869.4 to 869.65 MHz
#[rustfmt::skip]
const EU_PRESETS: &[Preset] = &[
    eu_preset(PRESET_MAX_TALK_TIME, "Max talk time", 5, Bandwidth::Khz62_5, CodecMode::Codec2_1200, 1280),
    eu_preset(PRESET_BEST_VOICE, "Best voice", 5, Bandwidth::Khz62_5, CodecMode::Codec2_3200, 320),
    eu_preset(PRESET_STANDARD, "Standard", 5, Bandwidth::Khz31_25, CodecMode::Codec2_1200, 320),
    eu_preset(PRESET_EXTENDED, "Extended", 6, Bandwidth::Khz31_25, CodecMode::Codec2_1200, 640),
    eu_preset(PRESET_FAR, "Far", 8, Bandwidth::Khz31_25, CodecMode::Codec2_1200, 1280),
    eu_preset(PRESET_VERY_FAR, "Very far", 10, Bandwidth::Khz31_25, CodecMode::Codec2_1200, 1280),
    #[cfg(feature = "voice-trial")]
    eu_preset(PRESET_MAX_RANGE, "Max range", 10, Bandwidth::Khz7_81, CodecMode::Codec2_1200, 1280),
];

/// Voice rules per band, currently only the EU band at 500 mW e.r.p. and 10% hourly duty cycle
pub static BANDS: [VoiceBand; 1] = [VoiceBand {
    mesh_min_hz: 869_400_000,
    mesh_max_hz: 869_650_000,
    max_tx_dbm: 27,
    airtime_ms_per_hour: 360_000,
    mesh_reserve_ms: 120_000,
    max_packet_ms: None,
    presets: EU_PRESETS,
    default_preset: PRESET_STANDARD,
}];

/// The band entry for a node whose mesh carrier is `mesh_carrier_hz`, `None` when calls are not offered there
#[must_use]
pub fn band_for(mesh_carrier_hz: u32) -> Option<&'static VoiceBand> {
    BANDS
        .iter()
        .find(|b| (b.mesh_min_hz..=b.mesh_max_hz).contains(&mesh_carrier_hz))
}
