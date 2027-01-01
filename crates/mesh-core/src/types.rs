//! Shared value types used across the engine and protocols

use alloc::vec::Vec;

/// Monotonic time in milliseconds supplied by the driver
pub type Instant = u64;

/// Duration in milliseconds
pub type Millis = u64;

/// Opaque identifier for a transport instance (one radio / socket / pipe), assigned by the host
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct TransportId(pub u16);

/// Link-layer receive metadata captured by the PHY/transport, each reading `None` when it was not measured
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct RxMeta {
    pub rssi_dbm: Option<i16>,
    pub snr_db: Option<f32>,
    /// Carrier frequency error in Hz, `None` when the radio does not measure it or the read failed
    pub freq_err_hz: Option<i32>,
}

/// Channel and traffic counters published by a radio loop, installed via
/// [`MeshProtocol::set_channel_readback`].
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct ChannelReadback {
    /// Hardware CAD support exposed by this driver: `None` when CAD admin readback and tuning are unsupported,
    /// `Some(false)` when compiled without hardware CAD, and `Some(true)` when hardware CAD is enabled.
    pub hardware_cad: Option<bool>,
    /// The ambient CAD calibration, `None` until a radio loop has published one
    pub cad: Option<CadReadback>,
    /// The noise floor estimate in dBm, `None` before it converged
    pub noise_floor_dbm: Option<i16>,
    /// Frames accepted for transmit and still waiting
    pub tx_queue_len: u16,
    /// Receptions the radio rejected or failed to read, upstream's `recv_errors`
    pub recv_errors: u32,
    /// Frames held on a high RSSI read
    pub rssi_busy: u32,
    /// Frames held on a preamble with no packet behind it
    pub preamble_busy: u32,
    /// Frames held on a busy CAD result
    pub cad_busy: u32,
    /// Receiver re-initialisations triggered on LBT busy timeout before forcing transmit
    pub recoveries: u32,
    /// Frames transmitted after the LBT busy timeout
    pub forced: u32,
    /// Bitmask (`1 << class_idx`) of QoS relay classes currently backlogged in the radio TX queue
    #[cfg(feature = "repeater")]
    pub qos_queued_mask: u8,
    /// Ambient channel utilization (`0..=1000` per-mille) measured over the radio loop's rolling 60 s window
    #[cfg(feature = "repeater")]
    pub chutil_permille: u16,
}

/// The ambient CAD calibration as a radio loop last published it
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct CadReadback {
    /// Steps added to the chip's base detPeak
    pub offset: u8,
    /// The offset is held by the operator rather than learned
    pub pinned: bool,
    /// Busy probe results in the window being filled
    pub hits: u8,
    /// Probes in the window being filled
    pub count: u8,
}

/// A reader of [`ChannelReadback`], installed by the driver whose radio loop publishes it
pub type ChannelReader = fn() -> ChannelReadback;

/// Board power-supply telemetry returned by the [`MeshProtocol::set_supply_readback`] callback
/// (`None` indicates a measurement the board does not provide).
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct SupplyReadback {
    /// Battery voltage in mV, or `None` before the first sample
    pub battery_mv: Option<u16>,
    /// Whether USB power is present
    pub usb: Option<bool>,
    /// Whether a solar charger is supplying power
    pub solar_charger: Option<bool>,
    /// Whether the node is running on external power rather than its battery
    pub external: Option<bool>,
    /// Whether the battery is currently charging
    pub charger: Option<bool>,
}

/// Reader of [`SupplyReadback`] installed by the board's supply driver
pub type SupplyReader = fn() -> SupplyReadback;

/// Link counters and power state from a GNSS receiver's driver, installed via
/// [`MeshProtocol::set_gnss_readback`]. Ages are milliseconds, `None` until the event first occurs.
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct GnssReadback {
    /// The operator holds the receiver off (`gps off`)
    pub held_off: bool,
    /// The last request to the receiver was to run
    pub requested: bool,
    /// The receiver has its supply
    pub enabled: bool,
    /// Bytes read from the receiver's UART
    pub uart_bytes: u32,
    pub uart_age_ms: Option<u32>,
    /// NMEA sentences whose checksum verified
    pub nmea_ok: u32,
    /// NMEA sentences whose checksum failed
    pub nmea_bad: u32,
    /// Age of the last NMEA sentence whose checksum verified
    pub nmea_age_ms: Option<u32>,
    /// Satellites in the last solution
    pub satellites: u8,
    /// The running receiver currently reports a fix
    pub fix: bool,
    /// Age of the last GGA or RMC sentence with a valid fix
    pub fix_age_ms: Option<u32>,
    /// Times the receiver was powered up
    pub starts: u32,
    /// Times the receiver was powered down
    pub stops: u32,
    /// Seconds between periodic acquisitions, `None` while the receiver runs continuously
    pub period_secs: Option<core::num::NonZeroU32>,
    /// Seconds until the next periodic acquisition, `None` while none is scheduled
    pub next_secs: Option<u32>,
    /// A switch on the case cuts the receiver's supply
    pub hw_switch_off: bool,
    /// Position of the last fix, in 1e-6 degrees
    pub last_fix: Option<(i32, i32)>,
    /// Satellites the last fix used
    pub fix_sats: u8,
    /// The current solution's dimensions: 0 none, 2 or 3
    pub fix_kind: u8,
    /// Satellites in view, summed across constellations
    pub sats_visible: u8,
    /// Horizontal dilution of precision of the current fix, scaled by 100
    pub hdop_e2: Option<u16>,
    /// The link's UART rate, where the driver reports it
    pub baud: Option<u32>,
    /// Time the powered receiver has been acquiring since it last started
    pub acq_age_ms: Option<u32>,
    /// Time from a start to its first fix, for the last start that had one and the slowest
    pub ttff_last_ms: Option<u32>,
    pub ttff_max_ms: Option<u32>,
    /// Consecutive starts that reached a fix, or that stopped without one
    pub fixes_in_row: u32,
    pub misses_in_row: u32,
    /// Receiver model string, empty until a product-ID query completes
    pub model: GnssModel,
    /// Satellites with valid ephemeris in the stored assistance snapshot, `None` with no snapshot
    pub nav_svs: Option<u8>,
}

/// A receiver's model name, cut to fit inline so the readback is `Copy`
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct GnssModel {
    bytes: [u8; GnssModel::CAP],
    len: u8,
}

impl GnssModel {
    pub const CAP: usize = 16;

    /// As much of `name` as fits, cut on a char boundary
    #[must_use]
    pub fn new(name: &str) -> GnssModel {
        let mut model = GnssModel::default();
        for c in name.chars() {
            let mut buf = [0u8; 4];
            let encoded = c.encode_utf8(&mut buf).as_bytes();
            let at = usize::from(model.len);
            let Some(dst) = model.bytes.get_mut(at..at + encoded.len()) else {
                break;
            };
            dst.copy_from_slice(encoded);
            model.len += encoded.len() as u8;
        }
        model
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .unwrap_or("")
    }
}

/// A reader of [`GnssReadback`], `None` while the board has no receiver running
pub type GnssReader = fn() -> Option<GnssReadback>;

/// A `gps`/`gnss` subcommand that drives the receiver hardware, parsed by the engine and carried
/// out by the board through its [`GnssController`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GnssHwCommand {
    On,
    Off,
    /// Sync the clock from the receiver's next time report
    Sync,
    /// Read or set the acquisition period, `0` continuous (`period [<dur>]`)
    Period(GnssDuration),
    /// Read or set the first fix limit, `0` no limit (`firstfix [<dur>]`)
    FirstFix(GnssDuration),
    /// One acquisition now, `sync` also syncing the clock from it (`once [-s]`)
    Once {
        sync: bool,
    },
}

/// Duration argument for a GNSS schedule subcommand, in seconds
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GnssDuration {
    Read,
    Set(u32),
    /// Not `<n>[s|m|h|d]`, or out of `u32` seconds range
    Invalid,
}

/// Board callback for [`GnssHwCommand`], returning the console response string.
/// The callback applies the command live and persists the setting.
pub type GnssController = fn(GnssHwCommand) -> alloc::string::String;

/// Board handler of `start ota` that installs the firmware its update channel offers, returning the reply
pub type StartOta = fn() -> alloc::string::String;

/// Board handler of a remote admin's `set` or `get` line that the node CLI does not recognize.
/// It returns the reply, or `None` when the board has no such setting.
pub type BoardSettings = fn(&str) -> Option<alloc::string::String>;

/// PHY on which the bootloader advertises BLE DFU
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DfuPhy {
    OneM,
    Coded,
}

/// Board check for a reboot into BLE DFU, where `Err` is the reply that refuses the command
pub type DfuCheck = fn(DfuPhy) -> Result<(), &'static str>;

/// Priority tier of a node's wall-clock source, encoded as a single byte in mesh time replies so
/// a requester can accept or reject the reported time by tier.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum TimeTier {
    /// No source has set the clock, which reads from the build epoch
    #[default]
    Unset = 0,
    /// Entered manually by the operator
    Manual = 1,
    /// Restored from a retained-RAM checkpoint across a warm boot
    Restored = 2,
    /// Set from another node's mesh time reply
    Mesh = 3,
    /// Set by a connected companion app
    App = 4,
    /// Synchronized from a network time server
    Network = 5,
    /// Synchronized from a GNSS fix
    Gnss = 6,
}

impl TimeTier {
    /// Decodes a wire tier byte, mapping unknown values to `Unset`
    #[must_use]
    pub fn from_u8(v: u8) -> TimeTier {
        match v {
            1 => TimeTier::Manual,
            2 => TimeTier::Restored,
            3 => TimeTier::Mesh,
            4 => TimeTier::App,
            5 => TimeTier::Network,
            6 => TimeTier::Gnss,
            _ => TimeTier::Unset,
        }
    }
}

/// Dedup key for a parsed packet.
/// Each protocol chooses what to hash (MeshCore hashes the payload), so forwarders that change path
/// bytes don't defeat dedup.
#[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
pub struct DedupKey(pub u64);

/// Correlation tag of a transmitted frame's exact bytes, reported with
/// [`TxDone`](crate::engine::Input::TxDone) so the protocol anchors its retransmit deadline at
/// key-up.
/// Emitter and radio task both compute it with [`tx_tag`].
/// On a collision the deadline of that entry is only anchored at build time.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct TxTag(pub u32);

/// The [`TxTag`] of a frame: truncated SHA-256 over the raw bytes, pure and parse-free
#[must_use]
pub fn tx_tag(bytes: &[u8]) -> TxTag {
    let digest = crate::crypto::sha256(&[bytes]);
    TxTag(u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]))
}

/// Reason a frame handed to a transport did not key up, reported with
/// [`TxFailed`](crate::engine::Input::TxFailed).
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TxFailure {
    /// The CAD or key-up overran its bound, and the radio was re-initialised
    Timeout,
    /// The radio returned an error for the CAD or key-up
    Hardware,
    /// The duty-cycle budget or a busy channel held the frame past its limit, or the transmit queue was full
    Deferred,
    /// The radio was not ready to transmit when the frame reached it
    NotTransmitting,
}

impl core::fmt::Display for TxFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            TxFailure::Timeout => "transmit timed out",
            TxFailure::Hardware => "radio error",
            TxFailure::Deferred => "no airtime to send it",
            TxFailure::NotTransmitting => "radio is not transmitting",
        })
    }
}

/// Recent dedup keys retained, evicting least-recently-seen once full.
/// In practice this count, not the TTL, limits how long a duplicate is detected.
/// It must exceed the number of packets between a flood and its multi-hop echo, or a still-live key is
/// evicted and that echo re-forwarded.
/// Re-exported from [`crate::budget`] so a protocol can set its echo-suppression window to the same
/// value without depending on the engine.
pub(crate) use crate::budget::DEDUP_CAPACITY;

/// Dedup kind that a mark or check refers to.
/// Dispatch and forwarding dedup separately, so a packet already delivered can still be relayed when a
/// copy with a better path arrives.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SeenRole {
    /// Handled locally: delivered to the app, consumed, or rejected
    Dispatch,
    /// Relayed onward (or deliberately not, for a consumed packet)
    Forward,
}

/// The kinds of dedup a packet is recorded under.
/// As an input of `ingest` it is what earlier copies recorded, and as the return value it is what this
/// copy newly records.
#[derive(Copy, Clone, Default, Eq, PartialEq, Debug)]
pub struct SeenSet {
    pub dispatch: bool,
    pub forward: bool,
}

/// Snapshot of a single deduplication entry for persistence across reboots
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct DedupSeen {
    pub key: DedupKey,
    /// Time between the key's last sighting and the snapshot, so ages restore against the new clock
    pub age_ms: u64,
    pub roles: SeenSet,
}

/// The dedup context of one arriving copy of a packet, as `ingest` takes it
#[derive(Copy, Clone, Debug)]
pub struct RxDedup {
    /// The copy's dedup key, passed in so the handler reuses it instead of re-hashing the payload
    pub key: DedupKey,
    /// Roles an earlier copy of `key` already recorded, so this copy skips the completed work
    pub already: SeenSet,
}

impl RxDedup {
    /// The context of a first copy: no earlier copy has been dispatched or forwarded
    #[must_use]
    pub fn first(key: DedupKey) -> RxDedup {
        RxDedup {
            key,
            already: SeenSet::default(),
        }
    }
}

/// The role this node plays on a given transport. Only `Native` participates directly in the mesh
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum NodeMode {
    /// Direct radio access with reception and transmission, where this crate handles identity,
    /// cryptography, and routing (for example, SPI LoRa).
    Native,
    /// Raw-PHY, RX-only: decrypt and track but never transmit (for example, SDR)
    ListenOnly,
    /// The companion firmware acts as the node, and this crate acts as a client or bridge
    Companion,
}

/// Capability flags advertised by a transport, used for orchestration and to reject operations a
/// transport does not support.
#[derive(Copy, Clone, Eq, PartialEq, Default, Debug)]
pub struct Caps(u8);

impl Caps {
    pub const RX: Caps = Caps(0b0001);
    pub const TX: Caps = Caps(0b0010);
    pub const RAW_PHY: Caps = Caps(0b0100);
    pub const CLIENT: Caps = Caps(0b1000);

    /// True if `self` has all the bits set in `other`
    #[must_use]
    pub const fn contains(self, other: Caps) -> bool {
        self.0 & other.0 == other.0
    }
}

impl core::ops::BitOr for Caps {
    type Output = Caps;
    fn bitor(self, rhs: Caps) -> Caps {
        Caps(self.0 | rhs.0)
    }
}

/// Transmit priority class, ordered most-urgent first (`Ack` < `Data` < `Advert`).
/// The TX queue serves higher priority first, so a queued advert cannot starve an ACK or data frame.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug)]
pub enum TxPriority {
    Ack,
    Data,
    Advert,
}

/// The wait a frame takes at the head of its band before key-up
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub enum TxPacing {
    /// Originated here: a flood takes a random delay from the flood contention window, a direct
    /// frame a fixed hold.
    #[default]
    Origin,
    /// Relayed: a random retransmit delay from the route's flood or direct window, then `after_ms` more
    Relay { after_ms: u16 },
    /// Reply that several nodes send to the same request: a random delay from a window four times the flood window
    Contend,
    /// A fixed hold with no random draw
    Hold { ms: u16 },
}

/// Relay QoS metadata carried on an [`OutFrame`] for class-aware queueing, adaptive pacing, and refunds
#[cfg(feature = "repeater")]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub struct OutQos {
    /// Transmit queue band (`Local` for frames originated by this node)
    pub band: mesh_qos::TxBand,
    /// Hop count of the forwarded frame, used for hop-ordered flood tie-breaking
    pub hops: u8,
    /// Path hash byte width (`1..=3`), used by Direct fast turnaround pacing
    pub hash_size: u8,
    /// Frame admitted via HTB surplus borrowing, triggering pacing stretch when adaptive pacing is active
    pub borrowed: bool,
    /// True when QoS admission debited class tokens for this frame and may refund them if dropped before TX
    pub admitted: bool,
}

/// A frame ready to transmit, with `prio` ordering the transport's TX queue
#[derive(Clone, Debug)]
pub struct OutFrame {
    pub bytes: Vec<u8>,
    pub prio: TxPriority,
    pub pacing: TxPacing,
    /// The flood dedup key to record so this frame's echo is suppressed, when the emitter has it.
    /// `None` means the engine derives it from the bytes, always `None` for DIRECT frames.
    pub dedup_key: Option<DedupKey>,
    /// Class-aware scheduling and adaptive pacing metadata (`TxBand::Local` by default)
    #[cfg(feature = "repeater")]
    pub qos: OutQos,
}

impl OutFrame {
    #[must_use]
    pub fn new(bytes: Vec<u8>, prio: TxPriority) -> OutFrame {
        OutFrame {
            bytes,
            prio,
            pacing: TxPacing::Origin,
            dedup_key: None,
            #[cfg(feature = "repeater")]
            qos: OutQos::default(),
        }
    }

    #[must_use]
    pub fn with_pacing(mut self, pacing: TxPacing) -> OutFrame {
        self.pacing = pacing;
        self
    }

    /// Attach the precomputed flood dedup key, sparing the engine a re-parse + re-hash of the bytes
    #[must_use]
    pub fn with_dedup_key(mut self, key: DedupKey) -> OutFrame {
        self.dedup_key = Some(key);
        self
    }

    /// Attach relay QoS band, hop count, hash width, borrowing hint, and refund eligibility
    #[cfg(feature = "repeater")]
    #[must_use]
    pub fn with_qos(mut self, qos: OutQos) -> OutFrame {
        self.qos = qos;
        self
    }
}

/// Destination the supervisor sends an outbound frame to
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum TxTarget {
    /// All transports bound to the originating interface, including the one a frame arrived on: a
    /// relay must go back out the receiving radio, and every listener drops the echo as a
    /// duplicate.
    Broadcast,
    /// One specific transport
    Unicast(TransportId),
}

/// Protocol-level action emitted by [`MeshProtocol`] handlers, parameterized by the event type `E`
pub enum Action<E> {
    /// Deliver a decoded message up to the app / API servers
    Deliver(E),
    /// Rebroadcast (managed flooding / repeat), out on every transport including the receiving
    /// radio.
    Rebroadcast(OutFrame),
    /// Synthesize a new frame (ACK, path-discovery reply, advert, …)
    Reply(OutFrame),
}

/// Errors from parsing / crypto / protocol handling
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ProtoError {
    Truncated,
    BadHeader,
    BadMac,
    Decrypt,
    Unsupported,
    Other(&'static str),
}

impl core::fmt::Display for ProtoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ProtoError::Truncated => "truncated frame",
            ProtoError::BadHeader => "bad header",
            ProtoError::BadMac => "MAC verification failed",
            ProtoError::Decrypt => "decryption failed",
            ProtoError::Unsupported => "unsupported",
            ProtoError::Other(m) => m,
        })
    }
}

impl core::error::Error for ProtoError {}
