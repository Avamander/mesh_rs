//! Protocol abstraction used by the node engine.
//!
//! The engine is generic over [`MeshProtocol`].
//! A startup `match` selects the protocol and uses static dispatch through monomorphization rather than `dyn`.

use alloc::vec::Vec;

use crate::airtime::Modem;
use crate::types::{
    Action, ChannelReader, DedupKey, GnssReader, Instant, ProtoError, RxDedup, RxMeta, SeenSet, SupplyReader, TimeTier,
    TxFailure, TxTag,
};

/// A native mesh protocol implementation
pub trait MeshProtocol: Sized {
    /// Parsed, pre-decrypt frame (header + path + ciphertext/MAC)
    type Packet;
    /// Retained node state (contacts and path cache for MeshCore)
    type State;
    /// Local node keys and identity
    type Identity;
    type Config;
    /// Command from the app to the mesh (e.g. send text)
    type Command;
    /// Event from the mesh to the app (decoded inbound traffic and state changes)
    type Event;

    fn new(id: Self::Identity, cfg: Self::Config) -> (Self, Self::State);

    /// Update wall-clock time (Unix epoch seconds), separate from the engine's monotonic `now`
    fn set_wall_clock(&mut self, _unix_secs: u32) {}

    /// Whether the driver can read contacts absent from the resident table, so a miss requests the
    /// record from the driver.
    fn set_cold_contacts(&mut self, _on: bool) {}

    /// Number of contacts in the driver's store, so enumeration reports the full set rather than
    /// the resident window.
    fn set_stored_contacts(&mut self, _n: usize) {}

    /// Whether the driver reports the key-up or failure of every transmitted frame, so the protocol tracks its sends
    /// for [`note_tx_outcome`](Self::note_tx_outcome).
    fn set_tx_outcomes(&mut self, _on: bool) {}

    /// Seed the PRNG used for request random blobs from the driver's random source.
    /// When unseeded, the sequence repeats across boots.
    fn seed_entropy(&mut self, _seed: u64) {}

    /// Whether the driver applies wire-commanded clock updates, so clock-set commands are accepted
    fn set_clock_settable(&mut self, _on: bool) {}

    /// Source tier of the driver's wall clock, updated when the source changes
    fn set_clock_tier(&mut self, _tier: TimeTier) {}

    /// State of the front end's switchable receive-path gain, `None` when the board has no switch
    fn set_fem_rxgain(&mut self, _state: Option<bool>) {}

    /// Install the channel observation reader for CLI readbacks
    fn set_channel_readback(&mut self, _read: Option<ChannelReader>) {}

    /// Install the GNSS receiver link counter reader for `gps diag`
    fn set_gnss_readback(&mut self, _read: Option<GnssReader>) {}

    /// Install the board handler for receiver hardware subcommands of `gps`/`gnss`
    fn set_gnss_control(&mut self, _control: Option<crate::GnssController>) {}

    /// Install the board supply reader for the `power` CLI command
    fn set_supply_readback(&mut self, _read: Option<SupplyReader>) {}

    /// Install the board identity reader for the `board` CLI command
    fn set_board_readback(&mut self, _read: Option<fn() -> &'static str>) {}

    /// Install the board identify-line reader for the `identify` CLI command
    fn set_identify_readback(&mut self, _read: Option<fn() -> &'static str>) {}

    /// Install the host reboot-support check consulted by the `reboot` CLI command
    fn set_reboot_served(&mut self, _served: Option<fn() -> bool>) {}

    /// Install the board power-off check consulted by the `poweroff` CLI command
    fn set_power_off_served(&mut self, _served: Option<fn() -> bool>) {}

    /// Install the RTC time check consulted by the `poweroff <minutes>` CLI command
    #[cfg(feature = "rtc-wake")]
    fn set_wake_alarm_ready(&mut self, _ready: Option<fn() -> bool>) {}

    /// Install the board check consulted by the `start ota` and `ota coded` CLI commands
    fn set_ota_dfu(&mut self, _check: Option<crate::DfuCheck>) {}

    /// Install the handler for `set` and `get` lines from a remote admin that name a board setting
    fn set_board_settings(&mut self, _handler: Option<crate::BoardSettings>) {}

    /// Install the handler for the `start ota` CLI command on a board that downloads its own firmware
    fn set_start_ota(&mut self, _start: Option<crate::StartOta>) {}

    /// Set the login server's passwords (`None` disables the credential)
    #[cfg(feature = "meshcore")]
    fn set_login(&mut self, _passwords: crate::proto::meshcore::login::LoginPasswords) {}

    /// The node's radio preset, or `None` for an interface without a modelled radio (companion,
    /// observer, or mock).
    fn radio(&self) -> Option<Modem> {
        None
    }

    /// The node's configured region names (flood scopes), for the observer's own-node scope join
    fn region_names(&self) -> impl Iterator<Item = &[u8]> {
        core::iter::empty()
    }

    /// Coordinates included in self-adverts
    #[cfg(feature = "meshcore")]
    fn advert_loc_policy(&self) -> crate::proto::meshcore::AdvertLocPolicy {
        crate::proto::meshcore::AdvertLocPolicy::None
    }

    /// Seconds between outbound time requests to a clock tower, or `0` when disabled
    fn clock_tower_interval_secs(&self) -> u32 {
        0
    }

    /// Settings whose live values differ from defaults, each as the CLI command that restores it
    fn config_diff(&self) -> Vec<alloc::string::String> {
        Vec::new()
    }

    /// Short summary of an outbound frame for dry-run TX logging, by default its byte length
    fn describe_out_frame(bytes: &[u8]) -> alloc::string::String {
        alloc::format!("{} bytes", bytes.len())
    }

    /// Set the node's radio preset, which determines airtime-scaled protocol timing
    fn set_radio(&mut self, _radio: Modem) {}

    /// Parse a raw post-PHY frame (no decryption yet).
    ///
    /// # Errors
    /// Returns [`ProtoError`] if the bytes are not a valid frame for this protocol.
    fn parse(&self, frame: &[u8], meta: Option<&RxMeta>) -> Result<Self::Packet, ProtoError>;

    /// Key used to suppress duplicates (the payload hash for MeshCore)
    fn dedup_key(&self, pkt: &Self::Packet) -> DedupKey;

    /// Record a parsed frame dropped by the engine's dedup ring before [`ingest`](Self::ingest).
    /// Protocols that track link stats count it here, including echoes of locally originated floods (the
    /// "Heard N" count).
    fn note_duplicate(&mut self, _pkt: &Self::Packet, _st: &mut Self::State, _out: &mut Vec<Action<Self::Event>>) {}

    /// Optional diagnostic event for a raw frame, produced before parse and dedup.
    /// MeshCore returns a raw-RX-log event forwarded to the companion app.
    fn rx_log_event(&self, _frame: &[u8], _meta: Option<&RxMeta>) -> Option<Self::Event> {
        None
    }

    /// Record a transmitted frame (flood or direct) with `airtime_us` on air for protocol link
    /// stats. Reported at key-up because a built frame can still be dropped before transmission.
    fn note_tx_sent(&mut self, _is_flood: bool, _airtime_us: u32, _st: &mut Self::State) {}

    /// Record completed transmit airtime at `now` for rolling channel-utilization estimates
    fn note_tx_airtime(&mut self, _airtime_us: u32, _now: Instant) {}

    /// Record a locally originated frame's estimated airtime at `now` so relay QoS debits surplus tokens
    fn note_local_tx(&mut self, _airtime_us: u32, _now: Instant) {}

    /// Record driver-detected error flags (MeshCore's `ERR_EVENT_*` bits) for protocol link stats
    fn note_err_events(&mut self, _flags: u16, _st: &mut Self::State) {}

    /// Record `ERR_EVENT_*` bits of the reset into this boot, reported in every GET_STATUS reply
    fn note_boot_err_events(&mut self, _flags: u16, _st: &mut Self::State) {}

    /// Record the key-up completion of the frame with hash `tag` ([`tx_tag`](crate::types::tx_tag)).
    /// Protocols that anchor retransmit deadlines at key-up re-arm here.
    fn note_tx_done(&mut self, _st: &mut Self::State, _tag: TxTag, _now: Instant) {}

    /// Record the key-up (`Ok`) or the failure of the frame with hash `tag`, ending the own send that built it
    fn note_tx_outcome(
        &mut self,
        _st: &mut Self::State,
        _tag: TxTag,
        _result: Result<(), TxFailure>,
        _out: &mut Vec<Action<Self::Event>>,
    ) {
    }

    /// Reserve capacity for `additional` contacts before a bulk restore
    fn reserve_contacts(&self, _st: &mut Self::State, _additional: usize) {}

    /// Dedup key to record for an own outbound FLOOD `frame` so its echo is suppressed.
    /// Returns `None` for an unparseable frame or a DIRECT send, whose key would pre-suppress the
    /// addressed return.
    fn own_flood_dedup_key(&self, _frame: &[u8]) -> Option<DedupKey> {
        None
    }

    /// Decrypt, update state, and emit [`Action`]s into `out`.
    /// `dedup` contains this copy's key and which stages an earlier copy already completed, and the returned
    /// [`SeenSet`] records what this copy completes.
    /// Dispatch and forwarding are tracked separately so a frame not forwarded on first receipt (such as a DIRECT frame
    /// not routed via this node, or a gate-blocked flood) can still be forwarded if a later copy arrives on a valid
    /// path.
    fn ingest(
        &mut self,
        pkt: Self::Packet,
        meta: Option<&RxMeta>,
        st: &mut Self::State,
        now: Instant,
        out: &mut Vec<Action<Self::Event>>,
        dedup: RxDedup,
    ) -> SeenSet;

    /// Ingest a first copy when the caller does not have prior dedup state
    fn ingest_first(
        &mut self,
        pkt: Self::Packet,
        meta: Option<&RxMeta>,
        st: &mut Self::State,
        now: Instant,
        out: &mut Vec<Action<Self::Event>>,
    ) -> SeenSet {
        let dedup = RxDedup::first(self.dedup_key(&pkt));
        self.ingest(pkt, meta, st, now, out, dedup)
    }

    /// Build outbound frame(s) for an application command.
    ///
    /// # Errors
    /// Returns [`ProtoError`] if the command cannot be built (e.g. unknown destination).
    fn build(
        &mut self,
        cmd: Self::Command,
        st: &mut Self::State,
        now: Instant,
        out: &mut Vec<Action<Self::Event>>,
    ) -> Result<(), ProtoError>;

    /// Run time-based work (ACK retransmit, advert interval, path discovery, expiry)
    fn tick(&mut self, st: &mut Self::State, now: Instant, out: &mut Vec<Action<Self::Event>>);

    /// Next deadline at which [`tick`](Self::tick) should run, if any (the engine arms one timer to
    /// the minimum).
    fn next_deadline(&self, st: &Self::State) -> Option<Instant>;

    /// Convert a fetch-and-resume event into the command that completes the request with no data,
    /// for a RAM-only driver with no backing store. Non-fault events are returned in `Err`.
    fn resume_without_fetch(&self, ev: Self::Event) -> Result<Self::Command, Self::Event> {
        Err(ev)
    }
}
