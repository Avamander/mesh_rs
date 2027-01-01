//! Observer settings stored in fixed-capacity fields for allocation-free reads and updates

use heapless::Vec;

use crate::policy::{PublishPolicy, TxPublish};
use crate::survey::DEFAULT_PERIOD_SECS;

/// Maximum broker hostname or address length in bytes
pub const HOST_MAX: usize = 64;
/// Maximum `{iata}` length in bytes
pub const IATA_MAX: usize = 8;
/// Maximum `origin` length in bytes
pub const ORIGIN_MAX: usize = 32;
/// Maximum topic template length in bytes
pub const TEMPLATE_MAX: usize = 96;
/// Maximum username length in bytes
pub const USERNAME_MAX: usize = 48;
/// Maximum password length in bytes
pub const PASSWORD_MAX: usize = 64;
/// Maximum JWT audience length in bytes
pub const AUDIENCE_MAX: usize = 64;

/// Default broker port, the IANA `mqtt` port
pub const DEFAULT_PORT: u16 = 1883;

/// Broker that receives the `owner` message, the neighbour survey and repeater QoS telemetry by default
pub const FULL_REPORT_HOST: &str = "mqtt.meshcore.ee";

/// Whether `host` is [`FULL_REPORT_HOST`], ignoring case
#[must_use]
pub fn is_full_report_host(host: &[u8]) -> bool {
    host.eq_ignore_ascii_case(FULL_REPORT_HOST.as_bytes())
}

/// Observer destination and publication settings.
/// String fields store the bytes entered by the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Broker hostname or address, empty to disable the uplink
    pub host: Vec<u8, HOST_MAX>,
    pub port: u16,
    /// Location code for the `{iata}` level of the topic
    pub iata: Vec<u8, IATA_MAX>,
    /// Message `origin`, falling back to the node name when empty
    pub origin: Vec<u8, ORIGIN_MAX>,
    /// Topic template, empty to use [`crate::DEFAULT_TEMPLATE`]
    pub template: Vec<u8, TEMPLATE_MAX>,
    /// Broker username, empty for an anonymous broker
    pub username: Vec<u8, USERNAME_MAX>,
    pub password: Vec<u8, PASSWORD_MAX>,
    /// JWT audience of the broker.
    /// A nonempty value selects a token signed with the node identity key instead of `username` and `password`.
    pub audience: Vec<u8, AUDIENCE_MAX>,
    /// Publish `status` messages
    pub status: bool,
    /// Publish `packets` messages, without which `rx` and `tx` have no effect
    pub packets: bool,
    /// Publish received frames
    pub rx: bool,
    /// Transmitted frames to publish: `0` for none, `1` for adverts only, `2` for all
    pub tx: u8,
    /// Seconds between `status` messages
    pub status_interval_secs: u32,
    /// Seconds between neighbour survey passes, `0` to disable the survey
    pub neighbours_secs: u32,
    /// Public key of the account that owns the observer, sent as the `owner` claim of the login token
    pub owner: Option<[u8; 32]>,
    /// Publish `owner` in the retained `owner` message, by default only to [`FULL_REPORT_HOST`]
    pub owner_publish: Option<bool>,
    /// Include repeater QoS telemetry in `status` messages, by default only to [`FULL_REPORT_HOST`]
    #[cfg(feature = "repeater")]
    pub qos: Option<bool>,
}

impl Settings {
    /// Whether the topic template contains `{iata}` and `iata` is not a valid topic level
    #[must_use]
    pub fn needs_iata(&self) -> bool {
        let template = match self.template.as_slice() {
            [] => crate::DEFAULT_TEMPLATE.as_bytes(),
            template => template,
        };
        template.windows(6).any(|w| w == b"{iata}") && !crate::topic::is_topic_level(&self.iata)
    }

    /// Default of `owner_publish` and `qos` for the configured broker
    #[must_use]
    pub fn full_report(&self) -> bool {
        is_full_report_host(&self.host)
    }

    /// `owner_publish`, or its default for the broker when unset
    #[must_use]
    pub fn publishes_owner(&self) -> bool {
        self.owner_publish.unwrap_or_else(|| self.full_report())
    }

    /// `qos`, or its default for the broker when unset
    #[cfg(feature = "repeater")]
    #[must_use]
    pub fn publishes_qos(&self) -> bool {
        self.qos.unwrap_or_else(|| self.full_report())
    }

    /// Owner key for the retained `owner` message, `None` when owner publishing is off or no owner is set
    #[must_use]
    pub fn published_owner(&self) -> Option<[u8; 32]> {
        self.owner.filter(|_| self.publishes_owner())
    }
}

impl Default for Settings {
    /// No broker, with `status` messages every five minutes, received frames and transmitted adverts published, and
    /// a neighbour survey every six hours.
    fn default() -> Settings {
        let policy = PublishPolicy::default();
        Settings {
            host: Vec::new(),
            port: DEFAULT_PORT,
            iata: Vec::new(),
            origin: Vec::new(),
            template: Vec::new(),
            username: Vec::new(),
            password: Vec::new(),
            audience: Vec::new(),
            status: policy.status,
            packets: policy.packets,
            rx: policy.rx,
            // Stored values are explicit, so they do not depend on the enum variant order
            tx: match policy.tx {
                TxPublish::Off => 0,
                TxPublish::AdvertOnly => 1,
                TxPublish::All => 2,
            },
            status_interval_secs: policy.status_interval_secs,
            neighbours_secs: DEFAULT_PERIOD_SECS,
            owner: None,
            owner_publish: None,
            #[cfg(feature = "repeater")]
            qos: None,
        }
    }
}
