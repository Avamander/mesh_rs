//! Selection of the messages that an observer publishes, the status interval, and opt-out markers for node names

use mesh_core::proto::meshcore::header::PayloadType;

use crate::Direction;

/// Opt-out marker at the start or the end of a name
const EDGE_MARKER: char = '🚫';
/// Opt-out markers anywhere in a name
const INNER_MARKERS: [char; 2] = ['⛔', '🛑'];
/// Variation selector that some keyboards append to an emoji
const VARIATION_SELECTOR: char = '\u{FE0F}';

/// Whether `name` starts or ends with 🚫, or contains ⛔ or 🛑.
/// Leading and trailing whitespace and variation selectors are ignored.
#[must_use]
pub fn is_marked_name(name: &str) -> bool {
    let trimmed = name.trim_matches(|c: char| c.is_whitespace() || c == VARIATION_SELECTOR);
    trimmed.starts_with(EDGE_MARKER) || trimmed.ends_with(EDGE_MARKER) || name.contains(INNER_MARKERS)
}

/// Transmitted frames to publish
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxPublish {
    /// No transmitted frames
    Off,
    /// Adverts only, enough for a coverage map to show the node
    AdvertOnly,
    /// Every transmitted frame
    All,
}

/// Publication settings
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishPolicy {
    /// Publish `status` messages
    pub status: bool,
    /// Include QoS telemetry in `status` messages (opt-in per observer slot)
    #[cfg(feature = "repeater")]
    pub qos: bool,
    /// Publish `packets` messages, without which `rx` and `tx` have no effect
    pub packets: bool,
    /// Publish received frames
    pub rx: bool,
    /// Transmitted frames to publish
    pub tx: TxPublish,
    /// Seconds between `status` messages
    pub status_interval_secs: u32,
}

impl Default for PublishPolicy {
    /// Defaults of the observer firmware: status every five minutes, received frames and transmitted adverts
    fn default() -> PublishPolicy {
        PublishPolicy {
            status: true,
            #[cfg(feature = "repeater")]
            qos: false,
            packets: true,
            rx: true,
            tx: TxPublish::AdvertOnly,
            status_interval_secs: 300,
        }
    }
}

impl PublishPolicy {
    /// Whether to publish a frame with this direction and payload type
    #[must_use]
    pub fn publishes(self, direction: Direction, payload_type: u8) -> bool {
        if !self.packets {
            return false;
        }
        match direction {
            Direction::Rx => self.rx,
            Direction::Tx => match self.tx {
                TxPublish::Off => false,
                TxPublish::AdvertOnly => payload_type == PayloadType::Advert as u8,
                TxPublish::All => true,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADVERT: u8 = PayloadType::Advert as u8;
    const TXT: u8 = PayloadType::TxtMsg as u8;

    /// Nothing is published while `packets` is off, whatever the `rx` and `tx` settings
    #[test]
    fn packets_toggle_overrides() {
        let policy = PublishPolicy {
            packets: false,
            rx: true,
            tx: TxPublish::All,
            ..PublishPolicy::default()
        };
        assert!(!policy.publishes(Direction::Rx, TXT));
        assert!(!policy.publishes(Direction::Tx, ADVERT));
    }

    /// The transmit setting filters by payload type and does not affect received frames
    #[test]
    fn tx_modes_gate_on_the_payload_type() {
        // (tx mode, payload type, published)
        let cases = [
            (TxPublish::Off, ADVERT, false),
            (TxPublish::Off, TXT, false),
            (TxPublish::AdvertOnly, ADVERT, true),
            (TxPublish::AdvertOnly, TXT, false),
            (TxPublish::All, ADVERT, true),
            (TxPublish::All, TXT, true),
        ];
        for (tx, payload_type, want) in cases {
            let policy = PublishPolicy {
                tx,
                ..PublishPolicy::default()
            };
            assert_eq!(
                policy.publishes(Direction::Tx, payload_type),
                want,
                "{tx:?} with payload type {payload_type}"
            );
            assert!(
                policy.publishes(Direction::Rx, payload_type),
                "the tx mode must not gate received frames"
            );
        }
    }
}
