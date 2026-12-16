//! Delivery of the alerts that add-ons raise, by direct message to the ACL entries with an alert bit

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use embassy_time::{Duration, Instant};
use mesh_core::budget::ADDON_ALERTS;
use mesh_core::proto::meshcore::limits::MAX_TEXT_LEN;
use mesh_core::proto::meshcore::login::{PERM_ALERTS_HIGH, PERM_ALERTS_LOW};
use mesh_core::proto::meshcore::state::{AclEntry, State};
use mesh_core::proto::meshcore::{Command, Event};

/// Attempts of one message, numbered from 0
const ATTEMPTS: u8 = 4;
/// Wait for the acknowledgement of one attempt
const ACK_WAIT: Duration = Duration::from_secs(8);
/// Correlation token of the alert sends, above the range that companion sessions count up from 0
const TOKEN: u64 = u64::from_be_bytes(*b"\xFFaddon\0\0");

/// Importance of an alert, which selects its recipients and the number of attempts
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Priority {
    /// One attempt to each ACL entry with [`PERM_ALERTS_LOW`]
    Low,
    /// Up to four attempts to each ACL entry with [`PERM_ALERTS_HIGH`]
    High,
}

impl Priority {
    /// The ACL permission bit of a recipient
    fn perm(self) -> u8 {
        match self {
            Priority::Low => PERM_ALERTS_LOW,
            Priority::High => PERM_ALERTS_HIGH,
        }
    }

    /// Number of the first attempt, which for a low priority alert is also the last
    fn first_attempt(self) -> u8 {
        match self {
            Priority::Low => ATTEMPTS - 1,
            Priority::High => 0,
        }
    }
}

/// Reason [`Cx::alert`](super::Cx::alert) rejects an alert
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum AlertError {
    /// The set has its maximum number of alerts active
    Full,
    /// The text is empty or longer than one message
    Text,
}

/// The active alerts of a set, delivered one after another in the order they were raised
#[derive(Default)]
pub(super) struct Alerts {
    active: heapless::Vec<Alert, ADDON_ALERTS>,
}

struct Alert {
    /// Position of the add-on in its set
    owner: u8,
    /// Number the add-on gave the alert
    id: u8,
    priority: Priority,
    /// The sends that remain, `None` once every recipient was served
    delivery: Option<Box<Delivery>>,
}

struct Delivery {
    text: String,
    /// Key prefixes of the recipients not served yet, the next one last.
    /// `None` until the delivery starts.
    waiting: Option<Vec<[u8; 8]>>,
    current: Option<Recipient>,
}

/// The recipient being served
struct Recipient {
    key: [u8; 32],
    /// Number of the next attempt, [`ATTEMPTS`] when none is left
    attempt: u8,
    /// Timestamp shared by all attempts, read back after the first one
    timestamp: Option<u32>,
    /// ACK CRCs of the attempts sent
    crcs: heapless::Vec<[u8; 4], { ATTEMPTS as usize }>,
    /// Time of the next attempt, or of the next recipient when no attempt is left
    next_at: Instant,
}

impl Alerts {
    /// Activate the alert `id` of `owner`, which does nothing while it is active
    pub(super) fn raise(&mut self, owner: u8, id: u8, priority: Priority, text: &str) -> Result<(), AlertError> {
        if self.active.iter().any(|a| a.owner == owner && a.id == id) {
            return Ok(());
        }
        if text.is_empty() || text.len() > MAX_TEXT_LEN {
            return Err(AlertError::Text);
        }
        if self.active.is_full() {
            return Err(AlertError::Full);
        }
        let delivery = Delivery {
            text: String::from(text),
            waiting: None,
            current: None,
        };
        let alert = Alert {
            owner,
            id,
            priority,
            delivery: Some(Box::new(delivery)),
        };
        self.active.push(alert).map_err(|_| AlertError::Full)
    }

    /// End the alert `id` of `owner` together with its remaining sends
    pub(super) fn clear(&mut self, owner: u8, id: u8) {
        self.active.retain(|a| a.owner != owner || a.id != id);
    }

    /// Time of the next [`poll`](Self::poll), `None` with nothing left to deliver
    pub(super) fn next_due(&self) -> Option<Instant> {
        let delivery = self.active.iter().find_map(|a| a.delivery.as_ref())?;
        Some(delivery.current.as_ref().map_or(Instant::MIN, |r| r.next_at))
    }

    /// The next send that is due at `now`.
    /// A recipient whose ACL entry no longer has the alert bit gets no further attempt.
    pub(super) fn poll(&mut self, now: Instant, state: &State) -> Option<Command> {
        loop {
            let alert = self.active.iter_mut().find(|a| a.delivery.is_some())?;
            let perm = alert.priority.perm();
            let wants = |entry: &&AclEntry| entry.perms & perm != 0;
            let delivery = alert.delivery.as_mut()?;
            if let Some(recipient) = &mut delivery.current {
                if now < recipient.next_at {
                    return None;
                }
                let listed = state.acl.iter().filter(wants).any(|e| e.pubkey == recipient.key);
                if listed && recipient.attempt < ATTEMPTS {
                    return Some(recipient.send(&delivery.text, now));
                }
                delivery.current = None;
            }
            // Reversed, so recipients are taken off the end in ACL order
            let waiting = delivery
                .waiting
                .get_or_insert_with(|| state.acl.iter().rev().filter(wants).map(key_prefix).collect());
            let Some(prefix) = waiting.pop() else {
                alert.delivery = None;
                continue;
            };
            delivery.current = state
                .acl
                .iter()
                .filter(wants)
                .find(|e| key_prefix(e) == prefix)
                .map(|e| Recipient {
                    key: e.pubkey,
                    attempt: alert.priority.first_attempt(),
                    timestamp: None,
                    crcs: heapless::Vec::new(),
                    next_at: now,
                });
        }
    }

    /// Record the CRC of a sent attempt, and end the current recipient's attempts on its acknowledgement
    pub(super) fn on_event(&mut self, state: &State, ev: &Event) {
        let Some(recipient) = self
            .active
            .iter_mut()
            .find_map(|a| a.delivery.as_mut())
            .and_then(|d| d.current.as_mut())
        else {
            return;
        };
        match ev {
            Event::Sent {
                crc: Some(crc),
                token: Some(TOKEN),
                ..
            } => {
                let _ = recipient.crcs.push(*crc);
                if recipient.timestamp.is_none() {
                    recipient.timestamp = state
                        .pending_acks
                        .iter()
                        .find(|p| p.crcs.first() == Some(crc))
                        .map(|p| p.timestamp);
                }
            }
            Event::Ack { crc } if recipient.crcs.contains(crc) => {
                recipient.attempt = ATTEMPTS;
                recipient.next_at = Instant::MIN;
            }
            _ => {}
        }
    }
}

impl Recipient {
    /// The command for the next attempt, whose acknowledgement wait starts at `now`
    fn send(&mut self, text: &str, now: Instant) -> Command {
        let attempt = self.attempt;
        self.attempt += 1;
        self.next_at = now + ACK_WAIT;
        // An acknowledgement of any attempt ends the delivery, so each is matched until the last wait ends
        let waits = u32::from(ATTEMPTS - attempt);
        Command::SendTextOnce {
            to: self.key,
            text: text.as_bytes().to_vec(),
            token: Some(TOKEN),
            attempt,
            timestamp: self.timestamp,
            ack_wait_ms: waits * ACK_WAIT.as_millis() as u32,
        }
    }
}

/// First 8 bytes of an ACL entry's public key
fn key_prefix(entry: &AclEntry) -> [u8; 8] {
    entry.pubkey.first_chunk().copied().unwrap_or_default()
}
