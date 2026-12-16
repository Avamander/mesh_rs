//! Periodic time requests to contacts marked as clock towers.
//!
//! While the local wall clock source ranks below `Ambient`, the scheduler periodically queries
//! favourite contacts that have the clock-tower flag set.
//! The first request waits for a boot hold-off period so a reboot loop does not flood a tower,
//! and subsequent requests cycle through candidate contacts in order of recent activity.
//! Incoming replies are passed to the wall clock's source priority check,
//! so time from a companion app, SNTP, or GNSS always takes precedence.
//!
//! Each round in which every candidate leaves a request unanswered moves the interval one step up
//! [`CLOCK_TOWER_INTERVAL_STEPS`], up to the last step, and an accepted reply returns it to the configured interval.

use core::cmp::Ordering;

use mesh_core::proto::meshcore::companion::{CONTACT_FLAG_FAVOURITE, CONTACT_FLAG_TIME_TOWER};
use mesh_core::proto::meshcore::state::ContactInfo;
use mesh_core::proto::meshcore::{CLOCK_TOWER_INTERVAL_STEPS, Command, TimeTier};

use crate::wall_clock::{ClockSource, Correction, claim, clock_source};

/// Delay after boot before the first request, and the minimum interval between requests
pub const BOOT_HOLDOFF_SECS: u32 = 300;

/// State of the latest clock-tower request
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No request is active or has completed yet
    Idle,
    /// A request was sent and is waiting for a reply
    Requested,
    /// The tower's reply set or adjusted the wall clock
    Set,
    /// The last request did not receive a reply before the next interval
    NoReply,
}

/// Latest clock-tower request state and the public key of the contact it applies to
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub tower: Option<[u8; 32]>,
}

/// Schedules periodic time requests to designated contacts and validates their replies
pub struct Scheduler {
    due_at_ms: u64,
    /// Due time of the next check at the configured interval, applied when the pending request is answered
    answered_due_at_ms: u64,
    /// Consecutive unanswered requests
    misses: u8,
    status: Status,
}

impl Scheduler {
    /// Creates a scheduler whose first request is due one boot hold-off after `now_ms`
    #[must_use]
    pub fn new(now_ms: u64) -> Scheduler {
        let due_at_ms = now_ms + u64::from(BOOT_HOLDOFF_SECS) * 1000;
        Scheduler {
            due_at_ms,
            answered_due_at_ms: due_at_ms,
            misses: 0,
            status: Status {
                state: State::Idle,
                tower: None,
            },
        }
    }

    /// Monotonic timestamp in milliseconds when the next check is due
    #[must_use]
    pub fn due_at_ms(&self) -> u64 {
        self.due_at_ms
    }

    #[must_use]
    pub fn status(&self) -> Status {
        self.status
    }

    /// Runs a scheduled check when `now_ms` reaches `due_at_ms`, advancing the next deadline and
    /// returning a time request command for the next candidate tower when the wall clock still
    /// ranks below `Ambient`.
    /// A sent request is due again after the back-off interval for one more miss, and an accepted reply
    /// moves that deadline back to the configured interval.
    pub fn on_due(
        &mut self,
        now_ms: u64,
        interval_secs: u32,
        contacts: &[ContactInfo],
        tag: Option<u32>,
    ) -> Option<Command> {
        if now_ms < self.due_at_ms {
            return None;
        }
        let interval_secs = interval_secs.max(BOOT_HOLDOFF_SECS);
        self.due_at_ms = now_ms + u64::from(interval_secs) * 1000;
        // Mark an unanswered request as timed out when the next interval arrives
        if self.status.state == State::Requested {
            self.status.state = State::NoReply;
            self.misses = self.misses.saturating_add(1);
        }
        if clock_source() >= ClockSource::Ambient {
            self.misses = 0;
            return None;
        }
        let Some(to) = next_candidate(contacts, self.status.tower).map(|c| c.public_key) else {
            self.misses = 0;
            self.status = Status {
                state: State::Idle,
                tower: None,
            };
            return None;
        };
        let Some(tag) = tag else {
            self.status.state = State::Idle;
            return None;
        };
        let candidates = contacts.iter().filter(|c| is_candidate(c)).count();
        let rounds = (usize::from(self.misses) + 1) / candidates;
        self.answered_due_at_ms = self.due_at_ms;
        self.due_at_ms = now_ms + u64::from(backoff_secs(interval_secs, rounds)) * 1000;
        self.status = Status {
            state: State::Requested,
            tower: Some(to),
        };
        Some(Command::RequestTime { to, tag })
    }

    /// Processes a time reply from `from`, updating the wall clock as `Ambient` only when a
    /// request to that contact is pending and the reported tier is a primary source above `Mesh`.
    pub fn on_reply(&mut self, from: &[u8; 32], unix_time: u32, tier: TimeTier) -> bool {
        if self.status.state != State::Requested || self.status.tower != Some(*from) || tier <= TimeTier::Mesh {
            return false;
        }
        self.misses = 0;
        self.due_at_ms = self.due_at_ms.min(self.answered_due_at_ms);
        match claim(unix_time, ClockSource::Ambient) {
            Correction::Seed | Correction::Step => {
                self.status.state = State::Set;
                true
            }
            Correction::Hold => {
                self.status.state = State::Idle;
                false
            }
        }
    }
}

/// Returns `interval_secs` moved `rounds` steps up [`CLOCK_TOWER_INTERVAL_STEPS`], stopping at the last step
fn backoff_secs(interval_secs: u32, rounds: usize) -> u32 {
    let mut secs = interval_secs;
    for _ in 0..rounds {
        match CLOCK_TOWER_INTERVAL_STEPS.iter().find(|&&step| step > secs) {
            Some(&step) => secs = step,
            None => break,
        }
    }
    secs
}

/// Returns whether a contact is both a favourite and designated as a clock tower
fn is_candidate(c: &ContactInfo) -> bool {
    const BOTH: u8 = CONTACT_FLAG_FAVOURITE | CONTACT_FLAG_TIME_TOWER;
    c.flags & BOTH == BOTH
}

/// Orders candidates from most recently active to least recently active, breaking ties by key
fn request_order(a: &ContactInfo, b: &ContactInfo) -> Ordering {
    b.last_active
        .cmp(&a.last_active)
        .then_with(|| a.public_key.cmp(&b.public_key))
}

/// Selects the next candidate after `last` in `request_order`, wrapping around to the first one
fn next_candidate(contacts: &[ContactInfo], last: Option<[u8; 32]>) -> Option<&ContactInfo> {
    let candidates = || contacts.iter().filter(|c| is_candidate(c));
    let last = last.and_then(|key| candidates().find(|c| c.public_key == key));
    last.and_then(|last| {
        candidates()
            .filter(|c| request_order(c, last) == Ordering::Greater)
            .min_by(|a, b| request_order(a, b))
    })
    .or_else(|| candidates().min_by(|a, b| request_order(a, b)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wall_clock::{reset_for_test, seeded_wall_clock_unix, set_wall_clock_unix, test_guard};
    use mesh_core::proto::meshcore::advert::Role;
    use mesh_core::proto::meshcore::contact_name;

    // Distinct epochs separated by more than the uptime window used by `reads`
    const RESTORED: u32 = 1_600_000_000;
    const TOWER_TIME: u32 = 1_700_000_000;
    const PHONE_TIME: u32 = 1_800_000_000;
    const INTERVAL_MS: u64 = 600 * 1000;

    const A: [u8; 32] = [0xA1; 32];
    const B: [u8; 32] = [0xB2; 32];
    const C: [u8; 32] = [0xC3; 32];
    const D: [u8; 32] = [0xD4; 32];

    fn contact(public_key: [u8; 32], flags: u8, last_active: u32) -> ContactInfo {
        ContactInfo {
            public_key,
            name: contact_name(b"t"),
            role: Role::Chat,
            flags,
            last_advert_ts: 0,
            gps: None,
            lastmod: 0,
            last_seen: 0,
            last_active: core::num::NonZeroU32::new(last_active),
            last_dm_secs: None,
            sync_since: 0,
            shared_secret: None,
            out_path: None,
            advert_payload: None,
        }
    }

    fn status(state: State, tower: Option<[u8; 32]>) -> Status {
        Status { state, tower }
    }

    fn time_request(to: [u8; 32], tag: u32) -> Option<Command> {
        Some(Command::RequestTime { to, tag })
    }

    /// Returns whether the wall clock reads within 60 seconds of `epoch`
    fn reads(epoch: u32) -> bool {
        seeded_wall_clock_unix().is_some_and(|now| (epoch..epoch + 60).contains(&now))
    }

    /// Exercises request scheduling, candidate rotation, status transitions, and reply validation
    /// in a single test because the wall-clock state is process-global.
    #[test]
    fn schedule_and_reply() {
        let _guard = test_guard();
        reset_for_test();
        const BOTH: u8 = CONTACT_FLAG_FAVOURITE | CONTACT_FLAG_TIME_TOWER;
        // A and B are eligible candidates (A is more recently active), C is marked as a tower but
        // not a favourite, and D is a favourite without the tower flag.
        let contacts = [
            contact(B, BOTH, 10),
            contact(A, BOTH, 20),
            contact(C, CONTACT_FLAG_TIME_TOWER, 30),
            contact(D, CONTACT_FLAG_FAVOURITE, 40),
        ];

        // The first request is due five minutes after boot
        let mut s = Scheduler::new(0);
        assert_eq!(s.status(), status(State::Idle, None));
        assert_eq!(s.due_at_ms(), 300_000);
        assert_eq!(s.on_due(299_999, 600, &contacts, Some(1)), None);
        assert_eq!(s.due_at_ms(), 300_000, "an early pass leaves the schedule");
        assert_eq!(s.status(), status(State::Idle, None));

        // At the due time, the most recently active candidate is queried and intervals below the
        // minimum are clamped to BOOT_HOLDOFF_SECS.
        let mut now = 300_000;
        assert_eq!(s.on_due(now, 60, &contacts, Some(1)), time_request(A, 1));
        assert_eq!(s.due_at_ms(), now + 300_000, "the interval is floored");
        assert_eq!(s.status(), status(State::Requested, Some(A)));

        // Subsequent requests alternate between candidates, and once every candidate has a request
        // unanswered the interval steps up from 10 min to 15 min.
        now += 300_000;
        assert_eq!(s.on_due(now, 600, &contacts, Some(2)), time_request(B, 2));
        assert_eq!(s.due_at_ms(), now + 900_000);
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts, Some(3)), time_request(A, 3), "wraps");

        // A single candidate steps up once per unanswered request and stops at 12 h
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts[1..2], Some(4)), time_request(A, 4));
        assert_eq!(s.due_at_ms(), now + 10_800_000);
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts[1..2], Some(5)), time_request(A, 5));
        assert_eq!(s.due_at_ms(), now + 43_200_000);
        assert_eq!(s.status(), status(State::Requested, Some(A)));

        // Replies from another peer or with a tier at or below Mesh are ignored
        set_wall_clock_unix(RESTORED, ClockSource::Restored);
        for (from, tier) in [(B, TimeTier::Gnss), (A, TimeTier::Mesh), (A, TimeTier::Restored)] {
            assert!(!s.on_reply(&from, TOWER_TIME, tier), "{from:?} {tier:?}");
            assert_eq!(clock_source(), ClockSource::Restored, "{from:?} {tier:?}");
            assert_eq!(s.status(), status(State::Requested, Some(A)), "{from:?} {tier:?}");
        }

        // A reply with a primary tier updates the clock from Restored to Ambient and returns the
        // next check to the configured interval.
        assert!(s.on_reply(&A, TOWER_TIME, TimeTier::Gnss));
        assert_eq!(s.due_at_ms(), now + INTERVAL_MS);
        assert_eq!(clock_source(), ClockSource::Ambient);
        assert!(reads(TOWER_TIME), "got {:?}", seeded_wall_clock_unix());
        assert_eq!(s.status(), status(State::Set, Some(A)));

        // Once synchronized at Ambient or above, no further requests are sent and status is kept
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts, Some(6)), None);
        assert_eq!(s.due_at_ms(), now + INTERVAL_MS, "the pass re-arms");
        assert_eq!(s.status(), status(State::Set, Some(A)));

        // Time from a companion app overrides the mesh clock
        assert_eq!(claim(PHONE_TIME, ClockSource::App), Correction::Seed);
        assert_eq!(clock_source(), ClockSource::App);

        // If a higher-priority source sets the clock while a request is in flight, the reply is
        // not applied and the status returns to Idle.
        set_wall_clock_unix(RESTORED, ClockSource::Restored);
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts, Some(7)), time_request(B, 7));
        set_wall_clock_unix(PHONE_TIME, ClockSource::App);
        assert!(!s.on_reply(&B, TOWER_TIME, TimeTier::Gnss));
        assert_eq!(clock_source(), ClockSource::App);
        assert!(reads(PHONE_TIME), "got {:?}", seeded_wall_clock_unix());
        assert_eq!(s.status(), status(State::Idle, Some(B)));

        // An unanswered request becomes NoReply at the next due check until a new request is sent
        set_wall_clock_unix(RESTORED, ClockSource::Restored);
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts, Some(8)), time_request(A, 8));
        set_wall_clock_unix(PHONE_TIME, ClockSource::App);
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts, Some(9)), None);
        assert_eq!(s.status(), status(State::NoReply, Some(A)));
        set_wall_clock_unix(RESTORED, ClockSource::Restored);
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts, Some(10)), time_request(B, 10));
        assert_eq!(s.status(), status(State::Requested, Some(B)));

        // Missing randomness or no eligible candidate returns Idle without sending a request
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts, None), None);
        assert_eq!(s.status(), status(State::Idle, Some(B)));
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts[2..], Some(11)), None);
        assert_eq!(s.status(), status(State::Idle, None));
        now = s.due_at_ms();
        assert_eq!(s.on_due(now, 600, &contacts[3..], Some(12)), None);
        assert_eq!(s.status(), status(State::Idle, None));
    }
}
