//! Neighbour survey: periodic queries for the region scopes of every repeater received at zero hops.
//!
//! The protocol engine's neighbour table records which repeaters are received and their signal.
//! [`Survey`] has one entry per table row with the scopes reported by the neighbour and the state of its query.
//! An entry is removed together with its row.
//! Entry storage is passed in at construction and never grows.
//!
//! Queries run in passes.
//! A pass sends one discovery probe and then queries every neighbour once, in waves at least 10 seconds apart with at
//! most half of [`MAX_PENDING_REQS`] queries awaiting a reply.
//! A pass lasts at least 60 seconds, the time in which the engine accepts replies to the probe.
//! The table is read every 10 seconds in that time and at least once a minute between passes, and a neighbour added to
//! it is queried in the next wave.
//! A query rejected by the command channel is offered again every second, for up to 10 seconds.
//! A query resolves when its reply arrives, after 30 seconds without a reply, or after 10 seconds of rejections.
//! A neighbour is reported once its first query has resolved.

use alloc::vec::Vec;

use mesh_core::proto::meshcore::routing::UnscopedRelay;
use mesh_core::proto::meshcore::state::MAX_PENDING_REQS;
use mesh_core::proto::meshcore::transport::{MAX_REGION_NAME_LEN, Region};
use mesh_core::proto::meshcore::{Command, Neighbour};

use crate::{Coverage, Neighbor, NeighborStatus};

/// Capacity in bytes for the comma-separated scope names of one neighbour.
/// A regions reply has up to 160 bytes of names, but repeaters typically have three or four names.
pub const SCOPES_MAX: usize = 64;

/// Default pass period in seconds
pub const DEFAULT_PERIOD_SECS: u32 = 6 * 3600;

/// Minimum pass period in seconds, which limits the airtime of the survey
pub const MIN_PERIOD_SECS: u32 = 300;

/// Maximum number of queries awaiting a reply.
/// The other half of the engine's pending table is left for timed-out queries, which the engine evicts only when the
/// table is full.
const WAVE: usize = MAX_PENDING_REQS / 2;

/// Minimum seconds between waves, and the time a rejected query is offered again
const WAVE_SECS: u32 = 10;

/// Seconds without a reply after which a query times out
const REPLY_SECS: u32 = 30;

/// Comma-separated scope names of a neighbour, limited to [`SCOPES_MAX`] bytes of whole names
pub type Scopes = heapless::String<SCOPES_MAX>;

/// Join region names with commas, stopping at the first name that does not fit and skipping names that are not UTF-8
#[must_use]
pub fn join_scopes<'a>(names: impl IntoIterator<Item = &'a [u8]>) -> Scopes {
    let mut out = Scopes::new();
    for name in names {
        let Ok(name) = core::str::from_utf8(name) else {
            continue;
        };
        let separator = usize::from(!out.is_empty());
        if out.len() + separator + name.len() > SCOPES_MAX {
            break;
        }
        if separator == 1 {
            let _ = out.push(',');
        }
        let _ = out.push_str(name);
    }
    out
}

/// Region name without the `#`, or `*` for unscoped floods
pub type ScopeName = heapless::String<MAX_REGION_NAME_LEN>;

/// Regions, relaying of unscoped floods and default scope of the local node, for `self` of a `neighbors` message.
/// The default scope is stored as its key, so its name is looked up in the region table.
#[derive(Debug, Clone, Default)]
pub struct SelfScopes {
    regions: Vec<Region>,
    unscoped: UnscopedRelay,
    default_key: Option<[u8; 16]>,
}

impl SelfScopes {
    #[must_use]
    pub const fn new() -> SelfScopes {
        SelfScopes {
            regions: Vec::new(),
            unscoped: UnscopedRelay {
                capable: false,
                repeat: false,
                max_hops: 0,
            },
            default_key: None,
        }
    }

    /// Replace the region table and return the previous one, so a caller can free it outside a critical section
    pub fn set_regions(&mut self, regions: Vec<Region>) -> Vec<Region> {
        core::mem::replace(&mut self.regions, regions)
    }

    /// Role and settings for relaying unscoped floods
    pub fn unscoped_mut(&mut self) -> &mut UnscopedRelay {
        &mut self.unscoped
    }

    /// Set the key of the default flood scope, `None` for unscoped floods
    pub fn set_default_key(&mut self, key: Option<[u8; 16]>) {
        self.default_key = key;
    }

    /// Comma-separated scopes that the node relays, `*` for unscoped floods and then the regions that allow flooding
    #[must_use]
    pub fn scopes(&self) -> Scopes {
        let wildcard = self.unscoped.relays().then_some(b"*".as_slice());
        let served = self.regions.iter().filter(|r| !r.deny_flood);
        join_scopes(wildcard.into_iter().chain(served.map(|r| r.name.as_slice())))
    }

    /// Region name of the default flood scope, `*` when unset and `None` if its key is not in the region table
    #[must_use]
    pub fn default_scope(&self) -> Option<ScopeName> {
        let name = match self.default_key {
            None => "*",
            Some(key) => core::str::from_utf8(&self.regions.iter().find(|r| r.key == key)?.name).ok()?,
        };
        ScopeName::try_from(name).ok()
    }
}

/// Seconds after the start of a pass in which the engine accepts replies to the discovery probe
const PROBE_SECS: u32 = 60;

/// Maximum seconds between table reads while probe replies are accepted
const PROBE_READ_SECS: u32 = 10;

/// Maximum seconds between table reads after that
const TABLE_READ_SECS: u32 = 60;

/// Query state of a neighbour in the current pass
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// To be queried in the next wave
    Due,
    /// First rejected by the command channel at this time, and offered again in each step for [`WAVE_SECS`]
    Rejected(u32),
    /// Queried at this time and awaiting the reply
    Pending(u32),
    /// Resolved, and not queried again until the next pass
    Asked,
}

/// Surveyed neighbour: the key and reading of its table row, its scopes and its query state
#[derive(Debug, Clone)]
pub struct Entry {
    key: [u8; 32],
    scopes: Scopes,
    /// Absent until the first query resolves or a reply arrives
    status: Option<NeighborStatus>,
    phase: Phase,
    heard_ts: u32,
    snr_qdb: Option<i8>,
}

impl Entry {
    fn from_row(row: &Neighbour) -> Entry {
        Entry {
            key: row.public_key,
            scopes: Scopes::new(),
            status: None,
            phase: Phase::Due,
            heard_ts: row.heard_ts,
            snr_qdb: row.snr_qdb,
        }
    }

    /// Whether the entry has a query result and is therefore reported
    fn resolved(&self) -> bool {
        self.status.is_some()
    }

    /// Whether a query to the neighbour was transmitted, in this pass or for the result of the last one
    fn queried(&self) -> bool {
        matches!(self.phase, Phase::Pending(_))
            || matches!(self.status, Some(NeighborStatus::Responded | NeighborStatus::Timeout))
    }
}

/// Result of one survey step
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tick {
    /// Whether a query resolved, a reported neighbour was removed, or a pass ended
    pub changed: bool,
    /// Time of the next step, absent while passes are disabled
    pub next_secs: Option<u32>,
}

/// Survey of the engine's neighbour table.
/// Every time is the node's wall clock in seconds, the clock of the table's `heard_ts`.
pub struct Survey {
    entries: Vec<Entry>,
    /// Seconds between passes, absent while passes are disabled
    period: Option<u32>,
    /// Start time of the last pass
    last_pass: Option<u32>,
    /// Start time of the next pass, zero to start it in the next step
    next_pass: u32,
    /// Earliest time of the next wave, advanced only by a step that sent a query
    next_wave: u32,
    /// Whether a pass has started and still accepts probe replies or has unresolved queries
    pass_open: bool,
    /// Whether a reply arrived since the last step
    dirty: bool,
}

impl Survey {
    /// Create a survey that stores its entries in `entries`, whose capacity is the maximum number of neighbours
    #[must_use]
    pub fn new(mut entries: Vec<Entry>) -> Survey {
        entries.clear();
        Survey {
            entries,
            period: Some(DEFAULT_PERIOD_SECS),
            last_pass: None,
            next_pass: 0,
            next_wave: 0,
            pass_open: false,
            dirty: false,
        }
    }

    /// Set the pass period in seconds and schedule the next pass that long after the start of the last one.
    /// Before the first pass, it is scheduled for the next step.
    /// Zero disables passes, and any other value is raised to at least [`MIN_PERIOD_SECS`].
    pub fn set_period(&mut self, secs: u32) {
        if secs == 0 {
            self.period = None;
            return;
        }
        let period = secs.max(MIN_PERIOD_SECS);
        self.period = Some(period);
        self.next_pass = self.last_pass.map_or(0, |at| at.saturating_add(period));
    }

    /// Update the entries from the table: remove entries without a row, refresh readings, and add new rows.
    /// When the storage is full, a new row replaces the least recently received entry if it was received later.
    /// Returns whether a reported neighbour was removed.
    fn sync(&mut self, table: &[Neighbour]) -> bool {
        let mut changed = false;
        let mut i = 0;
        while i < self.entries.len() {
            match table.iter().find(|row| row.public_key == self.entries[i].key) {
                Some(row) => {
                    self.entries[i].heard_ts = row.heard_ts;
                    self.entries[i].snr_qdb = row.snr_qdb;
                    i += 1;
                }
                None => {
                    changed |= self.entries[i].resolved();
                    self.entries.swap_remove(i);
                }
            }
        }
        for row in table {
            if self.entries.iter().any(|e| e.key == row.public_key) {
                continue;
            }
            if self.entries.len() < self.entries.capacity() {
                self.entries.push(Entry::from_row(row));
            } else if let Some(oldest) = self.entries.iter_mut().min_by_key(|e| e.heard_ts)
                && oldest.heard_ts < row.heard_ts
            {
                changed |= oldest.resolved();
                *oldest = Entry::from_row(row);
            }
        }
        changed
    }

    /// Update the entries from the table, start a pass when due, time out queries and send the next wave.
    /// While passes are disabled, only the entries are updated.
    /// `push` offers a command to the engine and returns whether the command channel accepted it.
    pub fn tick(&mut self, now_secs: u32, table: &[Neighbour], mut push: impl FnMut(Command) -> bool) -> Tick {
        let mut changed = self.sync(table) | core::mem::take(&mut self.dirty);
        let Some(period) = self.period else {
            return Tick {
                changed,
                next_secs: None,
            };
        };

        if now_secs >= self.next_pass {
            // The pass queries the known neighbours even if the probe is rejected
            let _ = push(Command::DiscoverNodes);
            for entry in &mut self.entries {
                entry.phase = Phase::Due;
            }
            self.last_pass = Some(now_secs);
            self.next_pass = now_secs.saturating_add(period);
            self.pass_open = true;
        }

        for entry in &mut self.entries {
            match entry.phase {
                Phase::Pending(since) if now_secs >= since.saturating_add(REPLY_SECS) => {
                    entry.phase = Phase::Asked;
                    entry.status = Some(NeighborStatus::Timeout);
                    changed = true;
                }
                Phase::Rejected(since) if now_secs >= since.saturating_add(WAVE_SECS) => {
                    entry.phase = Phase::Asked;
                    entry.status = Some(NeighborStatus::SendFailed);
                    changed = true;
                }
                _ => {}
            }
        }

        let mut in_flight = self
            .entries
            .iter()
            .filter(|e| matches!(e.phase, Phase::Pending(_)))
            .count();
        let mut sent = false;
        // Offer rejected queries again before starting new ones
        for entry in &mut self.entries {
            if in_flight >= WAVE {
                break;
            }
            if !matches!(entry.phase, Phase::Rejected(_)) {
                continue;
            }
            if push(Command::RequestRegions { to: entry.key }) {
                entry.phase = Phase::Pending(now_secs);
                in_flight += 1;
                sent = true;
            }
        }
        if now_secs >= self.next_wave {
            for entry in &mut self.entries {
                if in_flight >= WAVE {
                    break;
                }
                if entry.phase != Phase::Due {
                    continue;
                }
                if push(Command::RequestRegions { to: entry.key }) {
                    entry.phase = Phase::Pending(now_secs);
                    in_flight += 1;
                    sent = true;
                } else {
                    entry.phase = Phase::Rejected(now_secs);
                }
            }
        }
        if sent {
            self.next_wave = now_secs.saturating_add(WAVE_SECS);
        }

        let outstanding = self.entries.iter().any(|e| e.phase != Phase::Asked);
        let probe_end = self.last_pass.map_or(0, |at| at.saturating_add(PROBE_SECS));
        if self.pass_open && !outstanding && now_secs >= probe_end {
            self.pass_open = false;
            changed = true;
        }

        // Neighbours still to be queried wait for the next wave, or for a pending query to resolve when the maximum
        // number is in flight.
        let read_secs = if now_secs < probe_end {
            PROBE_READ_SECS
        } else {
            TABLE_READ_SECS
        };
        let mut next = self.next_pass.min(now_secs.saturating_add(read_secs));
        if in_flight < WAVE && self.entries.iter().any(|e| e.phase == Phase::Due) {
            next = next.min(self.next_wave.max(now_secs));
        }
        for entry in &self.entries {
            match entry.phase {
                Phase::Pending(since) => next = next.min(since.saturating_add(REPLY_SECS)),
                Phase::Rejected(_) => next = next.min(now_secs.saturating_add(1)),
                _ => {}
            }
        }
        Tick {
            changed,
            next_secs: Some(next),
        }
    }

    /// Store the comma-separated scopes from a neighbour's regions reply, replacing the previous ones.
    /// A reply to a query not sent by the survey is also stored.
    /// The neighbour is not queried again in this pass.
    pub fn reply(&mut self, from: &[u8; 32], scopes: &str) {
        let Some(entry) = self.entries.iter_mut().find(|e| &e.key == from) else {
            return;
        };
        entry.scopes = join_scopes(scopes.split(',').map(str::as_bytes));
        entry.status = Some(NeighborStatus::Responded);
        entry.phase = Phase::Asked;
        self.dirty = true;
    }

    /// Update the entries from the table and sort them newest first, then strongest first, the order of the message
    pub fn prepare(&mut self, table: &[Neighbour]) {
        let _ = self.sync(table);
        mesh_core::sort::by_key_desc(&mut self.entries, |e| (e.heard_ts, e.snr_qdb));
    }

    /// Counts for a `neighbors` message, with `total` as the number of rows in the engine's neighbour table.
    /// `total` is a parameter because a board with little memory passes only the first rows to the survey.
    #[must_use]
    pub fn coverage(&self, total: usize) -> Coverage {
        Coverage {
            total,
            queried: self.entries.iter().filter(|e| e.queried()).count(),
            truncated: total > self.entries.len(),
        }
    }

    /// Neighbours to report, in the order set by the last [`prepare`](Survey::prepare)
    pub fn neighbors(&self, now_secs: u32) -> impl Iterator<Item = Neighbor<'_>> + '_ {
        self.entries.iter().filter_map(move |e| {
            Some(Neighbor {
                public_key: &e.key,
                snr_quarter_db: e.snr_qdb.map(i16::from),
                heard_secs_ago: now_secs.saturating_sub(e.heard_ts),
                scopes: e.scopes.as_str(),
                status: e.status?,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use mesh_core::proto::meshcore::NodeSetting;

    use super::*;

    fn row(id: u8, heard_ts: u32, snr_qdb: i8) -> Neighbour {
        Neighbour {
            public_key: [id; 32],
            advert_ts: heard_ts,
            heard_ts,
            snr_qdb: Some(snr_qdb),
        }
    }

    fn survey(cap: usize) -> Survey {
        Survey::new(Vec::with_capacity(cap))
    }

    /// Step with a channel that accepts every command, returning the first key byte of each queried neighbour
    fn step(s: &mut Survey, now: u32, table: &[Neighbour]) -> (Tick, Vec<u8>, bool) {
        let mut asked = Vec::new();
        let mut probed = false;
        let tick = s.tick(now, table, |cmd| {
            match cmd {
                Command::RequestRegions { to } => asked.push(to[0]),
                Command::DiscoverNodes => probed = true,
                other => panic!("unexpected {other:?}"),
            }
            true
        });
        (tick, asked, probed)
    }

    fn listed(s: &Survey, now: u32) -> Vec<(u8, &str, NeighborStatus)> {
        s.neighbors(now)
            .map(|n| (n.public_key[0], n.scopes, n.status))
            .collect()
    }

    /// The join ends at the first name that does not fit, and never truncates a name
    #[test]
    fn join_takes_whole_names() {
        let long = "x".repeat(62);
        let longer = "x".repeat(65);
        let cases: [(&[&str], &str); 5] = [
            (&[], ""),
            (&["eu", "uk"], "eu,uk"),
            (&["eu", long.as_str(), "uk"], "eu"),
            (&[long.as_str(), "uk"], long.as_str()),
            (&[longer.as_str()], ""),
        ];
        for (names, want) in cases {
            let got = join_scopes(names.iter().map(|n| n.as_bytes()));
            assert_eq!(got.as_str(), want, "{names:?}");
        }
    }

    /// The default scope has a name only while the region table has its key, whichever of the two is set first
    #[test]
    fn default_scope_follows_regions() {
        let region = |name| Region::from_name(name).expect("a valid name");
        let mut scopes = SelfScopes::new();
        assert_eq!(scopes.default_scope().as_deref(), Some("*"));

        scopes.set_default_key(Some(region("uk").key));
        assert_eq!(scopes.default_scope(), None);
        scopes.set_regions([region("eu"), region("#uk")].to_vec());
        assert_eq!(scopes.default_scope().as_deref(), Some("uk"));
        assert_eq!(scopes.scopes().as_str(), "eu,uk");

        scopes.set_regions([region("eu")].to_vec());
        assert_eq!(scopes.default_scope(), None);
        scopes.set_default_key(None);
        assert_eq!(scopes.default_scope().as_deref(), Some("*"));

        let longest = "x".repeat(MAX_REGION_NAME_LEN);
        scopes.set_regions([region(&longest)].to_vec());
        scopes.set_default_key(Some(region(&longest).key));
        assert_eq!(scopes.default_scope().as_deref(), Some(longest.as_str()));
    }

    /// The scopes omit a region with flooding denied, and begin with `*` only while unscoped floods are relayed
    #[test]
    fn scopes_list_relayed_floods() {
        let mut denied = Region::from_name("uk").expect("a valid name");
        denied.deny_flood = true;
        let served = Region::from_name("eu").expect("a valid name");
        let mut scopes = SelfScopes::new();
        scopes.set_regions([denied.clone(), served].to_vec());
        scopes.set_default_key(Some(denied.key));
        assert_eq!(scopes.scopes().as_str(), "eu");
        assert_eq!(scopes.default_scope().as_deref(), Some("uk"), "sent but not relayed");

        *scopes.unscoped_mut() = UnscopedRelay {
            capable: true,
            repeat: true,
            max_hops: 64,
        };
        let changes = [
            (NodeSetting::FloodMaxUnscoped(0), "eu"),
            (NodeSetting::FloodMaxUnscoped(1), "*,eu"),
            (NodeSetting::Repeat(false), "eu"),
            (NodeSetting::Repeat(true), "*,eu"),
        ];
        for (setting, want) in changes {
            assert!(scopes.unscoped_mut().note_setting(&setting));
            assert_eq!(scopes.scopes().as_str(), want, "{setting:?}");
        }
        assert!(!scopes.unscoped_mut().note_setting(&NodeSetting::FloodMax(0)));

        // The role of a companion or a room does not relay with either setting on
        scopes.unscoped_mut().capable = false;
        assert_eq!(scopes.scopes().as_str(), "eu");
    }

    /// The queried count has the neighbours awaiting a reply, and not those whose every query was rejected
    #[test]
    fn coverage_counts_transmitted_queries() {
        let mut s = survey(3);
        let table = [row(1, 990, 20), row(2, 990, 20), row(3, 990, 20)];
        let reject_third = |cmd: Command| !matches!(cmd, Command::RequestRegions { to } if to[0] == 3);
        let coverage = |total, queried, truncated| Coverage {
            total,
            queried,
            truncated,
        };
        s.tick(1000, &table, reject_third);
        assert_eq!(s.coverage(3), coverage(3, 2, false), "two queries await a reply");
        s.reply(&[1; 32], "eu");
        s.tick(1010, &table, reject_third);
        s.tick(1030, &table, reject_third);
        assert_eq!(
            listed(&s, 1030),
            [
                (1, "eu", NeighborStatus::Responded),
                (2, "", NeighborStatus::Timeout),
                (3, "", NeighborStatus::SendFailed),
            ]
        );
        assert_eq!(s.coverage(3), coverage(3, 2, false));

        // The next pass transmits the query that was rejected before
        s.set_period(300);
        let (_, asked, _) = step(&mut s, 1300, &table);
        assert_eq!(asked, [1, 2, 3]);
        assert_eq!(
            s.coverage(5),
            coverage(5, 3, true),
            "two table rows are not in the survey"
        );
    }

    /// A new neighbour is queried in the next wave and reported once that query has resolved
    #[test]
    fn newcomer_queried_next_wave() {
        let mut s = survey(8);
        let (tick, asked, probed) = step(&mut s, 1000, &[row(1, 990, 20)]);
        assert!(probed, "a pass opens with the probe");
        assert_eq!(asked, [1]);
        assert!(
            listed(&s, 1000).is_empty(),
            "a queried neighbour without a reply is not listed"
        );
        assert_eq!(tick.next_secs, Some(1010), "the next table read");

        // Neighbour 2 is received between waves, and queried in the next wave without waiting for a pass
        let table = [row(1, 990, 20), row(2, 1005, 8)];
        let (_, asked, _) = step(&mut s, 1005, &table);
        assert!(asked.is_empty(), "the wave is not due yet");
        let (_, asked, _) = step(&mut s, 1010, &table);
        assert_eq!(asked, [2]);

        s.reply(&[2; 32], "eu");
        let (tick, _, _) = step(&mut s, 1011, &table);
        assert!(tick.changed, "a reply is a change");
        assert_eq!(listed(&s, 1011), [(2, "eu", NeighborStatus::Responded)]);
    }

    /// Step only at the returned times until `until`, with neighbour 1 in the table from `heard_ts`.
    /// Returns the times it was queried and the times of the changed steps with the number of neighbours listed.
    fn run(s: &mut Survey, start: u32, until: u32, heard_ts: u32) -> (Vec<u32>, Vec<(u32, usize)>) {
        let (mut queries, mut reports) = (Vec::new(), Vec::new());
        let mut now = start;
        while now < until {
            let table = if now >= heard_ts {
                alloc::vec![row(1, heard_ts, 20)]
            } else {
                Vec::new()
            };
            let (tick, asked, _) = step(s, now, &table);
            if tick.changed {
                reports.push((now, listed(s, now).len()));
            }
            let next = tick.next_secs.expect("passes are enabled");
            if asked.is_empty() {
                now = next.max(now + 1);
            } else {
                queries.push(now);
                s.reply(&[1; 32], "eu");
                now += 1;
            }
        }
        (queries, reports)
    }

    /// A neighbour received in reply to the probe of a survey started with an empty table is queried in the same pass,
    /// and no report without it is sent first.
    #[test]
    fn empty_start_reports_probe_replies() {
        let (queries, reports) = run(&mut survey(8), 1000, 1000 + DEFAULT_PERIOD_SECS, 1003);
        assert!(matches!(queries[..], [at] if at <= 1020), "queried at {queries:?}");
        assert!(
            !reports.is_empty() && reports.iter().all(|&(_, listed)| listed == 1),
            "{reports:?}"
        );
    }

    /// Without probe replies a pass ends with one empty report after the reply window, and a neighbour received
    /// between passes is queried within a minute.
    #[test]
    fn newcomer_between_passes_queried() {
        let (queries, reports) = run(&mut survey(8), 1000, 1000 + DEFAULT_PERIOD_SECS, 5000);
        assert!(
            matches!(queries[..], [at] if (5000..=5060).contains(&at)),
            "queried at {queries:?}"
        );
        assert!(matches!(reports[..], [(1060, 0), (at, 1)] if at <= 5061), "{reports:?}");
    }

    /// A reply sets the status to responded, and a timeout keeps the scopes of the last reply
    #[test]
    fn replies_timeouts_resolve() {
        let mut s = survey(8);
        let table = [row(1, 990, 20)];
        step(&mut s, 1000, &table);
        let long = "y".repeat(62);
        let joined = alloc::format!("eu,{long},uk");
        s.reply(&[1; 32], &joined);
        assert_eq!(listed(&s, 1000), [(1, "eu", NeighborStatus::Responded)]);

        // The next pass queries the neighbour again, without a reply
        s.set_period(300);
        let (_, asked, probed) = step(&mut s, 1300, &table);
        assert!(probed && asked == [1]);
        let (tick, _, _) = step(&mut s, 1329, &table);
        assert!(!tick.changed, "still within the deadline");
        let (tick, _, _) = step(&mut s, 1330, &table);
        assert!(tick.changed);
        assert_eq!(listed(&s, 1330), [(1, "eu", NeighborStatus::Timeout)]);
    }

    /// A rejected query is offered again a second later, and resolves as `send_failed` only after 10 seconds
    #[test]
    fn rejected_push_retried() {
        let mut s = survey(8);
        let table = [row(1, 990, 20)];
        let reject = |cmd: Command| !matches!(cmd, Command::RequestRegions { .. });
        let tick = s.tick(1000, &table, reject);
        assert_eq!(tick.next_secs, Some(1001), "retry scheduled 1 s later");
        assert!(listed(&s, 1000).is_empty());
        let tick = s.tick(1009, &table, reject);
        assert!(!tick.changed, "retry pending, no change to report");
        assert_eq!(tick.next_secs, Some(1010));
        let tick = s.tick(1010, &table, reject);
        assert!(tick.changed);
        assert_eq!(listed(&s, 1010), [(1, "", NeighborStatus::SendFailed)]);
        let (_, asked, _) = step(&mut s, 1011, &table);
        assert!(asked.is_empty(), "not retried within the pass");

        // The next pass queries the neighbour again, and its second offer is accepted
        s.set_period(300);
        s.tick(1300, &table, reject);
        let (_, asked, _) = step(&mut s, 1301, &table);
        assert_eq!(asked, [1]);
        s.reply(&[1; 32], "eu");
        assert_eq!(listed(&s, 1301), [(1, "eu", NeighborStatus::Responded)]);
    }

    /// An entry is removed with its table row, and a full survey skips a row received less recently than its entries
    #[test]
    fn entries_follow_table() {
        let mut s = survey(2);
        let table = [row(1, 900, 20), row(2, 950, 20)];
        step(&mut s, 1000, &table);
        s.reply(&[1; 32], "a");
        s.reply(&[2; 32], "b");
        assert_eq!(listed(&s, 1000).len(), 2);

        // Row 1 is gone and row 3 uses its slot, while row 4 is older than both entries of the full survey
        let table = [row(2, 950, 20), row(3, 1000, 20), row(4, 100, 20)];
        let (tick, asked, _) = step(&mut s, 1010, &table);
        assert!(tick.changed);
        assert_eq!(asked, [3]);
        let keys: Vec<u8> = s.entries.iter().map(|e| e.key[0]).collect();
        assert_eq!(keys, [2, 3]);
        assert_eq!(listed(&s, 1010), [(2, "b", NeighborStatus::Responded)]);
    }

    /// At most half of the engine's pending table is in flight, across waves
    #[test]
    fn wave_under_half_pending() {
        let mut s = survey(16);
        let table: Vec<Neighbour> = (1..=10).map(|i| row(i, 990, 0)).collect();
        let (_, asked, _) = step(&mut s, 1000, &table);
        assert_eq!(asked.len(), WAVE);
        // No query has resolved, so the next wave sends none
        let (_, asked, _) = step(&mut s, 1010, &table);
        assert!(asked.is_empty());
        // Two replies allow two more queries
        s.reply(&[1; 32], "a");
        s.reply(&[2; 32], "b");
        let (_, asked, _) = step(&mut s, 1020, &table);
        assert_eq!(asked.len(), 2);
        // All pending queries time out, so the wave is full again
        let (_, asked, _) = step(&mut s, 1050, &table);
        assert_eq!(asked.len(), WAVE);
    }

    /// A pass starts once per period, a new period counts from the start of the last pass, and zero disables passes
    #[test]
    fn a_pass_repeats_on_the_period() {
        let mut s = survey(8);
        let table = [row(1, 990, 20)];
        let (_, _, probed) = step(&mut s, 1000, &table);
        assert!(probed);
        s.reply(&[1; 32], "a");
        let (_, asked, probed) = step(&mut s, 1000 + DEFAULT_PERIOD_SECS - 1, &table);
        assert!(!probed && asked.is_empty());
        let (_, asked, probed) = step(&mut s, 1000 + DEFAULT_PERIOD_SECS, &table);
        assert!(probed && asked == [1]);

        // The period is raised to the minimum and counts from the pass that just started
        s.set_period(10);
        s.reply(&[1; 32], "a");
        let next_pass = 1000 + DEFAULT_PERIOD_SECS + MIN_PERIOD_SECS;
        let (tick, _, probed) = step(&mut s, next_pass - 1, &table);
        assert!(!probed);
        assert_eq!(tick.next_secs, Some(next_pass));
        let (_, _, probed) = step(&mut s, next_pass, &table);
        assert!(probed);

        s.set_period(0);
        let (tick, asked, probed) = step(&mut s, 1000 + 2 * DEFAULT_PERIOD_SECS, &table);
        assert!(!probed && asked.is_empty());
        assert_eq!(tick.next_secs, None);
    }

    /// Neighbours are listed newest first, and strongest first among those received at the same time
    #[test]
    fn prepare_orders_newest_first() {
        let mut s = survey(8);
        let table = [row(1, 900, 40), row(2, 950, 10), row(3, 950, 30), row(4, 990, -20)];
        step(&mut s, 1000, &table);
        for id in 1..=4u8 {
            s.reply(&[id; 32], "a");
        }
        s.prepare(&table);
        let order: Vec<u8> = s.neighbors(1000).map(|n| n.public_key[0]).collect();
        assert_eq!(order, [4, 3, 2, 1]);
        let ages: Vec<u32> = s.neighbors(1000).map(|n| n.heard_secs_ago).collect();
        assert_eq!(ages, [10, 50, 50, 100]);
    }
}
