//! Engine unit tests: dedup ring behavior, action-to-output routing, and the airtime counter

use super::*;
use crate::airtime::RadioConfig;
use crate::types::{ProtoError, SeenRole, SeenSet, TxPriority};

/// Frames this step emitted for transmit (not the sent count, which is taken at key-up)
fn emitted_tx<P: MeshProtocol>(out: &[Output<P>]) -> usize {
    out.iter().filter(|o| matches!(o, Output::Tx { .. })).count()
}

/// Minimal protocol for exercising the engine: parses non-empty frames, dedups by payload hash
/// (skipping the first byte), and on ingest emits a Deliver + a Rebroadcast.
/// A frame whose first byte is 0xFF is released: ingest emits nothing and records neither notion.
struct DummyProto;
#[derive(Default)]
struct DummyState {
    delivered: u32,
    dups: u32,
    txs: u32,
}

impl MeshProtocol for DummyProto {
    type Packet = Vec<u8>;
    type State = DummyState;
    type Identity = ();
    type Config = ();
    type Command = Vec<u8>;
    type Event = Vec<u8>;

    fn new(_: (), _: ()) -> (Self, DummyState) {
        (DummyProto, DummyState::default())
    }
    fn parse(&self, frame: &[u8], _: Option<&RxMeta>) -> Result<Vec<u8>, ProtoError> {
        if frame.is_empty() {
            Err(ProtoError::Truncated)
        } else {
            Ok(frame.to_vec())
        }
    }
    #[allow(clippy::ptr_arg)] // signature fixed by the trait (Packet = Vec<u8>)
    fn dedup_key(&self, pkt: &Vec<u8>) -> DedupKey {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325; // FNV-1a
        for &b in &pkt[1..] {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        DedupKey(h)
    }
    fn ingest(
        &mut self,
        pkt: Vec<u8>,
        _: Option<&RxMeta>,
        st: &mut DummyState,
        _: Instant,
        out: &mut Vec<Action<Vec<u8>>>,
        RxDedup { already, .. }: RxDedup,
    ) -> SeenSet {
        if pkt.first() == Some(&0xFF) {
            return SeenSet::default(); // released: nothing handled, neither notion closed
        }
        if !already.dispatch {
            st.delivered += 1;
            out.push(Action::Deliver(pkt.clone()));
        }
        if !already.forward {
            out.push(Action::Rebroadcast(OutFrame::new(pkt, TxPriority::Data)));
        }
        SeenSet {
            dispatch: !already.dispatch,
            forward: !already.forward,
        }
    }
    fn build(
        &mut self,
        cmd: Vec<u8>,
        _: &mut DummyState,
        _: Instant,
        out: &mut Vec<Action<Vec<u8>>>,
    ) -> Result<(), ProtoError> {
        if cmd.is_empty() {
            return Err(ProtoError::Other("empty command"));
        }
        out.push(Action::Reply(OutFrame::new(cmd, TxPriority::Data)));
        Ok(())
    }
    fn note_duplicate(&mut self, _: &Vec<u8>, st: &mut DummyState, _: &mut Vec<Action<Self::Event>>) {
        st.dups += 1;
    }
    fn note_tx_sent(&mut self, _: bool, _: u32, st: &mut DummyState) {
        st.txs += 1;
    }
    fn own_flood_dedup_key(&self, frame: &[u8]) -> Option<DedupKey> {
        let pkt = self.parse(frame, None).ok()?;
        // Test convention: an odd first byte marks a flood (like a route bit), and even is direct
        (pkt[0] & 1 == 1).then(|| self.dedup_key(&pkt))
    }
    fn tick(&mut self, _: &mut DummyState, _: Instant, _: &mut Vec<Action<Vec<u8>>>) {}
    fn next_deadline(&self, _: &DummyState) -> Option<Instant> {
        None
    }
}

fn deliver_count<P: MeshProtocol>(out: &[Output<P>]) -> usize {
    out.iter().filter(|o| matches!(o, Output::Deliver(_))).count()
}

/// Target of the first `Output::Tx` in `out`
fn tx_target<P: MeshProtocol>(out: &[Output<P>]) -> Option<TxTarget> {
    out.iter().find_map(|o| match o {
        Output::Tx { target, .. } => Some(*target),
        _ => None,
    })
}

// Stats hooks fire at the choke points: a dedup drop reaches note_duplicate, a Tx reaches note_tx
#[test]
fn stats_hooks() {
    let (mut eng, mut state) = NodeEngine::<DummyProto>::new((), ());
    let mut out = Vec::new();
    let rx = |eng: &mut NodeEngine<DummyProto>, state: &mut DummyState, out: &mut Vec<Output<DummyProto>>, now| {
        eng.handle(
            state,
            Input::RawRx {
                frame: &[1, 2, 3],
                meta: None,
                now,
            },
            out,
        );
    };
    rx(&mut eng, &mut state, &mut out, 0);
    assert_eq!(state.delivered, 1);
    assert_eq!(emitted_tx(&out), 1, "the ingest rebroadcast emitted a frame");
    assert_eq!(state.dups, 0);

    rx(&mut eng, &mut state, &mut out, 10); // same frame again: dedup drops it
    assert_eq!(state.delivered, 1, "the duplicate never reached ingest");
    assert_eq!(state.dups, 1, "the drop reached note_duplicate");
    assert_eq!(emitted_tx(&out), 1, "a dropped duplicate emits nothing");
}

// An own FLOOD send is marked seen at send time, so its echo is dropped, not re-surfaced or
// re-forwarded.
#[test]
fn own_flood_echo_dropped() {
    let (mut eng, mut state) = NodeEngine::<DummyProto>::new((), ());
    let mut out = Vec::new();
    // Build our own flood (odd first byte) so the engine records its dedup key on emission
    eng.handle(
        &mut state,
        Input::AppCmd {
            cmd: vec![0x01, 2, 3],
            now: 0,
        },
        &mut out,
    );
    assert_eq!(emitted_tx(&out), 1, "the build's own send went out");

    out.clear();
    eng.handle(
        &mut state,
        Input::RawRx {
            frame: &[0x01, 2, 3],
            meta: None,
            now: 10,
        },
        &mut out,
    );
    assert_eq!(state.dups, 1, "our own flood echo is recognized as a duplicate");
    assert_eq!(state.delivered, 0, "the echo is not re-surfaced");
    assert!(tx_target(&out).is_none(), "the echo is not re-forwarded");
}

// A DIRECT send returns `None` from own_flood_dedup_key, so a later addressed copy is not
// pre-suppressed.
#[test]
fn direct_copy_not_suppressed() {
    let (mut eng, mut state) = NodeEngine::<DummyProto>::new((), ());
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::AppCmd {
            cmd: vec![0x02, 4, 5], // even first byte: direct
            now: 0,
        },
        &mut out,
    );

    out.clear();
    eng.handle(
        &mut state,
        Input::RawRx {
            frame: &[0x02, 4, 5],
            meta: None,
            now: 10,
        },
        &mut out,
    );
    assert_eq!(state.delivered, 1, "a direct send's returning copy is still processed");
    assert!(tx_target(&out).is_some(), "and forwarded normally");
}

// A released frame (ingest reports it unhandled) is not marked seen, so a later equal-key copy is
// processed.
#[test]
fn released_frame_not_seen() {
    let (mut eng, mut state) = NodeEngine::<DummyProto>::new((), ());
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::RawRx {
            frame: &[0xFF, 7, 7],
            meta: None,
            now: 0,
        },
        &mut out,
    );
    assert_eq!(deliver_count(&out), 0, "released frame emits nothing");
    assert_eq!(state.dups, 0);

    eng.handle(
        &mut state,
        Input::RawRx {
            frame: &[0x00, 7, 7],
            meta: None,
            now: 1,
        },
        &mut out,
    );
    assert_eq!(deliver_count(&out), 1, "the accepted equal-key copy is processed");

    eng.handle(
        &mut state,
        Input::RawRx {
            frame: &[0x01, 7, 7],
            meta: None,
            now: 2,
        },
        &mut out,
    );
    assert_eq!(deliver_count(&out), 1, "acceptance recorded the key");
    assert_eq!(state.dups, 1, "the third copy is a duplicate");
}

/// Check-then-record like the engine's RawRx arm: a live duplicate reports false, else record and
/// report true.
fn see(ring: &mut DedupRing, key: u64, now: Instant) -> bool {
    if ring.seen(DedupKey(key), SeenRole::Forward, now) {
        return false;
    }
    ring.record(DedupKey(key), SeenRole::Forward, now);
    true
}

// Dispatch and forward track independently on one shared slot, so a delivered copy can still be
// relayed.
#[test]
fn dispatch_forward_per_key() {
    let mut ring = DedupRing::new(64, 1000);
    let k = DedupKey(1);
    assert!(!ring.seen(k, SeenRole::Dispatch, 0));
    assert!(!ring.seen(k, SeenRole::Forward, 0));

    ring.record(k, SeenRole::Dispatch, 0);
    assert!(ring.seen(k, SeenRole::Dispatch, 1), "dispatch is now seen");
    assert!(
        !ring.seen(k, SeenRole::Forward, 1),
        "forward stays open for the same key"
    );
    assert_eq!(ring.entries.len(), 1, "both notions share one slot");

    ring.record(k, SeenRole::Forward, 2);
    assert!(ring.seen(k, SeenRole::Forward, 3), "forward is now seen too");
    assert_eq!(ring.entries.len(), 1, "still a single slot");
}

#[test]
fn expired_key_reuses_slot() {
    let mut ring = DedupRing::new(64, 1000);
    assert!(see(&mut ring, 1, 0), "first sighting is new");
    assert!(!see(&mut ring, 1, 500), "within TTL is a live duplicate");
    assert_eq!(ring.entries.len(), 1);

    // Re-seen past the TTL many times must reuse the slot, not append a redundant one
    for t in (2000..40_000).step_by(2000) {
        assert!(see(&mut ring, 1, t), "expired recurrence is new");
        assert_eq!(ring.entries.len(), 1, "recurrence refreshes in place");
    }
}

#[test]
fn refreshed_key_kept() {
    // A key refreshed past its TTL must not be evicted ahead of staler keys: its refreshed
    // timestamp, not its slot order, governs eviction.
    let mut ring = DedupRing::new(4, 1000);
    for k in 1..=4 {
        assert!(see(&mut ring, k, 0), "first sighting is new");
    }
    // Key 1 recurs past the TTL and refreshes in place, becoming the freshest entry
    assert!(see(&mut ring, 1, 2000), "expired recurrence is new");
    // A new key fills the ring and must evict a stale key rather than the refreshed key 1
    assert!(see(&mut ring, 5, 2001), "new key is new");
    assert!(!see(&mut ring, 1, 2002), "refreshed key stays deduped within its TTL");
}

#[test]
fn frequent_key_kept() {
    // Eviction targets the oldest timestamp, so a hot key that keeps arriving must refresh its
    // time, or its stale first-sight time makes it the eviction target.
    // A copy within one TTL
    // keeps its slot live.
    let mut long = DedupRing::new(64, 1000);
    assert!(see(&mut long, 1, 0), "first sighting is new");
    for t in (500..20_000).step_by(500) {
        assert!(
            !see(&mut long, 1, t),
            "a copy within one TTL of the last sighting is a live duplicate"
        );
    }
    assert_eq!(long.entries.len(), 1, "the recurring key holds a single slot");

    let mut ring = DedupRing::new(2, 1000);
    assert!(see(&mut ring, 1, 0), "key 1 is new");
    assert!(see(&mut ring, 2, 100), "key 2 is new");
    // Key 1 keeps arriving within TTL, refreshing its timestamp past key 2's
    assert!(!see(&mut ring, 1, 200), "key 1 within TTL is a duplicate");
    // The full ring takes a new key: key 2 is now the oldest and must be the eviction target
    assert!(see(&mut ring, 3, 300), "key 3 is new");
    assert!(!see(&mut ring, 1, 400), "the actively-refreshed key is kept");
    assert!(
        see(&mut ring, 2, 500),
        "the stale key was evicted, so its next copy is new"
    );
}

#[test]
fn build_error_surfaced() {
    let (mut eng, mut state) = NodeEngine::<DummyProto>::new((), ());
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::AppCmd {
            cmd: Vec::new(),
            now: 0,
        },
        &mut out,
    );
    assert!(
        matches!(out.first(), Some(Output::CmdError(ProtoError::Other(_)))),
        "a failed build surfaces Output::CmdError instead of being dropped"
    );
}

// The tx queue between build and key-up can drop a frame, so a send counts at key-up
#[test]
fn sends_counted_at_key_up() {
    let (mut eng, mut state) = NodeEngine::<DummyProto>::new((), ());
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::AppCmd {
            cmd: vec![0x01, 2, 3],
            now: 0,
        },
        &mut out,
    );
    assert_eq!(emitted_tx(&out), 1, "the frame was built and emitted");
    assert_eq!(state.txs, 0, "and nothing counts it until it goes out");

    eng.handle(
        &mut state,
        Input::TxDone {
            airtime_us: 10_000,
            now: 10,
            tx_tag: None,
            is_flood: true,
            is_local: true,
        },
        &mut out,
    );
    assert_eq!(state.txs, 1, "the driver's key-up is what counts it");
}

// Input::TxDone accumulates a rolling airtime counter, advisory, and entries age out of the window
#[test]
fn rolling_airtime() {
    let (mut eng, mut state) = NodeEngine::<DummyProto>::new((), ());
    assert_eq!(eng.airtime_used_us(), 0);
    let mut out = Vec::new();
    eng.handle(
        &mut state,
        Input::TxDone {
            airtime_us: 10_000,
            now: 0,
            tx_tag: None,
            is_flood: true,
            is_local: true,
        },
        &mut out,
    );
    eng.handle(
        &mut state,
        Input::TxDone {
            airtime_us: 20_000,
            now: 30_000,
            tx_tag: None,
            is_flood: true,
            is_local: true,
        },
        &mut out,
    );
    assert_eq!(eng.airtime_used_us(), 30_000, "in-window airtime sums");
    // At now=60_000 the first record (ts 0) ages out of the 60 s window
    eng.handle(
        &mut state,
        Input::TxDone {
            airtime_us: 5_000,
            now: 60_000,
            tx_tag: None,
            is_flood: true,
            is_local: true,
        },
        &mut out,
    );
    assert_eq!(eng.airtime_used_us(), 25_000, "aged-out airtime is evicted");
}

// tx_airtime_us sums only the Tx frames' time-on-air, and a non-transmit contributes nothing
#[test]
fn tx_airtime_sum() {
    let radio = RadioConfig::default();
    let tx = |len: usize| Output::<DummyProto>::Tx {
        frame: OutFrame::new(vec![0u8; len], TxPriority::Data),
        target: TxTarget::Broadcast,
    };
    let outputs = vec![
        tx(16),
        Output::ArmTimer(0), // not a transmit: contributes no airtime
        tx(64),
    ];
    let expected = u64::from(radio.airtime_us(16).unwrap()) + u64::from(radio.airtime_us(64).unwrap());
    assert_eq!(tx_airtime_us(&outputs, radio.into()), expected);
    assert!(expected > 0, "a real preset gives a non-zero time-on-air");

    // No transmits -> no airtime (a step that only delivered or scheduled a timer)
    assert_eq!(tx_airtime_us::<DummyProto>(&[], radio.into()), 0);
}
