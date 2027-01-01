//! Retained-state tests: contact upserts and expiry, sessions, channels, multipart bounds

use mesh_core::proto::meshcore::advert::{Advert, Role};
use mesh_core::proto::meshcore::header::Path;
use mesh_core::proto::meshcore::login::PERM_ADMIN;
use mesh_core::proto::meshcore::state::*;
use mesh_core::types::TxTag;

fn crc_of(i: u8) -> [u8; 4] {
    [i, 0, 0, 0]
}

// PendingAck is table-multiplied by MAX_PENDING_ACKS (see ram-patterns.md), so field growth fails
// here and is checked against the budget.
#[test]
#[cfg(target_pointer_width = "64")]
fn pending_ack_size() {
    assert_eq!(core::mem::size_of::<PendingAck>(), 104);
}

#[test]
fn pending_ack_overflow_untracked() {
    // A burst exceeding `MAX_PENDING_ACKS` must not evict an in-flight message mid-retransmit:
    // the oldest tracked send keeps its ACK entry, and the overflowing send is left untracked.
    let mut st = State::default();
    for i in 0..MAX_PENDING_ACKS as u8 {
        assert!(
            st.track_pending_ack([i; 32], u32::from(i), vec![i], 0, crc_of(i), 0, TxTag(0), 0),
            "sends up to the cap are tracked for retransmit"
        );
    }
    assert_eq!(st.pending_acks.len(), MAX_PENDING_ACKS);

    let overflow = MAX_PENDING_ACKS as u8;
    assert!(
        !st.track_pending_ack(
            [overflow; 32],
            u32::from(overflow),
            vec![overflow],
            0,
            crc_of(overflow),
            0,
            TxTag(0),
            0
        ),
        "the overflowing send is reported untracked (best-effort)"
    );
    assert_eq!(st.pending_acks.len(), MAX_PENDING_ACKS, "table stays bounded");

    assert_eq!(
        st.resolve_ack(&crc_of(0)),
        Some(AckOutcome::First { announced: crc_of(0) }),
        "the oldest in-flight send is still tracked, so its ACK still resolves"
    );
    assert!(
        st.resolve_ack(&crc_of(overflow)).is_none(),
        "the overflowing send is left untracked (transmitted once, not retransmitted)"
    );
}

#[test]
fn resolve_ack_counts_repeats() {
    // The first ACK resolves the send and stops retransmits, later copies are only counted for the
    // ACK tally.
    let mut st = State::default();
    let crc = [1, 2, 3, 4];
    assert!(st.track_pending_ack([2u8; 32], 1000, b"x".to_vec(), 0, crc, 10_000, TxTag(0), 0));

    assert_eq!(st.resolve_ack(&crc), Some(AckOutcome::First { announced: crc }));
    assert!(
        st.pending_acks.is_empty(),
        "the first ACK drops the pending send so it stops retransmitting"
    );
    assert_eq!(
        st.resolve_ack(&crc),
        Some(AckOutcome::Repeat {
            announced: crc,
            count: 2
        })
    );
    assert_eq!(
        st.resolve_ack(&crc),
        Some(AckOutcome::Repeat {
            announced: crc,
            count: 3
        })
    );
    assert_eq!(
        st.resolve_ack(&[9, 9, 9, 9]),
        None,
        "an ACK for no send of ours matches nothing"
    );

    // A retransmit puts a second, distinct CRC on the wire.
    // An ACK for either copy resolves and
    // reports crcs[0], the CRC Event::Sent announced, so a Sent-correlating consumer still matches.
    let mut st = State::default();
    let (c0, c1) = ([1, 2, 3, 4], [5, 6, 7, 8]);
    assert!(st.track_pending_ack([2u8; 32], 1000, b"x".to_vec(), 0, c0, 10_000, TxTag(0), 0));
    st.pending_acks[0].crcs.push(c1);
    assert_eq!(
        st.resolve_ack(&c1),
        Some(AckOutcome::First { announced: c0 }),
        "the wire copy resolves, the announced CRC is reported"
    );
    assert_eq!(
        st.resolve_ack(&c0),
        Some(AckOutcome::Repeat {
            announced: c0,
            count: 2
        }),
        "an ACK for the other attempt counts against the same message"
    );
}

#[test]
fn session_eviction_order() {
    // New logins evict the least-recently-active non-admin (by our local clock), so throwaway keys
    // cannot lock out the table.
    let mut st = State::default();
    // One idle admin (activity 0), then guests with increasing activity times
    assert!(st.upsert_session(&[0; 32], PERM_ADMIN, 1, 0));
    for i in 1..MAX_SESSIONS as u8 {
        assert!(
            st.upsert_session(&[i; 32], 0, 1, u64::from(i)),
            "new clients are admitted up to the cap"
        );
    }
    assert_eq!(st.sessions.len(), MAX_SESSIONS);

    // A new client at the cap evicts the LRU guest ([1]) and keeps the idler admin
    let newcomer = [MAX_SESSIONS as u8; 32];
    assert!(
        st.session_accepts(&newcomer, 1),
        "a full table still accepts a new client"
    );
    assert!(st.upsert_session(&newcomer, 0, 1, 200));
    assert_eq!(st.sessions.len(), MAX_SESSIONS, "eviction keeps the table at the cap");
    assert!(st.session_perms(&newcomer).is_some(), "the newcomer is live");
    assert_eq!(
        st.session_perms(&[1; 32]),
        None,
        "the least-recently-active guest was evicted"
    );
    assert_eq!(
        st.session_perms(&[0; 32]),
        Some(PERM_ADMIN),
        "the idle admin is kept while non-admins remain"
    );

    // A known client re-logins in place: no growth, no eviction
    assert!(
        st.upsert_session(&[2; 32], 1, 2, 201),
        "an existing session updates in place"
    );
    assert_eq!(st.sessions.len(), MAX_SESSIONS);
    assert_eq!(
        st.session_perms(&[2; 32]),
        Some(1),
        "the re-login updated the granted perms"
    );
}

#[test]
fn out_of_order_final_resets() {
    // An opening fragment (remaining=2) buffers a partial expecting remaining=1.
    // A remaining=0 fragment does not continue it, so it must reset the partial, not dispatch truncated or leak.
    let mut st = State::default();
    let inner = 1; // any inner payload type
    assert!(
        st.accept_multipart_fragment(inner, 2, b"c0").is_none(),
        "a non-final opening fragment only buffers"
    );
    assert_eq!(st.multipart_len(), 1, "the opening fragment holds one partial");
    assert_eq!(
        st.accept_multipart_fragment(inner, 0, b"c2"),
        None,
        "an out-of-order final fragment is dropped, not dispatched truncated"
    );
    assert_eq!(st.multipart_len(), 0, "the stale partial is reset, not leaked");

    // A repeated fragment restarts the sequence, so the final fragment completes the restarted run,
    // not the original.
    let mut st = State::default();
    assert!(st.accept_multipart_fragment(inner, 2, b"c0").is_none());
    assert!(st.accept_multipart_fragment(inner, 1, b"c1").is_none());
    assert!(
        st.accept_multipart_fragment(inner, 1, b"c1").is_none(),
        "a repeated fragment is buffered, not dispatched"
    );
    assert_eq!(st.multipart_len(), 1, "one partial, the restarted one");
    assert_eq!(
        st.accept_multipart_fragment(inner, 0, b"c2"),
        Some(b"c1c2".to_vec()),
        "the restarted sequence completes, not the original"
    );
}

// MAX_MULTIPART_BYTES bounds reassembly memory (the DoS bound on a no_std target).
// A continuation exceeding the limit drops the runaway partial, and an oversized opening fragment is never buffered.
#[test]
fn multipart_byte_cap() {
    let inner = 1; // any inner payload type

    // A remaining==0 fragment with nothing buffered is a single-fragment message, returned whole
    let mut st = State::default();
    assert_eq!(
        st.accept_multipart_fragment(inner, 0, b"solo"),
        Some(b"solo".to_vec()),
        "a lone final fragment is the whole payload"
    );

    // Continue guard: after an opening fragment fills the buffer to the cap, a 1-byte continuation
    // is dropped rather than grown past it.
    let mut st = State::default();
    let head = vec![0u8; MAX_MULTIPART_BYTES];
    assert!(st.accept_multipart_fragment(inner, 1, &head).is_none());
    assert_eq!(st.multipart_len(), 1);
    assert_eq!(
        st.accept_multipart_fragment(inner, 0, b"x"),
        None,
        "an overflowing continuation is dropped, not assembled"
    );
    assert_eq!(st.multipart_len(), 0, "the runaway partial is discarded");

    // Start guard: a single opening fragment larger than the cap is never buffered
    let mut st = State::default();
    let too_big = vec![0u8; MAX_MULTIPART_BYTES + 1];
    assert!(st.accept_multipart_fragment(inner, 1, &too_big).is_none());
    assert_eq!(st.multipart_len(), 0, "an oversized opening fragment is not buffered");
}

// The reassembly buffer is bounded: starting more concurrent sequences than the cap evicts the
// least-recently-updated one cleanly.
// An evicted sequence's final fragment then stands alone (its
// buffered start is gone), while a retained sequence completes to start || final.
#[test]
fn multipart_partials_bounded() {
    let mut st = State::default();
    // Five distinct non-ACK inner types, each a non-final fragment that opens a partial
    let types = [0u8, 1, 5, 6, 0xB];
    assert!(types.len() > MAX_MULTIPART_PARTIALS, "test must overflow the cap");
    for &t in &types {
        assert!(
            st.accept_multipart_fragment(t, 1, &[t]).is_none(),
            "a non-final fragment buffers without completing"
        );
        assert!(
            st.multipart_len() <= MAX_MULTIPART_PARTIALS,
            "the buffer never exceeds the cap"
        );
    }
    assert_eq!(st.multipart_len(), MAX_MULTIPART_PARTIALS);

    // The oldest sequence (type 0) was evicted: its final fragment continues no buffered
    // sequence, so it reassembles to itself alone.
    assert_eq!(
        st.accept_multipart_fragment(0, 0, &[0x99]),
        Some(vec![0x99]),
        "an evicted sequence's final fragment stands alone"
    );
    // The newest sequence (type 0x0B) is kept, so its final fragment completes to start || final
    assert_eq!(
        st.accept_multipart_fragment(0x0B, 0, &[0xBB]),
        Some(vec![0x0B, 0xBB]),
        "a retained sequence completes by appending the final fragment to its start"
    );
}

fn advert(public_key: [u8; 32], name: &[u8]) -> Advert {
    Advert::from_fields(public_key, 1000, Role::Chat, None, None, None, name)
}

// upsert_advert stamps our-clock lastmod both when first learning a contact and when a later
// advert re-upserts it with a new name.
// GetContacts { since } re-syncs only contacts whose
// lastmod exceeds the cursor.
#[test]
fn upsert_advert_stamps_lastmod() {
    let mut st = State::default();
    let pk = [7u8; 32];

    // First advert: the new contact has the insert-time lastmod
    assert!(
        st.upsert_advert(None, &advert(pk, b"alice"), None, 1, 100, WhenFull::Reject)
            .is_stored()
    );
    let c = st.contact(&pk).unwrap();
    assert_eq!(c.lastmod, 100);
    assert_eq!(c.name, b"alice");

    // Re-advert with a new name and a later lastmod: the contact updates in place and the stamp
    // advances so the changed name re-syncs.
    let idx = st.contact_index(&pk);
    assert!(
        st.upsert_advert(idx, &advert(pk, b"alice2"), None, 2, 250, WhenFull::Reject)
            .is_stored()
    );
    assert_eq!(st.contacts.len(), 1, "same key updates in place, not a duplicate");
    let c = st.contact(&pk).unwrap();
    assert_eq!(c.name, b"alice2", "the re-advert updated the name");
    assert_eq!(c.lastmod, 250, "and advanced the incremental-sync cursor");
}

// Learning or clearing a return path stamps lastmod so the change re-syncs, but a reset on a
// contact with no cached path leaves the cursor unchanged.
#[test]
fn out_path_stamps_lastmod() {
    let mut st = State::default();
    let pk = [9u8; 32];
    assert!(
        st.upsert_advert(None, &advert(pk, b"carol"), None, 1, 100, WhenFull::Reject)
            .is_stored()
    );

    // No cached path yet: reset is a no-op that leaves lastmod untouched
    st.reset_out_path(&pk, 200);
    assert_eq!(
        st.contact(&pk).unwrap().lastmod,
        100,
        "a no-op reset must not bump the cursor"
    );

    // Learn a path, then clear it, and both stamp the new lastmod
    let path = Path::new(1, vec![0xCD]).unwrap();
    st.set_out_path(&pk, path.clone(), 300);
    let c = st.contact(&pk).unwrap();
    assert_eq!(c.out_path.as_ref(), Some(&path), "the learned path is cached");
    assert_eq!(c.lastmod, 300, "learning a path advances the cursor");

    st.reset_out_path(&pk, 400);
    let c = st.contact(&pk).unwrap();
    assert!(c.out_path.is_none(), "the path is cleared");
    assert_eq!(c.lastmod, 400, "clearing a path advances the cursor");

    // An unknown peer is a silent no-op either way: no panic and no phantom contact
    st.set_out_path(&[0xEE; 32], Path::new(1, vec![1]).unwrap(), 500);
    st.reset_out_path(&[0xEE; 32], 600);
    assert_eq!(st.contacts.len(), 1);

    // A session's path is used until its contact learns a newer one, and does not return once the contact is removed
    let client = [0xAB; 32];
    let old = Path::new(1, vec![0x11]).unwrap();
    assert!(st.upsert_session(&client, PERM_ADMIN, 1, 0));
    assert!(!st.set_out_path(&client, old.clone(), 700));
    assert_eq!(st.out_path(&client), Some(&old), "without a contact");
    assert!(
        st.upsert_advert(None, &advert(client, b"dave"), None, 1, 800, WhenFull::Reject)
            .is_stored()
    );
    assert_eq!(st.out_path(&client), Some(&old), "with a contact that has no path");
    assert!(st.set_out_path(&client, path.clone(), 900));
    assert_eq!(st.out_path(&client), Some(&path), "with a contact that has a path");
    assert!(st.remove_contact(&client));
    assert_eq!(st.out_path(&client), None, "after the contact is removed");
}
