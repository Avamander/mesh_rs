//! Room-server role: handling inbound plain text posts and replaying stored posts to members.
//!
//! A room server retains members' posts and pushes each to every logged-in client, one post per
//! round, gated on the client acking the previous one.
//! See [`state`](super::state) for the post
//! store and per-member sync cursor these methods drive.

use alloc::vec::Vec;

use crate::types::{Action, Instant, OutFrame, TxPriority};

use super::advert::Role;
use super::header::{Frame, PayloadType};
use super::requests::ReturnRoute;
use super::state::{self, RoomPost, State};
use super::{Event, MeshCoreProto, PERM_ACL_GUEST, PERM_ACL_ROLE_MASK, PacketFilter, ack, txt};

/// Room server handling of an inbound plain text, returned by `room_post_decision`
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub(super) enum RoomPostDecision {
    /// Not a room post: process as a standard direct message
    NotAPost,
    /// A member's new post: retain it and ACK it
    Store,
    /// A retransmit: ACK it, but do not store it twice
    AckOnly,
    /// Discarded (a read-only guest's post, or a stale one): no ACK, no reply
    Silent,
}

impl<F: PacketFilter> MeshCoreProto<F> {
    /// Frame one room post pushed to `client`: a SIGNED_PLAIN text DM whose inner is
    /// `post timestamp | control | author prefix(4) | text`.
    /// Returns the frame and the expected client ACK CRC.
    /// The ACK CRC is computed over the inner bytes and the receiver's public key, so the client computes the same CRC.
    /// `attempt` varies per retry, which changes the packet hash so a re-pushed post is not dropped as a replay.
    fn build_post_push(
        &self,
        st: &State,
        client: &[u8; 32],
        post: &RoomPost,
        attempt: u8,
    ) -> Option<(OutFrame, [u8; 4])> {
        let secret = self.shared_with(st, client).ok()?;
        let mut inner = txt::canonical_inner(post.timestamp, txt::TxtType::SignedPlain, attempt, &[]);
        inner.extend_from_slice(&post.author[..4]);
        inner.extend_from_slice(&post.text);
        let crc = ack::ack_crc(&inner, client);
        let frame = self
            .build_dm(st, client, PayloadType::TxtMsg, &secret, &inner, false)
            .ok()?;
        let bytes = frame.serialize().ok()?;
        Some((OutFrame::new(bytes, TxPriority::Data), crc))
    }

    /// Classify an inbound plain text for a room server: every logged-in client except a guest may
    /// post, a retransmit is ACKed without being stored twice, and a discarded post (from a guest,
    /// or older than the newest stored post) is not ACKed.
    pub(super) fn room_post_decision(&self, from: &[u8; 32], msg: &txt::TxtMsg, st: &mut State) -> RoomPostDecision {
        if self.identity.role != Role::Room || msg.txt_type != txt::TxtType::Plain {
            return RoomPostDecision::NotAPost;
        }
        let Some(perms) = st.session_perms(from) else {
            return RoomPostDecision::NotAPost; // not a member: an ordinary DM to this node
        };
        if perms & PERM_ACL_ROLE_MASK == PERM_ACL_GUEST {
            return RoomPostDecision::Silent; // a guest has read-only access and cannot post
        }
        match st.accept_post_ts(from, msg.timestamp) {
            state::PostAccept::New => RoomPostDecision::Store,
            state::PostAccept::Retransmit => RoomPostDecision::AckOnly,
            state::PostAccept::Stale => RoomPostDecision::Silent,
        }
    }

    /// Answer a member's `KEEP_ALIVE` request `raw`, `timestamp(4) | 0x02 | sync_since(4)`, with an ACK whose CRC
    /// covers those 9 bytes and the member's public key, followed by the member's unsynced post count.
    /// A nonzero `sync_since` moves the member's sync cursor, and any in-flight push is cleared.
    /// A FLOOD request is answered with a PATH return carrying the ACK.
    /// Returns `None` for a sender without a room session.
    pub(super) fn room_keep_alive(
        &mut self,
        pkt: &Frame,
        from: &[u8; 32],
        raw: &[u8],
        st: &mut State,
        now: Instant,
    ) -> Option<OutFrame> {
        st.session_perms(from)?;
        // A request shorter than 9 bytes reads the missing `sync_since` bytes as zero, in the cursor and the CRC
        let mut inner = [0u8; 9];
        for (byte, sent) in inner.iter_mut().zip(raw) {
            *byte = *sent;
        }
        let since = u32::from_le_bytes([inner[5], inner[6], inner[7], inner[8]]);
        st.keep_alive_cursor(from, since, now);
        let mut payload = ack::ack_crc(&inner, from).to_vec();
        payload.push(st.unsynced_count(from));
        if pkt.route.is_flood() {
            let send = ReturnRoute::Flood {
                scope: self.reply_scope(pkt),
            };
            return self.build_path_return(st, from, &pkt.path, PayloadType::Ack as u8, &payload, send);
        }
        let bytes = self.ack_frame(st, from, payload)?.serialize().ok()?;
        Some(OutFrame::new(bytes, TxPriority::Ack))
    }

    /// Poll one client per round and send a single unsynced post, advancing the cursor on receipt of an ACK.
    /// A post is sent only after it is [`POST_SYNC_DELAY_SECS`](state::POST_SYNC_DELAY_SECS) old,
    /// to avoid channel contention during burst traffic.
    /// A client with an in-flight push or reaching [`MAX_PUSH_FAILURES`](state::MAX_PUSH_FAILURES)
    /// is skipped until inbound traffic arrives from it.
    /// Returns true if a post frame was queued.
    pub(super) fn push_room_posts(&mut self, st: &mut State, now: Instant, out: &mut Vec<Action<Event>>) -> bool {
        let Some((client, attempt)) = st.next_push_client() else {
            return false; // no clients, or this round's client is busy or paused
        };
        let Some(post) = st.next_unsynced_post(&client) else {
            return false; // this client is up to date
        };
        let timestamp = post.timestamp;
        if timestamp.saturating_add(state::POST_SYNC_DELAY_SECS) > self.unix_time {
            return false; // post is within settling delay and deferred to a subsequent round
        }
        // The control byte encodes the attempt nonce's low 2 bits
        let Some((frame, crc)) = self.build_post_push(st, &client, post, attempt & 0x03) else {
            return false;
        };
        let deadline = now.saturating_add(match st.contact(&client).and_then(|c| c.out_path.as_ref()) {
            Some(p) => {
                state::PUSH_ACK_TIMEOUT_BASE_MS
                    + state::PUSH_ACK_TIMEOUT_PER_HOP_MS * (Instant::from(p.hop_count()) + 1)
            }
            None => state::PUSH_ACK_TIMEOUT_FLOOD_MS,
        });
        st.note_push(&client, crc, timestamp, deadline);
        st.n_post_push = st.n_post_push.wrapping_add(1);
        out.push(Action::Reply(frame));
        true
    }
}
