//! Companion-link framing over a byte stream.
//!
//! Frames use `sync | u16 LE len | payload`, with `0x3C` for app-to-node and `0x3E` for
//! node-to-app traffic.
//! The parser converts input bytes into complete frames without transport or
//! HAL dependencies, so the same code runs over USB CDC, UART, TCP, and on the host.
//!
//! Unlike the upstream parser, this parser rejects a length above [`max_len`] instead of
//! truncating and parsing the shortened frame.
//! It also resynchronizes an incomplete frame after
//! [`PARTIAL_TIMEOUT_MS`], preventing an invalid length from consuming subsequent frames.

use super::{MAX_FRAME_SIZE, MAX_REPLY_FRAME_SIZE};

/// App -> node
pub const SYNC_TO_NODE: u8 = 0x3C;
/// Node -> app
pub const SYNC_FROM_NODE: u8 = 0x3E;

/// Resync window for a frame that started and stalled
pub const PARTIAL_TIMEOUT_MS: u32 = 2_000;

/// `sync | len_lo | len_hi`
pub const HEADER_LEN: usize = 3;

/// Maximum payload length in bytes of a frame that starts with `sync`
#[must_use]
pub const fn max_len(sync: u8) -> usize {
    if sync == SYNC_FROM_NODE {
        MAX_REPLY_FRAME_SIZE
    } else {
        MAX_FRAME_SIZE
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Sync,
    Len1(u8),
    Body,
}

/// Deframes one direction of a companion link
pub struct Deframer {
    sync: u8,
    state: State,
    /// Declared length, counted down as bytes arrive
    want: u16,
    buf: heapless::Vec<u8, MAX_REPLY_FRAME_SIZE>,
    started_ms: u32,
}

impl Deframer {
    #[must_use]
    pub const fn new(sync: u8) -> Self {
        Deframer {
            sync,
            state: State::Idle,
            want: 0,
            buf: heapless::Vec::new(),
            started_ms: 0,
        }
    }

    /// Feed bytes, dispatching each complete frame's payload.
    /// `now_ms` is any monotonic millisecond counter, compared only against earlier values of itself.
    pub fn feed(&mut self, now_ms: u32, bytes: &[u8], mut dispatch: impl FnMut(&[u8])) {
        for &b in bytes {
            if self.state != State::Idle && now_ms.wrapping_sub(self.started_ms) >= PARTIAL_TIMEOUT_MS {
                self.reset();
            }
            match self.state {
                State::Idle => {
                    if b == self.sync {
                        self.state = State::Sync;
                        self.started_ms = now_ms;
                    }
                }
                State::Sync => self.state = State::Len1(b),
                State::Len1(lo) => {
                    self.want = u16::from(lo) | (u16::from(b) << 8);
                    self.buf.clear();
                    self.state = if self.want == 0 {
                        // A zero-length frame has no opcode, so there is nothing to dispatch
                        State::Idle
                    } else if usize::from(self.want) > max_len(self.sync) {
                        // Reject rather than truncate: a short read of a long frame decodes as
                        // something the sender did not send.
                        State::Idle
                    } else {
                        State::Body
                    };
                }
                State::Body => {
                    // Capacity is checked at Len1, so this cannot overflow
                    let _ = self.buf.push(b);
                    if self.buf.len() == usize::from(self.want) {
                        dispatch(&self.buf);
                        self.reset();
                    }
                }
            }
        }
    }

    fn reset(&mut self) {
        self.state = State::Idle;
        self.want = 0;
        self.buf.clear();
    }
}

/// The header preceding `payload`, so a frame needs no copy of its body.
/// Check [`fits`] first, because a longer payload wraps its length here and is rejected by the peer.
#[must_use]
pub fn header(sync: u8, payload: &[u8]) -> [u8; HEADER_LEN] {
    debug_assert!(fits(sync, payload));
    let len = payload.len() as u16;
    [sync, (len & 0xFF) as u8, (len >> 8) as u8]
}

/// True when `payload` fits a frame that starts with `sync`.
/// A longer payload is rejected by the peer, so it is dropped before sending.
#[must_use]
pub fn fits(sync: u8, payload: &[u8]) -> bool {
    !payload.is_empty() && payload.len() <= max_len(sync)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    /// Builds a frame from any declared length, including ones `header` rejects
    fn raw(sync: u8, len: usize, payload: &[u8]) -> Vec<u8> {
        let len = len as u16;
        let mut out = alloc::vec![sync, (len & 0xFF) as u8, (len >> 8) as u8];
        out.extend_from_slice(payload);
        out
    }

    fn frame(sync: u8, payload: &[u8]) -> Vec<u8> {
        raw(sync, payload.len(), payload)
    }

    /// Feed `chunks` in order, collecting every dispatched frame
    fn run(chunks: &[(u32, &[u8])]) -> Vec<Vec<u8>> {
        let mut d = Deframer::new(SYNC_TO_NODE);
        let mut got = Vec::new();
        for (now, bytes) in chunks {
            d.feed(*now, bytes, |f| got.push(f.to_vec()));
        }
        got
    }

    #[test]
    fn arbitrary_splits() {
        let a = frame(SYNC_TO_NODE, b"\x01hello");
        let b = frame(SYNC_TO_NODE, b"\x02x");
        let mut stream = a;
        stream.extend_from_slice(&b);

        // Both frames in one read
        assert_eq!(
            run(&[(0, &stream)]),
            alloc::vec![b"\x01hello".to_vec(), b"\x02x".to_vec()]
        );

        // One byte per read: the header may straddle any boundary
        let chunks: Vec<(u32, &[u8])> = stream.iter().map(|b| (0, core::slice::from_ref(b))).collect();
        assert_eq!(run(&chunks), alloc::vec![b"\x01hello".to_vec(), b"\x02x".to_vec()]);
    }

    /// A payload byte equal to the sync byte is payload, since frames are consumed by length
    #[test]
    fn sync_byte_in_payload() {
        let payload = [0x01, SYNC_TO_NODE, SYNC_TO_NODE, 0x02];
        assert_eq!(
            run(&[(0, &frame(SYNC_TO_NODE, &payload))]),
            alloc::vec![payload.to_vec()]
        );
    }

    /// Leading garbage is skipped without consuming the frame behind it
    #[test]
    fn leading_noise_skipped() {
        let mut stream = alloc::vec![0x00, 0xFF, b'x'];
        stream.extend_from_slice(&frame(SYNC_TO_NODE, b"\x01ok"));
        assert_eq!(run(&[(0, &stream)]), alloc::vec![b"\x01ok".to_vec()]);
    }

    /// An oversized declaration is dropped whole, and the next frame is delivered
    #[test]
    fn oversized_length_rejected() {
        let mut stream = raw(SYNC_TO_NODE, MAX_FRAME_SIZE + 1, b"");
        stream.extend_from_slice(&frame(SYNC_TO_NODE, b"\x01after"));
        assert_eq!(run(&[(0, &stream)]), alloc::vec![b"\x01after".to_vec()]);

        // Each direction accepts a frame of exactly its own maximum
        for (sync, limit) in [(SYNC_TO_NODE, MAX_FRAME_SIZE), (SYNC_FROM_NODE, MAX_REPLY_FRAME_SIZE)] {
            let max = alloc::vec![0xAB; limit];
            let mut stream = raw(sync, limit + 1, b"");
            stream.extend_from_slice(&frame(sync, &max));
            let mut got = Vec::new();
            Deframer::new(sync).feed(0, &stream, |f| got.push(f.to_vec()));
            assert_eq!(got, alloc::vec![max]);
        }
    }

    /// A frame that stalls mid-body is abandoned once the window passes.
    /// The next frame is then parsed as a new frame and not consumed as the tail of the abandoned one.
    #[test]
    fn stalled_frame_resyncs() {
        let truncated = &frame(SYNC_TO_NODE, b"\x01never arrives")[..6];
        let good = frame(SYNC_TO_NODE, b"\x01ok");
        assert_eq!(
            run(&[(0, truncated), (PARTIAL_TIMEOUT_MS, &good)]),
            alloc::vec![b"\x01ok".to_vec()]
        );

        // Inside the window the same bytes are treated as the stalled frame's body
        assert!(run(&[(0, truncated), (PARTIAL_TIMEOUT_MS - 1, &good)]).is_empty());
    }

    /// An idle link never arms the timeout, however long the gap
    #[test]
    fn idle_link_no_timeout() {
        let f = frame(SYNC_TO_NODE, b"\x01ok");
        assert_eq!(
            run(&[(0, &[]), (u32::MAX / 2, &[]), (u32::MAX, &f)]),
            alloc::vec![b"\x01ok".to_vec()]
        );
    }

    #[test]
    fn empty_frame_skipped() {
        let mut stream = frame(SYNC_TO_NODE, b"");
        stream.extend_from_slice(&frame(SYNC_TO_NODE, b"\x01ok"));
        assert_eq!(run(&[(0, &stream)]), alloc::vec![b"\x01ok".to_vec()]);
    }

    /// Frames with the node-to-app sync byte are dropped
    #[test]
    fn wrong_direction_ignored() {
        let mut stream = frame(SYNC_FROM_NODE, b"\x01theirs");
        stream.extend_from_slice(&frame(SYNC_TO_NODE, b"\x01ours"));
        assert_eq!(run(&[(0, &stream)]), alloc::vec![b"\x01ours".to_vec()]);
    }
}
