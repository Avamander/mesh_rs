//! GET_NEIGHBOURS: request a repeater's direct (zero-hop) neighbours, and decode the
//! paged reply.
//! It is a binary request subtype ([`REQ_TYPE_GET_NEIGHBOURS`]), so originate it with
//! [`Command::SendBinaryReq`](super::Command::SendBinaryReq) with that req_type and an
//! [`encode_request`] payload, then decode the
//! [`Event::BinaryResponse`](super::Event::BinaryResponse) body with [`parse_response`].
//! The node answers the inverse direction itself, from its own neighbour table.

use alloc::vec::Vec;

pub use super::REQ_TYPE_GET_NEIGHBOURS;
use super::reader::Reader;
use crate::types::ProtoError;

/// Sort order of the repeater's neighbour table before it returns the requested page
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NeighbourOrder {
    /// Most recently received first (the wire default an unrecognized order falls back to)
    NewestFirst = 0,
    OldestFirst = 1,
    /// Strongest SNR first
    StrongestFirst = 2,
    WeakestFirst = 3,
}

/// One neighbour in a GET_NEIGHBOURS page
#[derive(Debug, PartialEq, Eq)]
pub struct NeighbourEntry {
    /// Leading bytes of the neighbour's public key, `prefix_len` of them as requested
    pub pubkey_prefix: Vec<u8>,
    /// Seconds since the repeater last received its advert
    pub heard_secs_ago: u32,
    /// Receive SNR of that reception in quarter-dB (SNR * 4)
    pub snr_qdb: i8,
}

/// A decoded GET_NEIGHBOURS reply: the repeater's total neighbour count and the returned page
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NeighboursPage {
    /// Total neighbours in the repeater's table, which may exceed the returned page
    pub total: u16,
    /// The returned entries, bounded by the request's `count`/`offset` and the reply buffer
    pub entries: Vec<NeighbourEntry>,
}

/// Build the request payload for a GET_NEIGHBOURS binary request:
/// `version(0) | count | offset(2 LE) | order | prefix_len | nonce(4 LE)`.
/// Pair it with a
/// [`Command::SendBinaryReq`](super::Command::SendBinaryReq) with [`REQ_TYPE_GET_NEIGHBOURS`].
/// `count`/`offset` page the sorted table, `prefix_len` picks how many bytes of each pubkey the
/// reply returns (the responder clamps it to a full 32-byte key), and `nonce` only perturbs the
/// packet so identical requests aren't deduplicated on the mesh.
#[must_use]
pub fn encode_request(count: u8, offset: u16, order: NeighbourOrder, prefix_len: u8, nonce: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.push(0); // request version, the only defined form
    out.push(count);
    out.extend_from_slice(&offset.to_le_bytes());
    out.push(order as u8);
    out.push(prefix_len);
    out.extend_from_slice(&nonce.to_le_bytes());
    out
}

/// Decode a GET_NEIGHBOURS reply body: `total(2 LE) | page_count(2 LE) | page_count entries`, each
/// `pubkey_prefix(prefix_len) | heard_secs_ago(4 LE) | snr_qdb(1)`.
/// `prefix_len` must match the originating request, since the reply doesn't include it.
/// Pass the
/// [`Event::BinaryResponse`](super::Event::BinaryResponse) `data`, whose reflected tag is already
/// split off. Trailing cipher padding after the last entry is ignored.
///
/// # Errors
/// [`ProtoError::Truncated`] if the body ends mid-field.
pub fn parse_response(data: &[u8], prefix_len: usize) -> Result<NeighboursPage, ProtoError> {
    let mut r = Reader::new(data);
    let total = r.u16_le()?;
    let page_count = usize::from(r.u16_le()?);
    // Cap the pre-allocation by what the remaining bytes can hold, so a bogus page_count can't
    // request a huge buffer. A short body still errors out in the loop below.
    let cap = page_count.min(r.remaining() / (prefix_len + 5));
    let mut entries = Vec::with_capacity(cap);
    for _ in 0..page_count {
        let pubkey_prefix = r.take(prefix_len)?.to_vec();
        let heard_secs_ago = r.u32_le()?;
        let snr_qdb = r.i8()?;
        entries.push(NeighbourEntry {
            pubkey_prefix,
            heard_secs_ago,
            snr_qdb,
        });
    }
    Ok(NeighboursPage { total, entries })
}
