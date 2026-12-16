//! TRACE payload (PayloadType TRACE = 0x09): a route-diagnostic packet.
//!
//! Layout: `tag(u32 LE) || auth_code(u32 LE) || flags(1) || hops(hop_count * hash_width)`, where
//! `hash_width = 1 << (flags & 0x03)` ∈ {1,2,4,8} bytes per hop.
//! This per-hop width is encoded in the flags byte and is independent of the packet header's `path_length` hash-size
//! field.
//! A TRACE's header path separately accumulates one SNR byte per hop as the trace traverses the network.

use alloc::vec::Vec;

use super::reader::Reader;
use crate::types::ProtoError;

/// Fixed TRACE header length: `tag(4) || auth_code(4) || flags(1)`
pub const TRACE_HEADER_LEN: usize = 9;

/// Per-hop hash width encoded in a TRACE flags byte: `1 << (flags & 0x03)` ∈ {1,2,4,8} bytes
#[must_use]
pub fn hash_width(flags: u8) -> u8 {
    1u8 << (flags & 0x03)
}

#[derive(Eq, PartialEq, Debug)]
pub struct TraceInfo<'a> {
    pub tag: u32,
    pub auth_code: u32,
    /// Flags byte, whose low two bits select the per-hop [`hash_width`]
    pub flags: u8,
    /// Requested hop hashes back to back, each `hash_width(flags)` bytes, without a trailing
    /// partial hop.
    pub hops: &'a [u8],
}

impl TraceInfo<'_> {
    #[must_use]
    pub fn hash_width(&self) -> u8 {
        hash_width(self.flags)
    }
}

/// Parse a TRACE payload.
///
/// # Errors
/// [`ProtoError::Truncated`] if shorter than the 9-byte fixed header.
pub fn parse(payload: &[u8]) -> Result<TraceInfo<'_>, ProtoError> {
    let mut r = Reader::new(payload);
    let tag = r.u32_le()?;
    let auth_code = r.u32_le()?;
    let flags = r.u8()?;
    let width = hash_width(flags) as usize; // always >= 1, so chunks_exact never panics
    let rest = r.rest();
    let hops = rest.get(..rest.len() - rest.len() % width).unwrap_or(rest);
    Ok(TraceInfo {
        tag,
        auth_code,
        flags,
        hops,
    })
}

/// Build a TRACE payload `tag || auth_code || flags || path_hashes`
#[must_use]
pub fn build(tag: u32, auth_code: u32, flags: u8, path_hashes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TRACE_HEADER_LEN + path_hashes.len());
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&auth_code.to_le_bytes());
    out.push(flags);
    out.extend_from_slice(path_hashes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    // flags low two bits set the hop-hash width, high bits masked, a trailing partial hop dropped
    #[test]
    fn parse_hop_widths() {
        // (flags, hop bytes, expected width, expected hops)
        type Case = (u8, Vec<u8>, u8, Vec<u8>);
        let cases: [Case; 6] = [
            (0x00, vec![0x01, 0x02], 1, vec![0x01, 0x02]),
            (0x01, vec![0x01, 0x02], 2, vec![0x01, 0x02]),
            (0xFC, vec![0x01, 0x02], 1, vec![0x01, 0x02]),
            // a stray byte past the last whole hash is ignored
            (0x01, vec![0x01, 0x02, 0x03], 2, vec![0x01, 0x02]),
            (0x02, vec![1, 2, 3, 4, 5, 6], 4, vec![1, 2, 3, 4]),
            (0x03, Vec::new(), 8, Vec::new()),
        ];
        for (flags, bytes, width, hops) in cases {
            let payload = build(0x1111_1111, 0x2222_2222, flags, &bytes);
            let t = parse(&payload).unwrap();
            assert_eq!(t.tag, 0x1111_1111);
            assert_eq!(t.auth_code, 0x2222_2222);
            assert_eq!(t.flags, flags);
            assert_eq!(hash_width(flags), width);
            assert_eq!(t.hash_width(), width);
            assert_eq!(t.hops, hops, "flags {flags:#04x}");
        }

        assert_eq!(parse(&[0u8; TRACE_HEADER_LEN - 1]), Err(ProtoError::Truncated));
        assert!(parse(&[]).is_err());
    }
}
