//! PATH discovery payload (PayloadType PATH = 0x08).
//!
//! A PATH packet is DM-framed (`[dest(1) || src(1) || mac(2) || ciphertext]`, handled by the DM
//! layer). Its *decrypted* payload is the learned route plus optional piggybacked data:
//!
//! ```text
//! [ path_len(1) ][ path(hop_count * hash_size) ][ extra_type(1) ][ extra(..) ]
//! ```
//!
//! The receiver caches `path` as the `out_path` to reach the responder, enabling DIRECT routing.
//! A PATH learned over FLOOD produces a reciprocal [`build`]-constructed PATH sent DIRECT,
//! enabling bidirectional route discovery.

use alloc::vec::Vec;

use super::header::Path;
use crate::types::ProtoError;

/// A parsed PATH payload
#[derive(Eq, PartialEq, Debug)]
pub struct PathInfo {
    pub path: Path,
    /// Low nibble, with the upper 4 bits reserved
    pub extra_type: u8,
    pub extra: Vec<u8>,
}

/// Parse a decrypted PATH payload.
///
/// # Errors
/// [`ProtoError::Truncated`] / [`ProtoError::BadHeader`] for malformed/short input.
pub fn parse(decrypted: &[u8]) -> Result<PathInfo, ProtoError> {
    let (path, i) = Path::decode(decrypted)?;

    // extra_type byte (if present) + remaining extra bytes (may be zero-padded)
    let (extra_type, extra) = match decrypted[i..].split_first() {
        Some((t, rest)) => (t & 0x0F, rest.to_vec()),
        None => (0, Vec::new()),
    };

    Ok(PathInfo {
        path,
        extra_type,
        extra,
    })
}

/// Build a PATH payload containing `path` (+ optional `extra`).
/// `extra_type` is written as given, so the 0xFF filler of a reciprocal PATH goes on the wire as 0xFF.
///
/// # Errors
/// [`ProtoError::BadHeader`] if the path is not a whole number of hashes.
pub fn build(path: &Path, extra_type: u8, extra: &[u8]) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::with_capacity(2 + path.hops().len() + extra.len());
    path.encode(&mut out)?;
    out.push(extra_type);
    out.extend_from_slice(extra);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::header::encode_path_len;
    use super::*;

    // A PATH payload's first byte is the encoded path_len (`((hash_size-1)<<6)|hop_count`), not a
    // raw byte count, and the declared length covers only the hops, so an extra follows it.
    #[test]
    fn first_byte_is_path_len() {
        let cases: [(&str, Path, u8, Vec<u8>, u8); 2] = [
            (
                "a 2-byte-hash 2-hop path with no extra",
                Path::new(2, vec![0xAA, 0xBB, 0xCC, 0xDD]).unwrap(),
                0,
                Vec::new(),
                0x42,
            ),
            (
                "a 1-byte-hash 3-hop path with an extra",
                Path::new(1, vec![0x11, 0x22, 0x33]).unwrap(),
                0x05,
                vec![1, 2, 3],
                encode_path_len(3, 1).unwrap(),
            ),
        ];

        for (label, path, extra_type, extra, want_first) in cases {
            let bytes = build(&path, extra_type, &extra).unwrap();
            assert_eq!(bytes[0], want_first, "{label}");
            assert_eq!(
                bytes[0],
                encode_path_len(usize::from(path.hop_count()), path.hash_size()).unwrap(),
                "{label}"
            );
            let info = parse(&bytes).unwrap();
            assert_eq!(info.path, path, "{label}");
            assert_eq!(info.extra_type, extra_type, "{label}");
            assert_eq!(info.extra, extra, "{label}");
        }
    }

    // The declared path length is validated against both the size cap and the available buffer length
    #[test]
    fn declared_path_bounded() {
        // 33 hops × 2 = 66 > MAX_PATH_SIZE(64)
        let mut oversize = vec![encode_path_len(33, 2).unwrap()];
        oversize.resize(1 + 33 * 2, 0);
        // 32 × 2 = 64 (== cap), then the extra_type byte
        let mut at_cap = vec![encode_path_len(32, 2).unwrap()];
        at_cap.resize(1 + 32 * 2, 0);
        at_cap.push(0);
        // declares 10 hops × 2 = 20 path bytes (within the cap) with none following
        let empty = vec![encode_path_len(10, 2).unwrap()];
        // a partial path (5 of the 20 declared bytes)
        let mut partial = vec![encode_path_len(10, 2).unwrap()];
        partial.extend_from_slice(&[0xAA; 5]);

        let cases = [
            (oversize, false, "path past the cap"),
            (at_cap, true, "path at the cap"),
            (empty, false, "declared bytes missing"),
            (partial, false, "declared bytes partial"),
        ];
        for (buf, ok, why) in cases {
            assert_eq!(parse(&buf).is_ok(), ok, "{why}");
        }
    }

    #[test]
    fn ragged_path_rejected() {
        // 3 hop bytes with hash_size 2 isn't a whole number of entries
        let path = Path::new(2, vec![1, 2, 3]).unwrap();
        assert!(build(&path, 0, &[]).is_err());
    }
}
