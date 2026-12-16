//! ACK CRC and ACK payload (PayloadType ACK = 0x03).
//!
//! The 4-byte ACK CRC identifies the acknowledged message: the first 4 bytes of
//! `SHA-256( inner_plaintext[ts(4) || control(1) || text] || author_pubkey(32) )`.
//! A PLAIN ACK payload is `crc(4) || attempt(1) || extra(1)`.
//! The receiver matches only the CRC, and the
//! trailing two bytes keep the packet hash distinct so dedup does not drop a retransmit's ACK as a
//! duplicate.
//! A SIGNED_PLAIN ACK omits the trailing two bytes (just `crc(4)`).
//! The multipart
//! variant (PAYLOAD_TYPE_MULTIPART) prepends a control byte that is stripped before
//! [`parse_payload`] runs on the rest.

use alloc::vec::Vec;

use super::reader::Reader;
use crate::types::ProtoError;

/// Compute the 4-byte ACK CRC for a received text message.
///
/// `inner` is the decrypted inner plaintext without zero padding or extended-attempt tail, exactly
/// `timestamp(4 LE) || control(1) || text` (length `5 + text_len`).
/// `author_pubkey` is the message
/// sender's 32-byte Ed25519 public key.
#[must_use]
pub fn ack_crc(inner: &[u8], author_pubkey: &[u8; 32]) -> [u8; 4] {
    let digest = crate::crypto::sha256(&[inner, author_pubkey]);
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Build an ACK packet payload `crc(4) || attempt(1) || extra(1)`.
///
/// `attempt` is the message attempt number once it overflows the control byte's low two bits (0
/// while it still fits) and `extra` is a per-node rolling byte.
/// The receiver matches neither.
/// Both exist only to vary the packet hash, so dedup does not drop successive ACKs for one message.
#[must_use]
pub fn build_payload(crc: [u8; 4], attempt: u8, extra: u8) -> Vec<u8> {
    let mut payload = Vec::with_capacity(6);
    payload.extend_from_slice(&crc);
    payload.push(attempt);
    payload.push(extra);
    payload
}

/// Parse a simple ACK payload into its 4-byte CRC.
///
/// # Errors
/// [`ProtoError::Truncated`] if fewer than 4 bytes.
pub fn parse_payload(payload: &[u8]) -> Result<[u8; 4], ProtoError> {
    Reader::new(payload).array::<4>()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The CRC covers both message and author, and parsing ignores the attempt/extra tail
    #[test]
    fn ack_crc_composition() {
        let inner = b"\x04\x03\x02\x01\x00hi"; // ts || control || text
        let author = [7u8; 32];
        let crc = ack_crc(inner, &author);

        assert_eq!(crc, ack_crc(inner, &author), "deterministic");
        assert_ne!(crc, ack_crc(inner, &[8u8; 32]), "keyed by author pubkey");
        assert_ne!(crc, ack_crc(b"\x04\x03\x02\x01\x00yo", &author), "covers the message");
        assert_eq!(parse_payload(&build_payload(crc, 0, 0)).unwrap(), crc);
        assert!(parse_payload(&[0, 1]).is_err());

        assert_eq!(build_payload([1, 2, 3, 4], 7, 9), [1, 2, 3, 4, 7, 9]);
        assert_eq!(parse_payload(&build_payload(crc, 7, 9)).unwrap(), crc);
    }
}
