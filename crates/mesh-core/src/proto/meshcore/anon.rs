//! ANON_REQ (PayloadType = 0x07) framing.
//!
//! Unlike a DM, an ANON_REQ embeds the sender's full 32-byte public key instead of a 1-byte
//! src hash, so the receiver derives the ECDH shared secret on the fly without a prior contact
//! (used for room-server / repeater logins):
//!
//! ```text
//! [ dest_hash(1) || sender_pubkey(32) || mac(2) || ciphertext ]
//! ```
//!
//! The MAC covers only the ciphertext (encrypt-then-MAC, the same primitive as DMs).

use alloc::vec::Vec;

use super::dm;
use super::reader::Reader;
use crate::crypto;
use crate::types::ProtoError;

/// Offset of the MAC+ciphertext: past the 1-byte dest hash and 32-byte sender pubkey
const MAC_OFFSET: usize = 1 + 32;

/// Opens an ANON_REQ addressed to the local node: checks the 1-byte destination hash, derives
/// `ECDH(our_scalar, sender_pubkey)`, then verifies and decrypts.
/// Returns `(sender_pubkey,
/// raw_plaintext)` (still zero-padded, for a `txt`/payload layer to interpret).
///
/// # Errors
/// [`ProtoError::Truncated`] if short, [`ProtoError::BadHeader`] if not addressed to the local node
/// or the peer key is invalid, and [`ProtoError::BadMac`] if the MAC fails.
pub fn open(our_scalar: &[u8; 32], our_pubkey: &[u8; 32], payload: &[u8]) -> Result<([u8; 32], Vec<u8>), ProtoError> {
    if payload.len() < MAC_OFFSET + dm::MIN_SEALED_LEN {
        return Err(ProtoError::Truncated);
    }
    let mut r = Reader::new(payload);
    if r.u8()? != our_pubkey[0] {
        return Err(ProtoError::BadHeader); // not addressed to us (1-byte dest hash)
    }
    let sender_pubkey = r.array32()?;
    let secret = crypto::shared_secret(our_scalar, &sender_pubkey)?;
    let raw = dm::mac_then_decrypt(&secret, r.rest())?;
    Ok((sender_pubkey, raw))
}

/// Build an ANON_REQ payload to `dest_pubkey`, given the precomputed ECDH `secret`.
///
/// # Errors
/// [`ProtoError::Other`] if `plaintext` is empty: an empty body encrypts to a bare MAC with no
/// ciphertext, which [`open`] can never decrypt.
/// Otherwise propagates [`ProtoError`] from the cipher layer.
pub fn build(
    dest_pubkey: &[u8; 32],
    our_pubkey: &[u8; 32],
    secret: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    // Reject an empty body up front: it yields a 35-byte payload that open() rejects as Truncated,
    // so the send path would otherwise report success for an undecryptable packet.
    if plaintext.is_empty() {
        return Err(ProtoError::Other("empty ANON_REQ body is not decryptable"));
    }
    let inner = dm::encrypt_then_mac(secret, plaintext)?;
    let mut out = Vec::with_capacity(MAC_OFFSET + inner.len());
    out.push(dest_pubkey[0]);
    out.extend_from_slice(our_pubkey);
    out.extend_from_slice(&inner);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    // The sender builds with ECDH(sender, dest) and the receiver opens with the symmetric
    // ECDH(dest, sender).
    #[test]
    fn roundtrip() {
        let sender = SigningKey::from_bytes(&[3u8; 32]);
        let dest = SigningKey::from_bytes(&[9u8; 32]);
        let sender_pub = sender.verifying_key().to_bytes();
        let dest_pub = dest.verifying_key().to_bytes();

        let secret_tx = crypto::shared_secret(&sender.to_scalar_bytes(), &dest_pub).unwrap();
        let payload = build(&dest_pub, &sender_pub, &secret_tx, b"login please").unwrap();

        let (from, raw) = open(&dest.to_scalar_bytes(), &dest_pub, &payload).unwrap();
        assert_eq!(from, sender_pub);
        assert!(raw.starts_with(b"login please"));

        // Not addressed to us
        let other = SigningKey::from_bytes(&[1u8; 32]).verifying_key().to_bytes();
        assert!(open(&dest.to_scalar_bytes(), &other, &payload).is_err());
    }

    // A flipped MAC bit fails verification (the MAC covers the ciphertext), and a low-order sender
    // pubkey is rejected at ECDH before any MAC check, so an unauthenticated peer can't force a
    // predictable shared secret.
    #[test]
    fn open_rejects_forgery() {
        let sender = SigningKey::from_bytes(&[3u8; 32]);
        let dest = SigningKey::from_bytes(&[9u8; 32]);
        let sender_pub = sender.verifying_key().to_bytes();
        let dest_pub = dest.verifying_key().to_bytes();
        let secret = crypto::shared_secret(&sender.to_scalar_bytes(), &dest_pub).unwrap();
        let payload = build(&dest_pub, &sender_pub, &secret, b"login please").unwrap();

        // The 2-byte MAC sits right after the dest hash + sender pubkey
        let mut bad_mac = payload.clone();
        bad_mac[MAC_OFFSET] ^= 0x01;
        assert_eq!(
            open(&dest.to_scalar_bytes(), &dest_pub, &bad_mac),
            Err(ProtoError::BadMac)
        );

        // An all-zero sender key decodes to a small-order point whose ECDH output is all zeros
        let mut low_order = payload;
        low_order[1..33].fill(0);
        assert_eq!(
            open(&dest.to_scalar_bytes(), &dest_pub, &low_order),
            Err(ProtoError::BadHeader)
        );
    }

    // An empty body can't be encrypted into a packet open() will accept, so build rejects it
    #[test]
    fn empty_body_rejected() {
        let dest = SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes();
        let sender = SigningKey::from_bytes(&[3u8; 32]).verifying_key().to_bytes();
        assert!(build(&dest, &sender, &[0x5au8; 32], b"").is_err());
    }
}
