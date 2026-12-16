//! Node identity: the Ed25519 keypair stored in the 64-byte expanded form
//! `clamped_scalar(32) || prefix(32)`, plus origination settings.

use alloc::vec::Vec;

use sha512::Sha512;

use super::advert::Role;
use super::routing::ForwardSettings;
use crate::types::ProtoError;

#[cfg_attr(test, derive(Clone))]
pub struct Identity {
    /// 64-byte expanded private key: `clamped_scalar(32) || prefix(32)`
    expanded: [u8; 64],
    /// Compressed public key.
    /// Stored as bytes, not as a decompressed point: the crypto backend decompresses,
    /// and a cached point would link the software curve code into every image.
    public_key: [u8; 32],
    /// Originating path-hash width (1..=3)
    path_hash_size: u8,
    /// Advertised role
    pub role: Role,
    pub name: Vec<u8>,
    /// Configurable forwarding settings
    pub forward: ForwardSettings,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print the private key
        f.debug_struct("Identity")
            .field("public_key", &self.public_key())
            .field("role", &self.role)
            .field("path_hash_size", &self.path_hash_size)
            .finish_non_exhaustive()
    }
}

/// Apply the standard Ed25519 clamp to the scalar half of an expanded key
fn clamp(mut e: [u8; 64]) -> [u8; 64] {
    e[0] &= 248;
    e[31] &= 63;
    e[31] |= 64;
    e
}

/// Returns whether the scalar half of an expanded key is Ed25519-clamped.
/// X25519 clamps its scalar on every exchange while Ed25519 derives the public key from the stored scalar directly,
/// so an unclamped scalar would use inconsistent scalars across signing and ECDH.
fn is_clamped(e: &[u8; 64]) -> bool {
    e[0] & 7 == 0 && e[31] & 128 == 0 && e[31] & 64 != 0
}

/// 64-byte expanded Ed25519 private key with redacted [`Debug`] output
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpandedKey(pub [u8; 64]);

impl core::fmt::Debug for ExpandedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ExpandedKey(..)")
    }
}

/// Validates path-hash width is 1..=3
fn check_path_hash_size(path_hash_size: u8) -> Result<(), ProtoError> {
    if (1..=3).contains(&path_hash_size) {
        Ok(())
    } else {
        Err(ProtoError::BadHeader)
    }
}

impl Identity {
    /// Derives an identity from a 32-byte seed (expands via SHA-512 + clamp)
    pub fn from_seed(seed: &[u8; 32], role: Role, name: Vec<u8>, path_hash_size: u8) -> Result<Identity, ProtoError> {
        check_path_hash_size(path_hash_size)?;
        let digest = Sha512::digest(seed);
        let mut expanded = [0u8; 64];
        expanded.copy_from_slice(&digest);
        let expanded = clamp(expanded);
        let public_key = crate::crypto::backend::public_key(&expanded);
        Ok(Identity {
            expanded,
            public_key,
            path_hash_size,
            role,
            name,
            forward: ForwardSettings::default(),
        })
    }

    /// Constructs an identity around a stored or imported key pair
    pub fn from_key(key: SigningKey, role: Role, name: Vec<u8>, path_hash_size: u8) -> Result<Identity, ProtoError> {
        check_path_hash_size(path_hash_size)?;
        Ok(Identity {
            expanded: key.expanded,
            public_key: key.public_key,
            path_hash_size,
            role,
            name,
            forward: ForwardSettings::default(),
        })
    }

    /// Replaces the identity key pair with `key`, preserving the node name, role, path-hash width,
    /// and forwarding settings.
    pub fn replace_key(&mut self, key: SigningKey) {
        self.expanded = key.expanded;
        self.public_key = key.public_key;
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Originating path-hash width (always 1..=3)
    #[must_use]
    pub fn path_hash_size(&self) -> u8 {
        self.path_hash_size
    }

    /// Sets the originating path-hash width (1..=3)
    pub fn set_path_hash_size(&mut self, path_hash_size: u8) -> Result<(), ProtoError> {
        check_path_hash_size(path_hash_size)?;
        self.path_hash_size = path_hash_size;
        Ok(())
    }

    /// Clamped Ed25519 scalar (first 32 bytes of the expanded key)
    #[must_use]
    pub fn scalar(&self) -> [u8; 32] {
        let mut s = [0u8; 32];
        s.copy_from_slice(&self.expanded[..32]);
        s
    }

    /// Sign `msg` (Ed25519) using the expanded scalar+prefix, through the active crypto backend
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        crate::crypto::sign(&self.expanded, &self.public_key, msg)
    }

    /// The key pair alone, for a signer that runs apart from the engine that owns this identity
    #[must_use]
    pub fn signing_key(&self) -> SigningKey {
        SigningKey {
            expanded: self.expanded,
            public_key: self.public_key,
        }
    }
}

/// An identity's Ed25519 key pair without its node settings.
/// The public key is always the one derived from the scalar, since no constructor takes the two halves separately.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SigningKey {
    /// `clamped_scalar(32) || prefix(32)`
    expanded: [u8; 64],
    public_key: [u8; 32],
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SigningKey")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// The key pair of a 64-byte expanded private key usable as a node identity.
    /// `None` for a scalar that is not Ed25519-clamped, or a public key that begins with a reserved path-hash
    /// byte (`0x00` or `0xFF`).
    #[must_use]
    pub fn from_expanded(key: &ExpandedKey) -> Option<SigningKey> {
        if !is_clamped(&key.0) {
            return None;
        }
        let public_key = crate::crypto::backend::public_key(&key.0);
        if matches!(public_key[0], 0x00 | 0xFF) {
            return None;
        }
        Some(SigningKey {
            expanded: key.0,
            public_key,
        })
    }

    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// The expanded private key, for the record written to the identity page
    #[must_use]
    pub fn expanded(&self) -> ExpandedKey {
        ExpandedKey(self.expanded)
    }

    /// Sign `msg` (Ed25519) through the active crypto backend
    #[must_use]
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        crate::crypto::sign(&self.expanded, &self.public_key, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn hexn<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    // 32-byte seed -> 64-byte private key via SHA-512 + clamp
    #[test]
    fn seed_expansion_kat() {
        let seed: [u8; 32] = hexn("7065e18fd9fabb70c1ed90dca19907de698c88b709ea146eafd93d9b830c7b60");
        let id = Identity::from_seed(&seed, Role::Chat, vec![b'k'], 2).unwrap();
        // SHA-512(seed) clamped, first 32 bytes = the X25519/Ed25519 scalar
        let expected_scalar: [u8; 32] = hexn("e0fa56d6e6b7209d86264a5d32cee8e98a5537afac6d7daa6aec21e10a6e547d");
        assert_eq!(id.scalar(), expected_scalar);
    }

    // Public key is base-point mult of the scalar
    #[test]
    fn sample_keypair_kat() {
        let priv64: [u8; 64] = hexn(
            "a8cdb06cef221ef0ee4e5e9d9d0829499cd304ca1bba47af2ea17d83b316726b\
             e232b1da0388a2eb142d9a16ed66d4994a7ac40339ec1fbc3937f3b81f5dc62b",
        );
        let pubkey: [u8; 32] = hexn("8dfd59f1102e74845758096baf54d2b3a91413813e7c239baf75d1e9a0f04bf4");

        let key = super::SigningKey::from_expanded(&ExpandedKey(priv64)).unwrap();
        let id = Identity::from_key(key, Role::Chat, vec![b's'], 2).unwrap();
        assert_eq!(
            id.scalar(),
            priv64[..32],
            "scalar = first 32 bytes of the 64-byte private key"
        );
        assert_eq!(id.public_key(), pubkey);

        let msg = b"meshcore-keygen sample";
        let sig = Signature::from_bytes(&id.sign(msg));
        let vk = VerifyingKey::from_bytes(&pubkey).unwrap();
        assert!(
            vk.verify(msg, &sig).is_ok(),
            "the published pubkey must be base_noclamp(priv64[..32])"
        );

        // Cross-identity: a different key's signature must not verify against this pubkey
        let other = Identity::from_seed(&[0x11u8; 32], Role::Chat, vec![b'o'], 2).unwrap();
        let other_sig = Signature::from_bytes(&other.sign(msg));
        assert!(vk.verify(msg, &other_sig).is_err());

        // Seed and expanded constructors must agree
        let seeded = Identity::from_seed(&[42u8; 32], Role::Chat, vec![b'x'], 2).unwrap();
        let expanded = {
            let d = Sha512::digest([42u8; 32]);
            let mut e = [0u8; 64];
            e.copy_from_slice(&d);
            clamp(e)
        };
        let key = super::SigningKey::from_expanded(&ExpandedKey(expanded)).unwrap();
        let loaded = Identity::from_key(key, Role::Chat, vec![b'x'], 2).unwrap();
        assert_eq!(loaded.public_key(), seeded.public_key());
        assert_eq!(loaded.scalar(), seeded.scalar());
        let seeded_vk = VerifyingKey::from_bytes(&seeded.public_key()).unwrap();
        assert!(seeded_vk.verify(msg, &Signature::from_bytes(&loaded.sign(msg))).is_ok());
    }

    // path_hash_size must be 1..=3
    #[test]
    fn bad_path_hash_size_rejected() {
        let expanded = clamp({
            let mut e = [0u8; 64];
            e.copy_from_slice(&Sha512::digest([7u8; 32]));
            e
        });
        let key = super::SigningKey::from_expanded(&ExpandedKey(expanded)).unwrap();
        for ph in [1u8, 2, 3] {
            assert_eq!(
                Identity::from_seed(&[7u8; 32], Role::Chat, vec![b'x'], ph)
                    .unwrap()
                    .path_hash_size(),
                ph
            );
            assert!(Identity::from_key(key, Role::Chat, vec![b'x'], ph).is_ok());
        }
        for bad in [0u8, 4, 255] {
            assert!(matches!(
                Identity::from_seed(&[7u8; 32], Role::Chat, vec![b'x'], bad),
                Err(ProtoError::BadHeader)
            ));
            assert!(matches!(
                Identity::from_key(key, Role::Chat, vec![b'x'], bad),
                Err(ProtoError::BadHeader)
            ));
        }
    }
}
