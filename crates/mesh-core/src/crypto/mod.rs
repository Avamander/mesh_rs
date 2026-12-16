//! Stateless crypto primitives (keys are stored in each protocol's state and identity): AES-ECB, X25519 ECDH, HMAC,
//! Ed25519 signatures.
//! The protocol-specific compositions (encrypt-then-MAC framing, ADVERT signed-region layout) are defined in the
//! `proto::meshcore` modules.
//!
//! Each primitive routes through a pluggable [`CryptoBackend`], defaulting to software.
//! A board registers a hardware backend once at boot via [`set_backend`].

pub mod aes_ecb;
pub mod backend;
pub mod ecdh;
pub mod hash;
pub mod mac;
pub mod sig;

pub use backend::{CryptoBackend, Direction, set_backend};
pub use ecdh::shared_secret;
pub use hash::sha256;
pub use sig::sign;
