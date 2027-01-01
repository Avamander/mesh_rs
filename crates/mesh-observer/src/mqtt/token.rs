//! MeshCore auth token, the MQTT login of brokers that authenticate by signature.
//!
//! The token is a JWT with the claims `publicKey`, `iat`, `exp`, `aud` and `owner`, signed with the identity key of the
//! node.
//! The broker verifies the signature against the `publicKey` claim, so it shares no secret with the node.
//! The `aud` claim restricts the token to one broker, and `owner` identifies the account that owns the observer.
//! The same token without `aud` is the payload of the retained `owner` message.
//!
//! The format has two differences from a JWS with an RFC 8037 signature, and brokers reject tokens without them:
//!
//! - `alg` is `Ed25519` instead of `EdDSA`
//! - the signature segment is **hex** instead of base64url
//!
//! The caller provides the signing function, and this module stores no key material.

use core::fmt::{self, Write};

/// Maximum token length in bytes.
/// The longest token with an unescaped 64-byte audience is 545 bytes: 20-digit times, the audience and an owner.
pub const TOKEN_MAX: usize = 576;

/// Capacity in bytes for a username, which is 67 bytes for a token login: `v1_` and 64 hex characters
pub const USERNAME_MAX: usize = 68;

/// JWS header before encoding
const HEADER: &[u8] = br#"{"alg":"Ed25519","typ":"JWT"}"#;

/// Alphabet of base64url (RFC 4648 section 5)
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Failure to build a token
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    /// The output buffer is shorter than the token
    BufferTooSmall,
    /// The configured audience is not UTF-8
    AudienceNotUtf8,
}

/// Validity of a [`login`] token in seconds
pub const TOKEN_TTL_SECS: u64 = 3600;

/// Broker credentials for one connection attempt
pub struct Login {
    pub username: heapless::String<USERNAME_MAX>,
    pub password: heapless::Vec<u8, TOKEN_MAX>,
}

/// Return the credentials for a connection attempt at `now_unix`, in Unix seconds.
///
/// If the settings have an audience, the password is a token for `public_key` signed by `sign`.
/// Otherwise the credentials are the stored username and password.
///
/// # Errors
/// Returns [`TokenError::AudienceNotUtf8`] if the audience is not UTF-8, or [`TokenError::BufferTooSmall`] if the token
/// exceeds [`TOKEN_MAX`].
pub fn login(
    settings: &crate::Settings,
    public_key: &[u8; 32],
    now_unix: u64,
    sign: impl FnOnce(&[u8]) -> [u8; 64],
) -> Result<Login, TokenError> {
    let mut login = Login {
        username: heapless::String::new(),
        password: heapless::Vec::new(),
    };
    if settings.audience.is_empty() {
        // Both fit, since the capacities of the settings fields are smaller
        let _ = login
            .username
            .push_str(core::str::from_utf8(&settings.username).unwrap_or(""));
        let _ = login.password.extend_from_slice(&settings.password);
        return Ok(login);
    }
    let audience = core::str::from_utf8(&settings.audience).map_err(|_| TokenError::AudienceNotUtf8)?;
    let _ = write_username(&mut login.username, public_key);
    // `mint` needs a full-length buffer, truncated to the token afterwards
    let _ = login.password.resize(TOKEN_MAX, 0);
    let n = mint(
        &mut login.password,
        &Claims {
            public_key,
            issued_at: now_unix,
            expires_at: now_unix.saturating_add(TOKEN_TTL_SECS),
            audience,
            owner: settings.owner.as_ref(),
        },
        sign,
    )?;
    login.password.truncate(n);
    Ok(login)
}

/// Build the payload of the retained `owner` message into `out`, returning its length.
/// The token has the claims `publicKey`, `iat`, `exp` and `owner`, and no `aud`.
///
/// # Errors
/// Returns [`TokenError::BufferTooSmall`] if `out` is shorter than the token.
pub fn owner_token(
    out: &mut [u8],
    public_key: &[u8; 32],
    owner: &[u8; 32],
    now_unix: u64,
    sign: impl FnOnce(&[u8]) -> [u8; 64],
) -> Result<usize, TokenError> {
    mint(
        out,
        &Claims {
            public_key,
            issued_at: now_unix,
            expires_at: now_unix.saturating_add(TOKEN_TTL_SECS),
            audience: "",
            owner: Some(owner),
        },
        sign,
    )
}

/// Claims of a token
pub struct Claims<'a> {
    /// `publicKey`, the key that verifies the signature
    pub public_key: &'a [u8],
    /// `iat`, the issue time in Unix seconds
    pub issued_at: u64,
    /// `exp`, the expiry time in Unix seconds
    pub expires_at: u64,
    /// `aud`, target broker audience, omitted when empty
    pub audience: &'a str,
    /// `owner`, public key of the account that owns the observer, omitted when `None`
    pub owner: Option<&'a [u8; 32]>,
}

/// Build a token into `out`, returning its length.
///
/// `sign` receives the JWS signing input, which is the encoded header and payload joined by a dot.
/// It must return the Ed25519 signature of exactly those bytes.
///
/// # Errors
/// Returns [`TokenError::BufferTooSmall`] if `out` is shorter than the token.
pub fn mint(out: &mut [u8], claims: &Claims<'_>, sign: impl FnOnce(&[u8]) -> [u8; 64]) -> Result<usize, TokenError> {
    let mut at = 0;
    write_b64url(out, &mut at, HEADER)?;
    put(out, &mut at, b".")?;

    // The claims are encoded while they are formatted, without an intermediate buffer
    let payload_start = at;
    let mut payload = PayloadWriter {
        out,
        at: &mut at,
        carry: [0u8; 3],
        carried: 0,
        full: false,
    };
    let _ = write!(
        payload,
        r#"{{"publicKey":"{}","iat":{},"exp":{}"#,
        HexUpper(claims.public_key),
        claims.issued_at,
        claims.expires_at,
    );
    if !claims.audience.is_empty() {
        let _ = write!(payload, r#","aud":"{}""#, JsonStr(claims.audience));
    }
    if let Some(owner) = claims.owner {
        let _ = write!(payload, r#","owner":"{}""#, HexUpper(owner));
    }
    let _ = payload.write_char('}');
    let overflowed = payload.full;
    payload.finish()?;
    if overflowed || payload_start == at {
        return Err(TokenError::BufferTooSmall);
    }

    // The JWS signing input is everything written so far
    let signature = sign(&out[..at]);
    put(out, &mut at, b".")?;
    for byte in signature {
        put(out, &mut at, &[HEX[usize::from(byte >> 4)]])?;
        put(out, &mut at, &[HEX[usize::from(byte & 0x0F)]])?;
    }
    Ok(at)
}

/// Write the MQTT username of a token login: `v1_` and the public key in uppercase hex.
///
/// # Errors
/// Returns the error of the sink.
pub fn write_username<W: Write>(w: &mut W, public_key: &[u8]) -> fmt::Result {
    w.write_str("v1_")?;
    write!(w, "{}", HexUpper(public_key))
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Formats bytes as uppercase hex
struct HexUpper<'a>(&'a [u8]);

impl fmt::Display for HexUpper<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &b in self.0 {
            f.write_char(char::from(HEX[usize::from(b >> 4)]))?;
            f.write_char(char::from(HEX[usize::from(b & 0x0F)]))?;
        }
        Ok(())
    }
}

/// Formats the content of a JSON string with quotes, backslashes and control characters escaped
struct JsonStr<'a>(&'a str);

impl fmt::Display for JsonStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            match c {
                '"' => f.write_str("\\\"")?,
                '\\' => f.write_str("\\\\")?,
                c if (c as u32) < 0x20 => write!(f, "\\u{:04x}", c as u32)?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// Copy `src` into `out` at `at` and advance `at`
fn put(out: &mut [u8], at: &mut usize, src: &[u8]) -> Result<(), TokenError> {
    let end = *at + src.len();
    out.get_mut(*at..end)
        .ok_or(TokenError::BufferTooSmall)?
        .copy_from_slice(src);
    *at = end;
    Ok(())
}

/// Encode `src` as base64url without padding, the encoding of JWS segments
fn write_b64url(out: &mut [u8], at: &mut usize, src: &[u8]) -> Result<(), TokenError> {
    for chunk in src.chunks(3) {
        encode_chunk(out, at, chunk)?;
    }
    Ok(())
}

/// Encode a group of 1 to 3 bytes as 2 to 4 base64url characters, without padding
fn encode_chunk(out: &mut [u8], at: &mut usize, chunk: &[u8]) -> Result<(), TokenError> {
    let b = [
        chunk[0],
        chunk.get(1).copied().unwrap_or(0),
        chunk.get(2).copied().unwrap_or(0),
    ];
    let bits = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
    let chars = [
        B64URL[(bits >> 18) as usize & 0x3F],
        B64URL[(bits >> 12) as usize & 0x3F],
        B64URL[(bits >> 6) as usize & 0x3F],
        B64URL[bits as usize & 0x3F],
    ];
    put(out, at, &chars[..chunk.len() + 1])
}

/// Sink that encodes the bytes written to it as base64url
struct PayloadWriter<'a, 'b> {
    out: &'a mut [u8],
    at: &'b mut usize,
    /// Bytes of an incomplete three-byte group
    carry: [u8; 3],
    carried: usize,
    /// Whether `out` was too short for a group
    full: bool,
}

impl PayloadWriter<'_, '_> {
    /// Encode the last group, which may have fewer than three bytes
    fn finish(self) -> Result<(), TokenError> {
        if self.carried > 0 {
            encode_chunk(self.out, self.at, &self.carry[..self.carried])?;
        }
        Ok(())
    }
}

impl Write for PayloadWriter<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for &byte in s.as_bytes() {
            self.carry[self.carried] = byte;
            self.carried += 1;
            if self.carried == 3 {
                self.carried = 0;
                if encode_chunk(self.out, self.at, &self.carry).is_err() {
                    self.full = true;
                    return Err(fmt::Error);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;

    extern crate alloc;

    /// Identity that signs the test tokens
    fn signer() -> mesh_core::proto::meshcore::identity::Identity {
        mesh_core::proto::meshcore::identity::Identity::from_seed(
            &[7u8; 32],
            mesh_core::proto::meshcore::advert::Role::None,
            b"t".to_vec(),
            2,
        )
        .expect("a valid seed")
    }

    fn decode_b64url(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut bits = 0u32;
        let mut have = 0;
        for c in s.bytes() {
            let v = B64URL.iter().position(|&d| d == c).expect("base64url") as u32;
            bits = (bits << 6) | v;
            have += 6;
            if have >= 8 {
                have -= 8;
                out.push((bits >> have) as u8);
            }
        }
        out
    }

    /// The signature verifies over the encoded header and payload joined by a dot
    #[test]
    fn token_verifies_against_key() {
        let id = signer();
        let public = id.public_key();
        let mut buf = [0u8; TOKEN_MAX];
        let n = mint(
            &mut buf,
            &Claims {
                public_key: &public,
                issued_at: 1_700_000_000,
                expires_at: 1_700_003_600,
                audience: "mqtt.waev.app",
                owner: None,
            },
            |input| id.sign(input),
        )
        .expect("the buffer holds a token");

        let token = core::str::from_utf8(&buf[..n]).expect("ASCII");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "a JWS is three segments: {token}");

        assert_eq!(
            String::from_utf8(decode_b64url(parts[0])).unwrap(),
            r#"{"alg":"Ed25519","typ":"JWT"}"#,
            "MeshCore spells the algorithm Ed25519, not RFC 8037's EdDSA"
        );

        let claims = String::from_utf8(decode_b64url(parts[1])).unwrap();
        assert!(claims.contains(r#""iat":1700000000"#), "{claims}");
        assert!(claims.contains(r#""exp":1700003600"#), "{claims}");
        assert!(claims.contains(r#""aud":"mqtt.waev.app""#), "{claims}");
        assert!(
            claims.contains(&alloc::format!(r#""publicKey":"{}""#, HexUpper(&public))),
            "the key is uppercase hex: {claims}"
        );

        // The signature segment is hex and covers the signing input
        let signing_input = &token[..token.rfind('.').unwrap()];
        let sig_bytes: Vec<u8> = (0..parts[2].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&parts[2][i..i + 2], 16).expect("hex"))
            .collect();
        let sig: [u8; 64] = sig_bytes.try_into().expect("64 bytes");
        mesh_core::crypto::sig::verify(&public, signing_input.as_bytes(), &sig)
            .expect("the token must verify against its own publicKey claim");
    }

    /// With an audience, `login` returns a token username and a one-hour token from [`mint`].
    /// Without an audience, the login is the stored credentials and nothing is signed.
    #[test]
    fn token_only_with_audience() {
        const NOW: u64 = 1_700_000_000;
        let id = signer();
        let public = id.public_key();
        let mut settings = crate::Settings {
            username: heapless::Vec::from_slice(b"alice").unwrap(),
            password: heapless::Vec::from_slice(b"secret").unwrap(),
            ..Default::default()
        };

        let plain =
            login(&settings, &public, NOW, |_| panic!("no audience, nothing to sign")).expect("stored credentials");
        assert_eq!(plain.username.as_str(), "alice");
        assert_eq!(plain.password.as_slice(), b"secret");

        settings.audience = heapless::Vec::from_slice(b"mqtt.waev.app").unwrap();
        let signed = login(&settings, &public, NOW, |input| id.sign(input)).expect("a token");
        let mut username = String::new();
        write_username(&mut username, &public).unwrap();
        assert_eq!(signed.username.as_str(), username, "the stored username is not used");
        let mut want = [0u8; TOKEN_MAX];
        let n = mint(
            &mut want,
            &Claims {
                public_key: &public,
                issued_at: NOW,
                expires_at: NOW + TOKEN_TTL_SECS,
                audience: "mqtt.waev.app",
                owner: None,
            },
            |input| id.sign(input),
        )
        .unwrap();
        assert_eq!(signed.password.as_slice(), &want[..n]);

        settings.audience = heapless::Vec::from_slice(&[0xFF]).unwrap();
        assert!(matches!(
            login(&settings, &public, NOW, |input| id.sign(input)),
            Err(TokenError::AudienceNotUtf8)
        ));
    }

    /// An empty audience omits the `aud` claim
    #[test]
    fn an_empty_audience_is_omitted() {
        let id = signer();
        let public = id.public_key();
        let mut buf = [0u8; TOKEN_MAX];
        let n = mint(
            &mut buf,
            &Claims {
                public_key: &public,
                issued_at: 1,
                expires_at: 2,
                audience: "",
                owner: None,
            },
            |input| id.sign(input),
        )
        .unwrap();
        let token = core::str::from_utf8(&buf[..n]).unwrap();
        let claims = String::from_utf8(decode_b64url(token.split('.').nth(1).unwrap())).unwrap();
        assert!(!claims.contains("aud"), "{claims}");
    }

    /// A buffer shorter than the token is an error
    #[test]
    fn a_short_buffer_is_refused() {
        let id = signer();
        let public = id.public_key();
        for len in [0, 16, 64, 128] {
            let mut buf = alloc::vec![0u8; len];
            assert_eq!(
                mint(
                    &mut buf,
                    &Claims {
                        public_key: &public,
                        issued_at: 1,
                        expires_at: 2,
                        audience: "b",
                        owner: None,
                    },
                    |input| id.sign(input),
                ),
                Err(TokenError::BufferTooSmall),
                "a {len}-byte buffer"
            );
        }
    }

    /// The username contains the public key in uppercase hex
    #[test]
    fn username_is_uppercase_key() {
        let mut out = String::new();
        write_username(&mut out, &[0x0a, 0xbc]).unwrap();
        assert_eq!(out, "v1_0ABC");
    }

    /// `owner_token` signs `publicKey`, `iat`, `exp`, and `owner` without `aud`.
    /// `login` includes `owner` whenever it is set, and `published_owner` only with `owner_publish`.
    #[test]
    fn owner_token_and_login_owner_claim() {
        const NOW: u64 = 1_700_000_000;
        let id = signer();
        let public = id.public_key();
        let owner = [0xABu8; 32];
        let mut buf = [0u8; TOKEN_MAX];
        let n = owner_token(&mut buf, &public, &owner, NOW, |input| id.sign(input)).expect("fits in TOKEN_MAX");

        let token = core::str::from_utf8(&buf[..n]).expect("ASCII");
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3, "a JWS has three segments: {token}");
        assert_eq!(
            String::from_utf8(decode_b64url(parts[0])).unwrap(),
            r#"{"alg":"Ed25519","typ":"JWT"}"#
        );

        let claims = String::from_utf8(decode_b64url(parts[1])).unwrap();
        assert!(
            claims.contains(&alloc::format!(r#""publicKey":"{}""#, HexUpper(&public))),
            "{claims}"
        );
        assert!(claims.contains(r#""iat":1700000000"#), "{claims}");
        assert!(claims.contains(r#""exp":1700003600"#), "{claims}");
        assert!(
            claims.contains(&alloc::format!(r#""owner":"{}""#, HexUpper(&owner))),
            "{claims}"
        );
        assert!(!claims.contains(r#""aud""#), "{claims}");

        let signing_input = &token[..token.rfind('.').unwrap()];
        let sig_bytes: Vec<u8> = (0..parts[2].len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&parts[2][i..i + 2], 16).expect("hex"))
            .collect();
        let sig: [u8; 64] = sig_bytes.try_into().expect("64 bytes");
        mesh_core::crypto::sig::verify(&public, signing_input.as_bytes(), &sig)
            .expect("owner token must verify against its publicKey claim");

        // The switch, the owner and the owner of the retained message
        for (owner_publish, key, published) in [
            (false, None, None),
            (false, Some(owner), None),
            (true, None, None),
            (true, Some(owner), Some(owner)),
        ] {
            let settings = crate::Settings {
                audience: heapless::Vec::from_slice(b"mqtt.waev.app").unwrap(),
                owner: key,
                owner_publish: Some(owner_publish),
                ..Default::default()
            };
            assert_eq!(
                settings.published_owner(),
                published,
                "owner_publish {owner_publish}, owner {key:?}"
            );
            let signed = login(&settings, &public, NOW, |input| id.sign(input)).expect("a token");
            let login_token = core::str::from_utf8(signed.password.as_slice()).expect("ASCII");
            let login_claims = String::from_utf8(decode_b64url(login_token.split('.').nth(1).unwrap())).unwrap();
            assert!(login_claims.contains(r#""aud":"mqtt.waev.app""#), "{login_claims}");
            assert_eq!(
                login_claims.contains(&alloc::format!(r#""owner":"{}""#, HexUpper(&owner))),
                key.is_some(),
                "{login_claims}"
            );
        }
    }
}
