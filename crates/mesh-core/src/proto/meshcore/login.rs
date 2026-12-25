//! Both sides of the `ANON_REQ` login flow: password authentication and encrypted login `RESPONSE`
//! generation (server), plus request building and reply parsing (client).
//!
//! A login request's decrypted inner payload is `timestamp(u32 LE) || password`, where `password` is a C string ending
//! at the first NUL.
//! A room server includes a 4-byte `sync_since` resume cursor between the timestamp and the password.
//! A matching password grants guest, read-only or admin permissions and produces a fixed 13-byte login reply:
//!
//! ```text
//! timestamp(4) || resp_code(1) || keepalive(1) || admin_code(1) || perms(1) || blob(4) || fw_ver(1)
//! ```

use alloc::vec::Vec;

use super::advert::Role;
use super::reader::Reader;
use crate::types::ProtoError;

/// Role bits of the permission byte (the low two bits)
pub const PERM_ROLE_MASK: u8 = 0x03;
/// Guest role permission value: may read a room but never post to it
pub const PERM_GUEST: u8 = 0x00;
pub const PERM_READ_ONLY: u8 = 0x01;
/// Read-write role permission value: a room member that may post
pub const PERM_READ_WRITE: u8 = 0x02;
pub const PERM_ADMIN: u8 = 0x03;
/// Permission bit of an ACL entry that receives low priority alerts
pub const PERM_ALERTS_LOW: u8 = 1 << 6;
/// Permission bit of an ACL entry that receives high priority alerts
pub const PERM_ALERTS_HIGH: u8 = 1 << 7;

/// Wire width of one [`AclEntry`]: a 6-byte pubkey prefix plus its permission byte
pub const ACL_ENTRY_LEN: usize = 7;

/// One client's standing access grant, as listed in a GET_ACCESS_LIST reply
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclEntry {
    pub pubkey_prefix: [u8; 6],
    /// Role bits readable via [`PERM_ROLE_MASK`], and the alert bits [`PERM_ALERTS_LOW`] and [`PERM_ALERTS_HIGH`]
    pub perms: u8,
}

/// Decode a GET_ACCESS_LIST reply body: repeated `pubkey_prefix(6) | perms(1)` entries, one per client with standing
/// access.
/// Pass the [`Event::BinaryResponse`](super::Event::BinaryResponse) `data`, whose reflected tag is already split off.
///
/// # Errors
/// None in practice, a trailing partial entry (cipher zero-pad) is dropped rather than erroring.
pub fn parse_access_list(data: &[u8]) -> Result<Vec<AclEntry>, ProtoError> {
    let mut r = Reader::new(data);
    let mut entries = Vec::with_capacity(r.remaining() / ACL_ENTRY_LEN);
    while r.remaining() >= ACL_ENTRY_LEN {
        let pubkey_prefix = r.array::<6>()?;
        let perms = r.u8()?;
        entries.push(AclEntry { pubkey_prefix, perms });
    }
    Ok(entries)
}

pub const RESP_SERVER_LOGIN_OK: u8 = 0x00;
/// Firmware version level in the login reply.
/// A spec-compliant client suppresses GET_OWNER_INFO (0x07) below level 2, so this implementation reports 2 to keep its
/// owner-info handler reachable.
pub const FIRMWARE_VER_LEVEL: u8 = 2;

pub const REPLY_LEN: usize = 13;

/// Maximum password length in a login request (longer input is truncated)
pub const MAX_PASSWORD_LEN: usize = 15;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Grant {
    Guest,
    /// Granted by the read-only password on a repeater or sensor
    ReadOnly,
    Admin,
}

impl Grant {
    #[must_use]
    pub fn perms(self) -> u8 {
        match self {
            Grant::Guest => PERM_GUEST,
            Grant::ReadOnly => PERM_READ_ONLY,
            Grant::Admin => PERM_ADMIN,
        }
    }

    #[must_use]
    pub fn is_admin(self) -> bool {
        self.perms() & PERM_ROLE_MASK == PERM_ADMIN
    }
}

/// Whether `role` serves the read-only password and treats guest and read-only logins as shared
/// logins.
/// A shared login is stored in RAM only and does not change a client's saved grant.
#[must_use]
pub fn has_shared_logins(role: Role) -> bool {
    matches!(role, Role::Repeater | Role::Sensor)
}

/// One of the login server's passwords
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordKind {
    /// Set by `password <pw>`
    Admin,
    /// Set by `set guest.password <pw>`
    Guest,
    /// Set by `set ro.password <pw>`
    ReadOnly,
}

/// The three login passwords, `None` when unset
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LoginPasswords {
    pub admin: Option<Vec<u8>>,
    pub guest: Option<Vec<u8>>,
    pub ro: Option<Vec<u8>>,
}

/// Prints which passwords are set, never their text
impl core::fmt::Debug for LoginPasswords {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LoginPasswords")
            .field("admin", &self.admin.is_some())
            .field("guest", &self.guest.is_some())
            .field("ro", &self.ro.is_some())
            .finish()
    }
}

impl LoginPasswords {
    /// The error reply when `value` for `kind` equals another password, a blank one included, `None` when it may be
    /// stored.
    #[must_use]
    pub fn conflict(&self, kind: PasswordKind, value: &[u8]) -> Option<&'static str> {
        let same = |p: &Option<Vec<u8>>| p.as_deref() == Some(value);
        let clash = match kind {
            PasswordKind::Admin => same(&self.guest) || same(&self.ro),
            PasswordKind::Guest => same(&self.admin) || same(&self.ro),
            PasswordKind::ReadOnly => same(&self.admin) || same(&self.guest),
        };
        clash.then_some(match kind {
            PasswordKind::Admin => "Error, must differ from guest and ro passwords",
            PasswordKind::Guest => "Error, must differ from admin and ro passwords",
            PasswordKind::ReadOnly => "Error, must differ from admin and guest passwords",
        })
    }
}

/// Login-server password config.
/// With no password set, the node is not a login server and ANON_REQs are surfaced verbatim instead.
#[derive(Debug, Default)]
pub struct LoginConfig {
    pub guest_password: Option<Vec<u8>>,
    pub admin_password: Option<Vec<u8>>,
    /// Grants the read-only role on a repeater or sensor ([`has_shared_logins`])
    pub ro_password: Option<Vec<u8>>,
    /// Admit a login matching no password (blank included) as a read-only guest: an open room anyone may read but only
    /// a password holder may post to.
    /// Off by default.
    /// Room-server only ([`allows_read_only`](LoginConfig::allows_read_only)).
    pub allow_read_only: bool,
    /// Keep-alive interval in seconds advertised to room clients in the login reply, `0` when off
    pub keep_alive_secs: u16,
}

/// Shortest nonzero room keep-alive interval in seconds
pub const KEEP_ALIVE_MIN_SECS: u16 = 800;
/// Longest room keep-alive interval in seconds, the 1-byte login reply field in units of 16 s
pub const KEEP_ALIVE_MAX_SECS: u16 = 255 * KEEP_ALIVE_UNIT_SECS;
/// Resolution of the login reply's keep-alive field in seconds
pub const KEEP_ALIVE_UNIT_SECS: u16 = 16;

/// Reason a login request was rejected on a login server (for operator logging)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Rejection {
    /// No password is set and no client is provisioned, so this node serves no logins
    NotServing,
    /// The decrypted request was too short or malformed to parse
    Malformed,
    /// The password matched no configured password
    WrongPassword,
    /// The session table is full of admins and standing grants, which a shared login may not evict
    TableFull,
    /// The wall clock is unset, so the request's freshness cannot be verified
    NoClock,
    /// The request's timestamp is outside the freshness window
    StaleTimestamp,
    /// The timestamp is not newer than this client's last login (replay)
    Replayed,
    /// No reply could be framed (for example, no return route to the client)
    NoReply,
}

impl Rejection {
    /// Log message for this rejection reason
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Rejection::NotServing => "no password set",
            Rejection::Malformed => "malformed request",
            Rejection::WrongPassword => "wrong password",
            Rejection::TableFull => "session table full",
            Rejection::NoClock => "clock not set",
            Rejection::StaleTimestamp => "timestamp outside the freshness window",
            Rejection::Replayed => "replayed timestamp",
            Rejection::NoReply => "no reply could be framed",
        }
    }
}

impl LoginConfig {
    /// Whether `role` admits a no-password login as a read-only guest.
    /// Only a room server opens this way, the setting inert on every other role.
    #[must_use]
    pub fn allows_read_only(&self, role: Role) -> bool {
        self.allow_read_only && role == Role::Room
    }

    /// Login reply keep-alive field for `role`: the interval in units of 16 s on a room, `0` on every other role
    #[must_use]
    pub fn keep_alive_units(&self, role: Role) -> u8 {
        if role != Role::Room {
            return 0;
        }
        u8::try_from(self.keep_alive_secs / KEEP_ALIVE_UNIT_SECS).unwrap_or(u8::MAX)
    }

    /// True when the node acts as a login server: a password `role` serves is set, or it admits
    /// read-only guests.
    #[must_use]
    pub fn is_enabled(&self, role: Role) -> bool {
        self.guest_password.is_some()
            || self.admin_password.is_some()
            || (has_shared_logins(role) && self.ro_password.is_some())
            || self.allows_read_only(role)
    }

    /// Match a request password against the passwords `role` serves: admin, then read-only, then guest.
    /// An unset password (`None`) admits no login, an empty one admits a blank request, and any other matches itself.
    #[must_use]
    pub fn authenticate(&self, password: &[u8], role: Role) -> Option<Grant> {
        // Not constant-time, but the timing leak is far below LoRa jitter and only reached after
        // ECDH.
        let matches = |cfg: &Option<Vec<u8>>| cfg.as_deref().is_some_and(|p| p == password);
        if matches(&self.admin_password) {
            Some(Grant::Admin)
        } else if has_shared_logins(role) && matches(&self.ro_password) {
            Some(Grant::ReadOnly)
        } else if matches(&self.guest_password) {
            Some(Grant::Guest)
        } else {
            None
        }
    }

    /// The three passwords, as the driver persists them
    #[must_use]
    pub fn passwords(&self) -> LoginPasswords {
        LoginPasswords {
            admin: self.admin_password.clone(),
            guest: self.guest_password.clone(),
            ro: self.ro_password.clone(),
        }
    }

    /// Replace the three passwords
    pub fn set_passwords(&mut self, passwords: LoginPasswords) {
        self.admin_password = passwords.admin;
        self.guest_password = passwords.guest;
        self.ro_password = passwords.ro;
    }
}

/// Parse a login request's decrypted inner payload into `(timestamp, sync_since, password)`.
/// Pass `room = true` to read the 4-byte `sync_since` cursor between the timestamp and the password.
/// The password is the remainder up to the first NUL.
///
/// # Errors
/// [`ProtoError::Truncated`] if too short for the timestamp (plus the cursor for a room).
pub fn parse_request(plaintext: &[u8], room: bool) -> Result<(u32, Option<u32>, &[u8]), ProtoError> {
    let mut r = Reader::new(plaintext);
    let timestamp = r.u32_le()?;
    let sync_since = room.then(|| r.u32_le()).transpose()?;
    let rest = r.rest();
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Ok((timestamp, sync_since, &rest[..end]))
}

/// Build a login request's inner `timestamp(4 LE) || password`, with a 4-byte `sync_since` cursor
/// between them for a room server. The password is truncated to [`MAX_PASSWORD_LEN`].
#[must_use]
pub fn build_request(now: u32, sync_since: Option<u32>, password: &[u8]) -> Vec<u8> {
    let pw = &password[..password.len().min(MAX_PASSWORD_LEN)];
    let mut inner = Vec::with_capacity(8 + pw.len());
    inner.extend_from_slice(&now.to_le_bytes());
    if let Some(since) = sync_since {
        inner.extend_from_slice(&since.to_le_bytes());
    }
    inner.extend_from_slice(pw);
    inner
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginReply {
    /// Whether the login was granted (`resp_code == RESP_SERVER_LOGIN_OK`, or the legacy bare
    /// `"OK"`). Any other response code indicates failure, with the remaining fields set to zero.
    pub success: bool,
    pub timestamp: u32,
    /// Keep-alive interval in seconds (encoded on the wire divided by 16), `0` for none
    pub keepalive_secs: u16,
    pub is_admin: bool,
    /// Raw role byte from the reply: repeaters send 0 or 1, while rooms send 0 for read/write, 1
    /// for admin, and 2 for guest.
    pub admin_byte: u8,
    pub perms: u8,
    pub fw_ver: u8,
}

/// Whether `raw` is the body of a successful login reply followed by less than one cipher block of zero padding.
/// The body is [`REPLY_LEN`] bytes with a role code of 0 to 2, a nonzero blob and a nonzero firmware level.
/// An empty binary reply is all zero after its tag, and a status block is longer.
#[must_use]
pub fn is_granted_reply(raw: &[u8]) -> bool {
    raw.len() < REPLY_LEN + 16
        && raw.get(REPLY_LEN..).is_some_and(|pad| pad.iter().all(|&b| b == 0))
        && raw[4] == RESP_SERVER_LOGIN_OK
        && raw[6] <= 2
        && raw[12] != 0
        // A server of this implementation sends a zero blob once per boot, with `FIRMWARE_VER_LEVEL`
        && (raw[8..12] != [0; 4] || raw[12] == FIRMWARE_VER_LEVEL)
}

/// Parse a decrypted login RESPONSE body (still zero-padded).
/// An unknown resp code parses as `success: false`, and the legacy bare "OK" as a granted login with no metadata.
///
/// # Errors
/// [`ProtoError::Truncated`] if too short for timestamp + resp code, or a grant shorter than
/// [`REPLY_LEN`].
pub fn parse_reply(raw: &[u8]) -> Result<LoginReply, ProtoError> {
    let mut r = Reader::new(raw);
    let timestamp = r.u32_le()?;
    let rest = r.rest();
    if rest.starts_with(b"OK") {
        return Ok(LoginReply {
            success: true,
            timestamp,
            keepalive_secs: 0,
            is_admin: false,
            admin_byte: 0,
            perms: 0,
            fw_ver: 0,
        });
    }
    let resp_code = *rest.first().ok_or(ProtoError::Truncated)?;
    if resp_code != RESP_SERVER_LOGIN_OK {
        return Ok(LoginReply {
            success: false,
            timestamp,
            keepalive_secs: 0,
            is_admin: false,
            admin_byte: 0,
            perms: 0,
            fw_ver: 0,
        });
    }
    if raw.len() < REPLY_LEN {
        return Err(ProtoError::Truncated);
    }
    Ok(LoginReply {
        success: true,
        timestamp,
        keepalive_secs: u16::from(raw[5]) * 16,
        // Admin is exactly 1, so a room's guest (2) is not admin.
        // The raw value is kept in `admin_byte`.
        is_admin: raw[6] == 1,
        admin_byte: raw[6],
        perms: raw[7],
        fw_ver: raw[12],
    })
}

/// Build the 13-byte login reply.
/// `blob` is a 4-byte value keeping successive replies distinct under the packet-hash dedup.
#[must_use]
pub fn build_reply(now: u32, role: Role, grant: Grant, blob: [u8; 4]) -> [u8; REPLY_LEN] {
    build_reply_perms(now, role, grant.perms(), 0, blob)
}

/// Build the 13-byte login reply for a granted `perms` byte, the ACL-role form covering the
/// read-only and read-write roles the two-variant [`Grant`] cannot express.
/// `keep_alive` is the suggested client keep-alive interval in units of 16 s, `0` for none.
#[must_use]
pub fn build_reply_perms(now: u32, role: Role, perms: u8, keep_alive: u8, blob: [u8; 4]) -> [u8; REPLY_LEN] {
    let mut reply = [0u8; REPLY_LEN];
    reply[0..4].copy_from_slice(&now.to_le_bytes());
    reply[4] = RESP_SERVER_LOGIN_OK;
    reply[5] = keep_alive;
    // 1 for admin, and a room server marks a client with no permissions at all as guest (2)
    reply[6] = if perms & PERM_ROLE_MASK == PERM_ADMIN {
        1
    } else if role == Role::Room && perms == 0 {
        2
    } else {
        0
    };
    reply[7] = perms;
    reply[8..12].copy_from_slice(&blob);
    reply[12] = FIRMWARE_VER_LEVEL;
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    // Round-trips the inner: timestamp, room-only cursor, then the NUL-terminated password
    #[test]
    fn request_roundtrip() {
        let plain = build_request(0x1234_5678, None, b"secret");
        assert_eq!(&plain[0..4], &0x1234_5678u32.to_le_bytes());
        assert_eq!(&plain[4..], b"secret");
        let (ts, since, pw) = parse_request(&plain, false).unwrap();
        assert_eq!(ts, 0x1234_5678);
        assert_eq!(since, None, "a non-room login has no cursor");
        assert_eq!(pw, b"secret");

        // Anything past the first NUL, cipher zero-pad included, is dropped
        let mut padded = plain.clone();
        padded.extend_from_slice(&[0x00, 0xFF, 0x00]);
        assert_eq!(parse_request(&padded, false).unwrap().2, b"secret");

        // A buffer too short for the timestamp is truncated
        assert_eq!(parse_request(&[0u8; 3], false), Err(ProtoError::Truncated));

        // A room server's inner has a 4-byte sync_since cursor before the password
        let room = build_request(0x1234_5678, Some(99), b"roompw");
        assert_eq!(&room[4..8], &99u32.to_le_bytes());
        assert_eq!(&room[8..], b"roompw");
        let (ts, since, pw) = parse_request(&room, true).unwrap();
        assert_eq!(ts, 0x1234_5678, "the timestamp still parses");
        assert_eq!(since, Some(99), "the cursor is read");
        assert_eq!(pw, b"roompw", "the password is read past the cursor, not from it");
        // Reading the same room inner as a repeater login would mis-read the cursor as the password
        assert_ne!(parse_request(&room, false).unwrap().2, b"roompw");

        // An over-long password is cut to the wire maximum
        let long = build_request(7, None, &[b'x'; 40]);
        assert_eq!(long.len(), 4 + MAX_PASSWORD_LEN);
    }

    // Admin is checked before guest
    #[test]
    fn authenticate_admin_first() {
        let cfg = LoginConfig {
            guest_password: Some(b"guest".to_vec()),
            admin_password: Some(b"admin".to_vec()),
            ..LoginConfig::default()
        };
        assert_eq!(cfg.authenticate(b"admin", Role::Repeater), Some(Grant::Admin));
        assert_eq!(cfg.authenticate(b"guest", Role::Repeater), Some(Grant::Guest));
        assert_eq!(cfg.authenticate(b"nope", Role::Repeater), None);
        assert_eq!(cfg.authenticate(b"", Role::Repeater), None);
        assert!(cfg.is_enabled(Role::Repeater));
    }

    // One password set per role and slot: an unset password admits no login, an empty one admits a blank request on
    // every role, and the read-only password is served by a repeater or sensor only.
    // A value equal to the set one clashes for the other two slots, a blank value included.
    #[test]
    fn password_slot_semantics() {
        let kinds = [PasswordKind::Admin, PasswordKind::Guest, PasswordKind::ReadOnly];
        let values: [Option<&[u8]>; 3] = [None, Some(b""), Some(b"pw")];
        let requests: [&[u8]; 3] = [b"", b"pw", b"x"];
        for role in [Role::Chat, Role::Repeater, Role::Room, Role::Sensor] {
            for kind in kinds {
                for value in values {
                    let mut cfg = LoginConfig::default();
                    let set = value.map(<[u8]>::to_vec);
                    let grant = match kind {
                        PasswordKind::Admin => {
                            cfg.admin_password = set;
                            Grant::Admin
                        }
                        PasswordKind::Guest => {
                            cfg.guest_password = set;
                            Grant::Guest
                        }
                        PasswordKind::ReadOnly => {
                            cfg.ro_password = set;
                            Grant::ReadOnly
                        }
                    };
                    let served = kind != PasswordKind::ReadOnly || matches!(role, Role::Repeater | Role::Sensor);
                    let case = alloc::format!("{role:?} {kind:?} {value:?}");
                    assert_eq!(cfg.is_enabled(role), served && value.is_some(), "{case}");
                    for request in requests {
                        let want = (served && value == Some(request)).then_some(grant);
                        assert_eq!(cfg.authenticate(request, role), want, "{case}, request {request:?}");
                        for other in kinds.into_iter().filter(|&k| k != kind) {
                            let clash = cfg.passwords().conflict(other, request).is_some();
                            assert_eq!(clash, value == Some(request), "{case}, {other:?} set to {request:?}");
                        }
                    }
                }
            }
        }
    }

    // `Debug` output depends only on which passwords are set and never on their bytes, including inside logged events
    #[test]
    fn debug_omits_password_bytes() {
        fn printed([admin, guest, ro]: [Option<&[u8]>; 3]) -> [alloc::string::String; 2] {
            let passwords = LoginPasswords {
                admin: admin.map(<[u8]>::to_vec),
                guest: guest.map(<[u8]>::to_vec),
                ro: ro.map(<[u8]>::to_vec),
            };
            let direct = alloc::format!("{passwords:?}");
            let event = super::super::Event::LoginPasswordsChanged(alloc::boxed::Box::new(passwords));
            [direct, alloc::format!("{event:?}")]
        }

        let set: [Option<&[u8]>; 3] = [Some(b"admin"), Some(b"guest"), Some(b"reader")];
        for slot in 0..set.len() {
            let mut changed = set;
            changed[slot] = Some(b"pw");
            assert_eq!(printed(changed), printed(set), "password {slot} changed");
            let mut unset = set;
            unset[slot] = None;
            assert_ne!(printed(unset), printed(set), "password {slot} unset");
        }
    }

    // The 13-byte reply pins each field's offset, and is_admin is set only for the admin grant
    #[test]
    fn reply_layout() {
        let admin = build_reply(0x0A0B_0C0D, Role::Repeater, Grant::Admin, [0x11, 0x22, 0x33, 0x44]);
        assert_eq!(admin.len(), REPLY_LEN);
        assert_eq!(&admin[0..4], &0x0A0B_0C0Du32.to_le_bytes());
        assert_eq!(admin[4], RESP_SERVER_LOGIN_OK);
        assert_eq!(admin[5], 0);
        assert_eq!(admin[6], 1, "admin grant sets is_admin");
        assert_eq!(admin[7], PERM_ADMIN);
        assert_eq!(&admin[8..12], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(admin[12], FIRMWARE_VER_LEVEL);

        let guest = build_reply(0, Role::Repeater, Grant::Guest, [0; 4]);
        assert_eq!(guest[6], 0, "guest grant clears is_admin");
        assert_eq!(guest[7], PERM_GUEST);
    }

    // parse_reply round-trips build_reply, rejects unknown codes, keeps the role byte, and accepts
    // legacy OK.
    #[test]
    fn parse_reply_variants() {
        let mut granted = build_reply(9000, Role::Repeater, Grant::Admin, [1, 2, 3, 4]).to_vec();
        granted.extend_from_slice(&[0u8; 3]); // cipher zero-pad
        let r = parse_reply(&granted).unwrap();
        assert!(r.success && r.is_admin);
        assert_eq!(r.timestamp, 9000);
        assert_eq!(r.perms, PERM_ADMIN);
        assert_eq!(r.fw_ver, FIRMWARE_VER_LEVEL);
        assert_eq!(r.keepalive_secs, 0);

        // A non-OK resp code is a rejection reply, not a parse error
        let mut rejected = granted.clone();
        rejected[4] = 0x7F;
        let r = parse_reply(&rejected).unwrap();
        assert!(!r.success);
        assert_eq!(r.timestamp, 9000);

        // The role byte is kept whole, admin is exactly 1, and it is separate from the perms byte
        let reply = |role: u8| {
            let mut raw = [0u8; REPLY_LEN];
            raw[..4].copy_from_slice(&5000u32.to_le_bytes());
            raw[4] = RESP_SERVER_LOGIN_OK;
            raw[6] = role;
            raw[7] = 0x2A;
            raw[12] = 9;
            parse_reply(&raw).unwrap()
        };
        for (role, is_admin) in [(0u8, false), (1, true), (2, false)] {
            let got = reply(role);
            assert!(got.success);
            assert_eq!(got.admin_byte, role, "role byte {role} kept verbatim");
            assert_eq!(got.is_admin, is_admin, "admin is exactly 1, role {role}");
            assert_eq!(got.perms, 0x2A, "the role byte is separate from perms");
        }

        // Legacy grant: bare "OK" after the timestamp, no metadata fields
        let mut legacy = 42u32.to_le_bytes().to_vec();
        legacy.extend_from_slice(b"OK");
        let r = parse_reply(&legacy).unwrap();
        assert!(r.success && !r.is_admin);
        assert_eq!(r.timestamp, 42);

        // Too short for the resp code, or a grant shorter than the full reply, is truncated
        assert_eq!(parse_reply(&[0u8; 4]), Err(ProtoError::Truncated));
        assert_eq!(parse_reply(&granted[..8]), Err(ProtoError::Truncated));
    }
}
