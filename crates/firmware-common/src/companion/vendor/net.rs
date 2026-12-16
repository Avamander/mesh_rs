//! The login credential and Wi-Fi console lines

#[cfg(any(feature = "login", feature = "net"))]
use super::fmt::Persisted;
#[cfg(feature = "net")]
use super::fmt::Text;
#[cfg(any(feature = "login", feature = "net"))]
use super::{LogLine, log};

/// Report login credentials, or set or clear a credential and save the record
#[cfg(feature = "login")]
pub(super) fn login_settings(set: Option<crate::console::LoginSet>) {
    use core::fmt::Write;

    use crate::console::LoginSet;
    use crate::login::{self, Which};

    if let Some(set) = set {
        let mut line = LogLine::new();
        let note = Persisted(login::settings_persist());
        match &set {
            LoginSet::Clear => {
                login::clear();
                let _ = write!(line, "OK - admin, guest and ro passwords unset{note}");
            }
            LoginSet::Unset(which) => {
                login::unset(*which);
                let _ = write!(line, "OK - {} password unset{note}", login::name(*which));
            }
            LoginSet::Admin(value) => apply_login(&mut line, Which::Admin, value, note),
            LoginSet::Guest(value) => apply_login(&mut line, Which::Guest, value, note),
            LoginSet::ReadOnly(value) => apply_login(&mut line, Which::ReadOnly, value, note),
        }
        log(line.as_str());
        return;
    }

    // The login report prints the login passwords in plain text, since the panel already shows
    // them and the console request is for reading them.
    let current = login::current();
    let mut line = LogLine::new();
    let _ = write!(
        line,
        "login: admin {}, guest {}, ro {}{}",
        login::label(&current.admin),
        login::label(&current.guest),
        login::label(&current.ro),
        Persisted(login::settings_persist()),
    );
    log(line.as_str());
}

/// Set a credential from a console argument, or report the validation error
#[cfg(feature = "login")]
fn apply_login(line: &mut LogLine, which: crate::login::Which, value: &[u8], note: Persisted) {
    use core::fmt::Write;

    use mesh_core::proto::meshcore::cli::PasswordTooLong;
    use mesh_core::proto::meshcore::login::MAX_PASSWORD_LEN;

    if value.len() > MAX_PASSWORD_LEN {
        let _ = write!(line, "{PasswordTooLong}");
    } else if let Some(error) = crate::login::current_bytes().conflict(which, value) {
        let _ = line.write_str(error);
    } else if let Ok(text) = core::str::from_utf8(value) {
        crate::login::set(which, text);
        let name = crate::login::name(which);
        let _ = if text.is_empty() {
            write!(line, "OK - {name} login needs no password{note}")
        } else {
            write!(line, "OK - {name} password set{note}")
        };
    } else {
        let _ = write!(line, "Error: password must be valid UTF-8");
    }
}

/// Report Wi-Fi status: the link, the saved network, the address and the time sync.
/// Passwords are never echoed, the report only indicating whether one is set.
#[cfg(feature = "net")]
fn wifi_report() {
    use core::fmt::Write;

    use crate::netcfg;

    let link = netcfg::link();
    // The console edits the first saved network, and the panel may manage additional entries
    netcfg::with(|networks| {
        let mut line = LogLine::new();
        let first = networks.first();
        let _ = write!(
            line,
            "wifi: {}, network {}, password {}, {} saved",
            link.state.word(),
            Text(first.map_or(&[][..], |net| &net.ssid), "not set"),
            if first.is_none_or(|net| net.secret.is_empty()) {
                "unset"
            } else {
                "set"
            },
            networks.len(),
        );
        log(line.as_str());
    });

    let mut line = LogLine::new();
    let _ = write!(
        line,
        "wifi: address {}, gateway {}, signal {}{}",
        Address(link.address),
        Address(link.gateway),
        Rssi(link.rssi),
        Persisted(netcfg::settings_persist()),
    );
    log(line.as_str());

    // Include time synchronization for this connection
    let sync = crate::sntp::status();
    let mut line = LogLine::new();
    let _ = write!(
        line,
        "wifi: time {}, NTP server {}, fallback {}",
        sync.state.word(),
        Address(sync.server),
        sync.pool.unwrap_or("none"),
    );
    log(line.as_str());

    #[cfg(feature = "tcp-companion")]
    companion_status();
}

/// Format a rejected Wi-Fi credential update into `line`
#[cfg(feature = "net")]
fn wifi_rejected(line: &mut LogLine, rejected: crate::netcfg::Applied) {
    use core::fmt::Write;

    use crate::netcfg::{self, Applied};

    let _ = match rejected {
        Applied::TooLong(field) => write!(line, "Error: {} exceeds {} bytes", field.name(), field.cap(),),
        Applied::Full => write!(line, "Error: maximum of {} networks already saved", netcfg::count(),),
        Applied::NoNetwork => write!(line, "Error: set wifi.ssid before setting a password"),
        Applied::BadSecret => write!(
            line,
            "Error: password must be {} to {} characters or {} hex digits",
            netcfg::SECRET_MIN,
            netcfg::SECRET_MAX - 1,
            netcfg::SECRET_MAX,
        ),
        Applied::Ok => Ok(()),
    };
}

/// Handle companion CLI `wifi.*` lines on the first saved network, where a read returns the bare value.
/// Divergence: a change applies live, so no reply requests a reboot.
#[cfg(feature = "net")]
pub(super) fn wifi_prop(prop: crate::console::WifiProp) {
    use core::fmt::Write;

    use crate::console::WifiProp;
    use crate::netcfg::{self, Applied, Field, LinkState, Set};
    #[cfg(feature = "tcp-companion")]
    use crate::netcfg::{AllowError, AllowedNet};

    let mut line = LogLine::new();
    let note = Persisted(netcfg::settings_persist());
    let apply = |field: Field, value: &[u8]| match netcfg::Value::from_slice(value) {
        Ok(value) => netcfg::apply(&Set::Text(field, value)),
        Err(_) => Applied::TooLong(field),
    };
    // Copied out under the lock, which is not held across the write below
    let first = |read: fn(&netcfg::SavedNetwork) -> &[u8]| {
        netcfg::with(|networks| {
            networks
                .first()
                .and_then(|net| netcfg::Value::from_slice(read(net)).ok())
                .unwrap_or_default()
        })
    };
    #[cfg(feature = "tcp-companion")]
    let status = matches!(prop, WifiProp::GetStatus);
    let _ = match prop {
        WifiProp::Report => {
            wifi_report();
            return;
        }
        WifiProp::SetSsid(value) => match apply(Field::Ssid, &value) {
            Applied::Ok => write!(
                line,
                "OK - wifi.ssid is now {}, set wifi.pwd too{note}",
                Text(&value, "(not set)")
            ),
            rejected => {
                wifi_rejected(&mut line, rejected);
                Ok(())
            }
        },
        WifiProp::SetPassword(value) => match apply(Field::Password, &value) {
            Applied::Ok => write!(line, "OK{note}"),
            rejected => {
                wifi_rejected(&mut line, rejected);
                Ok(())
            }
        },
        WifiProp::Clear => {
            let _ = netcfg::apply(&Set::Clear);
            write!(line, "OK{note}")
        }
        // Any nonzero number switches it on, so the reply names the value stored
        WifiProp::SetEnabled(on) => {
            netcfg::store_enabled(on);
            write!(line, "OK - wifi.enabled is now {}{note}", u32::from(on))
        }
        WifiProp::GetSsid => write!(line, "{}", Text(&first(|net| net.ssid.as_slice()), "(not set)")),
        // The Wi-Fi password is never echoed, only whether one is set
        WifiProp::GetPassword => {
            let set = netcfg::with(|networks| networks.first().is_some_and(|net| !net.secret.is_empty()));
            line.write_str(if set { "(set)" } else { "(not set)" })
        }
        WifiProp::GetEnabled => write!(line, "{}", u32::from(netcfg::enabled())),
        WifiProp::GetStatus => {
            let up = netcfg::link().state == LinkState::Up;
            line.write_str(if up { "connected" } else { "disconnected" })
        }
        WifiProp::GetIp => match netcfg::link() {
            netcfg::Link {
                state: LinkState::Up,
                address: Some(address),
                ..
            } => write!(line, "{}", Address(Some(address))),
            _ => line.write_str("(not connected)"),
        },
        #[cfg(feature = "tcp-companion")]
        WifiProp::SetCompanion(on) => {
            netcfg::set_tcp_companion(on);
            write!(line, "{}", if on { "on" } else { "off" })
        }
        #[cfg(feature = "tcp-companion")]
        WifiProp::GetCompanion => write!(line, "{}", if netcfg::tcp_companion_enabled() { "on" } else { "off" }),
        #[cfg(feature = "tcp-companion")]
        WifiProp::SetCompanionAllow(allow) => match allow {
            None => {
                netcfg::set_tcp_allow(None);
                line.write_str("any")
            }
            Some((addr, mask)) => match AllowedNet::parse(addr, mask) {
                Ok(net) => {
                    netcfg::set_tcp_allow(Some(net));
                    write!(line, "{} {}", Address(Some(net.addr)), Address(Some(net.mask)))
                }
                Err(AllowError::NonContiguous) => line
                    .write_str("wifi.companion.allow: mask must be contiguous, such as 255.255.255.0"),
                Err(AllowError::HostBits(corrected)) => write!(
                    line,
                    "wifi.companion.allow: address has host bits set, use {}",
                    Address(Some(corrected)),
                ),
            },
        },
        #[cfg(feature = "tcp-companion")]
        WifiProp::GetCompanionAllow => match netcfg::tcp_allow() {
            Some(net) => write!(line, "{} {}", Address(Some(net.addr)), Address(Some(net.mask))),
            None => line.write_str("any"),
        },
    };
    log(line.as_str());
    #[cfg(feature = "tcp-companion")]
    if status {
        companion_status();
    }
}

/// Log the TCP companion listener state
#[cfg(feature = "tcp-companion")]
fn companion_status() {
    use core::fmt::Write;

    use crate::netcfg::{self, TcpCompanion};

    let mut line = LogLine::new();
    let _ = match netcfg::tcp_companion_status() {
        TcpCompanion::Off => line.write_str("companion: off"),
        TcpCompanion::Listening => write!(
            line,
            "companion: listening on {}:{}",
            Address(netcfg::link().address),
            netcfg::TCP_COMPANION_PORT
        ),
        TcpCompanion::Connected(client) => write!(line, "companion: {} connected", Address(Some(client))),
    };
    log(line.as_str());
}

/// Format an IPv4 lease address, or `"none"` when unassigned
#[cfg(feature = "net")]
struct Address(Option<[u8; 4]>);

#[cfg(feature = "net")]
impl core::fmt::Display for Address {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some([a, b, c, d]) => write!(
                f,
                "{}.{}.{}.{}",
                u32::from(a),
                u32::from(b),
                u32::from(c),
                u32::from(d)
            ),
            None => f.write_str("none"),
        }
    }
}

/// Station signal strength, or `"unknown"` when not associated
#[cfg(feature = "net")]
struct Rssi(Option<i8>);

#[cfg(feature = "net")]
impl core::fmt::Display for Rssi {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(dbm) => write!(f, "{} dBm", i32::from(dbm)),
            None => f.write_str("unknown"),
        }
    }
}
