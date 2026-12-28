//! The `config` readback, with one restoration command per non-default setting

use core::num::NonZeroU32;

use super::power::policy_word;
use super::{ENGINE_CONFIG, LogLine, arm_capture, captured, hook, log, take_capture};

/// Emit the `config` report: `config begin`, one restoring command or comment per non-default setting, and `config
/// end`.
/// Identity and live link state are excluded, secrets report `set` instead of their value, and settings without backing
/// storage on this board are omitted.
/// During a frame-CLI capture, the lines are appended to that capture buffer.
/// On the console link, the lines are buffered for the engine loop to emit alongside the engine's non-default settings
/// and the closing `config end`, because the link task cannot block on the push queue that it also drains.
pub(super) fn config_report() {
    if captured() {
        settings();
        log("config end");
    } else {
        arm_capture();
        settings();
        ENGINE_CONFIG.signal(take_capture());
    }
}

/// Log `config begin` and the settings stored outside the engine
fn settings() {
    log("config begin");
    #[cfg(feature = "net")]
    config_wifi();
    config_power();
    #[cfg(feature = "battery-assume")]
    config_battery_assume();
    #[cfg(feature = "battery-floor")]
    config_battery_floor();
    #[cfg(feature = "login")]
    config_login();
    config_discovery();
    hook().config_report();
}

/// The public-channel discovery setting, emitted as its restoring command when on.
/// Off is the default, so a node that never enabled it names nothing, like the other config lines.
fn config_discovery() {
    if crate::discovery::enabled() {
        config_line(format_args!("discovery on"));
    }
}

/// One restoring-command line, the exact CLI command that reproduces a setting.
/// A whole `config` readback is these lines, replayed to clone a node.
pub fn config_line(args: core::fmt::Arguments) {
    let mut line = LogLine::new();
    let _ = core::fmt::Write::write_fmt(&mut line, args);
    log(line.as_str());
}

/// One `# ...` informational line: a setting the readback names but no command can restore (a
/// secret whose value is not available here, a UI-only preference), so a config replay skips it on
/// the `#`.
pub fn config_comment(args: core::fmt::Arguments) {
    use core::fmt::Write;
    let mut line = LogLine::new();
    let _ = line.write_str("# ");
    let _ = line.write_fmt(args);
    log(line.as_str());
}

/// A byte field as text, empty where it is not valid UTF-8
#[must_use]
pub fn config_text(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).unwrap_or("")
}

#[cfg(feature = "net")]
fn config_wifi() {
    // A panel build reports its switch with the prefs, and a headless one defaults to on
    if !crate::netcfg::panel_owns_switch() && !crate::netcfg::enabled() {
        config_line(format_args!("set wifi.enabled 0"));
    }
    crate::netcfg::with(|networks| {
        let Some(net) = networks.first() else { return };
        if !net.ssid.is_empty() {
            config_line(format_args!("set wifi.ssid {}", config_text(&net.ssid)));
        }
        if !net.secret.is_empty() {
            config_comment(format_args!("wifi.pwd set"));
        }
    });
    #[cfg(feature = "tcp-companion")]
    {
        use crate::addr_fmt::Ipv4;

        // The allowed network precedes the switch, so a replay restricts clients before the companion listens
        if let Some(net) = crate::netcfg::tcp_allow() {
            config_line(format_args!(
                "set wifi.companion.allow {} {}",
                Ipv4(net.addr),
                Ipv4(net.mask)
            ));
        }
        if crate::netcfg::tcp_companion_enabled() {
            config_line(format_args!("set wifi.companion on"));
        }
    }
}

fn config_power() {
    let policy = crate::power::power_policy();
    if policy != crate::power::PowerPolicy::Auto {
        config_line(format_args!("power-policy {}", policy_word(policy)));
    }
    // The console takes `0` as never, so the replayed line writes `None` that way
    let sleep_after = crate::power::idle().after_secs;
    if sleep_after != Some(crate::power::DEFAULT_SLEEP_LISTEN_SECS) {
        let secs = sleep_after.map_or(0, NonZeroU32::get);
        config_line(format_args!("power-sleep-after {secs}"));
    }
    let fix_interval = crate::power::gnss_fix_interval_secs();
    if fix_interval != Some(crate::power::DEFAULT_GNSS_FIX_INTERVAL_SECS) {
        let secs = fix_interval.map_or(0, NonZeroU32::get);
        config_line(format_args!("power-gnss-fix-interval {secs}"));
    }
}

/// The `battery assume` setting, emitted as its restoring command when it differs from the default
#[cfg(feature = "battery-assume")]
fn config_battery_assume() {
    match crate::battery::assume_mv() {
        Some(crate::battery::ASSUME_DEFAULT_MV) => {}
        Some(mv) => config_line(format_args!("battery assume {}", u32::from(mv))),
        None => config_line(format_args!("battery assume off")),
    }
}

/// The `battery floor` setting, emitted as its restoring command when it differs from the board default
#[cfg(feature = "battery-floor")]
fn config_battery_floor() {
    if crate::battery_floor::is_default() {
        return;
    }
    match crate::battery_floor::limits() {
        Some(limits) => config_line(format_args!(
            "battery floor {} {}",
            u32::from(limits.floor_mv),
            u32::from(limits.wake_mv)
        )),
        None => config_line(format_args!("battery floor off")),
    }
}

#[cfg(feature = "login")]
fn config_login() {
    let current = crate::login::current();
    if current.admin.is_some() {
        config_comment(format_args!("login.admin set"));
    }
    if current.guest.is_some() {
        config_comment(format_args!("login.guest set"));
    }
    if current.ro.is_some() {
        config_comment(format_args!("login.ro set"));
    }
}
