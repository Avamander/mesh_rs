//! Admin CLI parser and reply formatter for the `qos` command family.
//!
//! All replies fit within the 160-byte MeshCore CLI DM frame limit, paging longer listings with
//! `; next=N`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::defaults::PROFILE_VERSION;
use crate::{CLASS_COUNT, QosClass, QosEngine, QosFlags, QosMode};

/// Maximum reply text bytes for one CLI DM frame (160-byte buffer minus NUL)
pub const REPLY_MAX: usize = 159;
/// Reserved tail room for a `; next=N` continuation marker
const NEXT_ROOM: usize = 10;

const USAGE: &str = "usage: qos [on|off|monitor|<adm|sched|pacing|fair> on|off|table|class <c> min=<p> max=<p> [burst=<ms>]|reset|stats [reset|<idx>]|heavy]";

/// Parsed `qos` subcommand
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum QosCmd {
    /// Bare `qos` summary line
    Status,
    /// `qos on|off|monitor`
    SetMode(QosMode),
    /// `qos <adm|sched|pacing|fair> on|off`, also accepted as `qos set <flag> on|off`
    SetFlag { bit: u8, name: &'static str, on: bool },
    /// `qos table` or `qos show`
    Table,
    /// `qos class <name> min=<pct> max=<pct> [burst=<ms>]`
    SetClass {
        class: QosClass,
        min_permille: u16,
        max_permille: u16,
        burst_ms: Option<u16>,
    },
    /// `qos reset`
    Reset,
    /// `qos stats [<start>]`
    Stats { start: usize },
    /// `qos stats reset`
    StatsReset,
    /// `qos heavy`
    Heavy,
    /// Syntax or range error returned verbatim
    Rejected(&'static str),
}

/// Persisted QoS settings altered by a `qos` command
#[derive(Copy, Clone, Default, Eq, PartialEq, Debug)]
pub struct QosChanged {
    pub mode: bool,
    pub flags: bool,
    pub overrides: bool,
}

impl QosChanged {
    #[must_use]
    pub const fn any(self) -> bool {
        self.mode || self.flags || self.overrides
    }
}

/// Strip the leading `qos` verb from an admin line, returning `None` for any other verb
#[must_use]
pub fn after_verb(line: &str) -> Option<&str> {
    let line = line.trim_ascii();
    let (verb, rest) = line
        .split_once(|c: char| c.is_ascii_whitespace())
        .unwrap_or((line, ""));
    (verb == "qos").then_some(rest.trim_ascii())
}

/// Parse everything following the `qos` verb
#[must_use]
pub fn parse(rest: &str) -> QosCmd {
    let mut toks = rest.split_ascii_whitespace();
    let Some(cmd) = toks.next() else {
        return QosCmd::Status;
    };
    match cmd {
        "on" => expect_end(toks, QosCmd::SetMode(QosMode::On), "usage: qos on"),
        "off" => expect_end(toks, QosCmd::SetMode(QosMode::Off), "usage: qos off"),
        "monitor" => expect_end(toks, QosCmd::SetMode(QosMode::Monitor), "usage: qos monitor"),
        "table" | "show" => expect_end(toks, QosCmd::Table, "usage: qos table"),
        "reset" => expect_end(toks, QosCmd::Reset, "usage: qos reset"),
        "heavy" => expect_end(toks, QosCmd::Heavy, "usage: qos heavy"),
        "set" => toks.next().and_then(flag).map_or(QosCmd::Rejected(FLAG_USAGE), |flag| parse_flag(flag, toks)),
        "class" => parse_class(toks),
        "stats" => parse_stats(toks),
        _ => flag(cmd).map_or(QosCmd::Rejected(USAGE), |flag| parse_flag(flag, toks)),
    }
}

fn expect_end<'a>(mut toks: impl Iterator<Item = &'a str>, cmd: QosCmd, usage: &'static str) -> QosCmd {
    if toks.next().is_some() {
        QosCmd::Rejected(usage)
    } else {
        cmd
    }
}

const FLAG_USAGE: &str = "usage: qos <adm|sched|pacing|fair> on|off";

/// The [`QosFlags`] bit and canonical name of a flag word
fn flag(word: &str) -> Option<(u8, &'static str)> {
    Some(match word {
        "adm" | "admission" => (QosFlags::ADMISSION, "adm"),
        "sched" | "scheduler" => (QosFlags::SCHEDULER, "sched"),
        "pacing" | "pace" => (QosFlags::PACING, "pacing"),
        "fair" | "fairness" => (QosFlags::FAIRNESS, "fair"),
        _ => return None,
    })
}

/// Parse the `on|off` value of a flag
fn parse_flag<'a>((bit, name): (u8, &'static str), mut toks: impl Iterator<Item = &'a str>) -> QosCmd {
    let on = match toks.next() {
        Some("on" | "1") => true,
        Some("off" | "0") => false,
        _ => return QosCmd::Rejected(FLAG_USAGE),
    };
    expect_end(toks, QosCmd::SetFlag { bit, name, on }, FLAG_USAGE)
}

fn parse_class<'a>(mut toks: impl Iterator<Item = &'a str>) -> QosCmd {
    const CLASS_USAGE: &str = "usage: qos class <dctrl|ddata|fint|fgrp|fadv|bulk> min=<pct> max=<pct> [burst=<ms>]";
    let Some(name) = toks.next() else {
        return QosCmd::Rejected(CLASS_USAGE);
    };
    let Some(class) = QosClass::from_name(name) else {
        return QosCmd::Rejected("unknown class (dctrl|ddata|fint|fgrp|fadv|bulk)");
    };
    let mut min_pm: Option<u16> = None;
    let mut max_pm: Option<u16> = None;
    let mut burst_ms: Option<u16> = None;
    for tok in toks {
        let Some((k, v)) = tok.split_once('=') else {
            return QosCmd::Rejected(CLASS_USAGE);
        };
        match k {
            "min" => {
                let Some(pm) = parse_pct_permille(v) else {
                    return QosCmd::Rejected("min must be 0..100");
                };
                min_pm = Some(pm);
            }
            "max" => {
                let Some(pm) = parse_pct_permille(v) else {
                    return QosCmd::Rejected("max must be 0..100");
                };
                max_pm = Some(pm);
            }
            "burst" => {
                let Some(ms) = v.parse::<u16>().ok().filter(|&b| (200..=10_000).contains(&b)) else {
                    return QosCmd::Rejected("burst must be 200..10000 ms");
                };
                burst_ms = Some(ms);
            }
            _ => return QosCmd::Rejected(CLASS_USAGE),
        }
    }
    let (Some(min_permille), Some(max_permille)) = (min_pm, max_pm) else {
        return QosCmd::Rejected(CLASS_USAGE);
    };
    QosCmd::SetClass {
        class,
        min_permille,
        max_permille,
        burst_ms,
    }
}

fn parse_stats<'a>(mut toks: impl Iterator<Item = &'a str>) -> QosCmd {
    const STATS_USAGE: &str = "usage: qos stats [reset|<start-idx>]";
    match toks.next() {
        None => QosCmd::Stats { start: 0 },
        Some("reset") => expect_end(toks, QosCmd::StatsReset, STATS_USAGE),
        Some(tok) => match tok.parse::<usize>() {
            Ok(start) if start < CLASS_COUNT => expect_end(toks, QosCmd::Stats { start }, STATS_USAGE),
            _ => QosCmd::Rejected(STATS_USAGE),
        },
    }
}

/// Parse a percentage (`0..=100`, optional one decimal like `12.5`) into per-mille (`0..=1000`)
fn parse_pct_permille(s: &str) -> Option<u16> {
    let s = s.strip_suffix('%').unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    let (whole, frac) = match s.split_once('.') {
        Some((w, f)) => {
            if f.len() != 1 || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (w, u16::from(f.as_bytes()[0] - b'0'))
        }
        None => (s, 0),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let w = whole.parse::<u16>().ok()?;
    let pm = w.checked_mul(10)?.checked_add(frac)?;
    (pm <= 1000).then_some(pm)
}

/// Apply `cmd` to `engine` at monotonic time `now_ms`, returning `(reply, changed)`.
/// Confirmation replies use MeshCore's `"OK - ..."` wire prefix matching the other admin CLI commands.
pub fn run(cmd: QosCmd, engine: &mut QosEngine, now_ms: u64) -> (String, QosChanged) {
    let mut changed = QosChanged::default();
    let reply = match cmd {
        QosCmd::Status => format_status(engine),
        QosCmd::SetMode(mode) => {
            engine.set_mode(mode);
            changed.mode = true;
            format!("OK - qos {}", mode.as_str())
        }
        QosCmd::SetFlag { bit, name, on } => {
            engine.set_flag(bit, on);
            changed.flags = true;
            format!("OK - qos {name} {}", if on { "on" } else { "off" })
        }
        QosCmd::Table => format_table(engine),
        QosCmd::SetClass {
            class,
            min_permille,
            max_permille,
            burst_ms,
        } => match engine.set_class_override(class, min_permille, max_permille, burst_ms) {
            Ok(()) => {
                changed.overrides = true;
                let c = engine.class_config(class);
                format!(
                    "OK - {} {}/{}% b={}ms",
                    class.as_str(),
                    c.min_permille / 10,
                    c.max_permille / 10,
                    c.burst_ms
                )
            }
            Err(reason) => format!("Error: {reason}"),
        },
        QosCmd::Reset => {
            engine.clear_overrides();
            changed.overrides = true;
            String::from("OK - qos defaults restored")
        }
        QosCmd::Stats { start } => format_stats(engine, start),
        QosCmd::StatsReset => {
            engine.reset_stats();
            String::from("OK - qos stats cleared")
        }
        QosCmd::Heavy => format_heavy(engine, now_ms),
        QosCmd::Rejected(msg) => format!("Error: {msg}"),
    };
    (reply, changed)
}

/// Append `get config` lines for any QoS settings that differ from defaults
pub fn config_lines(engine: &QosEngine, lines: &mut Vec<String>) {
    if engine.mode() != QosMode::default() {
        lines.push(format!("qos {}", engine.mode().as_str()));
    }
    let def = QosFlags::default();
    let cur = engine.flags();
    for (bit, name) in [
        (QosFlags::ADMISSION, "adm"),
        (QosFlags::SCHEDULER, "sched"),
        (QosFlags::PACING, "pacing"),
        (QosFlags::FAIRNESS, "fair"),
    ] {
        if cur.contains(bit) != def.contains(bit) {
            lines.push(format!("qos {name} {}", if cur.contains(bit) { "on" } else { "off" }));
        }
    }
    for ov in engine.overrides() {
        if let Some(class) = QosClass::from_index(ov.class_idx) {
            lines.push(format!(
                "qos class {} min={} max={} burst={}",
                class.as_str(),
                format_pct(ov.min_permille),
                format_pct(ov.max_permille),
                ov.burst_ms
            ));
        }
    }
}

fn format_pct(pm: u16) -> String {
    if pm.is_multiple_of(10) {
        format!("{}", pm / 10)
    } else {
        format!("{}.{}", pm / 10, pm % 10)
    }
}

fn format_flags(flags: QosFlags) -> String {
    let mut s = String::new();
    for (bit, label) in [
        (QosFlags::ADMISSION, "adm"),
        (QosFlags::SCHEDULER, "sch"),
        (QosFlags::PACING, "pac"),
        (QosFlags::FAIRNESS, "fair"),
    ] {
        if flags.contains(bit) {
            if !s.is_empty() {
                s.push('+');
            }
            s.push_str(label);
        }
    }
    if s.is_empty() {
        s.push_str("none");
    }
    s
}

fn format_status(engine: &QosEngine) -> String {
    let snap = engine.snapshot();
    format!(
        "{} ({}) v{}; b={}ms ch={}% adm={} shd={} exp={}",
        snap.mode.as_str(),
        format_flags(snap.flags),
        PROFILE_VERSION,
        snap.budget_ms_per_min,
        snap.chutil_permille / 10,
        snap.total_admitted(),
        snap.total_shed(),
        snap.total_expired(),
    )
}

fn format_table(engine: &QosEngine) -> String {
    let mut out = String::new();
    for c in QosClass::ALL {
        let cfg = engine.class_config(c);
        let mark = if engine.is_customized(c) { "*" } else { "" };
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = write!(
            out,
            "{} {}/{} b={}{}",
            c.as_str(),
            format_pct(cfg.min_permille),
            format_pct(cfg.max_permille),
            cfg.burst_ms,
            mark,
        );
    }
    out
}

fn format_stats(engine: &QosEngine, start: usize) -> String {
    let mut out = String::new();
    for (i, c) in QosClass::ALL.iter().copied().enumerate().skip(start) {
        let st = engine.stats(c);
        let entry = format!(
            "{}: ok={} brw={}s shd={}/{}/{}/{} exp={}",
            c.as_str(),
            st.admitted_total(),
            st.borrowed_air_us / 1_000_000,
            st.shed_ceil,
            st.shed_cong,
            st.shed_fair,
            st.shed_chutil,
            st.expired,
        );
        let sep = usize::from(!out.is_empty());
        let more = i + 1 < CLASS_COUNT;
        let room = if more { REPLY_MAX - NEXT_ROOM } else { REPLY_MAX };
        if !out.is_empty() && out.len() + sep + entry.len() > room {
            let _ = write!(out, "; next={i}");
            return out;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&entry);
    }
    out
}

fn format_heavy(engine: &QosEngine, now_ms: u64) -> String {
    let (slots, count) = engine.heavy_snapshot(now_ms);
    if count == 0 {
        return String::from("heavy: none");
    }
    let mut out = String::new();
    for item in slots.iter().take(count).flatten() {
        let (slot, share_pm) = item;
        let entry = match slot.class {
            QosClass::FloodInteractive => format!(
                "{} {:02x}>{:02x} {}% shd={}",
                slot.class.as_str(),
                slot.flow_key >> 8,
                slot.flow_key & 0xFF,
                share_pm / 10,
                slot.sheds
            ),
            QosClass::FloodAdvert => format!(
                "{} {:04x} {}% shd={}",
                slot.class.as_str(),
                slot.flow_key,
                share_pm / 10,
                slot.sheds
            ),
            _ => format!(
                "{} ch:{:02x} {}% shd={}",
                slot.class.as_str(),
                slot.flow_key & 0xFF,
                share_pm / 10,
                slot.sheds
            ),
        };
        let sep = if out.is_empty() { 0 } else { 2 };
        if !out.is_empty() && out.len() + sep + entry.len() > REPLY_MAX {
            break;
        }
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&entry);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_replies_fit_frame_budget_and_validate_quotas() {
        let mut eng = QosEngine::new(6000);
        let (status, _) = run(parse(""), &mut eng, 0);
        assert!(status.len() <= REPLY_MAX, "status too long: {status}");
        assert!(status.starts_with("on (adm+sch+fair)"));

        let (table, _) = run(parse("table"), &mut eng, 0);
        assert!(table.len() <= REPLY_MAX, "table too long ({} B): {table}", table.len());

        // Reject min > max and sum(min) > 100%
        let (err1, ch1) = run(parse("class fadv min=30 max=20"), &mut eng, 0);
        assert!(err1.starts_with("Error:"));
        assert!(!ch1.any());

        let (err2, ch2) = run(parse("class fadv min=50 max=60"), &mut eng, 0);
        assert!(err2.starts_with("Error:"));
        assert!(!ch2.any());

        // Valid override marks customized and appears in config_lines
        let (ok, ch3) = run(parse("class fadv min=10 max=20 burst=1200"), &mut eng, 0);
        assert!(ok.starts_with("OK -"));
        assert!(ch3.overrides);
        let mut cfg_lines = Vec::new();
        config_lines(&eng, &mut cfg_lines);
        assert_eq!(cfg_lines, alloc::vec!["qos class fadv min=10 max=20 burst=1200"]);

        // Stats paging stays within REPLY_MAX
        let (st0, _) = run(parse("stats"), &mut eng, 0);
        assert!(st0.len() <= REPLY_MAX, "stats page 0 too long ({} B): {st0}", st0.len());
    }
}
