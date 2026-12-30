//! The power policy, power saving, sleep, fix interval, ADC and battery console lines

use core::num::NonZeroU32;

use super::fmt::UntilReboot;
use super::{LogLine, config_line, log};

/// Report the current power state, optionally applying a new policy first
pub(super) fn power_policy(policy: Option<crate::power::PowerPolicy>) {
    use core::fmt::Write;

    let set = policy.is_some();
    if let Some(policy) = policy {
        crate::power::store_power_policy(policy);
    }
    let mut line = LogLine::new();
    let idle = crate::power::idle();
    let _ = write!(
        line,
        "power: policy {}, running {}, supply {}{}, sleep after {}, {}{}",
        policy_word(crate::power::power_policy()),
        mode_word(crate::power::mode()),
        source_word(crate::power::effective_source()),
        Floored(crate::power::soc_capping()),
        SleepAfter(idle.after_secs),
        FixEvery(crate::power::gnss_fix_interval_secs()),
        UntilReboot(set),
    );
    log(line.as_str());
    if crate::power::gnss_deferred() && !crate::power::gnss_user_off() {
        let mut line = LogLine::new();
        let _ = write!(
            line,
            "power: GNSS off after low battery until {}% charge, external power or {}",
            crate::power::GNSS_DEFERRAL_PCT,
            if crate::power::gnss_physical_switch() {
                "the GPS switch is turned off and on"
            } else {
                "gps on"
            }
        );
        log(line.as_str());
    }
    super::hook().power_report();
    boot_reason();
}

/// Handle the `powersaving` command.
/// Select a power-saving policy based on the board's power-source sensing, or use full power when disabled.
/// With no argument, report the policy and current status.
pub(super) fn power_saving(on: Option<bool>) {
    use core::fmt::Write;

    use crate::power::{self, FixedSupply, SupplySense};

    let sense = powersaving_sense();
    let Some(on) = on else {
        power_saving_report(sense);
        return;
    };
    let policy = match power::powersaving_policy(on, sense) {
        Ok(policy) => policy,
        Err(FixedSupply(_)) => {
            log("Error: this board has a fixed power supply");
            return;
        }
    };
    power::store_power_policy(policy);
    let mut line = LogLine::new();
    if !on {
        let _ = write!(line, "OK - the node runs at full power{}", UntilReboot(true));
    } else if matches!(sense, SupplySense::Unsensed | SupplySense::HostOnly) {
        let _ = write!(
            line,
            "OK - no battery detection, sleep between packets after {}s without console input{}",
            power::CONSOLE_IDLE_SECS,
            UntilReboot(true)
        );
        log(line.as_str());
        line = LogLine::new();
        let _ = line.write_str(
            "Resume the console with a keypress (the first character is lost), a USB host connection, or a reset",
        );
        // Host-only boards use explicit SleepListen mode, which keeps BLE disabled until the
        // operator turns power saving off.
        if sense == SupplySense::HostOnly {
            log(line.as_str());
            line = LogLine::new();
            let _ = line.write_str("Phone link is disabled until powersaving is turned off");
        }
    } else {
        let _ = write!(
            line,
            "OK - full power when plugged in, reduced power on battery, sleep after {}{}",
            SleepAfter(power::idle().after_secs),
            UntilReboot(true)
        );
    }
    log(line.as_str());
}

/// Supply sensing used to select the `powersaving` policy.
/// An `Unsensed` board with battery detection by voltage on selects its policy as a `Sensed` board.
fn powersaving_sense() -> crate::power::SupplySense {
    #[cfg(feature = "battery-assume")]
    if crate::power::supply_sense() == crate::power::SupplySense::Unsensed && crate::battery::assume_mv().is_some() {
        return crate::power::SupplySense::Sensed;
    }
    crate::power::supply_sense()
}

/// Report power-saving state, the current mode and sleep-related status.
/// Show on or off when the policy matches the toggle, otherwise report the explicit policy.
fn power_saving_report(sense: crate::power::SupplySense) {
    use core::fmt::Write;

    use crate::power::{self, PowerPolicy};

    let policy = power::power_policy();
    let mut line = LogLine::new();
    let _ = if policy == PowerPolicy::AlwaysFull {
        line.write_str("powersaving off")
    } else if power::powersaving_policy(true, sense) == Ok(policy) {
        line.write_str("powersaving on")
    } else {
        write!(line, "powersaving policy {}", policy_word(policy))
    };
    let _ = write!(line, ", running {}, status:", mode_word(power::mode()));
    let mut blockers = SleepBlockers {
        line: &mut line,
        any: false,
    };
    if !power::light_sleep_in(power::mode()) {
        blockers.add(format_args!("not sleep-listening"));
    }
    super::hook().sleep_blockers(&mut blockers);
    if !power::console_idle() {
        blockers.add(format_args!("console in use"));
    }
    if power::console_suspended() {
        blockers.add(format_args!("console suspended"));
    }
    if power::usb_host_attached() {
        blockers.add(format_args!("USB host attached"));
    }
    let holds = power::awake_holders();
    if holds > 0 {
        blockers.add(format_args!("awake guards: {holds}"));
    }
    if !blockers.any {
        blockers.add(format_args!("no sleep blockers, the MCU sleeps between events"));
    }
    log(line.as_str());
}

/// Comma-separated status items for the `powersaving` report
pub struct SleepBlockers<'a> {
    line: &'a mut LogLine,
    any: bool,
}

impl SleepBlockers<'_> {
    /// Append one item, separated from any earlier one
    pub fn add(&mut self, text: core::fmt::Arguments<'_>) {
        use core::fmt::Write;

        let _ = write!(self.line, "{}{text}", if self.any { ", " } else { " " });
        self.any = true;
    }
}

/// Report the reset cause separately because the power status can fill a log frame.
/// The same cause is reported at boot.
fn boot_reason() {
    use core::fmt::Write;

    let mut line = LogLine::new();
    let cause = crate::power::reset_cause();
    // A board whose chip crate decodes nothing has no answer rather than a wrong one
    let word = cause.map_or("unknown", crate::power::ResetCause::label);
    let _ = write!(line, "power: booted {word}");
    if let Some(resets) = crate::watchdog::resets() {
        let _ = write!(line, ", watchdog resets {resets} since the last power loss");
    }
    log(line.as_str());
}

/// Append the low-battery limit when it restricts the current mode
struct Floored(crate::power::SocFloor);

impl core::fmt::Display for Floored {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            crate::power::SocFloor::Clear => Ok(()),
            crate::power::SocFloor::Battery => f.write_str(", battery low (mode limited to battery)"),
            crate::power::SocFloor::SleepListen => f.write_str(", battery low (mode limited to sleep-listen)"),
        }
    }
}

/// Set the idle timeout and describe it, where `None` disables automatic sleep
pub(super) fn power_sleep_after(secs: Option<NonZeroU32>) {
    use core::fmt::Write;

    crate::power::store_sleep_listen_secs(secs);
    let mut line = LogLine::new();
    let _ = write!(line, "OK - sleep after {}{}", SleepAfter(secs), UntilReboot(true));
    log(line.as_str());
}

/// Set how often a sleep-listening node wakes its receiver for a fix and describe it, where `None`
/// never does.
pub(super) fn power_gnss_fix_interval(secs: Option<NonZeroU32>) {
    use core::fmt::Write;

    crate::power::store_gnss_fix_interval_secs(secs);
    let mut line = LogLine::new();
    let _ = write!(line, "OK - {}{}", FixEvery(secs), UntilReboot(true));
    log(line.as_str());
}

/// Format an optional idle sleep timeout in seconds
struct SleepAfter(Option<NonZeroU32>);

impl core::fmt::Display for SleepAfter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            None => f.write_str("never"),
            Some(secs) => write!(f, "{secs}s"),
        }
    }
}

/// Format the GNSS fix interval while sleep-listening
struct FixEvery(Option<NonZeroU32>);

impl core::fmt::Display for FixEvery {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            None => f.write_str("no fixes while asleep"),
            Some(secs) => write!(f, "a fix every {secs}s while asleep"),
        }
    }
}

pub(super) fn policy_word(policy: crate::power::PowerPolicy) -> &'static str {
    match policy {
        crate::power::PowerPolicy::Auto => "auto",
        crate::power::PowerPolicy::AlwaysFull => "full",
        crate::power::PowerPolicy::Battery => "battery",
        crate::power::PowerPolicy::SleepListen => "sleep",
    }
}

fn mode_word(mode: crate::power::PowerMode) -> &'static str {
    match mode {
        crate::power::PowerMode::Full => "full",
        crate::power::PowerMode::Battery => "battery",
        crate::power::PowerMode::SleepListen => "sleep-listen",
    }
}

/// Answer `set/get adc.multiplier`: apply, auto-calibrate against a full cell, or reset the factor,
/// then report the value in force.
/// `full` fails without a plausible full-cell reading, and `set` is clamped by the battery module.
pub(super) fn adc_report(cmd: crate::console::AdcCmd) {
    use crate::console::AdcCmd;

    let (stored, changed) = match cmd {
        AdcCmd::Set(milli) => (Some(crate::battery::set_multiplier_milli(milli)), true),
        AdcCmd::Default => {
            crate::battery::reset_multiplier();
            (Some(crate::battery::multiplier_milli()), true)
        }
        AdcCmd::Report => (Some(crate::battery::multiplier_milli()), false),
        AdcCmd::Full => (crate::battery::calibrate_full(), true),
    };
    // Persist a changed calibration factor so bench adjustments survive reboot
    if let (true, Some(milli)) = (changed, stored)
        && crate::flash_store::store_mounted()
    {
        crate::flash_store::persist(crate::flash_store::StorageWrite::AdcCal(crate::records::AdcCalRecord {
            version: crate::records::RECORD_VERSION,
            milli,
        }));
    }
    // A set reads back the factor in force, which a clamp or a calibration may have moved
    match stored {
        Some(milli) => config_line(format_args!(
            "{}{}.{:03}",
            if changed { "OK - adc.multiplier is now " } else { "" },
            u32::from(milli / 1000),
            u32::from(milli % 1000)
        )),
        None => {
            log("Error: no plausible full-cell reading to calibrate against");
        }
    }
}

/// Report the battery gauge's numbers for a bench calibration: pin and cell millivolts side by side
/// so a wrong divider shows, the EMA and rested estimate, the percent through the curve, the
/// supply, and the curve in force.
pub(super) fn battery_report() {
    use core::fmt::Write;

    let mut line = LogLine::new();
    match crate::battery::snapshot() {
        Some(s) => {
            let _ = write!(
                line,
                "battery: pin {} mV, cell {} mV, ema {} mV, ocv {} mV, {}%, {}, curve {}/{} mV",
                u32::from(s.pin_mv),
                u32::from(s.cell_mv),
                u32::from(s.ema_mv),
                u32::from(s.est_mv),
                u32::from(s.percent()),
                source_word(crate::power::power_source()),
                u32::from(s.curve.full_mv),
                u32::from(s.curve.empty_mv),
            );
        }
        None => {
            let _ = write!(line, "Error: no battery gauge on this board");
        }
    }
    log(line.as_str());
}

/// Handle `battery assume`: set the voltage or turn battery detection by voltage off, then report the setting, the
/// latest sample and whether battery operation is assumed.
/// A value outside the accepted range is rejected with the range.
#[cfg(feature = "battery-assume")]
pub(super) fn battery_assume(cmd: crate::console::BatteryAssumeCmd) {
    use core::fmt::Write;

    use crate::battery::{ASSUME_MAX_MV, ASSUME_MIN_MV};
    use crate::console::BatteryAssumeCmd;

    let range = (u32::from(ASSUME_MIN_MV), u32::from(ASSUME_MAX_MV));
    let mut line = LogLine::new();
    // Value to store, where `Some(None)` turns the detection off
    let change = match cmd {
        BatteryAssumeCmd::Report => None,
        BatteryAssumeCmd::Off => Some(None),
        BatteryAssumeCmd::Set(mv) if u16::try_from(mv).is_ok_and(crate::battery::assume_mv_valid) => {
            u16::try_from(mv).ok().map(Some)
        }
        BatteryAssumeCmd::Set(_) | BatteryAssumeCmd::Invalid => {
            let _ = write!(line, "Error: battery assume is off or {} to {} mV", range.0, range.1);
            log(line.as_str());
            return;
        }
    };
    if let Some(mv) = change {
        crate::battery::set_assume_mv(mv);
        // End assumed battery operation now, so the power loop does not wait for the next sample
        if mv.is_none() {
            crate::power::note_on_cell(false);
        }
        if crate::flash_store::store_mounted()
            && let Some(record) = crate::records::ConfigRecord::from_setting(
                &mesh_core::proto::meshcore::NodeSetting::BatteryAssume(mv),
            )
        {
            crate::flash_store::persist_config(record);
        }
        let _ = line.write_str("OK - ");
    }
    let _ = line.write_str("battery assume ");
    let _ = match crate::battery::assume_mv() {
        Some(mv) => write!(line, "{} mV", u32::from(mv)),
        None => line.write_str("off"),
    };
    let _ = match crate::battery::assume_sample_mv() {
        Some(mv) => write!(line, ", latest sample {} mV", u32::from(mv)),
        None => line.write_str(", no sample"),
    };
    let assumed = crate::power::battery_assumed();
    let _ = write!(
        line,
        ", battery operation {}{}",
        if assumed { "assumed" } else { "not assumed" },
        UntilReboot(change.is_some()),
    );
    log(line.as_str());
}

/// Handle `battery floor`: set the floor and wake voltages or turn the floor off, then report the setting.
/// Voltages outside the accepted range, or less than the smallest gap apart, are rejected with both limits.
#[cfg(feature = "battery-floor")]
pub(super) fn battery_floor(cmd: crate::console::BatteryFloorCmd) {
    use core::fmt::Write;

    use crate::battery_floor::{self, MAX_MV, MIN_GAP_MV, MIN_MV};
    use crate::console::BatteryFloorCmd;

    let mut line = LogLine::new();
    // Value to store, where `Some(None)` turns the floor off
    let change = match cmd {
        BatteryFloorCmd::Report => None,
        BatteryFloorCmd::Set(limits) if limits.is_none_or(battery_floor::valid) => Some(limits),
        BatteryFloorCmd::Set(_) | BatteryFloorCmd::Invalid => {
            let _ = write!(
                line,
                "Error: battery floor is off or two voltages from {} to {} mV, with wake at least {} mV above floor",
                u32::from(MIN_MV),
                u32::from(MAX_MV),
                u32::from(MIN_GAP_MV),
            );
            log(line.as_str());
            return;
        }
    };
    if let Some(limits) = change {
        battery_floor::set(limits);
        if crate::flash_store::store_mounted()
            && let Some(record) = crate::records::ConfigRecord::from_setting(
                &mesh_core::proto::meshcore::NodeSetting::BatteryFloor(limits),
            )
        {
            crate::flash_store::persist_config(record);
        }
        let _ = line.write_str("OK - ");
    }
    let _ = line.write_str("battery floor ");
    let _ = match battery_floor::limits() {
        Some(limits) => write!(
            line,
            "{} mV, wake {} mV",
            u32::from(limits.floor_mv),
            u32::from(limits.wake_mv)
        ),
        None => line.write_str("off"),
    };
    let _ = line.write_str(UntilReboot(change.is_some()).as_str());
    log(line.as_str());
}

/// A board with no plugged-in signal reports `unsensed` rather than a supply it cannot sense
fn source_word(source: crate::power::PowerSource) -> &'static str {
    match source {
        crate::power::PowerSource::Unknown => "unsensed",
        crate::power::PowerSource::Battery => "battery",
        crate::power::PowerSource::Plugged => "external",
        crate::power::PowerSource::Charging => "charging",
    }
}
