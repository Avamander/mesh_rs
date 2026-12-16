//! Sniff-window scheduling for SleepListen: how long a duty-cycled receiver must be open and how
//! long it may sleep to detect every packet sent with the preset's preamble under the documented
//! timing assumptions.
//! All integer microsecond math, shared by the SX126x/LR11xx autonomous duty
//! cycle and the SX1276 MCU-timed CAD schedule.
//! `None` means the preamble is too short for a sleep
//! window, so the caller keeps continuous single-RX reception.

use crate::airtime::RadioConfig;

/// Preamble symbols a detection window must contain.
/// The SX1261/2 validates a LoRa detection over a configurable symbol count (1/2/4/8/16, DS 13.4.7),
/// and its AN1200.48 guidance has the 1-2 symbol settings trading missed packets for false detects near
/// sensitivity, so 4 is the smallest dependable count.
/// One constant for every chip.
pub const N_DETECT: u32 = 4;

/// Per-cycle duration of the sleep-to-RX transition: context restore and PLL lock, "around 1 ms"
/// per the SX1261/2 DS 13.1.7.
/// Board-specific wake overhead (TCXO startup or MCU wake) is added via the
/// [`sniff_plan`](RadioConfig::sniff_plan) argument.
pub const T_OVH_US: u32 = 1_000;

/// A sleep window shorter than a few transition overheads is consumed by transitions rather than
/// saving power, so below this the plan is `None`.
pub const SLEEP_FLOOR_US: u32 = 4 * T_OVH_US;

/// A sniff schedule that detects every packet with the preset's preamble under the documented timing assumptions.
/// `rx_us` and
/// `sleep_us` drive the SX126x/LR11xx autonomous duty cycle, and `cad_period_us` is the probe-start
/// period of the SX1276 MCU-timed CAD schedule.
/// Values are microseconds, and each driver converts its chip's time base when arming
/// (15.625 µs ticks on SX126x, 32.768 kHz RTC steps on LR11xx), rounding rx up and sleep down.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SniffPlan {
    pub rx_us: u32,
    pub sleep_us: u32,
    pub cad_period_us: u32,
}

impl RadioConfig {
    /// Sniff schedule for this preset, or `None` when no schedule sleeps at least
    /// [`SLEEP_FLOOR_US`] without risking a packet.
    /// `wake_us` is the board's extra per-cycle wake
    /// time on top of [`T_OVH_US`]: the configured TCXO startup delay where the radio manages its
    /// TCXO (added between sleep and RX, SX1261/2 DS 13.1.7 note), or the MCU wake latency of an
    /// MCU-timed schedule.
    ///
    /// Three guarantees, worst-cased over where a preamble can start against the schedule:
    /// - An open window detects a preamble that still has [`N_DETECT`] upchirp symbols to run
    ///   (`rx_us` covers at least `N_DETECT` symbols).
    /// - A preamble that starts inside an open window with under `N_DETECT` symbols of window left
    ///   may slip past undetected, and the next window still opens in time:
    ///   `2*detect + sleep + ovh <= preamble syms`.
    ///   Only the upchirp train counts, as the detector
    ///   correlates preamble upchirps, not the sync word or SFD that close `T_pre`.
    /// - The chip's post-detection timeout (`2*rx + sleep`, restarted at detection and disarmed
    ///   only at header lock) outlasts the worst case, a detection at the very start of the
    ///   preamble: `2*rx + sleep >= T_pre + T_hdr` (the DS 13.1.7 follow-on condition), with
    ///   `T_hdr` the 8-symbol explicit-header block plus one symbol of margin for
    ///   decode latency and the driver's tick rounding.
    ///
    /// Sleep is maximized first (it is the bounded resource), then `rx_us` is the smallest window
    /// the timeout guarantee allows.
    #[must_use]
    pub fn sniff_plan(self, wake_us: u32) -> Option<SniffPlan> {
        if self.sf == 0 || self.bw_hz == 0 {
            return None;
        }
        let bw = u64::from(self.bw_hz);
        let chips = 1u64 << self.sf;
        // Symbol time in ns: floored where it forms a budget, ceiled where it forms a requirement
        let sym_f = chips * 1_000_000_000 / bw;
        let sym_c = (chips * 1_000_000_000).div_ceil(bw);
        let ovh = (u64::from(T_OVH_US) + u64::from(wake_us)) * 1_000;
        let t_up = u64::from(self.preamble) * sym_f;
        let detect = u64::from(N_DETECT) * sym_c;

        let sleep = t_up.checked_sub(2 * detect + ovh)?;
        if sleep < u64::from(SLEEP_FLOOR_US) * 1_000 {
            return None;
        }

        // Full preamble incl. the 4.25-symbol sync/SFD tail, then the explicit-header block
        let t_pre = ((u64::from(self.preamble) * 4 + 17) * sym_c).div_ceil(4);
        let t_hdr = if self.explicit_header { 8 * sym_c } else { 0 };
        let need = t_pre + t_hdr + sym_c;
        let rx = detect.max(need.saturating_sub(sleep).div_ceil(2));

        // One CAD probe captures a symbol plus 32 chips of processing.
        // A probe that starts as a
        // preamble begins may miss it, and the next probe must still finish, wake the MCU and arm
        // RX with N_DETECT upchirp symbols to come.
        let t_cad = ((chips + 32) * 1_000_000_000).div_ceil(bw);
        let cad_period = t_up.checked_sub(t_cad + ovh + detect)?;

        let plan = SniffPlan {
            rx_us: u32::try_from(rx.div_ceil(1_000)).ok()?,
            sleep_us: u32::try_from(sleep / 1_000).ok()?,
            cad_period_us: u32::try_from(cad_period / 1_000).ok()?,
        };
        // A window beyond the SX126x 24-bit tick range cannot be configured to spec
        let (rx_ticks, sleep_ticks) = (
            (u64::from(plan.rx_us) * 8).div_ceil(125),
            u64::from(plan.sleep_us) * 8 / 125,
        );
        if rx_ticks > 0xFF_FFFF || sleep_ticks > 0xFF_FFFF {
            return None;
        }
        Some(plan)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    // Independent float oracle for the contract inequalities
    fn sym_us(sf: u8, bw_hz: u32) -> f64 {
        (1u64 << sf) as f64 * 1e6 / bw_hz as f64
    }

    // Every shipped preset yields a plan satisfying the three sniff guarantees, checked against a
    // float re-derivation: the window covers N_DETECT symbols, a missed preamble is still caught
    // by the next window (upchirp budget), and the post-detection timeout reaches header lock
    // (the SX1261/2 13.1.7 follow-on condition). The CAD schedule holds the same catch guarantee.
    #[test]
    fn presets_meet_contract() {
        // (preset, wake_us): EU/UK Narrow default bare and with the 10 ms lora-phy TCXO start, the
        // upstream wide default (SF10/250k), and a spread of the remotely settable range.
        let table = [
            (RadioConfig::default(), 0),
            (RadioConfig::default(), 10_000),
            (RadioConfig::from_khz(10, 250, 5, 16), 10_000),
            (RadioConfig::from_khz(7, 125, 5, 16), 0),
            (RadioConfig::from_khz(9, 250, 5, 16), 0),
            (RadioConfig::from_khz(11, 125, 5, 16), 5_000),
            (RadioConfig::from_khz(12, 125, 8, 16), 0),
        ];
        for (cfg, wake_us) in table {
            let plan = cfg
                .sniff_plan(wake_us)
                .unwrap_or_else(|| panic!("no plan for {cfg:?} wake {wake_us}"));
            let t_sym = sym_us(cfg.sf, cfg.bw_hz);
            let t_up = f64::from(cfg.preamble) * t_sym;
            let t_pre = (f64::from(cfg.preamble) + 4.25) * t_sym;
            let detect = f64::from(N_DETECT) * t_sym;
            let ovh = f64::from(T_OVH_US + wake_us);
            let (rx, sleep, cad) = (
                f64::from(plan.rx_us),
                f64::from(plan.sleep_us),
                f64::from(plan.cad_period_us),
            );
            let ctx = format!("{cfg:?} wake {wake_us}: {plan:?}");

            assert!(rx >= detect - 0.5, "window covers N_DETECT symbols: {ctx}");
            assert!(
                2.0 * detect + sleep + ovh <= t_up + 0.5,
                "next window catches a missed preamble: {ctx}"
            );
            assert!(
                t_pre + 8.0 * t_sym <= 2.0 * rx + sleep + 0.5,
                "timeout reaches header lock: {ctx}"
            );
            let t_cad = ((1u64 << cfg.sf) + 32) as f64 * 1e6 / f64::from(cfg.bw_hz);
            assert!(
                cad + t_cad + ovh + detect <= t_up + 0.5,
                "next CAD probe catches a missed preamble: {ctx}"
            );
            assert!(sleep >= f64::from(SLEEP_FLOOR_US), "sleep above floor: {ctx}");
        }
    }

    // Exact schedule for the default preset (~44 ms open / ~32 ms sleep, CAD probes every ~44 ms)
    #[test]
    fn default_schedule() {
        let plan = RadioConfig::default().sniff_plan(0).unwrap();
        assert_eq!(
            plan,
            SniffPlan {
                rx_us: 44_020,
                sleep_us: 31_768,
                cad_period_us: 43_544,
            }
        );
        // A TCXO start lengthens the wake overhead: sleep shrinks by it, rx absorbs half
        let tcxo = RadioConfig::default().sniff_plan(10_000).unwrap();
        assert_eq!(tcxo.sleep_us, 21_768);
        assert_eq!(tcxo.rx_us, 49_020);
    }

    // A preamble too short to sleep under yields None (single-RX fallback), never a lossy plan.
    // The boundary sits where the sleep floor is met, not at a preamble-symbol count.
    // Degenerate or unprogrammable presets yield None too: zero SF/BW has no symbol time, and an absurd
    // preamble pushes the windows past the 24-bit tick range.
    #[test]
    fn infeasible_presets() {
        for (cfg, wake_us, expect_plan) in [
            // 8 symbols leaves nothing after the two detection windows, at any SF
            (RadioConfig::from_khz(7, 125, 5, 8), 0, false),
            (RadioConfig::from_khz(12, 62, 8, 8), 0, false),
            // 12 symbols: 4 symbols of margin is under the floor at SF7, over it at SF10
            (RadioConfig::from_khz(7, 125, 5, 12), 0, false),
            (RadioConfig::from_khz(10, 125, 5, 12), 0, true),
            // 16 symbols pass at SF7/125k but the faster SF7/250k halves the margin below the floor
            (RadioConfig::from_khz(7, 250, 5, 16), 0, false),
            // A long wake time consumes the margin the same preset has without it
            (RadioConfig::from_khz(10, 125, 5, 12), 30_000, false),
            // Zero SF or BW has no symbol time
            (
                RadioConfig {
                    sf: 0,
                    ..RadioConfig::default()
                },
                0,
                false,
            ),
            (
                RadioConfig {
                    bw_hz: 0,
                    ..RadioConfig::default()
                },
                0,
                false,
            ),
            // An absurd preamble pushes the windows past the 24-bit tick range
            (RadioConfig::from_khz(12, 7, 8, u16::MAX), 0, false),
            // Microseconds that fit u32 but overflow the 24-bit tick fields are also unprogrammable
            (RadioConfig::from_khz(12, 125, 8, u16::MAX), 0, false),
        ] {
            assert_eq!(cfg.sniff_plan(wake_us).is_some(), expect_plan, "{cfg:?} wake {wake_us}");
        }
    }
}
