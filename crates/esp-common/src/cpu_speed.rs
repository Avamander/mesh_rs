//! CPU clock switching between 240 MHz and 80 MHz on the ESP32-S3.
//!
//! Both rates are divided from the 480 MHz PLL.
//! APB is 80 MHz at both, so peripheral clocks do not depend on the CPU rate.

use esp_hal::clock::ll::{
    ClockTree, CpuClkConfig, CpuPllDivOutConfig, configure_cpu_clk, configure_cpu_pll_div_out,
};
use esp_hal::peripherals::SYSTEM;

/// Run the CPU at 240 MHz if `full`, otherwise at 80 MHz.
/// The voltage step blocks interrupts for about 40 µs, and a call that changes nothing returns at once.
pub fn set_full(full: bool) {
    let divider = if full { CpuPllDivOutConfig::_240 } else { CpuPllDivOutConfig::_80 };
    ClockTree::with(|clocks| {
        if clocks.cpu_pll_div_out() == Some(divider) {
            return;
        }
        if !full {
            // `configure_cpu_clk` switches LDO slaves off before it writes the divider, so lower the clock first.
            // SAFETY: 0 is the documented `CPUPERIOD_SEL` value for 80 MHz.
            #[allow(unsafe_code)]
            SYSTEM::regs()
                .cpu_per_conf()
                .modify(|_, w| unsafe { w.cpuperiod_sel().bits(0) });
        }
        configure_cpu_pll_div_out(clocks, divider);
        configure_cpu_clk(clocks, CpuClkConfig::Pll);
    });
}
