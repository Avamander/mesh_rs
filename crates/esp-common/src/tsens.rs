//! Die temperature from the on-chip temperature sensor of the ESP32-S3 and ESP32-P4, one measurement per call.
//!
//! Each call runs inside a critical section and returns every power, clock and analog I2C setting to its state at
//! entry, so the sensor is powered and clocked only for the measurement.
//! On the ESP32-S3 the Wi-Fi and BLE PHY library powers and reads the same sensor for its temperature tracking, and
//! shares the SAR analog I2C slave with this module.
//! A sensor found powered is measured without a power change, and a measurement in progress (`SENS_TSENS_DUMP_OUT`
//! set) returns `None`.
//! Interrupts are masked for the whole call, so PHY code, which runs on the same core, cannot run between its steps.
//! The ESP32-P4 sensor is a dedicated LP peripheral with no radio on the die.
//!
//! The conversion is `T = 0.4386 * VALUE - 27.88 * offset - 20.52` (S3 TRM v1.8 §39.4.3, P4 TRM §64.4.5), where the
//! offset follows from the `I2C_SARADC_TSENS_DAC` range code.
//! The range codes, the 300 µs settling time and the eFuse calibration in 0.1 °C sign-magnitude units are from the
//! ESP-IDF temperature sensor driver, since neither TRM gives them.

use esp_hal::delay::Delay;

/// `I2C_SARADC_TSENS_DAC` codes and the temperature offset of each range (S3 TRM Table 39.4-1, P4 TRM Table 64.4-1)
const RANGES: [(u8, i8); 5] = [(5, -2), (7, -1), (15, 0), (11, 1), (10, 2)];
/// `I2C_SARADC_TSENS_DAC` code of the -10 to 80 °C range with offset 0, written when the DAC has no range code
const DEFAULT_DAC: u8 = 15;
/// Settling time in µs after a power-up or a range change
const SETTLE_US: u32 = 300;
/// SAR analog I2C slave address
const I2C_SAR_ADC: u8 = 0x69;
/// SAR analog I2C register holding `I2C_SARADC_TSENS_DAC` in bits 3:0
const TSENS_DAC_REG: u8 = 6;
/// Valid measurement span in °C
const MEASURE_RANGE: core::ops::RangeInclusive<i32> = -40..=125;

/// Die temperature in whole °C, or `None` on a timeout, a saturated code or a result outside -40 to 125 °C
pub(crate) fn die_temperature_c() -> Option<i16> {
    let (raw, offset) = critical_section::with(|_| measure())?;
    celsius(raw, offset, calibration())
}

/// Temperature in whole °C, rounded to nearest, of the sensor code `raw` in the range with `offset`,
/// less the eFuse calibration `cal_tenths` in 0.1 °C.
fn celsius(raw: u8, offset: i8, cal_tenths: i32) -> Option<i16> {
    if raw == 0 || raw == u8::MAX {
        return None;
    }
    // In units of 0.0001 °C
    let scaled = 4386 * i32::from(raw) - 278_800 * i32::from(offset) - 205_200 - 1000 * cal_tenths;
    let whole = (scaled + 5000).div_euclid(10_000);
    MEASURE_RANGE.contains(&whole).then_some(whole).and_then(|c| i16::try_from(c).ok())
}

/// Temperature offset of the range selected by the DAC code `dac`
fn range_offset(dac: u8) -> Option<i8> {
    RANGES.iter().find(|(code, _)| *code == dac).map(|(_, offset)| *offset)
}

/// Signed value of a 9-bit sign-magnitude eFuse field, with the sign in bit 8
fn sign_magnitude(field: u16) -> i32 {
    let magnitude = i32::from(field & 0xFF);
    if field & 0x100 != 0 { -magnitude } else { magnitude }
}

/// `TEMP_CALIB` in 0.1 °C, which is valid when `BLK_VERSION_MAJOR` is 1
#[cfg(feature = "esp32s3")]
fn calibration() -> i32 {
    if esp_hal::efuse::rtc_calib_version() != 1 {
        return 0;
    }
    sign_magnitude(esp_hal::efuse::read_field_le::<u16>(esp_hal::efuse::TEMP_CALIB))
}

/// `TEMPERATURE_SENSOR` calibration in 0.1 °C, zero on an unburned chip
#[cfg(feature = "esp32p4")]
fn calibration() -> i32 {
    sign_magnitude(esp_hal::efuse::read_field_le::<u16>(esp_hal::efuse::TEMPERATURE_SENSOR))
}

/// Number of 10 µs polls of `SENS_TSENS_READY` before a measurement times out
#[cfg(feature = "esp32s3")]
const READY_POLLS: u32 = 100;

/// Sensor code and range offset of one measurement, with every setting restored afterwards.
/// Software control follows S3 TRM v1.8 §39.4.3, and the APB SAR ADC clock, the RC_FAST digital clock and
/// `SENS_TSENS_XPD_FORCE` follow the ESP-IDF power-up sequence.
#[cfg(feature = "esp32s3")]
#[allow(unsafe_code, reason = "restores the multi-bit SENS_SAR_TSENS_CTRL and CTRL2 fields saved at entry")]
fn measure() -> Option<(u8, i8)> {
    use esp_hal::peripherals::{I2C_ANA_MST, LPWR, SENS, SYSTEM};

    let sens = SENS::regs();
    let ctrl = sens.sar_tsens_ctrl().read();
    if ctrl.sar_tsens_dump_out().bit_is_set() {
        return None;
    }
    let saved_ctrl = ctrl.bits();
    let saved_ctrl2 = sens.sar_tsens_ctrl2().read().bits();
    let powered = ctrl.sar_tsens_power_up_force().bit_is_set() && ctrl.sar_tsens_power_up().bit_is_set();
    let system = SYSTEM::regs();
    let apb_saradc_clk = system.perip_clk_en0().read().apb_saradc_clk_en().bit_is_set();
    let rtc = LPWR::regs();
    let rc_fast_dig = rtc.clk_conf().read().dig_clk8m_en().bit_is_set();
    let tsens_clk = sens.sar_peri_clk_gate_conf().read().tsens_clk_en().bit_is_set();
    let ana = I2C_ANA_MST::regs();
    let sar_i2c_pd = ana.ana_config().read().sar().bit_is_set();
    let sar_i2c_cfg2 = ana.ana_config2().read().sar_cfg2().bit_is_set();

    system.perip_clk_en0().modify(|_, w| w.apb_saradc_clk_en().set_bit());
    rtc.clk_conf().modify(|_, w| w.dig_clk8m_en().set_bit());
    if !tsens_clk {
        sens.sar_peri_clk_gate_conf().modify(|_, w| w.tsens_clk_en().set_bit());
    }
    if !powered {
        if !tsens_clk {
            sens.sar_peri_reset_conf().modify(|_, w| w.sar_tsens_reset().set_bit());
            sens.sar_peri_reset_conf().modify(|_, w| w.sar_tsens_reset().clear_bit());
        }
        // SAFETY: 1 clears the forced power-down of the sensor, a defined `SENS_TSENS_XPD_FORCE` value
        sens.sar_tsens_ctrl2().modify(|_, w| unsafe { w.sar_tsens_xpd_force().bits(1) });
        sens.sar_tsens_ctrl().modify(|_, w| w.sar_tsens_power_up_force().set_bit().sar_tsens_power_up().set_bit());
    }
    ana.ana_config().modify(|_, w| w.sar().clear_bit());
    ana.ana_config2().modify(|_, w| w.sar_cfg2().set_bit());

    let mut settle = !powered;
    let offset = range_offset(s3_rom::read_dac()).unwrap_or_else(|| {
        s3_rom::write_dac(DEFAULT_DAC);
        settle = true;
        0
    });
    let delay = Delay::new();
    if settle {
        delay.delay_micros(SETTLE_US);
    }
    sens.sar_tsens_ctrl().modify(|_, w| w.sar_tsens_dump_out().set_bit());
    let raw = (0..READY_POLLS).find_map(|_| {
        let ctrl = sens.sar_tsens_ctrl().read();
        if ctrl.sar_tsens_ready().bit_is_set() {
            return Some(ctrl.sar_tsens_out().bits());
        }
        delay.delay_micros(10);
        None
    });
    sens.sar_tsens_ctrl().modify(|_, w| w.sar_tsens_dump_out().clear_bit());

    ana.ana_config2().modify(|_, w| w.sar_cfg2().bit(sar_i2c_cfg2));
    ana.ana_config().modify(|_, w| w.sar().bit(sar_i2c_pd));
    if !powered {
        // SAFETY: the values were read from the same registers at entry
        sens.sar_tsens_ctrl().write(|w| unsafe { w.bits(saved_ctrl) });
        sens.sar_tsens_ctrl2().write(|w| unsafe { w.bits(saved_ctrl2) });
    }
    if !tsens_clk {
        sens.sar_peri_clk_gate_conf().modify(|_, w| w.tsens_clk_en().clear_bit());
    }
    rtc.clk_conf().modify(|_, w| w.dig_clk8m_en().bit(rc_fast_dig));
    system.perip_clk_en0().modify(|_, w| w.apb_saradc_clk_en().bit(apb_saradc_clk));
    Some((raw?, offset))
}

/// `I2C_SARADC_TSENS_DAC` access through the ESP32-S3 ROM analog I2C routines
#[cfg(feature = "esp32s3")]
#[allow(unsafe_code, reason = "the ROM analog I2C routines have no safe wrapper outside esp-hal")]
mod s3_rom {
    use super::{I2C_SAR_ADC, TSENS_DAC_REG};

    /// Host ID of the SAR analog I2C slave
    const HOST_ID: u8 = 1;

    unsafe extern "C" {
        fn esp_rom_regi2c_read_mask(block: u8, host_id: u8, reg_add: u8, msb: u8, lsb: u8) -> u8;
        fn esp_rom_regi2c_write_mask(block: u8, host_id: u8, reg_add: u8, msb: u8, lsb: u8, data: u8);
    }

    pub(super) fn read_dac() -> u8 {
        // SAFETY: a read of bits 3:0 of a SAR analog register, with the SAR slave enabled by the caller
        unsafe { esp_rom_regi2c_read_mask(I2C_SAR_ADC, HOST_ID, TSENS_DAC_REG, 3, 0) }
    }

    pub(super) fn write_dac(code: u8) {
        // SAFETY: a write of bits 3:0 of a SAR analog register, with the SAR slave enabled by the caller
        unsafe { esp_rom_regi2c_write_mask(I2C_SAR_ADC, HOST_ID, TSENS_DAC_REG, 3, 0, code) }
    }
}

/// Sensor code and range offset of one measurement, with every setting restored afterwards.
/// The sequence follows P4 TRM §64.7, and the SAR analog I2C slave power-up follows ESP-IDF.
#[cfg(feature = "esp32p4")]
#[allow(unsafe_code, reason = "esp-hal has no LP_TSENS peripheral, so the PAC instance is stolen")]
fn measure() -> Option<(u8, i8)> {
    use esp_hal::peripherals::{LP_I2C_ANA_MST, LP_PERI, PMU};

    // SAFETY: esp-hal has no LP_TSENS driver, and the critical section serializes this module's accesses
    let tsens = unsafe { esp32p4::LP_TSENS::steal() };
    let lp_peri = LP_PERI::regs();
    let pmu = PMU::regs();
    let clk_en = lp_peri.clk_en().read();
    let tsens_clk = clk_en.ck_en_lp_tsens().bit_is_set();
    let i2c_mst_clk = clk_en.ck_en_lp_i2cmst().bit_is_set();
    let powered = tsens.ctrl().read().power_up().bit_is_set();
    let perif_i2c = pmu.rf_pwc().read().xpd_perif_i2c().bit_is_set();

    if !tsens_clk {
        lp_peri.clk_en().modify(|_, w| w.ck_en_lp_tsens().set_bit());
    }
    if !powered {
        if !tsens_clk {
            lp_peri.reset_en().modify(|_, w| w.rst_en_lp_tsens().set_bit());
            lp_peri.reset_en().modify(|_, w| w.rst_en_lp_tsens().clear_bit());
        }
        tsens.ctrl().modify(|_, w| w.power_up().set_bit());
    }
    if !perif_i2c {
        pmu.rf_pwc().modify(|_, w| w.perif_i2c_rstb().clear_bit());
        pmu.rf_pwc().modify(|_, w| w.xpd_perif_i2c().set_bit());
        pmu.rf_pwc().modify(|_, w| w.perif_i2c_rstb().set_bit());
    }
    lp_peri.clk_en().modify(|_, w| w.ck_en_lp_i2cmst().set_bit());
    LP_I2C_ANA_MST::regs().clk160m().modify(|_, w| w.clk_i2c_mst_sel_160m().set_bit());

    let mut settle = !powered;
    let offset = match p4_regi2c::read(TSENS_DAC_REG) {
        Some(reg) => match range_offset(reg & 0x0F) {
            Some(offset) => Some(offset),
            None => {
                settle = true;
                p4_regi2c::write(TSENS_DAC_REG, (reg & 0xF0) | DEFAULT_DAC).map(|()| 0)
            }
        },
        None => None,
    };
    if offset.is_some() && settle {
        Delay::new().delay_micros(SETTLE_US);
    }
    let raw = tsens.ctrl().read().out().bits();

    lp_peri.clk_en().modify(|_, w| w.ck_en_lp_i2cmst().bit(i2c_mst_clk));
    if !perif_i2c {
        pmu.rf_pwc().modify(|_, w| w.xpd_perif_i2c().clear_bit());
    }
    if !powered {
        tsens.ctrl().modify(|_, w| w.power_up().clear_bit());
    }
    if !tsens_clk {
        lp_peri.clk_en().modify(|_, w| w.ck_en_lp_tsens().clear_bit());
    }
    Some((raw, offset?))
}

/// SAR analog I2C transactions through the ESP32-P4 `LP_I2C_ANA_MST` master, following the ESP-IDF ROM patch
#[cfg(feature = "esp32p4")]
#[allow(unsafe_code, reason = "the master select and command fields of LP_I2C_ANA_MST are multi-bit PAC fields")]
mod p4_regi2c {
    use esp_hal::delay::Delay;
    use esp_hal::peripherals::LP_I2C_ANA_MST;

    use super::I2C_SAR_ADC;

    /// `ANA_CONF2` master select bit of the SAR analog I2C slave
    const SAR_I2C_MST_SEL: u32 = 1 << 7;
    /// `I2C0_CTRL` write flag
    const WRITE: u32 = 1 << 24;
    /// Number of 1 µs polls of `I2C0_BUSY` before a transaction times out
    const BUSY_POLLS: u32 = 100;

    /// Contents of SAR analog register `reg`
    pub(super) fn read(reg: u8) -> Option<u8> {
        let [_, _, data, _] = transfer(u32::from(reg) << 8)?.to_le_bytes();
        Some(data)
    }

    /// Write `data` to SAR analog register `reg`
    pub(super) fn write(reg: u8, data: u8) -> Option<()> {
        transfer(u32::from(reg) << 8 | WRITE | u32::from(data) << 16).map(|_| ())
    }

    /// `I2C0_CTRL` after the transaction `command` to the SAR slave, or `None` when the master stays busy
    fn transfer(command: u32) -> Option<u32> {
        let mst = LP_I2C_ANA_MST::regs();
        // SAFETY: the select bit and the command layout are those of the ESP-IDF regi2c implementation
        mst.ana_conf2().modify(|_, w| unsafe { w.ana_conf2().bits(SAR_I2C_MST_SEL) });
        mst.ana_conf1().modify(|_, w| unsafe { w.ana_conf1().bits(0) });
        idle()?;
        mst.i2c0_ctrl().write(|w| unsafe { w.i2c0_ctrl().bits(command | u32::from(I2C_SAR_ADC)) });
        idle()?;
        Some(mst.i2c0_ctrl().read().i2c0_ctrl().bits())
    }

    /// Wait for `I2C0_BUSY` to clear, `None` after [`BUSY_POLLS`] polls
    fn idle() -> Option<()> {
        let delay = Delay::new();
        for _ in 0..BUSY_POLLS {
            if LP_I2C_ANA_MST::regs().i2c0_ctrl().read().i2c0_busy().bit_is_clear() {
                return Some(());
            }
            delay.delay_micros(1);
        }
        None
    }
}
