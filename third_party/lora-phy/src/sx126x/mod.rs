mod radio_kind_params;

use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::spi::*;
pub use radio_kind_params::TcxoCtrlVoltage;
use radio_kind_params::*;

use crate::mod_params::*;
use crate::mod_traits::IrqState;
use crate::{InterfaceVariant, RadioKind, SpiInterface};
mod variant;
pub use variant::*;

// Maximum number of registers that can be added to the retention list
const MAX_NUMBER_REGS_IN_RETENTION: u8 = 4;

// Internal frequency of the radio
const SX126X_XTAL_FREQ: u32 = 32000000;

// Scaling factor used to perform fixed-point operations
const SX126X_PLL_STEP_SHIFT_AMOUNT: u32 = 14;

// PLL step - scaled with SX126X_PLL_STEP_SHIFT_AMOUNT
const SX126X_PLL_STEP_SCALED: u32 = SX126X_XTAL_FREQ >> (25 - SX126X_PLL_STEP_SHIFT_AMOUNT);

// Maximum value for parameter symbNum
const SX126X_MAX_LORA_SYMB_NUM_TIMEOUT: u8 = 248;

// SetRx timeout argument for enabling continuous mode
const RX_CONTINUOUS_TIMEOUT: u32 = 0xffffff;

// OCP register value SetPaConfig loads for the SX1262 high-power PA (140 mA) and the SX1261 low-power PA (60 mA)
const OCP_SX1262_PA: u8 = 0x38;
const OCP_SX1261_PA: u8 = 0x18;

// CAD detPeak for SF5..SF12 at 125 kHz and 500 kHz
const CAD_DET_PEAK_BW125: [u8; 8] = [20, 21, 22, 24, 24, 25, 27, 27];
const CAD_DET_PEAK_BW500: [u8; 8] = [22, 23, 25, 26, 30, 31, 33, 35];

// Range of the programmed detPeak after the offset is added, with the floor 2 above detMin
const CAD_DET_PEAK_MIN: u8 = 12;
const CAD_DET_PEAK_MAX: u8 = 48;

/// The CAD detPeak for `sf` at `bw_hz` over `symbols` symbols, before the offset.
/// 250 kHz uses the 125 kHz row, and a bandwidth below 125 kHz uses the 125 kHz row minus 1.
/// The result is 1 lower for 4 symbols and 2 lower for 8 or 16 symbols.
fn cad_det_peak_base(sf: u8, bw_hz: u32, symbols: u8) -> u8 {
    let i = usize::from(sf.max(5).min(12) - 5);
    let peak = if bw_hz >= 500_000 {
        CAD_DET_PEAK_BW500[i]
    } else if bw_hz >= 125_000 {
        CAD_DET_PEAK_BW125[i]
    } else {
        CAD_DET_PEAK_BW125[i] - 1
    };
    let correction = match symbols {
        8.. => 2,
        4.. => 1,
        _ => 0,
    };
    peak - correction
}

/// Power amplifier selection
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum DeviceSel {
    /// Low power, power amplifier, used by sx1261
    LowPowerPA = 1,
    /// High power, power amplifier, used by sx1262
    HighPowerPA = 0,
}

/// Configuration for SX126x-based boards
pub struct Config<C: Sx126xVariant + Sized> {
    /// LoRa chip variant on this board
    pub chip: C,
    /// Board is using TCXO (once enabled DIO3 cannot be used as IRQ).
    ///
    /// The TCXO configuration must match your board's hardware.
    /// If your board does not have a TCXO (Temperature-Compensated Crystal Oscillator),
    /// set `tcxo_ctrl` to `None`.
    /// An incorrect setting will cause transmission & receiving functions (e.g., `lora.tx()`,
    /// `lora.rx()`) to hang indefinitely.
    pub tcxo_ctrl: Option<TcxoCtrlVoltage>,
    /// TCXO start allowance in microseconds, which the chip inserts between sleep and every
    /// RX/TX (`SetTCXOMode` timeout).
    /// Ignored with `tcxo_ctrl: None`. 10_000 is the classic board allowance, and a module
    /// datasheet may justify shrinking it.
    pub tcxo_wakeup_us: u32,
    /// Whether board is using optional DCDC in addition to LDO
    pub use_dcdc: bool,
    /// Whether to boost receive
    pub rx_boost: bool,
    /// Over-current protection ceiling in mA, written in the chip's 2.5 mA steps after every PA configuration.
    /// `None` leaves the value the chip loads with each PA configuration.
    pub ocp_ma: Option<u8>,
}

/// Base for the RadioKind implementation for the LoRa chip kind and board type
pub struct Sx126x<SPI, IV, C: Sx126xVariant + Sized> {
    intf: SpiInterface<SPI, IV>,
    config: Config<C>,
    /// Standby mode entered by `set_standby` and after each packet
    standby: StandbyMode,
    /// Set by `init_lora` and cleared by a reset or a cold sleep, after which STDBY_XOSC has no TCXO supply
    configured: bool,
}

impl<SPI, IV, C> Sx126x<SPI, IV, C>
where
    SPI: SpiDevice<u8>,
    IV: InterfaceVariant,
    C: Sx126xVariant,
{
    /// Create an instance of the RadioKind implementation for the LoRa chip kind and board type
    pub fn new(spi: SPI, iv: IV, config: Config<C>) -> Self {
        let intf = SpiInterface::new(spi, iv);
        Self {
            intf,
            config,
            standby: StandbyMode::RC,
            configured: false,
        }
    }

    // Utility functions
    async fn write_standby(&mut self, mode: StandbyMode) -> Result<(), RadioError> {
        self.intf
            .write(&[OpCode::SetStandby.value(), mode.value()], false)
            .await
    }

    /// Set the mode entered after each packet to `standby`
    async fn write_fallback_mode(&mut self) -> Result<(), RadioError> {
        self.intf
            .write(&[OpCode::SetTxFallbackMode.value(), self.standby.fallback()], false)
            .await
    }

    async fn add_register_to_retention_list(&mut self, register: Register) -> Result<(), RadioError> {
        let mut buffer = [0x00u8; (1 + (2 * MAX_NUMBER_REGS_IN_RETENTION)) as usize];

        // Read the address and registers already added to the list
        self.intf
            .read(
                &[
                    OpCode::ReadRegister.value(),
                    Register::RetentionList.addr1(),
                    Register::RetentionList.addr2(),
                    0x00u8,
                ],
                &mut buffer,
            )
            .await?;

        let number_of_registers = buffer[0];
        for i in 0..number_of_registers {
            if register.addr1() == buffer[(1 + (2 * i)) as usize] && register.addr2() == buffer[(2 + (2 * i)) as usize]
            {
                return Ok(()); // register already in list
            }
        }

        if number_of_registers < MAX_NUMBER_REGS_IN_RETENTION {
            buffer[0] += 1; // increment number of registers

            buffer[(1 + (2 * number_of_registers)) as usize] = register.addr1();
            buffer[(2 + (2 * number_of_registers)) as usize] = register.addr2();

            let register = [
                OpCode::WriteRegister.value(),
                Register::RetentionList.addr1(),
                Register::RetentionList.addr2(),
            ];
            self.intf.write_with_payload(&register, &buffer, false).await
        } else {
            Err(RadioError::InvalidConfiguration)
        }
    }

    async fn update_retention_list(&mut self) -> Result<(), RadioError> {
        self.add_register_to_retention_list(Register::RxGain).await?;
        self.add_register_to_retention_list(Register::TxModulation).await?;
        if self.config.chip.has_agc_lockup() {
            self.add_register_to_retention_list(Register::RxAgc).await?;
        }
        Ok(())
    }

    // Set the number of symbols the radio will wait to detect a reception
    async fn set_lora_symbol_num_timeout(&mut self, symbol_num: u16) -> Result<(), RadioError> {
        let mut exp = 0u8;
        let mut mant = ((symbol_num.min(SX126X_MAX_LORA_SYMB_NUM_TIMEOUT.into()) + 1) >> 1) as u8;
        while mant > 31 {
            mant = (mant + 3) >> 2;
            exp += 1;
        }
        let val: u8 = mant << ((2 * exp) + 1);
        self.intf
            .write(&[OpCode::SetLoRaSymbTimeout.value(), val], false)
            .await?;

        if symbol_num > 0 {
            let timeout = exp + (mant << 3);
            self.reg_w_8(Register::SynchTimeout, timeout).await?;
        }
        Ok(())
    }

    async fn set_pa_config(&mut self, pa_duty_cycle: u8, hp_max: u8, device_sel: DeviceSel) -> Result<(), RadioError> {
        const PA_LUT_RESERVED: u8 = 0x01;
        let op_code_and_pa_config = [
            OpCode::SetPAConfig.value(),
            pa_duty_cycle,
            hp_max,
            device_sel as u8,
            PA_LUT_RESERVED,
        ];
        self.intf.write(&op_code_and_pa_config, false).await?;
        // SetPaConfig reloads the OCP register with the device's default (DS Table 5-2), so a configured ceiling is
        // written after every PA configuration
        if self.config.ocp_ma.is_some() {
            let ocp = self.ocp_value(device_sel);
            self.reg_w_8(Register::OCP, ocp).await?;
        }
        Ok(())
    }

    /// OCP register value for `device_sel`: `ocp_ma` in the chip's 2.5 mA steps saturating at its 6-bit field, or
    /// the value SetPaConfig loads (DS Table 5-2).
    fn ocp_value(&self, device_sel: DeviceSel) -> u8 {
        match (self.config.ocp_ma, device_sel) {
            (Some(ma), _) => ((u16::from(ma) * 2) / 5).min(0x3F) as u8,
            (None, DeviceSel::HighPowerPA) => OCP_SX1262_PA,
            (None, DeviceSel::LowPowerPA) => OCP_SX1261_PA,
        }
    }

    fn timeout_1(timeout: u32) -> u8 {
        ((timeout >> 16) & 0xFF) as u8
    }
    fn timeout_2(timeout: u32) -> u8 {
        ((timeout >> 8) & 0xFF) as u8
    }
    fn timeout_3(timeout: u32) -> u8 {
        (timeout & 0xFF) as u8
    }

    fn convert_freq_in_hz_to_pll_step(freq_in_hz: u32) -> u32 {
        // Get integer and fractional parts of the frequency computed with a PLL step scaled value
        let steps_int = freq_in_hz / SX126X_PLL_STEP_SCALED;
        let steps_frac = freq_in_hz - (steps_int * SX126X_PLL_STEP_SCALED);

        (steps_int << SX126X_PLL_STEP_SHIFT_AMOUNT)
            + (((steps_frac << SX126X_PLL_STEP_SHIFT_AMOUNT) + (SX126X_PLL_STEP_SCALED >> 1)) / SX126X_PLL_STEP_SCALED)
    }

    // SX162x WriteRegister wrapper for single u8 value writes
    async fn reg_w_8(&mut self, reg: Register, value: u8) -> Result<(), RadioError> {
        self.intf
            .write(&[OpCode::WriteRegister.value(), reg.addr1(), reg.addr2(), value], false)
            .await
    }
    // SX162x ReadRegister wrapper for single u8 value reads
    async fn reg_r_8(&mut self, reg: Register) -> Result<u8, RadioError> {
        let mut buf = [0u8];
        self.intf
            .read(&[OpCode::ReadRegister.value(), reg.addr1(), reg.addr2(), 0], &mut buf)
            .await?;
        Ok(buf[0])
    }

    // From 15.3 DS.SX1261-2.W.APP, Rev2.2 Dec 2024: the RTC-driven Rx timeout is not stopped on
    // RxDone, so it can fire in a later mode the RTC was not re-armed for.
    // Advised after any Rx with a timeout, which single-RX and duty-cycle RX both run.
    async fn stop_rtc_timeout(&mut self) -> Result<(), RadioError> {
        // Stop RTC counter
        self.reg_w_8(Register::RTCCtrl, 0).await?;

        // Read and clear potential event
        let val = self.reg_r_8(Register::EvtClr).await?;
        self.reg_w_8(Register::EvtClr, val | 1 << 1).await
    }
}

// Convert u8 sync word to two byte value expected by sx126x
fn convert_sync_word(sync_word: u8) -> [u8; 2] {
    [(sync_word & 0xF0) | 0x04, ((sync_word & 0x0F) << 4) | 0x04]
}

// SetRxDutyCycle periods in the chip's 15.625 µs ticks: RX rounds up so the window still covers
// the symbols it was sized for, sleep rounds down so the next window opens in time, both capped
// at the command's 24-bit field
fn duty_cycle_ticks(args: &DutyCycleParams) -> (u32, u32) {
    let cap = |ticks: u64| u32::try_from(ticks).unwrap_or(0xFF_FFFF).min(0xFF_FFFF);
    (
        cap((u64::from(args.rx_us) * 8).div_ceil(125)),
        cap(u64::from(args.sleep_us) * 8 / 125),
    )
}

impl<SPI, IV, C> RadioKind for Sx126x<SPI, IV, C>
where
    SPI: SpiDevice<u8>,
    IV: InterfaceVariant,
    C: Sx126xVariant,
{
    async fn init_lora(&mut self, sync_word: u8) -> Result<(), RadioError> {
        // DC-DC regulator setup (default is LDO)
        if self.config.use_dcdc {
            let reg_data = [OpCode::SetRegulatorMode.value(), RegulatorMode::UseDCDC.value()];
            self.intf.write(&reg_data, false).await?;
        }
        // DIO2 acting as RF Switch (default is DIO2 as IRQ)
        if self.config.chip.use_dio2_as_rfswitch() {
            let cmd = [
                OpCode::SetDIO2AsRfSwitchCtrl.value(),
                self.config.chip.use_dio2_as_rfswitch() as u8,
            ];
            self.intf.write(&cmd, false).await?;
        }

        // DIO3 acting as TCXO controller (default is DIO3 as IRQ)
        if let Some(voltage) = self.config.tcxo_ctrl {
            // When TCXO is used, XOSC_START_ERR flag is raised at POR or at
            // wake-up from Sleep mode in cold-start condition.
            // This is an expected behaviour since chip is not yet aware of being
            // clocked by TCXO and therefore this should be initially cleared manually.
            let mut buf = [0u8; 2];
            let _ = self
                .intf
                .read_with_status(&[OpCode::ClearDeviceErrors.value()], &mut buf)
                .await?;

            // Each unit is 15.625uS (which is 1/64th ms); round up so the chip never gets less
            // than the board budgeted
            let timeout = (self.config.tcxo_wakeup_us * 8).div_ceil(125);
            let op_code_and_tcxo_control = [
                OpCode::SetTCXOMode.value(),
                voltage.value() & 0x07,
                Self::timeout_1(timeout),
                Self::timeout_2(timeout),
                Self::timeout_3(timeout),
            ];
            self.intf.write(&op_code_and_tcxo_control, false).await?;
            // Re-run calibration now that chip knows that it's running from TCXO
            self.intf
                .write(&[OpCode::Calibrate.value(), 0b0111_1111], false)
                .await?;
            self.intf.iv.wait_on_busy().await?;
        }

        // Enable LoRa packet engine...
        self.intf
            .write(&[OpCode::SetPacketType.value(), PacketType::LoRa.value()], false)
            .await?;
        // ...and network syncword
        let word = convert_sync_word(sync_word);
        let lora_syncword_set = [
            OpCode::WriteRegister.value(),
            Register::LoRaSyncword.addr1(),
            Register::LoRaSyncword.addr2(),
        ];
        self.intf.write_with_payload(&lora_syncword_set, &word, false).await?;

        self.set_tx_rx_buffer_base_address(0, 0).await?;
        // Update register list to support warm starts from sleep mode
        self.update_retention_list().await?;

        // Without this bit, a strong signal near the channel can lock the receiver gain at a low value
        if self.config.chip.has_agc_lockup() {
            let val = self.reg_r_8(Register::RxAgc).await?;
            self.reg_w_8(Register::RxAgc, val | 0x01).await?;
        }
        self.configured = true;
        // The fallback mode after a reset or a cold sleep is STDBY_RC
        if self.standby == StandbyMode::XOSC {
            self.write_fallback_mode().await?;
        }
        Ok(())
    }

    fn create_modulation_params(
        &self,
        spreading_factor: SpreadingFactor,
        bandwidth: Bandwidth,
        coding_rate: CodingRate,
        frequency_in_hz: u32,
    ) -> Result<ModulationParams, RadioError> {
        // Parameter validation
        spreading_factor_value(spreading_factor)?;
        bandwidth_value(bandwidth)?;
        coding_rate_value(coding_rate)?;
        if ((bandwidth == Bandwidth::_250KHz) || (bandwidth == Bandwidth::_500KHz)) && (frequency_in_hz < 400_000_000) {
            return Err(RadioError::InvalidBandwidthForFrequency);
        }

        // LDRO turns on once the symbol reaches 16 ms, the auto rule RadioLib radios share; both
        // ends of a link must agree on it for the payload to decode
        let low_data_rate_optimize = u8::from((1u32 << spreading_factor.factor()) * 1000 >= 16 * bandwidth.hz());
        Ok(ModulationParams {
            spreading_factor,
            bandwidth,
            coding_rate,
            low_data_rate_optimize,
            frequency_in_hz,
        })
    }

    fn create_packet_params(
        &self,
        mut preamble_length: u16,
        implicit_header: bool,
        payload_length: u8,
        crc_on: bool,
        iq_inverted: bool,
        modulation_params: &ModulationParams,
    ) -> Result<PacketParams, RadioError> {
        if ((modulation_params.spreading_factor == SpreadingFactor::_5)
            || (modulation_params.spreading_factor == SpreadingFactor::_6))
            && (preamble_length < 12)
        {
            preamble_length = 12;
        }

        Ok(PacketParams {
            preamble_length,
            implicit_header,
            payload_length,
            crc_on,
            iq_inverted,
        })
    }

    async fn reset(&mut self, delay: &mut impl DelayNs) -> Result<(), RadioError> {
        self.configured = false;
        self.intf.iv.reset(delay).await
    }

    // Wakeup the radio if it is in Sleep or ReceiveDutyCycle mode, otherwise ensure it is not busy
    async fn ensure_ready(&mut self, mode: RadioMode) -> Result<(), RadioError> {
        match mode {
            RadioMode::Sleep | RadioMode::Receive(RxMode::DutyCycle(_)) => {
                let op_code_and_null = [OpCode::GetStatus.value(), 0x00u8];
                self.intf.write(&op_code_and_null, false).await?;
            }
            _ => self.intf.iv.wait_on_busy().await?,
        }
        Ok(())
    }

    async fn set_standby(&mut self) -> Result<(), RadioError> {
        let mode = if self.configured { self.standby } else { StandbyMode::RC };
        self.write_standby(mode).await?;
        self.intf.iv.disable_rf_switch().await
    }

    async fn set_xosc_standby(&mut self, on: bool) -> Result<(), RadioError> {
        self.standby = if on { StandbyMode::XOSC } else { StandbyMode::RC };
        // `init_lora` writes the fallback mode after a reset or a cold sleep
        if self.configured {
            self.write_fallback_mode().await?;
        }
        Ok(())
    }

    async fn set_sleep(&mut self, warm_start_if_possible: bool, delay: &mut impl DelayNs) -> Result<(), RadioError> {
        // SetSleep is permitted only in standby (DS 13.1.1), and STDBY_RC does not need a TCXO supply
        self.write_standby(StandbyMode::RC).await?;
        self.intf.iv.disable_rf_switch().await?;
        // A cold sleep loses the TCXO configuration
        self.configured &= warm_start_if_possible;
        let sleep_params = SleepParams {
            wakeup_rtc: false,
            reset: false,
            warm_start: warm_start_if_possible,
        };
        let op_code_and_sleep_params = [OpCode::SetSleep.value(), sleep_params.value()];
        self.intf.write(&op_code_and_sleep_params, true).await?;
        delay.delay_ms(2).await;

        Ok(())
    }

    async fn set_tx_rx_buffer_base_address(
        &mut self,
        tx_base_addr: usize,
        rx_base_addr: usize,
    ) -> Result<(), RadioError> {
        if tx_base_addr > 255 || rx_base_addr > 255 {
            return Err(RadioError::InvalidBaseAddress(tx_base_addr, rx_base_addr));
        }
        let op_code_and_base_addrs = [
            OpCode::SetBufferBaseAddress.value(),
            tx_base_addr as u8,
            rx_base_addr as u8,
        ];
        self.intf.write(&op_code_and_base_addrs, false).await
    }

    // Set parameters associated with power for a send operation.
    // The OCP ceiling is written by set_pa_config()
    //   output_power            desired RF output power (dBm)
    //   mdltn_params            needed for a power vs channel frequency validation
    //   is_tx_prep              indicates which ramp up time to use
    async fn set_tx_power_and_ramp_time(
        &mut self,
        output_power: i32,
        mdltn_params: Option<&ModulationParams>,
        is_tx_prep: bool,
    ) -> Result<(), RadioError> {
        let tx_params_power;
        let ramp_time = match is_tx_prep {
            true => RampTime::Ramp40Us,   // for instance, prior to TX or CAD
            false => RampTime::Ramp200Us, // for instance, on initialization
        };

        match self.config.chip.get_device_sel() {
            DeviceSel::LowPowerPA => {
                const LOW_POWER_MIN: i32 = -17;
                const LOW_POWER_MAX: i32 = 15;
                // Clamp power between [-17, 15] dBm
                let txp = output_power.clamp(LOW_POWER_MIN, LOW_POWER_MAX);

                if txp == 15 {
                    if let Some(m_p) = mdltn_params {
                        if m_p.frequency_in_hz < 400_000_000 {
                            return Err(RadioError::InvalidOutputPowerForFrequency);
                        }
                    }
                }

                // For SX1261:
                // if f < 400 MHz, paDutyCycle should not be higher than 0x04,
                // if f > 400 Mhz, paDutyCycle should not be higher than 0x07.
                // From Table 13-21: PA Operating Modes with Optimal Settings
                match txp {
                    LOW_POWER_MAX => {
                        self.set_pa_config(0x06, 0x00, DeviceSel::LowPowerPA).await?;
                        tx_params_power = 14;
                    }
                    11..=14 => {
                        self.set_pa_config(0x04, 0x00, DeviceSel::LowPowerPA).await?;
                        tx_params_power = txp as u8;
                    }
                    // 10 and less
                    LOW_POWER_MIN..=10 => {
                        self.set_pa_config(0x01, 0x00, DeviceSel::LowPowerPA).await?;
                        // table indicates 10 dBm => txp = 13, therefore we add 3 to values below 10
                        tx_params_power = txp as u8 + 3;
                    }
                    _ => unreachable!("Invalid output power value for low power PA!"),
                }
            }
            DeviceSel::HighPowerPA => {
                const HIGH_POWER_MIN: i32 = -9;
                const HIGH_POWER_MAX: i32 = 22;
                // Clamp power between [-9, 22] dBm
                let txp = output_power.clamp(HIGH_POWER_MIN, HIGH_POWER_MAX);

                // Provide better resistance of the SX1262 Tx to antenna mismatch
                // Bits 4-1 must be set to `1111`
                let tx_clamp_val = self.reg_r_8(Register::TxClampCfg).await?;
                self.reg_w_8(Register::TxClampCfg, tx_clamp_val | 0b11110).await?;

                // From Table 13-21: PA Operating Modes with Optimal Settings
                match txp {
                    21..=HIGH_POWER_MAX => {
                        self.set_pa_config(0x04, 0x07, DeviceSel::HighPowerPA).await?;
                        tx_params_power = 22;
                    }
                    18..=20 => {
                        self.set_pa_config(0x03, 0x05, DeviceSel::HighPowerPA).await?;
                        // table indicates 20 dBm => txp = 22, therefore we add 2 to this range
                        tx_params_power = txp as u8 + 2;
                    }
                    15..=17 => {
                        self.set_pa_config(0x02, 0x03, DeviceSel::HighPowerPA).await?;
                        // table indicates 17 dBm => txp = 22, therefore we add 5 to this range
                        tx_params_power = txp as u8 + 5;
                    }
                    HIGH_POWER_MIN..=14 => {
                        self.set_pa_config(0x02, 0x02, DeviceSel::HighPowerPA).await?;
                        // table indicates 14 dBm => txp = 22, therefore we should add 8 to this range
                        // no offset is added here, following the reference driver
                        // https://github.com/STMicroelectronics/STM32CubeWL/blob/139e8d28bcec6af78dec8b52a9b9f9057868cc2e/Middlewares/Third_Party/SubGHz_Phy/stm32_radio_driver/radio_driver.c#L675
                        tx_params_power = txp as u8;
                    }
                    _ => {
                        unreachable!("Invalid output power value for high power PA!")
                    }
                }
            }
        }
        let op_code_and_tx_params = [OpCode::SetTxParams.value(), tx_params_power, ramp_time.value()];
        self.intf.write(&op_code_and_tx_params, false).await
    }

    async fn set_modulation_params(&mut self, mdltn_params: &ModulationParams) -> Result<(), RadioError> {
        let spreading_factor_val = spreading_factor_value(mdltn_params.spreading_factor)?;
        let bandwidth_val = bandwidth_value(mdltn_params.bandwidth)?;
        let coding_rate_val = coding_rate_value(mdltn_params.coding_rate)?;
        debug!(
            "sf = {}, bw = {}, cr = {}",
            spreading_factor_val, bandwidth_val, coding_rate_val
        );
        let op_code_and_mod_params = [
            OpCode::SetModulationParams.value(),
            spreading_factor_val,
            bandwidth_val,
            coding_rate_val,
            mdltn_params.low_data_rate_optimize,
        ];
        self.intf.write(&op_code_and_mod_params, false).await?;

        // From 15.1 DS.SX1261-2.W.APP, Rev2.2 Dec 2024
        // Modulation Quality with 500kHz LoRa Bandwidth
        //
        // Before any packet transmission, bit #2 at address 0x0889 shall be set to:
        // * 0 if the LoRa BW = 500kHz
        // * 1 for any other LoRa BW or any (G)FSK configuration
        let mod_val = self.reg_r_8(Register::TxModulation).await?;
        if mdltn_params.bandwidth == Bandwidth::_500KHz {
            self.reg_w_8(Register::TxModulation, mod_val & 0xfb).await
        } else {
            self.reg_w_8(Register::TxModulation, mod_val | 0b100).await
        }
    }

    async fn set_packet_params(&mut self, pkt_params: &PacketParams) -> Result<(), RadioError> {
        let op_code_and_pkt_params = [
            OpCode::SetPacketParams.value(),
            ((pkt_params.preamble_length >> 8) & 0xFF) as u8,
            (pkt_params.preamble_length & 0xFF) as u8,
            pkt_params.implicit_header as u8,
            pkt_params.payload_length,
            pkt_params.crc_on as u8,
            pkt_params.iq_inverted as u8,
        ];
        self.intf.write(&op_code_and_pkt_params, false).await?;

        // From 15.4 DS.SX1261-2.W.APP, Rev2.2 Dec 2024
        // Optimizing the Inverted IQ Operation
        //
        // When exchanging LoRa packets with inverted IQ polarity,
        // some packet losses may be observed for longer packets.
        let val = self.reg_r_8(Register::IQPolarity).await?;
        if pkt_params.iq_inverted {
            self.reg_w_8(Register::IQPolarity, val & 0xfb).await
        } else {
            self.reg_w_8(Register::IQPolarity, val | 0b100).await
        }
    }

    // Calibrate the image rejection based on the given frequency
    async fn calibrate_image(&mut self, frequency_in_hz: u32) -> Result<(), RadioError> {
        let mut cal_freq = [0x00u8, 0x00u8];

        if frequency_in_hz > 900000000 {
            cal_freq[0] = 0xE1;
            cal_freq[1] = 0xE9;
        } else if frequency_in_hz > 850000000 {
            cal_freq[0] = 0xD7;
            cal_freq[1] = 0xDB;
        } else if frequency_in_hz > 770000000 {
            cal_freq[0] = 0xC1;
            cal_freq[1] = 0xC5;
        } else if frequency_in_hz > 460000000 {
            cal_freq[0] = 0x75;
            cal_freq[1] = 0x81;
        } else if frequency_in_hz > 425000000 {
            cal_freq[0] = 0x6B;
            cal_freq[1] = 0x6F;
        } else {
            // No band covers below 425 MHz, so a null-range command would miscalibrate. Skip it
            return Ok(());
        }

        // Calibration starts in STDBY_RC (DS 13.1.12)
        if self.standby == StandbyMode::XOSC {
            self.write_standby(StandbyMode::RC).await?;
        }
        let op_code_and_cal_freq = [OpCode::CalibrateImage.value(), cal_freq[0], cal_freq[1]];
        self.intf.write(&op_code_and_cal_freq, false).await
    }

    async fn set_channel(&mut self, frequency_in_hz: u32) -> Result<(), RadioError> {
        debug!("channel = {}", frequency_in_hz);
        let freq_in_pll_steps = Self::convert_freq_in_hz_to_pll_step(frequency_in_hz);
        let op_code_and_pll_steps = [
            OpCode::SetRFFrequency.value(),
            ((freq_in_pll_steps >> 24) & 0xFF) as u8,
            ((freq_in_pll_steps >> 16) & 0xFF) as u8,
            ((freq_in_pll_steps >> 8) & 0xFF) as u8,
            (freq_in_pll_steps & 0xFF) as u8,
        ];
        self.intf.write(&op_code_and_pll_steps, false).await
    }

    async fn set_payload(&mut self, payload: &[u8]) -> Result<(), RadioError> {
        let op_code_and_offset = [OpCode::WriteBuffer.value(), 0x00u8];
        self.intf.write_with_payload(&op_code_and_offset, payload, false).await
    }

    async fn do_tx(&mut self) -> Result<(), RadioError> {
        self.intf.iv.enable_rf_switch_tx().await?;

        // Disable timeout
        let cmd = [
            OpCode::SetTx.value(),
            Self::timeout_1(0),
            Self::timeout_2(0),
            Self::timeout_3(0),
        ];
        self.intf.write(&cmd, false).await
    }

    async fn do_rx(&mut self, rx_mode: RxMode) -> Result<(), RadioError> {
        self.intf.iv.enable_rf_switch_rx().await?;

        // Stop the Rx timer on preamble detection -- except in duty cycle, where the timer must
        // keep running so a false preamble detection re-enters the sniff loop instead of holding
        // the chip in RX indefinitely (the restarted 2*rxPeriod+sleepPeriod timeout, DS 13.1.7)
        let stop_on_preamble = !matches!(rx_mode, RxMode::DutyCycle(_)) as u8;
        let op_code_and_flag = [OpCode::SetStopRxTimerOnPreamble.value(), stop_on_preamble];
        self.intf.write(&op_code_and_flag, false).await?;

        let num_symbols = match rx_mode {
            RxMode::DutyCycle(_) | RxMode::Continuous => 0,
            RxMode::Single(n) => n,
        };
        self.set_lora_symbol_num_timeout(num_symbols).await?;

        let val = if self.config.rx_boost { 0x96 } else { 0x94 };
        self.reg_w_8(Register::RxGain, val).await?;

        match rx_mode {
            RxMode::DutyCycle(args) => {
                // `SetRxDutyCycle` saves the context for its sleep periods when it is sent in STDBY_RC (DS 13.1.7)
                if self.standby == StandbyMode::XOSC {
                    self.write_standby(StandbyMode::RC).await?;
                }
                let (rx_ticks, sleep_ticks) = duty_cycle_ticks(&args);
                let op = [
                    OpCode::SetRxDutyCycle.value(),
                    Self::timeout_1(rx_ticks),
                    Self::timeout_2(rx_ticks),
                    Self::timeout_3(rx_ticks),
                    Self::timeout_1(sleep_ticks),
                    Self::timeout_2(sleep_ticks),
                    Self::timeout_3(sleep_ticks),
                ];
                self.intf.write(&op, false).await
            }
            RxMode::Single(_) => {
                let op = [
                    OpCode::SetRx.value(),
                    Self::timeout_1(0),
                    Self::timeout_2(0),
                    Self::timeout_3(0),
                ];
                self.intf.write(&op, false).await
            }
            RxMode::Continuous => {
                let op = [
                    OpCode::SetRx.value(),
                    Self::timeout_1(RX_CONTINUOUS_TIMEOUT),
                    Self::timeout_2(RX_CONTINUOUS_TIMEOUT),
                    Self::timeout_3(RX_CONTINUOUS_TIMEOUT),
                ];
                self.intf.write(&op, false).await
            }
        }
    }

    async fn get_rx_payload(
        &mut self,
        rx_pkt_params: &PacketParams,
        receiving_buffer: &mut [u8],
    ) -> Result<u8, RadioError> {
        let (rx_len, offset) = {
            let mut buf = [0x00u8; 2];
            let op_code = [OpCode::GetRxBufferStatus.value()];
            let status = self.intf.read_with_status(&op_code, &mut buf).await?;
            if OpStatusErrorMask::is_error(status) {
                return Err(RadioError::OpError(status));
            }
            (buf[0], buf[1])
        };

        let payload_length = if rx_pkt_params.implicit_header {
            self.reg_r_8(Register::PayloadLength).await?
        } else {
            // The receiver follows the header's CRC flag, so a header without one leaves the
            // payload unchecked and raises no CrcErr, and such a frame is dropped as a CRC failure.
            if self.reg_r_8(Register::LoRaCrcConfigRx).await? & 0x10 == 0 {
                return Err(RadioError::CrcMismatch);
            }
            rx_len
        };

        if (payload_length as usize) > receiving_buffer.len() {
            return Err(RadioError::PayloadSizeMismatch(
                payload_length as usize,
                receiving_buffer.len(),
            ));
        }
        self.intf
            .read(
                &[OpCode::ReadBuffer.value(), offset, 0x00u8],
                &mut receiving_buffer[..payload_length as usize],
            )
            .await?;
        Ok(payload_length)
    }

    async fn get_rx_packet_status(&mut self) -> Result<PacketStatus, RadioError> {
        let op_code = [OpCode::GetPacketStatus.value()];
        let mut pkt_status = [0x00u8; 3];
        let read_status = self.intf.read_with_status(&op_code, &mut pkt_status).await?;
        if OpStatusErrorMask::is_error(read_status) {
            return Err(RadioError::OpError(read_status));
        }
        // check this ???
        let rssi = ((-(pkt_status[0] as i32)) >> 1) as i16;
        let snr = (((pkt_status[1] as i8) + 2) >> 2) as i16;
        let _signal_rssi = ((-(pkt_status[2] as i32)) >> 1) as i16; // unused currently

        Ok(PacketStatus { rssi, snr })
    }

    async fn get_rssi(&mut self) -> Result<i16, RadioError> {
        let op_code = [OpCode::GetRSSIInst.value()];
        let mut response = [0x00u8; 1];
        let read_status = self.intf.read_with_status(&op_code, &mut response).await?;
        if OpStatusErrorMask::is_error(read_status) {
            return Err(RadioError::OpError(read_status));
        }
        let rssi = ((-(response[0] as i32)) >> 1) as i16;
        Ok(rssi)
    }

    async fn do_cad(
        &mut self,
        mdltn_params: &ModulationParams,
        det_peak_steps: u8,
        symbols: u8,
    ) -> Result<(), RadioError> {
        self.intf.iv.enable_rf_switch_rx().await?;

        let mut rx_gain_final = 0x94u8;
        // if Rx boosted, set max LNA gain, increase current by ~2mA for around ~3dB in sensitivity
        if self.config.rx_boost {
            rx_gain_final = 0x96u8;
        }

        self.reg_w_8(Register::RxGain, rx_gain_final).await?;

        let cad_symbols = match symbols {
            1 => CADSymbols::_1,
            2 => CADSymbols::_2,
            4 => CADSymbols::_4,
            8 => CADSymbols::_8,
            16 => CADSymbols::_16,
            _ => return Err(RadioError::InvalidConfiguration),
        };
        let spreading_factor_val = spreading_factor_value(mdltn_params.spreading_factor)?;
        // `det_peak_steps` raises the peak above the base to desensitize CAD in a noisy environment
        let det_peak = cad_det_peak_base(spreading_factor_val, mdltn_params.bandwidth.hz(), symbols)
            .saturating_add(det_peak_steps)
            .max(CAD_DET_PEAK_MIN)
            .min(CAD_DET_PEAK_MAX);
        let op_code_and_cad_params = [
            OpCode::SetCADParams.value(),
            cad_symbols.value(),
            det_peak,
            10u8,   // minimum symbol recognition
            0x00u8, // CAD exit mode without listen-before-send or subsequent receive processing
            0x00u8, // no timeout
            0x00u8,
            0x00u8,
        ];
        self.intf.write(&op_code_and_cad_params, false).await?;

        let op_code_for_set_cad = [OpCode::SetCAD.value()];
        self.intf.write(&op_code_for_set_cad, false).await
    }

    // Set the IRQ mask and DIO masks
    async fn set_irq_params(&mut self, radio_mode: Option<RadioMode>) -> Result<(), RadioError> {
        let mut irq_mask: u16 = IrqMask::None.value();
        let mut dio1_mask: u16 = IrqMask::None.value();
        let dio2_mask: u16 = IrqMask::None.value();
        let dio3_mask: u16 = IrqMask::None.value();

        match radio_mode {
            Some(RadioMode::Standby) => {
                irq_mask = IrqMask::All.value();
                dio1_mask = IrqMask::All.value();
            }
            Some(RadioMode::Transmit) => {
                irq_mask = IrqMask::TxDone.value() | IrqMask::RxTxTimeout.value();
                dio1_mask = IrqMask::TxDone.value() | IrqMask::RxTxTimeout.value();
            }
            Some(RadioMode::Receive(_)) => {
                irq_mask = IrqMask::All.value();
                dio1_mask = IrqMask::All.value();
            }
            Some(RadioMode::ChannelActivityDetection) => {
                irq_mask = IrqMask::CADDone.value() | IrqMask::CADActivityDetected.value();
                dio1_mask = IrqMask::CADDone.value() | IrqMask::CADActivityDetected.value();
            }
            _ => {}
        }

        let op_code_and_masks = [
            OpCode::CfgDIOIrq.value(),
            ((irq_mask >> 8) & 0x00FF) as u8,
            (irq_mask & 0x00FF) as u8,
            ((dio1_mask >> 8) & 0x00FF) as u8,
            (dio1_mask & 0x00FF) as u8,
            ((dio2_mask >> 8) & 0x00FF) as u8,
            (dio2_mask & 0x00FF) as u8,
            ((dio3_mask >> 8) & 0x00FF) as u8,
            (dio3_mask & 0x00FF) as u8,
        ];
        self.intf.write(&op_code_and_masks, false).await
    }

    async fn set_tx_continuous_wave_mode(&mut self) -> Result<(), RadioError> {
        self.intf.iv.enable_rf_switch_tx().await?;

        let op_code = [OpCode::SetTxContinuousWave.value()];
        self.intf.write(&op_code, false).await
    }

    async fn await_irq(&mut self) -> Result<(), RadioError> {
        self.intf.iv.await_irq().await
    }

    async fn get_irq_state(
        &mut self,
        radio_mode: RadioMode,
        cad_activity_detected: Option<&mut bool>,
    ) -> Result<Option<IrqState>, RadioError> {
        let op_code = [OpCode::GetIrqStatus.value()];
        let mut irq_status = [0x00u8, 0x00u8];
        // Assuming intf.read_with_status is an existing async method that reads the IRQ status
        let read_status = self.intf.read_with_status(&op_code, &mut irq_status).await?;
        let irq_flags = ((irq_status[0] as u16) << 8) | (irq_status[1] as u16);

        if OpStatusErrorMask::is_error(read_status) {
            debug!(
                "process_irq read status error = 0x{:x} in radio mode {}",
                read_status, radio_mode
            );
        }

        debug!(
            "process_irq satisfied: irq_flags = 0x{:x} in radio mode {}",
            irq_flags, radio_mode
        );

        if IrqMask::HeaderValid.is_set(irq_flags) {
            debug!("HeaderValid in radio mode {}", radio_mode);
        }
        if IrqMask::PreambleDetected.is_set(irq_flags) {
            debug!("PreambleDetected in radio mode {}", radio_mode);
        }
        if IrqMask::SyncwordValid.is_set(irq_flags) {
            debug!("SyncwordValid in radio mode {}", radio_mode);
        }

        match radio_mode {
            RadioMode::Transmit => {
                if IrqMask::TxDone.is_set(irq_flags) {
                    return Ok(Some(IrqState::Done));
                }
                if IrqMask::RxTxTimeout.is_set(irq_flags) {
                    return Err(RadioError::TransmitTimeout);
                }
            }
            RadioMode::Receive(_) => {
                if IrqMask::HeaderError.is_set(irq_flags) {
                    debug!("HeaderError in radio mode {}", radio_mode);
                }
                // A CRC failure is not a frame, so it is dropped before RxDone can deliver it
                if IrqMask::CRCError.is_set(irq_flags) {
                    return Err(RadioError::CrcMismatch);
                }
                if IrqMask::RxDone.is_set(irq_flags) {
                    debug!("RxDone in radio mode {}", radio_mode);
                    return Ok(Some(IrqState::Done));
                }
                if IrqMask::RxTxTimeout.is_set(irq_flags) {
                    return Err(RadioError::ReceiveTimeout);
                }
                if IrqMask::PreambleDetected.is_set(irq_flags) || IrqMask::HeaderValid.is_set(irq_flags) {
                    return Ok(Some(IrqState::PreambleReceived));
                }
            }
            RadioMode::ChannelActivityDetection => {
                if IrqMask::CADDone.is_set(irq_flags) {
                    if let Some(detected) = cad_activity_detected {
                        *detected = IrqMask::CADActivityDetected.is_set(irq_flags);
                    }
                    return Ok(Some(IrqState::Done));
                }
            }
            RadioMode::Sleep | RadioMode::Standby | RadioMode::Listen => {
                warn!("IRQ during sleep/standby/listen?");
            }
            RadioMode::FrequencySynthesis => todo!(),
        }

        // If none of the specific conditions are met, return None to indicate no IRQ state change
        Ok(None)
    }

    async fn clear_irq_status(&mut self) -> Result<(), RadioError> {
        let op_code_and_irq_status = [OpCode::ClrIrqStatus.value(), 0xffu8, 0xffu8]; // clear all interrupts
        self.intf.write(&op_code_and_irq_status, false).await
    }

    /// Process the radio IRQ. Log unexpected interrupts.
    /// Packets from other devices can cause unexpected interrupts.
    ///
    /// NB!
    /// Do not await this future in a select branch as interrupting it mid-flow could cause radio
    /// lock up.
    async fn process_irq_event(
        &mut self,
        radio_mode: RadioMode,
        cad_activity_detected: Option<&mut bool>,
        clear_interrupts: bool,
    ) -> Result<Option<IrqState>, RadioError> {
        let irq_state = self.get_irq_state(radio_mode, cad_activity_detected).await;

        if clear_interrupts {
            self.clear_irq_status().await?;
        }

        if let (RadioMode::Receive(RxMode::Single(_) | RxMode::DutyCycle(_)), Ok(Some(IrqState::Done))) =
            (radio_mode, &irq_state)
        {
            self.stop_rtc_timeout().await?;
        }

        irq_state
    }

    async fn set_lora_sync_word(&mut self, sync_word: u8) -> Result<(), RadioError> {
        let lora_syncword_set = [
            OpCode::WriteRegister.value(),
            Register::LoRaSyncword.addr1(),
            Register::LoRaSyncword.addr2(),
        ];
        self.intf
            .write_with_payload(&lora_syncword_set, &convert_sync_word(sync_word), false)
            .await
    }

    async fn check(&mut self, sync_word: u8) -> Result<(), ChipFault> {
        let transfer = |reading: &'static str| move |_: RadioError| ChipFault::Transfer { reading };

        // GetStatus chip mode in bits 6:4, where 0 and 7 are unused and read back from an absent chip
        let mut status = [0u8];
        self.intf
            .read(&[OpCode::GetStatus.value()], &mut status)
            .await
            .map_err(transfer("chip mode"))?;
        let mode = (status[0] >> 4) & 0x07;
        if !(2..=6).contains(&mode) {
            return Err(ChipFault::Unexpected {
                reading: "chip mode",
                read: mode.into(),
                allowed: "0x2 to 0x6 (STBY_RC, STBY_XOSC, FS, RX or TX)",
            });
        }

        let mut packet_type = [0u8];
        self.intf
            .read_with_status(&[OpCode::GetPacketType.value()], &mut packet_type)
            .await
            .map_err(transfer("packet type"))?;
        if packet_type[0] != PacketType::LoRa.value() {
            return Err(ChipFault::Unexpected {
                reading: "packet type",
                read: packet_type[0].into(),
                allowed: "0x1 (LoRa)",
            });
        }

        let mut errors = [0u8; 2];
        self.intf
            .read_with_status(&[OpCode::GetDeviceErrors.value()], &mut errors)
            .await
            .map_err(transfer("device errors"))?;
        let errors = u16::from_be_bytes(errors);
        if errors != 0 {
            return Err(ChipFault::Mismatch {
                reading: "device errors",
                read: errors.into(),
                expected: 0,
            });
        }

        let expected_ocp = self.ocp_value(self.config.chip.get_device_sel());
        let ocp = self.reg_r_8(Register::OCP).await.map_err(transfer("OCP"))?;
        if ocp != expected_ocp {
            return Err(ChipFault::Mismatch {
                reading: "OCP",
                read: ocp.into(),
                expected: expected_ocp.into(),
            });
        }

        let mut word = [0u8; 2];
        self.intf
            .read(
                &[
                    OpCode::ReadRegister.value(),
                    Register::LoRaSyncword.addr1(),
                    Register::LoRaSyncword.addr2(),
                    0,
                ],
                &mut word,
            )
            .await
            .map_err(transfer("sync word"))?;
        let expected_word = convert_sync_word(sync_word);
        if word != expected_word {
            return Err(ChipFault::Mismatch {
                reading: "sync word",
                read: u16::from_be_bytes(word).into(),
                expected: u16::from_be_bytes(expected_word).into(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    // -17 (0xEF) to +14 (0x0E) dBm by step of 1 dB if low power PA is selected
    // -9 (0xF7) to +22 (0x16) dBm by step of 1 dB if high power PA is selected
    fn power_level_negative_value_conversion() {
        let mut i32_val: i32 = -17;
        assert_eq!(i32_val as u8, 0xefu8);
        i32_val = -9;
        assert_eq!(i32_val as u8, 0xf7u8);
    }

    #[test]
    fn test_convert_sync_word() {
        // sx126x 0x3444 corresponds to sx127 0x34
        assert_eq!(convert_sync_word(0x34), [0x34, 0x44]);

        // sx126x 0x1424 corresponds to sx127 0x12
        assert_eq!(convert_sync_word(0x12), [0x14, 0x24]);
    }

    // Duty-cycle windows in 15.625 µs ticks: rx must round up, sleep down, both fit 24 bits
    #[test]
    fn duty_cycle_ticks_round_rx_up_and_sleep_down() {
        // 16386 µs / 15.625 µs = 1048.704 ticks
        let split = DutyCycleParams {
            rx_us: 16_386,
            sleep_us: 16_386,
        };
        assert_eq!(duty_cycle_ticks(&split), (1049, 1048));
        // 1000 µs is exactly 64 ticks either way
        let exact = DutyCycleParams {
            rx_us: 1_000,
            sleep_us: 1_000,
        };
        assert_eq!(duty_cycle_ticks(&exact), (64, 64));
        let capped = DutyCycleParams {
            rx_us: u32::MAX,
            sleep_us: u32::MAX,
        };
        assert_eq!(duty_cycle_ticks(&capped), (0xFF_FFFF, 0xFF_FFFF));
    }
}
