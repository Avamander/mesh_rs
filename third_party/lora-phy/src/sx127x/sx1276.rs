use crate::mod_params::{ModulationParams, PacketParams, RadioError};
use crate::mod_traits::InterfaceVariant;
use crate::sx127x::radio_kind_params::{
    coding_rate_denominator_value, spreading_factor_value, OcpTrim, PaConfig, PaDac, RampTime, Register, Sx127xVariant,
};
use crate::sx127x::{
    pll_step_to_freq, Sx127x, SX1276_RF_MID_BAND_THRESH, SX1276_RSSI_OFFSET_HF, SX1276_RSSI_OFFSET_LF,
};
use embedded_hal_async::spi::SpiDevice;
use lora_modulation::Bandwidth;

/// Sx1276 implements the Sx127xVariant trait
pub struct Sx1276;

#[derive(Default)]
pub struct Sx1276Data {
    /// Silicon V1b (RegVersion 0x12), where the LoRa errata workarounds apply
    errata_v1b: bool,
}

impl Sx127xVariant for Sx1276 {
    type Data = Sx1276Data;
    // Silicon V1b reads RegVersion 0x12
    const FULL_REVISION: u8 = 0x1;
    const VERSION_ALLOWED: &'static str = "0x1X (SX1276 full revision 1)";

    async fn init_lora<SPI: SpiDevice<u8>, IV: InterfaceVariant>(
        radio: &mut Sx127x<SPI, IV, Self>,
        _sync_word: u8,
    ) -> Result<(), RadioError> {
        let chip_version = radio.read_register(Register::RegVersion).await?;
        debug!("Detected sx1276 v{}", chip_version);

        // The errata note describes silicon V1b, which reports RegVersion 0x12
        radio.data.errata_v1b = chip_version == 0x12;

        Ok(())
    }

    fn bandwidth_value(bw: Bandwidth) -> Result<u8, RadioError> {
        match bw {
            Bandwidth::_7KHz => Ok(0x00),
            Bandwidth::_10KHz => Ok(0x01),
            Bandwidth::_15KHz => Ok(0x02),
            Bandwidth::_20KHz => Ok(0x03),
            Bandwidth::_31KHz => Ok(0x04),
            Bandwidth::_41KHz => Ok(0x05),
            Bandwidth::_62KHz => Ok(0x06),
            Bandwidth::_125KHz => Ok(0x07),
            Bandwidth::_250KHz => Ok(0x08),
            Bandwidth::_500KHz => Ok(0x09),
            // 2.4 GHz widths; this is a sub-GHz modem
            Bandwidth::_203KHz | Bandwidth::_406KHz | Bandwidth::_812KHz | Bandwidth::_1625KHz => {
                Err(RadioError::UnavailableBandwidth)
            }
        }
    }

    fn reg_txco() -> Register {
        Register::RegTcxoSX1276
    }

    async fn set_tx_power<SPI: SpiDevice<u8>, IV: InterfaceVariant>(
        radio: &mut Sx127x<SPI, IV, Self>,
        p_out: i32,
        tx_boost: bool,
    ) -> Result<(), RadioError> {
        let pa_reg = Register::RegPaDacSX1276;
        if tx_boost {
            // Output via PA_BOOST: [2, 20] dBm
            let txp = p_out.clamp(2, 20);

            // OutputPower = Pout - 2, or Pout - 5 above 17 dBm where PaDac drives the +20 dBm boost
            let output_power: i32 = if txp > 17 { txp - 5 } else { txp - 2 };

            if txp > 17 {
                radio.write_register(pa_reg, PaDac::_20DbmOn.value()).await?;
                radio.set_ocp(OcpTrim::_240Ma).await?;
            } else {
                radio.write_register(pa_reg, PaDac::_20DbmOff.value()).await?;
                radio.set_ocp(OcpTrim::_100Ma).await?;
            }
            radio
                .write_register(Register::RegPaConfig, PaConfig::PaBoost.value() | (output_power as u8))
                .await?;
        } else {
            // Clamp output: [-4, 14] dBm
            let txp = p_out.clamp(-4, 14);

            // Pmax=10.8+0.6*MaxPower, where MaxPower is set below as 7 and therefore Pmax is 15
            // Pout=Pmax-(15-OutputPower)
            let output_power: i32 = txp;

            radio.write_register(pa_reg, PaDac::_20DbmOff.value()).await?;
            radio.set_ocp(OcpTrim::_100Ma).await?;
            radio
                .write_register(
                    Register::RegPaConfig,
                    PaConfig::MaxPower7NoPaBoost.value() | (output_power as u8),
                )
                .await?;
        }
        Ok(())
    }

    fn ramp_value(ramp_time: RampTime) -> u8 {
        // Sx1276 - default: 0x09
        // [4]: reserved (0x00)
        ramp_time as u8
    }

    async fn set_modulation_params<SPI: SpiDevice<u8>, IV: InterfaceVariant>(
        radio: &mut Sx127x<SPI, IV, Self>,
        mdltn_params: &ModulationParams,
    ) -> Result<(), RadioError> {
        let bw_val = Self::bandwidth_value(mdltn_params.bandwidth)?;
        let sf_val = spreading_factor_value(mdltn_params.spreading_factor)?;
        let coding_rate_denominator_val = coding_rate_denominator_value(mdltn_params.coding_rate)?;

        let mut config_2 = radio.read_register(Register::RegModemConfig2).await?;
        config_2 = (config_2 & 0x0fu8) | ((sf_val << 4) & 0xf0u8);
        radio.write_register(Register::RegModemConfig2, config_2).await?;

        let mut config_1 = radio.read_register(Register::RegModemConfig1).await?;
        config_1 = (config_1 & 0x0fu8) | (bw_val << 4);
        radio.write_register(Register::RegModemConfig1, config_1).await?;

        let cr = coding_rate_denominator_val - 4;
        config_1 = radio.read_register(Register::RegModemConfig1).await?;
        config_1 = (config_1 & 0xf1u8) | (cr << 1);
        radio.write_register(Register::RegModemConfig1, config_1).await?;

        // Drive only LowDataRateOptimize (bit 3), AgcAutoOn (bit 2) stays on
        let ldro = if mdltn_params.low_data_rate_optimize != 0 {
            0x08u8
        } else {
            0x00u8
        };
        let mut config_3 = radio.read_register(Register::RegModemConfig3).await?;
        config_3 = (config_3 & 0xf7u8) | ldro | 0x04u8;
        radio.write_register(Register::RegModemConfig3, config_3).await?;

        if radio.data.errata_v1b {
            // Errata 2.3: move the IF off DC against a co-channel LoRa signal.
            // AutomaticIFOn (bit 7) is on only at 500 kHz, and below it the chip reads RegIfFreq1/2
            // with the carrier offset by the bandwidth for 41.67 kHz and below.
            let mut detect_optimize = radio.read_register(Register::RegDetectionOptimize).await?;
            if mdltn_params.bandwidth == Bandwidth::_500KHz {
                detect_optimize |= 0x80;
                radio
                    .write_register(Register::RegDetectionOptimize, detect_optimize)
                    .await?;
                radio.frf_offset_hz = 0;
            } else {
                detect_optimize &= 0x7f;
                radio
                    .write_register(Register::RegDetectionOptimize, detect_optimize)
                    .await?;
                let if_freq2: u8 = match mdltn_params.bandwidth {
                    Bandwidth::_7KHz => 0x48,
                    Bandwidth::_10KHz
                    | Bandwidth::_15KHz
                    | Bandwidth::_20KHz
                    | Bandwidth::_31KHz
                    | Bandwidth::_41KHz => 0x44,
                    _ => 0x40,
                };
                radio.write_register(Register::RegIfFreq2, if_freq2).await?;
                radio.write_register(Register::RegIfFreq1, 0x00).await?;
                radio.frf_offset_hz = match mdltn_params.bandwidth {
                    Bandwidth::_7KHz
                    | Bandwidth::_10KHz
                    | Bandwidth::_15KHz
                    | Bandwidth::_20KHz
                    | Bandwidth::_31KHz
                    | Bandwidth::_41KHz => mdltn_params.bandwidth.hz(),
                    _ => 0,
                };
            }

            // Errata 2.1: sensitivity optimization at 500 kHz bandwidth
            if mdltn_params.bandwidth == Bandwidth::_500KHz {
                match mdltn_params.frequency_in_hz {
                    862_000_000..=1_020_000_000 => {
                        radio.write_register(Register::RegHighBwOptimize1, 0x02).await?;
                        radio.write_register(Register::RegHighBwOptimize2, 0x64).await?;
                        return Ok(());
                    }
                    410_000_000..=525_000_000 => {
                        radio.write_register(Register::RegHighBwOptimize1, 0x02).await?;
                        radio.write_register(Register::RegHighBwOptimize2, 0x7f).await?;
                        return Ok(());
                    }
                    _ => {}
                }
            }

            // Every other band or bandwidth resets RegHighBwOptimize1 to 0x03, the chip picks 0x3a
            radio.write_register(Register::RegHighBwOptimize1, 0x03).await?;
        }

        Ok(())
    }

    async fn set_packet_params<SPI: SpiDevice<u8>, IV: InterfaceVariant>(
        radio: &mut Sx127x<SPI, IV, Self>,
        pkt_params: &PacketParams,
    ) -> Result<(), RadioError> {
        let mut config_1 = radio.read_register(Register::RegModemConfig1).await?;

        if pkt_params.implicit_header {
            config_1 |= 0x01u8;
        } else {
            config_1 &= 0xfeu8;
        }
        radio.write_register(Register::RegModemConfig1, config_1).await?;

        let mut config_2 = radio.read_register(Register::RegModemConfig2).await?;
        if pkt_params.crc_on {
            config_2 |= 0x04u8;
        } else {
            config_2 &= 0xfbu8;
        }
        radio.write_register(Register::RegModemConfig2, config_2).await?;
        Ok(())
    }

    async fn rssi_offset<SPI: SpiDevice<u8>, IV: InterfaceVariant>(
        radio: &mut Sx127x<SPI, IV, Self>,
    ) -> Result<i16, RadioError> {
        let frequency_in_hz = {
            // TODO: Keep frequency in radio settings?
            let msb = radio.read_register(Register::RegFrfMsb).await? as u32;
            let mid = radio.read_register(Register::RegFrfMid).await? as u32;
            let lsb = radio.read_register(Register::RegFrfLsb).await? as u32;

            pll_step_to_freq((msb << 16) + (mid << 8) + lsb)
        };

        if frequency_in_hz > SX1276_RF_MID_BAND_THRESH {
            Ok(SX1276_RSSI_OFFSET_HF)
        } else {
            Ok(SX1276_RSSI_OFFSET_LF)
        }
    }

    async fn set_tx_continuous_wave_mode<SPI: SpiDevice<u8>, IV: InterfaceVariant>(
        radio: &mut Sx127x<SPI, IV, Self>,
    ) -> Result<(), RadioError> {
        radio.intf.iv.enable_rf_switch_tx().await?;
        let pa_config = radio.read_register(Register::RegPaConfig).await?;
        let new_pa_config = pa_config | 0b1000_0000;
        radio.write_register(Register::RegPaConfig, new_pa_config).await?;
        radio.write_register(Register::RegOpMode, 0b1000_0011).await?;
        let modem_config = radio.read_register(Register::RegModemConfig2).await?;
        let new_modem_config = modem_config | 0b0000_1000;
        radio
            .write_register(Register::RegModemConfig2, new_modem_config)
            .await?;
        Ok(())
    }
}
