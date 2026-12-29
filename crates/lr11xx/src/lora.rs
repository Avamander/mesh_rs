//! [`lora_phy`] [`RadioKind`] implementation for [`Lr11xxRadio`], pairing the device with its IRQ
//! line.
//!
//! Upstream 0.1.0 left nine methods as `todo!()` because lora-phy 3.0.1's parameter structs were crate-private.
//! This implementation targets the pinned lora-rs Git revision and follows the in-tree SX126x implementation.
//! The wrapper is necessary because [`Lr11xx`] holds only the BUSY pin, while `await_irq` also needs the interrupt
//! line.

use crate::{Error, Lr11xx, cad, ops};
use arbitrary_int::{Number, u24};
use embedded_hal::digital::InputPin;
use embedded_hal_async::{digital::Wait, spi::SpiDevice};
use lora_phy::{
    RxMode,
    mod_params::{
        Bandwidth, ChipFault, CodingRate, DutyCycleParams, ModulationParams, PacketParams, PacketStatus, RadioError,
        RadioMode, SpreadingFactor,
    },
    mod_traits::{IrqState, RadioKind},
};

impl From<Error> for lora_phy::mod_params::RadioError {
    fn from(value: Error) -> Self {
        match value {
            Error::Fail => Self::OpError(0xff),
            Error::Processing => Self::OpError(0xfe),
            Error::Bootloader => Self::Reset,
            Error::Spi(_kind) => Self::SPI,
            Error::Busy(_kind) => Self::Busy,
            Error::Value => Self::OpError(0xfd),
            Error::Timeout => Self::Busy,
        }
    }
}

impl TryFrom<Bandwidth> for ops::LoRaBandwidth {
    type Error = Error;
    fn try_from(value: Bandwidth) -> Result<Self, Self::Error> {
        match value {
            Bandwidth::_62KHz => Ok(Self::KHz62),
            Bandwidth::_125KHz => Ok(Self::KHz125),
            Bandwidth::_250KHz => Ok(Self::KHz250),
            Bandwidth::_500KHz => Ok(Self::KHz500),
            Bandwidth::_203KHz => Ok(Self::KHz203),
            Bandwidth::_406KHz => Ok(Self::KHz406),
            Bandwidth::_812KHz => Ok(Self::KHz812),
            // 1625 kHz is an SX128x width the LR11xx modem has no code for
            _ => Err(Error::Value),
        }
    }
}

impl From<CodingRate> for ops::CodingRate {
    fn from(value: CodingRate) -> Self {
        match value {
            CodingRate::_4_5 => Self::Short45,
            CodingRate::_4_6 => Self::Short46,
            CodingRate::_4_7 => Self::Short47,
            CodingRate::_4_8 => Self::Short48,
        }
    }
}

impl From<SpreadingFactor> for ops::SpreadingFactor {
    fn from(value: SpreadingFactor) -> Self {
        match value {
            SpreadingFactor::_5 => Self::SF5,
            SpreadingFactor::_6 => Self::SF6,
            SpreadingFactor::_7 => Self::SF7,
            SpreadingFactor::_8 => Self::SF8,
            SpreadingFactor::_9 => Self::SF9,
            SpreadingFactor::_10 => Self::SF10,
            SpreadingFactor::_11 => Self::SF11,
            SpreadingFactor::_12 => Self::SF12,
        }
    }
}

impl TryFrom<DutyCycleParams> for ops::RxDutyCycle {
    type Error = Error;
    /// µs to the chip's 32.768 kHz RTC steps: rx rounds up so the window still covers the symbols
    /// it was sized for, sleep rounds down so the next window opens in time.
    fn try_from(value: DutyCycleParams) -> Result<Self, Self::Error> {
        let cap = |steps: u64| u24::new(u32::try_from(steps).unwrap_or(0xFF_FFFF).min(0xFF_FFFF));
        let rx = cap((u64::from(value.rx_us) * 512).div_ceil(15_625));
        let sleep = cap(u64::from(value.sleep_us) * 512 / 15_625);
        Ok(Self::builder()
            .with_rx_period(rx)
            .with_sleep_period(sleep)
            .with_cad(false)
            .build())
    }
}

impl From<ops::LoRaPacketStatus> for PacketStatus {
    fn from(value: ops::LoRaPacketStatus) -> Self {
        Self {
            rssi: -(i16::from(value.rssi())) / 2,
            snr: (value.snr() as i16 + 2) >> 2,
        }
    }
}

impl TryFrom<ops::ChipMode> for RadioMode {
    type Error = RadioError;
    fn try_from(value: ops::ChipMode) -> Result<Self, Self::Error> {
        match value {
            ops::ChipMode::Sleep => Ok(Self::Sleep),
            ops::ChipMode::StandbyRc | ops::ChipMode::StandbyExt => Ok(Self::Standby),
            ops::ChipMode::Fs => Ok(Self::FrequencySynthesis),
            ops::ChipMode::Rx => Ok(Self::Receive(RxMode::Continuous)),
            ops::ChipMode::Tx => Ok(Self::Transmit),
            ops::ChipMode::WifiGnss => Err(RadioError::InvalidRadioMode),
        }
    }
}

/// A board's antenna-switch truth table, one mask per radio mode with bit 0 meaning DIO5, the
/// order a schematic or a vendor variant header states it in.
pub struct RfSwitchTable {
    /// DIOs the switch uses, with the rest left as ordinary GPIO
    pub enable: u8,
    pub standby: u8,
    pub rx: u8,
    pub tx: u8,
    /// High-power PA path, selected whenever the high-power PA is active
    pub tx_hp: u8,
    /// The RFIO_HF path, driven whenever the carrier puts the chip on the high-frequency PA.
    /// A board with no 2.4 GHz front end leaves it at 0.
    pub tx_hf: u8,
    /// GNSS scanning, which only the LR1110 does
    pub gnss: u8,
    /// Wi-Fi scanning, which only the LR1110 does and is its sole use of the 2.4 GHz path.
    /// The LR1121 marks both these arguments RFU and receives on the `rx` row in either band.
    pub wifi: u8,
}

impl RfSwitchTable {
    #[must_use]
    pub fn config(&self) -> ops::RfSwitchConfig {
        let mask = ops::RfSwitch::new_with_raw_value;
        ops::RfSwitchConfig::default()
            .with_enable(mask(self.enable))
            .with_standby(mask(self.standby))
            .with_rx(mask(self.rx))
            .with_tx(mask(self.tx))
            .with_tx_hp(mask(self.tx_hp))
            .with_tx_hf(mask(self.tx_hf))
            .with_gnss(mask(self.gnss))
            .with_wifi(mask(self.wifi))
    }
}

/// A TCXO wired to VTCXO.
/// The chip raises `HF_XOSC_START_ERR` if 32 MHz has not appeared by the end of the allowance, so a board that starts
/// slowly needs a longer one.
pub struct Tcxo {
    pub tune: ops::TcxoTune,
    /// Start-up allowance in 30.52 us steps
    pub startup_steps: u32,
}

impl Tcxo {
    /// A start-up allowance in microseconds as 32.768 kHz steps, rounded up so the chip is never
    /// given less time than budgeted.
    #[must_use]
    pub const fn steps_from_us(wake_us: u32) -> u32 {
        ((wake_us as u64 * 32_768).div_ceil(1_000_000)) as u32
    }
}

/// Sub-GHz PA selection of a board
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SubGhzPa {
    /// The low-power PA up to +14 dBm and the high-power PA above, for a board with both outputs connected
    #[default]
    ByPower,
    /// The high-power PA at every power, for a board or module without a connected `RFO_LP_LF` output
    HighPower,
}

/// Interrupt output of the chip that is wired to the host
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IrqDio {
    #[default]
    Dio9,
    /// Requires [`ops::LfClkSel::Rc`], because a 32 kHz crystal or external clock uses the same pin
    Dio11,
}

/// Board-specific hardware configuration.
/// A reset clears these settings, and lora-phy resets before every cold start, so [`RadioKind::init_lora`] programs
/// them during initialization.
pub struct Config {
    /// Truth table for the DIOs wired to the antenna switch, which the chip then drives itself.
    /// `None` leaves the DIOs alone, for a board whose host switches the antenna.
    pub rf_switch: Option<ops::RfSwitchConfig>,
    /// The TCXO on VTCXO, if the board has one. `None` runs the chip on a plain crystal
    pub tcxo: Option<Tcxo>,
    /// PA used in the sub-GHz band
    pub sub_ghz_pa: SubGhzPa,
    /// Interrupt output wired to the host
    pub irq_dio: IrqDio,
    /// 32 kHz source.
    /// `Rc` needs no part, the others need one wired to the chip, and selecting a crystal that is not fitted fails the
    /// configure.
    pub lf_clock: ops::LfClkSel,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            rf_switch: None,
            tcxo: None,
            sub_ghz_pa: SubGhzPa::ByPower,
            irq_dio: IrqDio::Dio9,
            lf_clock: ops::LfClkSel::Rc,
        }
    }
}

/// Radio device and the host pin on [`Config::irq_dio`], which lora-phy's event loop waits on.
/// The inner [`Lr11xx`] is accessible for operations outside [`RadioKind`].
pub struct Lr11xxRadio<S, B, I> {
    pub dev: Lr11xx<S, B>,
    irq: I,
    config: Config,
    /// The carrier last programmed, which selects the PA when a caller sets power without naming a
    /// frequency.
    carrier_hz: u32,
}

impl<S: SpiDevice<u8>, B: InputPin + Wait, I: Wait> Lr11xxRadio<S, B, I> {
    #[must_use]
    pub fn new(dev: Lr11xx<S, B>, irq: I, config: Config) -> Lr11xxRadio<S, B, I> {
        Lr11xxRadio {
            dev,
            irq,
            config,
            carrier_hz: 0,
        }
    }

    /// The interrupt selection for one radio state, mirroring the SX126x in-tree policy: exactly
    /// the events that state's wait can act on.
    fn irq_mask(radio_mode: Option<RadioMode>) -> ops::Interrupt {
        let all = ops::Interrupt::default()
            .with_tx_done(true)
            .with_rx_done(true)
            .with_preamble_detected(true)
            .with_sync_word_header_valid(true)
            .with_header_err(true)
            .with_crc_err(true)
            .with_cad_done(true)
            .with_cad_detected(true)
            .with_timeout(true);
        match radio_mode {
            Some(RadioMode::Transmit) => ops::Interrupt::default().with_tx_done(true).with_timeout(true),
            Some(RadioMode::ChannelActivityDetection) => {
                ops::Interrupt::default().with_cad_done(true).with_cad_detected(true)
            }
            Some(RadioMode::Receive(_)) | Some(RadioMode::Standby) => all,
            _ => ops::Interrupt::default(),
        }
    }
}

/// Top of the chip's sub-GHz path.
/// Above it the carrier leaves through RFIO_HF, which has its own PA and no image rejection to calibrate.
const SUB_GHZ_MAX_HZ: u32 = 960_000_000;

/// Lowest frequency at which the 2.4 GHz LoRa widths apply.
/// They are the only widths the modem accepts above it, and the sub-GHz widths are the only ones it accepts below.
const HF_LORA_MIN_HZ: u32 = 2_000_000_000;

/// Select the PA, its power supply, and the clamped output power in dBm for `output_power` and `frequency_in_hz`.
/// RFIO_HF's PA is used above the sub-GHz band and is capped at +13 dBm.
/// In the sub-GHz band, the low-power PA supports up to +14 dBm on the internal regulator, and the high-power PA is
/// used above +14 dBm on VBAT.
/// [`SubGhzPa::HighPower`] selects the high-power PA for the full sub-GHz power range (-9 to +22 dBm).
/// Duty cycle and PA size use Semtech's recommended values.
fn pa_setup(output_power: i32, frequency_in_hz: u32, sub_ghz_pa: SubGhzPa) -> (ops::PaConfig, i8) {
    const LOW_POWER_MAX_DBM: i32 = 14;
    let clamp = |lo: i32, hi: i32| output_power.max(lo).min(hi) as i8;
    if frequency_in_hz > SUB_GHZ_MAX_HZ {
        (
            ops::PaConfig::default()
                .with_hf(true)
                .with_hp(false)
                .with_vbat(false)
                .with_duty_cycle(0x00)
                .with_hp_sel(0x00),
            clamp(-18, 13),
        )
    } else if output_power > LOW_POWER_MAX_DBM || sub_ghz_pa == SubGhzPa::HighPower {
        (
            ops::PaConfig::default()
                .with_hf(false)
                .with_hp(true)
                .with_vbat(true)
                .with_duty_cycle(0x04)
                .with_hp_sel(0x07),
            clamp(-9, 22),
        )
    } else {
        (
            ops::PaConfig::default()
                .with_hf(false)
                .with_hp(false)
                .with_vbat(false)
                .with_duty_cycle(0x04)
                .with_hp_sel(0x00),
            clamp(-17, 14),
        )
    }
}

/// Whether the modem accepts this width on this carrier: split by [`HF_LORA_MIN_HZ`], and 250 kHz
/// and wider additionally need 400 MHz.
fn width_fits_band(bandwidth: Bandwidth, frequency_in_hz: u32) -> bool {
    let hf_width = matches!(bandwidth, Bandwidth::_203KHz | Bandwidth::_406KHz | Bandwidth::_812KHz);
    if hf_width != (frequency_in_hz > HF_LORA_MIN_HZ) {
        return false;
    }
    !(matches!(bandwidth, Bandwidth::_250KHz | Bandwidth::_500KHz) && frequency_in_hz < 400_000_000)
}

/// The band to calibrate the image for, `None` past the sub-GHz path: the procedure tunes the
/// RFI_N/P_LF mixer, and the command's 4 MHz-per-step band index wraps long before 2.4 GHz.
fn image_calibration_band(frequency_in_hz: u32) -> Option<ops::Band> {
    (frequency_in_hz <= SUB_GHZ_MAX_HZ).then_some(ops::Band::Other(frequency_in_hz..frequency_in_hz))
}

/// Radio event for the interrupt flags `irq` in `radio_mode`
fn irq_state(
    irq: ops::Interrupt,
    radio_mode: RadioMode,
    cad_activity_detected: Option<&mut bool>,
) -> Result<Option<IrqState>, RadioError> {
    match radio_mode {
        RadioMode::Transmit => {
            if irq.tx_done() {
                return Ok(Some(IrqState::Done));
            }
            if irq.timeout() {
                return Err(RadioError::TransmitTimeout);
            }
        }
        RadioMode::Receive(_) => {
            // A CRC failure is not a frame, so it is dropped before RxDone can deliver it
            if irq.crc_err() {
                return Err(RadioError::CrcMismatch);
            }
            if irq.rx_done() {
                return Ok(Some(IrqState::Done));
            }
            if irq.timeout() {
                return Err(RadioError::ReceiveTimeout);
            }
            if irq.preamble_detected() || irq.sync_word_header_valid() {
                return Ok(Some(IrqState::PreambleReceived));
            }
        }
        RadioMode::ChannelActivityDetection if irq.cad_done() => {
            if let Some(detected) = cad_activity_detected {
                *detected = irq.cad_detected();
            }
            return Ok(Some(IrqState::Done));
        }
        _ => {}
    }
    Ok(None)
}

impl<S: SpiDevice<u8>, B: InputPin + Wait, I: Wait> RadioKind for Lr11xxRadio<S, B, I> {
    async fn init_lora(&mut self, sync_word: u8) -> Result<(), RadioError> {
        if self.config.irq_dio == IrqDio::Dio11 && self.config.lf_clock != ops::LfClkSel::Rc {
            return Err(RadioError::InvalidConfiguration);
        }
        self.dev.set_reg_mode(true).await?;

        if let Some(rf_switch) = self.config.rf_switch {
            self.dev.set_dio_as_rf_switch(rf_switch).await?;
        }

        let cfg = ops::LfClkConfig::builder()
            .with_sel(self.config.lf_clock)
            .with_wait(true)
            .build();
        self.dev.config_lf_clock(cfg).await?;

        // Clear the error latch first so any startup failure reflects this boot, then run
        // calibration below on the final clock.
        if let Some(tcxo) = &self.config.tcxo {
            let cfg = ops::TcxoMode::builder()
                .with_delay(u24::try_new(tcxo.startup_steps).map_err(|_| Error::Value)?)
                .with_tune(tcxo.tune)
                .build();
            self.dev.clear_errors().await?;
            self.dev.set_tcxo_mode(cfg).await?;
        }

        self.dev.calibrate(ops::Calibrate::ALL).await?;
        self.dev.set_packet_type(ops::PacketType::LoRa).await?;
        self.dev.set_lora_sync_word(sync_word).await?;
        self.dev.clear_rx_buffer().await?;
        Ok(())
    }

    fn create_modulation_params(
        &self,
        spreading_factor: SpreadingFactor,
        bandwidth: Bandwidth,
        coding_rate: CodingRate,
        frequency_in_hz: u32,
    ) -> Result<ModulationParams, RadioError> {
        // Only the bandwidths the chip's LoRa modem models are configurable
        ops::LoRaBandwidth::try_from(bandwidth).map_err(|_| RadioError::UnavailableBandwidth)?;
        if !width_fits_band(bandwidth, frequency_in_hz) {
            return Err(RadioError::InvalidBandwidthForFrequency);
        }
        // LDRO turns on once the symbol reaches 16 ms, the auto rule RadioLib radios share, keeping
        // long symbols decodable at the reduced bit rate. Both link ends must agree on it.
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
        preamble_length: u16,
        implicit_header: bool,
        payload_length: u8,
        crc_on: bool,
        iq_inverted: bool,
        _modulation_params: &ModulationParams,
    ) -> Result<PacketParams, RadioError> {
        Ok(PacketParams {
            preamble_length: preamble_length.max(1),
            implicit_header,
            payload_length,
            crc_on,
            iq_inverted,
        })
    }

    async fn reset(&mut self, delay: &mut impl lora_phy::DelayNs) -> Result<(), RadioError> {
        self.dev.reboot(delay, false).await?;
        Ok(())
    }

    async fn ensure_ready(&mut self, mode: RadioMode) -> Result<(), RadioError> {
        match mode {
            RadioMode::Sleep | RadioMode::Receive(RxMode::DutyCycle(_)) => {
                self.dev.wake().await?;
            }
            _ => {
                self.dev.wait().await?;
            }
        }
        Ok(())
    }

    async fn set_standby(&mut self) -> Result<(), RadioError> {
        // End the sleep window of a receive duty cycle, where BUSY is high
        if self.dev.busy()? {
            self.dev.wake().await?;
        }
        // RC standby, not XOSC: XOSC demands the 32 MHz TCXO the cold start has not yet configured
        self.dev.standby(false).await?;
        Ok(())
    }

    async fn set_sleep(
        &mut self,
        warm_start_if_possible: bool,
        _delay: &mut impl lora_phy::DelayNs,
    ) -> Result<(), RadioError> {
        self.dev
            .set_sleep(
                ops::Sleep::builder()
                    .with_retention(warm_start_if_possible)
                    .with_wakeup(false)
                    .with_time(u32::MAX)
                    .build(),
            )
            .await?;
        Ok(())
    }

    // The chip manages its RX/TX buffer placement itself: reads come back with their offset in
    // `rx_buffer_status`, writes always start a fresh payload.
    async fn set_tx_rx_buffer_base_address(
        &mut self,
        _tx_base_addr: usize,
        _rx_base_addr: usize,
    ) -> Result<(), RadioError> {
        Ok(())
    }

    async fn set_tx_power_and_ramp_time(
        &mut self,
        output_power: i32,
        mdltn_params: Option<&ModulationParams>,
        is_tx_prep: bool,
    ) -> Result<(), RadioError> {
        // The band picks the PA.
        // Since lora-phy programs power before channel, the carrier comes from the modulation params when given, or the
        // last one programmed otherwise.
        let frequency_in_hz = mdltn_params.map_or(self.carrier_hz, |m| m.frequency_in_hz);
        let (pa, tx_power) = pa_setup(output_power, frequency_in_hz, self.config.sub_ghz_pa);
        // Select the PA before setting TX parameters, since the chip resets to the low-power PA
        self.dev.set_pa_config(pa).await?;
        self.dev
            .set_tx_params(
                ops::TxParams::builder()
                    .with_ramp_time(if is_tx_prep {
                        ops::RampTime::default()
                    } else {
                        ops::RampTime::Us304
                    })
                    .with_tx_power(tx_power)
                    .build(),
            )
            .await?;
        Ok(())
    }

    async fn set_modulation_params(&mut self, mdltn_params: &ModulationParams) -> Result<(), RadioError> {
        let bwl = ops::LoRaBandwidth::try_from(mdltn_params.bandwidth).map_err(|_| RadioError::UnavailableBandwidth)?;
        self.dev
            .set_lora_modulation(
                ops::LoRaModulation::builder()
                    .with_sf(mdltn_params.spreading_factor.into())
                    .with_bwl(bwl)
                    .with_cr(mdltn_params.coding_rate.into())
                    .with_low_data_rate_optimize(mdltn_params.low_data_rate_optimize != 0)
                    .build(),
            )
            .await?;
        Ok(())
    }

    async fn set_packet_params(&mut self, pkt_params: &PacketParams) -> Result<(), RadioError> {
        self.dev
            .set_lora_packet(
                ops::LoRaPacket::builder()
                    .with_preamble_length(pkt_params.preamble_length)
                    .with_header_implicit(pkt_params.implicit_header)
                    .with_payload_length(pkt_params.payload_length)
                    .with_crc(pkt_params.crc_on)
                    .with_invert_iq(pkt_params.iq_inverted)
                    .build(),
            )
            .await?;
        Ok(())
    }

    async fn calibrate_image(&mut self, frequency_in_hz: u32) -> Result<(), RadioError> {
        if let Some(band) = image_calibration_band(frequency_in_hz) {
            self.dev.calib_image(band).await?;
        }
        Ok(())
    }

    async fn set_channel(&mut self, frequency_in_hz: u32) -> Result<(), RadioError> {
        self.dev.set_rf_frequency(frequency_in_hz).await?;
        self.carrier_hz = frequency_in_hz;
        Ok(())
    }

    async fn set_payload(&mut self, payload: &[u8]) -> Result<(), RadioError> {
        self.dev.write_buffer8(payload).await?;
        Ok(())
    }

    async fn do_tx(&mut self) -> Result<(), RadioError> {
        self.dev.set_tx(u24::new(0)).await?;
        Ok(())
    }

    async fn do_rx(&mut self, rx_mode: RxMode) -> Result<(), RadioError> {
        // StopTimeoutOnPreamble has no effect in duty cycle, where a detected preamble extends the window to
        // 2 * RxPeriod + SleepPeriod (LR1121 UM 7.2.6).
        if !matches!(rx_mode, RxMode::DutyCycle(_)) {
            self.dev.set_stop_timeout_on_preamble(true).await?;
        }
        self.dev
            .set_lora_synch_timeout(match rx_mode {
                RxMode::DutyCycle(_) | RxMode::Continuous => 0,
                RxMode::Single(n) => n,
            } as _)
            .await?;
        // Rx Boosted survives the duty-cycle sleeps: they retain the device configuration
        // (Sleep w/ 8kB retention), so it holds for every window.
        self.dev.set_rx_boosted(true).await?;

        match rx_mode {
            RxMode::Continuous => {
                self.dev.set_rx(u24::MAX).await?;
            }
            RxMode::Single(_) => {
                self.dev.set_rx(u24::MIN).await?;
            }
            RxMode::DutyCycle(p) => {
                // The switch DIOs float in sleep unless pulled, so pin them to hold the antenna
                // path through every sleep window.
                if self.config.rf_switch.is_some() {
                    self.dev.drive_dio_in_sleep_mode(true).await?;
                }
                self.dev.set_rx_duty_cycle(p.try_into()?).await?;
            }
        }
        Ok(())
    }

    async fn get_rx_payload(
        &mut self,
        rx_pkt_params: &PacketParams,
        receiving_buffer: &mut [u8],
    ) -> Result<u8, RadioError> {
        // The receiver follows the header's CRC flag, so a header without one leaves the payload
        // unchecked and raises no CrcErr, and such a frame is dropped as a CRC failure.
        if !rx_pkt_params.implicit_header && !self.dev.lora_rx_header_infos().await?.crc() {
            return Err(RadioError::CrcMismatch);
        }
        let st = self.dev.rx_buffer_status().await?;
        let len = st.payload_length() as usize;
        if len > receiving_buffer.len() {
            return Err(RadioError::PayloadSizeMismatch(len, receiving_buffer.len()));
        }
        self.dev
            .read_buffer8(st.offset() as _, &mut receiving_buffer[..len])
            .await?;
        Ok(len as _)
    }

    async fn get_rx_packet_status(&mut self) -> Result<PacketStatus, RadioError> {
        Ok(self.dev.lora_packet_status().await?.into())
    }

    async fn do_cad(
        &mut self,
        mdltn_params: &ModulationParams,
        det_peak_steps: u8,
        symbols: u8,
    ) -> Result<(), RadioError> {
        // Apply the detection threshold for this configuration and symbol count, and skip SetCadParams for a 1625 kHz
        // width or an unsupported symbol count.
        // `CadExit::Only` returns the boolean result expected by lora-phy's `cad()`.
        if let Ok(bwl) = ops::LoRaBandwidth::try_from(mdltn_params.bandwidth)
            && let Some(params) = cad::tuned_cad_params(
                symbols,
                bwl,
                mdltn_params.spreading_factor.into(),
                ops::CadExit::Only,
                u24::new(0),
                det_peak_steps,
            )
        {
            self.dev.set_cad_params(params).await?;
        }
        self.dev.set_cad().await?;
        Ok(())
    }

    async fn set_irq_params(&mut self, radio_mode: Option<RadioMode>) -> Result<(), RadioError> {
        let enabled = Self::irq_mask(radio_mode);
        let unused = ops::Interrupt::default();
        let (dio9, dio11) = match self.config.irq_dio {
            IrqDio::Dio9 => (enabled, unused),
            IrqDio::Dio11 => (unused, enabled),
        };
        self.dev.set_dio_irq(dio9, dio11).await?;
        Ok(())
    }

    async fn set_tx_continuous_wave_mode(&mut self) -> Result<(), RadioError> {
        self.dev.set_tx_cw().await?;
        Ok(())
    }

    async fn await_irq(&mut self) -> Result<(), RadioError> {
        self.irq.wait_for_high().await.map_err(|_| RadioError::Irq)
    }

    async fn get_irq_state(
        &mut self,
        radio_mode: RadioMode,
        cad_activity_detected: Option<&mut bool>,
    ) -> Result<Option<IrqState>, RadioError> {
        let (_status, irq) = self.dev.status().await?;
        irq_state(irq, radio_mode, cad_activity_detected)
    }

    async fn clear_irq_status(&mut self) -> Result<(), RadioError> {
        self.dev.clear_irq(ops::Interrupt::new_with_raw_value(u32::MAX)).await?;
        Ok(())
    }

    async fn process_irq_event(
        &mut self,
        radio_mode: RadioMode,
        cad_activity_detected: Option<&mut bool>,
        clear_interrupts: bool,
    ) -> Result<Option<IrqState>, RadioError> {
        let (_status, irq) = self.dev.status().await?;
        // Clear only the flags that were read, so an interrupt raised after the read is not cleared
        if clear_interrupts && irq.raw_value() != 0 {
            self.dev.clear_irq(irq).await?;
        }
        irq_state(irq, radio_mode, cad_activity_detected)
    }

    async fn get_rssi(&mut self) -> Result<i16, RadioError> {
        let raw = self.dev.rssi_inst().await?;
        Ok(-(i16::from(raw)) / 2)
    }

    async fn set_lora_sync_word(&mut self, sync_word: u8) -> Result<(), RadioError> {
        self.dev.set_lora_sync_word(sync_word).await?;
        Ok(())
    }

    async fn check(&mut self, _sync_word: u8) -> Result<(), ChipFault> {
        // The command status of a GetStatus describes the command before it, so the first one only starts the sequence
        self.dev
            .status()
            .await
            .map_err(|_| ChipFault::Transfer { reading: "status" })?;
        let errors = self
            .dev
            .errors()
            .await
            .map_err(|_| ChipFault::Transfer { reading: "errors" })?
            .raw_value();
        if errors != 0 {
            return Err(ChipFault::Mismatch {
                reading: "errors",
                read: errors.into(),
                expected: 0,
            });
        }
        let packet_type = self
            .dev
            .packet_type()
            .await
            .map_err(|_| ChipFault::Transfer { reading: "packet type" })?;
        if packet_type != ops::PacketType::LoRa.raw_value() {
            return Err(ChipFault::Unexpected {
                reading: "packet type",
                read: packet_type.into(),
                allowed: "0x2 (LoRa)",
            });
        }
        let (status, _) = self
            .dev
            .status()
            .await
            .map_err(|_| ChipFault::Transfer { reading: "status" })?;
        // Stat1 command status in bits 3:1, for the GetPacketType read above
        let command_status = (status.raw_value() >> 9) & 0x07;
        if !matches!(
            status.stat1().command_status(),
            Ok(ops::CommandStatus::Ok | ops::CommandStatus::Data)
        ) {
            return Err(ChipFault::Unexpected {
                reading: "command status",
                read: command_status.into(),
                allowed: "0x2 or 0x3 (CMD_OK or CMD_DAT)",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The switch table encodes fields in the command's argument order
    #[test]
    fn switch_table_order() {
        let table = RfSwitchTable {
            enable: 0b0001_1111,
            standby: 0b0000_0001,
            rx: 0b0000_1001,
            tx: 0b0000_1011,
            tx_hp: 0b0000_1010,
            tx_hf: 0b0000_0110,
            gnss: 0b0000_0100,
            wifi: 0b0000_0010,
        };
        assert_eq!(
            table.config().raw_value().to_be_bytes(),
            [0x1f, 0x01, 0x09, 0x0b, 0x0a, 0x06, 0x04, 0x02],
        );
    }

    /// Both rx and sleep steps are capped at the command's 24-bit field
    #[test]
    fn duty_cycle_rounding() {
        // 16386 µs * 32768 / 1e6 = 536.936 steps
        let split: ops::RxDutyCycle = DutyCycleParams {
            rx_us: 16_386,
            sleep_us: 16_386,
        }
        .try_into()
        .unwrap();
        assert_eq!(split.rx_period().value(), 537);
        assert_eq!(split.sleep_period().value(), 536);
        // 1000 µs is 32.768 steps: only the ceil side rounds away from zero
        let exact: ops::RxDutyCycle = DutyCycleParams {
            rx_us: 1_000,
            sleep_us: 1_000,
        }
        .try_into()
        .unwrap();
        assert_eq!(exact.rx_period().value(), 33);
        assert_eq!(exact.sleep_period().value(), 32);
        let capped: ops::RxDutyCycle = DutyCycleParams {
            rx_us: u32::MAX,
            sleep_us: u32::MAX,
        }
        .try_into()
        .unwrap();
        assert_eq!(capped.rx_period().value(), 0xFF_FFFF);
        assert_eq!(capped.sleep_period().value(), 0xFF_FFFF);
    }

    /// Bytes are PaSel, RegPaSupply, PaDutyCycle, PaHpSel, and an unreachable power is clamped
    /// into range rather than sent to the chip.
    #[test]
    fn pa_setup_powers() {
        const SUB_GHZ: u32 = 869_525_000;
        const ISM_2G4: u32 = 2_482_500_000;
        const BY_POWER: SubGhzPa = SubGhzPa::ByPower;
        const HIGH_POWER: SubGhzPa = SubGhzPa::HighPower;
        let cases = [
            (22, SUB_GHZ, BY_POWER, [0x01, 0x01, 0x04, 0x07], 22),
            (15, SUB_GHZ, BY_POWER, [0x01, 0x01, 0x04, 0x07], 15),
            (30, SUB_GHZ, BY_POWER, [0x01, 0x01, 0x04, 0x07], 22),
            (14, SUB_GHZ, BY_POWER, [0x00, 0x00, 0x04, 0x00], 14),
            (-9, SUB_GHZ, BY_POWER, [0x00, 0x00, 0x04, 0x00], -9),
            (-40, SUB_GHZ, BY_POWER, [0x00, 0x00, 0x04, 0x00], -17),
            (22, SUB_GHZ, HIGH_POWER, [0x01, 0x01, 0x04, 0x07], 22),
            (14, SUB_GHZ, HIGH_POWER, [0x01, 0x01, 0x04, 0x07], 14),
            (-9, SUB_GHZ, HIGH_POWER, [0x01, 0x01, 0x04, 0x07], -9),
            (-40, SUB_GHZ, HIGH_POWER, [0x01, 0x01, 0x04, 0x07], -9),
            (13, ISM_2G4, HIGH_POWER, [0x02, 0x00, 0x00, 0x00], 13),
            (22, ISM_2G4, BY_POWER, [0x02, 0x00, 0x00, 0x00], 13),
            (-18, ISM_2G4, BY_POWER, [0x02, 0x00, 0x00, 0x00], -18),
            (-40, ISM_2G4, BY_POWER, [0x02, 0x00, 0x00, 0x00], -18),
        ];
        for (power, frequency, sub_ghz_pa, want_bytes, want_power) in cases {
            let (pa, tx_power) = pa_setup(power, frequency, sub_ghz_pa);
            assert_eq!(
                pa.raw_value().to_be_bytes(),
                want_bytes,
                "{power} dBm at {frequency} Hz, {sub_ghz_pa:?}"
            );
            assert_eq!(tx_power, want_power, "{power} dBm at {frequency} Hz, {sub_ghz_pa:?}");
            assert!(
                pa.validate(tx_power, frequency).is_ok(),
                "{power} dBm at {frequency} Hz, {sub_ghz_pa:?}"
            );
        }
    }

    /// The modem's bandwidth codes, where the last three widths modulate only in the 2.4 GHz band
    #[test]
    fn bandwidth_modem_codes() {
        let cases = [
            (Bandwidth::_62KHz, Some(0x03)),
            (Bandwidth::_125KHz, Some(0x04)),
            (Bandwidth::_250KHz, Some(0x05)),
            (Bandwidth::_500KHz, Some(0x06)),
            (Bandwidth::_203KHz, Some(0x0d)),
            (Bandwidth::_406KHz, Some(0x0e)),
            (Bandwidth::_812KHz, Some(0x0f)),
            (Bandwidth::_1625KHz, None),
            (Bandwidth::_31KHz, None),
        ];
        for (bandwidth, want) in cases {
            let code = ops::LoRaBandwidth::try_from(bandwidth).ok().map(|bwl| bwl.raw_value());
            assert_eq!(code, want, "{bandwidth:?}");
        }
    }

    #[test]
    fn width_fits_own_band() {
        let cases = [
            (Bandwidth::_62KHz, 169_400_000, true),
            (Bandwidth::_250KHz, 169_400_000, false),
            (Bandwidth::_500KHz, 869_525_000, true),
            (Bandwidth::_62KHz, 2_482_500_000, false),
            (Bandwidth::_500KHz, 2_482_500_000, false),
            (Bandwidth::_203KHz, 2_482_500_000, true),
            (Bandwidth::_406KHz, 2_482_500_000, true),
            (Bandwidth::_812KHz, 2_482_500_000, true),
            (Bandwidth::_203KHz, 869_525_000, false),
        ];
        for (bandwidth, frequency, want) in cases {
            assert_eq!(
                width_fits_band(bandwidth, frequency),
                want,
                "{bandwidth:?} at {frequency} Hz"
            );
        }
    }

    /// A 2.4 GHz carrier is skipped rather than wrapped into an unrelated sub-GHz band
    #[test]
    fn image_cal_skips_2g4() {
        let band = image_calibration_band(869_525_000).expect("a sub-GHz carrier calibrates");
        assert_eq!(band.freq(), [0xd9, 0xda]);
        assert!(image_calibration_band(2_482_500_000).is_none());
        // Skipped band code that `Band::Other` would have produced (432 MHz band)
        assert_eq!(ops::Band::Other(2_482_500_000..2_482_500_000).freq()[0], 0x6c);
    }
}
