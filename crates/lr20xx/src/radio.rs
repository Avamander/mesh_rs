//! LoRa PHY operations on the low-frequency RF path

use core::ops::RangeInclusive;

use embedded_hal_async::{delay::DelayNs, digital::Wait, spi::SpiDevice};
use lora_phy::{
    RxMode,
    mod_params::{
        Bandwidth, ChipFault, CodingRate, DutyCycleParams, FskCapture, FskFrame, FskStats, ModulationParams,
        PacketParams, PacketStatus, RadioError, RadioMode, SpreadingFactor,
    },
    mod_traits::{IrqState, RadioKind},
};
use lr2021::{
    cmd::{cmd_common as rf, cmd_lora as lora, cmd_system as sys},
    status::{self, Intr},
};
use portable_atomic::{AtomicBool, AtomicU32, Ordering};

use crate::Lr20xx;

mod fsk;
pub use fsk::{FskPacket, FskRx, FskRxStats, PulseShape, RxBw};

/// Frequencies tuned by the LF path in Hz (DS Table 3-8)
const LF_PATH_HZ: RangeInclusive<u32> = 150_000_000..=960_000_000;

/// Board-controlled NRESET, including reset lines on an asynchronous I²C expander
pub trait Reset {
    /// Assert NRESET, release it and wait the board's recovery interval
    #[allow(async_fn_in_trait)]
    async fn reset(&mut self, delay: &mut impl DelayNs) -> Result<(), RadioError>;
}

pub struct Tcxo {
    pub voltage: sys::TcxoVoltage,
    /// Maximum oscillator startup time in microseconds
    pub startup_us: u32,
}

/// SetRegMode `simo_usage` (DS Table 6-26)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegMode {
    /// `SIMO_OFF`, the chip default: LDO regulators supply VDCC and VPAX
    SimoOff,
    /// `SIMO_NORMAL`: the DC-DC converter supplies VDCC, and VPAX during TX except for its ramp.
    /// The board requires an inductor between LXA and LXB.
    SimoNormal,
}

pub struct RfSwitch {
    pub dio: sys::DioNum,
    pub standby: bool,
    pub rx: bool,
    pub tx: bool,
}

/// The board's calibrated LF PA row for one requested output power
pub struct PaSetting {
    /// Full single-ended mode is the LF PA mode specified for LR2021 ROM 1.24
    pub mode: rf::PaLfMode,
    pub duty_cycle: u8,
    pub slices: u8,
    /// Signed SetTxParams setting in half-dB steps for this PA configuration
    pub power: i8,
}

pub struct Config {
    /// Frequency range supported by the fitted module and antenna, in Hz
    pub band_hz: RangeInclusive<u32>,
    pub irq_dio: sys::DioNum,
    pub switches: &'static [RfSwitch],
    pub tcxo: Option<Tcxo>,
    pub reg_mode: RegMode,
    pub rx_boost: rf::RxBoost,
    /// Map requested dBm to a calibrated PA row. Cold initialization requests 0 dBm
    pub pa: fn(i32) -> Option<PaSetting>,
}

/// Resets, Sleep entries, receive duty cycle starts and standby mode changes since boot
static RESTARTS: AtomicU32 = AtomicU32::new(0);
/// Restarts and transmission starts since boot
static BREAKS: AtomicU32 = AtomicU32::new(0);
/// Set from a Sleep entry or a receive duty cycle start until the chip is woken or reset
static ASLEEP: AtomicBool = AtomicBool::new(false);
/// Set while the chip's fallback mode is Standby XOSC
static TRACKED: AtomicBool = AtomicBool::new(false);

/// Chip events since boot that affect the timestamp slots
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimestampEvents {
    /// Resets, Sleep entries, receive duty cycle starts and standby mode changes.
    /// The slot sources are assigned again after each.
    pub restarts: u32,
    /// Restarts and transmission starts.
    /// Two reads of a `LAST_BIT_SENT` slot count TCXO ticks of one event when this is equal at both reads.
    pub breaks: u32,
}

/// Timestamp slot events of the radio in Standby XOSC.
/// `None` while the chip sleeps, where an SPI transaction wakes it, and in Standby RC, which moves the count to the RC
/// oscillator after every packet.
#[must_use]
pub fn timestamp_events() -> Option<TimestampEvents> {
    (TRACKED.load(Ordering::Relaxed) && !ASLEEP.load(Ordering::Relaxed)).then(|| TimestampEvents {
        restarts: RESTARTS.load(Ordering::Relaxed),
        breaks: BREAKS.load(Ordering::Relaxed),
    })
}

/// Count a reset, Sleep entry or receive duty cycle start, with `asleep` set when the chip sleeps afterwards
fn note_restart(asleep: bool) {
    RESTARTS.fetch_add(1, Ordering::Relaxed);
    BREAKS.fetch_add(1, Ordering::Relaxed);
    ASLEEP.store(asleep, Ordering::Relaxed);
}

pub struct Lr20xxRadio<S, B, I, R> {
    pub dev: Lr20xx<S, B>,
    irq: I,
    reset: R,
    config: Config,
    /// Standby mode entered by `set_standby` and after each packet
    standby: sys::StandbyMode,
    /// Set once `SetTcxoMode` was sent since the last reset or cold sleep, since Standby XOSC fails before it
    tcxo_set: bool,
    calibrated_hz: Option<u32>,
    received: Option<PacketStatus>,
}

impl<S: SpiDevice, B: Wait, I: Wait, R: Reset> Lr20xxRadio<S, B, I, R> {
    pub fn new(dev: Lr20xx<S, B>, irq: I, reset: R, config: Config) -> Self {
        Self {
            dev,
            irq,
            reset,
            config,
            standby: sys::StandbyMode::Rc,
            tcxo_set: false,
            calibrated_hz: None,
            received: None,
        }
    }

    /// Use Standby XOSC for `set_standby` and after each packet, so the timestamp count stays on the TCXO between
    /// operations and [`timestamp_events`] reports the chip's slot events.
    /// The TCXO stays powered between operations, and the chip enters Standby RC only after a reset or a wake.
    #[must_use]
    pub fn xosc_standby(mut self) -> Self {
        self.standby = sys::StandbyMode::Xosc;
        self
    }

    /// Select the standby mode for `set_standby` and after each packet, [`Self::xosc_standby`] at runtime.
    /// Writes only the fallback mode, so the chip changes its standby mode at the next `set_standby` or at the end of
    /// the next operation.
    /// After an error the caller repeats the call.
    pub async fn set_standby_mode(&mut self, mode: sys::StandbyMode) -> Result<(), RadioError> {
        self.standby = mode;
        TRACKED.store(false, Ordering::Relaxed);
        RESTARTS.fetch_add(1, Ordering::Relaxed);
        BREAKS.fetch_add(1, Ordering::Relaxed);
        // `init_lora` writes the fallback mode after a reset or a cold sleep
        if self.tcxo_set {
            self.write_fallback_mode().await
        } else {
            Ok(())
        }
    }

    /// Set the mode entered after each packet to `standby`
    async fn write_fallback_mode(&mut self) -> Result<(), RadioError> {
        let fallback = match self.standby {
            sys::StandbyMode::Rc => rf::FallbackMode::StandbyRc,
            sys::StandbyMode::Xosc => rf::FallbackMode::StandbyXosc,
        };
        self.dev.write(&rf::set_rx_tx_fallback_mode_cmd(fallback)).await?;
        TRACKED.store(self.standby == sys::StandbyMode::Xosc, Ordering::Relaxed);
        Ok(())
    }

    fn check_frequency(&self, hz: u32) -> Result<(), RadioError> {
        if LF_PATH_HZ.contains(&hz) && self.config.band_hz.contains(&hz) {
            Ok(())
        } else {
            Err(RadioError::InvalidConfiguration)
        }
    }

    async fn calibrate_front_end(&mut self, hz: u32) -> Result<(), RadioError> {
        let bin = ((hz + 2_000_000) / 4_000_000) as u16;
        // Clear latched error flags from earlier operations before running front-end calibration
        self.dev.write(&sys::clear_errors_cmd()).await?;
        self.dev.write(&sys::calib_fe_cmd(bin, 0, 0)).await?;
        if self.dev.errors().await? != 0 {
            return Err(RadioError::InvalidConfiguration);
        }
        self.calibrated_hz = Some(hz);
        Ok(())
    }

    /// Tune to `hz` on the LF path, calibrating the front end when the last calibration is more than 10 MHz away
    async fn tune(&mut self, hz: u32) -> Result<(), RadioError> {
        if !LF_PATH_HZ.contains(&hz) {
            return Err(RadioError::InvalidConfiguration);
        }
        if self.calibrated_hz.is_none_or(|last| last.abs_diff(hz) > 10_000_000) {
            self.calibrate_front_end(hz).await?;
        }
        self.dev.write(&rf::set_rf_frequency_cmd(hz)).await
    }

    async fn read_irq(
        &mut self,
        mode: RadioMode,
        detected: Option<&mut bool>,
        clear: bool,
    ) -> Result<Option<IrqState>, RadioError> {
        let flags = if clear {
            self.dev.take_interrupts().await?
        } else {
            self.dev.interrupts().await?
        };
        let state = irq_state(flags, mode, detected);
        if clear && matches!(state, Err(RadioError::CrcMismatch)) {
            self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
        }
        state
    }
}

fn bandwidth(bw: Bandwidth) -> Result<lora::LoraBw, RadioError> {
    use lora::LoraBw::*;
    Ok(match bw {
        // RFU in DS table 9-3, with the bandwidths of the SX126x encoding
        #[cfg(feature = "undocumented-bandwidth")]
        Bandwidth::_7KHz => Bw7,
        #[cfg(feature = "undocumented-bandwidth")]
        Bandwidth::_10KHz => Bw10,
        #[cfg(feature = "undocumented-bandwidth")]
        Bandwidth::_15KHz => Bw15,
        #[cfg(feature = "undocumented-bandwidth")]
        Bandwidth::_20KHz => Bw20,
        Bandwidth::_31KHz => Bw31,
        Bandwidth::_41KHz => Bw41,
        Bandwidth::_62KHz => Bw62,
        Bandwidth::_125KHz => Bw125,
        Bandwidth::_250KHz => Bw250,
        Bandwidth::_500KHz => Bw500,
        Bandwidth::_203KHz => Bw203,
        Bandwidth::_406KHz => Bw406,
        Bandwidth::_812KHz => Bw812,
        _ => return Err(RadioError::UnavailableBandwidth),
    })
}

fn sf(factor: SpreadingFactor) -> lora::Sf {
    use lora::Sf::*;
    match factor {
        SpreadingFactor::_5 => Sf5,
        SpreadingFactor::_6 => Sf6,
        SpreadingFactor::_7 => Sf7,
        SpreadingFactor::_8 => Sf8,
        SpreadingFactor::_9 => Sf9,
        SpreadingFactor::_10 => Sf10,
        SpreadingFactor::_11 => Sf11,
        SpreadingFactor::_12 => Sf12,
    }
}

fn irq_mask(mode: Option<RadioMode>) -> u32 {
    use status::*;
    match mode {
        Some(RadioMode::Receive(_)) => {
            IRQ_MASK_RX_DONE
                | IRQ_MASK_TIMEOUT
                | IRQ_MASK_PREAMBLE_DETECTED
                | IRQ_MASK_HEADER_VALID
                | IRQ_MASK_HEADER_ERR
                | IRQ_MASK_CRC_ERROR
                | IRQ_MASK_LEN_ERROR
        }
        Some(RadioMode::Transmit) => IRQ_MASK_TX_DONE | IRQ_MASK_TIMEOUT,
        // CAD_DETECTED can latch during the search. Wake the scheduler when the detection result is final
        Some(RadioMode::ChannelActivityDetection) => IRQ_MASK_CAD_DONE,
        _ => 0,
    }
}

fn sleep_pull(dio: sys::DioNum, default: sys::PullDrive) -> sys::PullDrive {
    // SetDioFunction rejects every other sleep pull on DIO5 (DS §6.8.1)
    if dio == sys::DioNum::Dio5 {
        sys::PullDrive::PullUp
    } else {
        default
    }
}

fn irq_state(flags: Intr, mode: RadioMode, detected: Option<&mut bool>) -> Result<Option<IrqState>, RadioError> {
    match mode {
        RadioMode::Receive(_) if flags.crc_error() || flags.header_err() || flags.len_error() => {
            Err(RadioError::CrcMismatch)
        }
        RadioMode::Receive(_) if flags.rx_done() => Ok(Some(IrqState::Done)),
        RadioMode::Receive(_) if flags.timeout() => Err(RadioError::ReceiveTimeout),
        RadioMode::Receive(_) if flags.preamble_detected() || flags.header_valid() => {
            Ok(Some(IrqState::PreambleReceived))
        }
        RadioMode::Transmit if flags.tx_done() => Ok(Some(IrqState::Done)),
        RadioMode::Transmit if flags.timeout() => Err(RadioError::TransmitTimeout),
        RadioMode::ChannelActivityDetection if flags.cad_done() => {
            if let Some(result) = detected {
                *result = flags.cad_detected();
            }
            Ok(Some(IrqState::Done))
        }
        _ => Ok(None),
    }
}

/// Rx windows round up and sleep rounds down. The chip expects the total period between starts
fn duty_windows(p: DutyCycleParams) -> Result<(u32, u32), RadioError> {
    let rx = (u64::from(p.rx_us) * 32_768).div_ceil(1_000_000);
    let sleep = u64::from(p.sleep_us) * 32_768 / 1_000_000;
    if rx == 0 || sleep == 0 || rx + sleep > 0xff_ffff {
        return Err(RadioError::InvalidConfiguration);
    }
    Ok((rx as u32, (rx + sleep) as u32))
}

fn symbol_timeout(symbols: u16) -> Result<(u8, lora::TimeoutFormat), RadioError> {
    if let Ok(n) = u8::try_from(symbols) {
        return Ok((n, lora::TimeoutFormat::Integer));
    }
    for exp in 0..=7 {
        let mantissa = symbols.div_ceil(2 << exp);
        if mantissa <= 31 {
            return Ok(((mantissa as u8) << 3 | exp, lora::TimeoutFormat::Float));
        }
    }
    Err(RadioError::InvalidConfiguration)
}

impl<S: SpiDevice, B: Wait, I: Wait, R: Reset> RadioKind for Lr20xxRadio<S, B, I, R> {
    async fn reset(&mut self, delay: &mut impl DelayNs) -> Result<(), RadioError> {
        self.calibrated_hz = None;
        self.received = None;
        self.tcxo_set = false;
        self.reset.reset(delay).await?;
        note_restart(false);
        self.dev.ready().await
    }

    async fn init_lora(&mut self, sync_word: u8) -> Result<(), RadioError> {
        self.calibrated_hz = None;
        self.received = None;
        self.dev.load_patch().await?;
        self.dev.write(&sys::clear_errors_cmd()).await?;
        // SIMO_OFF is the value after a reset, so send only SIMO_NORMAL, represented as `Auto` in `lr2021`.
        // SetRegMode is accepted in Standby RC only (DS §6.3.18).
        if self.config.reg_mode == RegMode::SimoNormal {
            self.dev.write(&sys::set_reg_mode_cmd(sys::SimoUsage::Auto)).await?;
        }
        if let Some(tcxo) = &self.config.tcxo {
            let ticks = tcxo
                .startup_us
                .checked_mul(32)
                .filter(|n| *n > 0)
                .ok_or(RadioError::InvalidConfiguration)?;
            self.dev.write(&sys::set_tcxo_mode_cmd(tcxo.voltage, ticks)).await?;
        }
        self.tcxo_set = true;
        for switch in self.config.switches {
            if switch.dio == self.config.irq_dio {
                return Err(RadioError::InvalidConfiguration);
            }
            self.dev
                .write(&sys::set_dio_function_cmd(
                    switch.dio,
                    sys::DioFunc::RfSwitch,
                    sleep_pull(switch.dio, sys::PullDrive::PullAuto),
                ))
                .await?;
            self.dev
                .write(&sys::set_dio_rf_switch_config_cmd(
                    switch.dio,
                    false,
                    false,
                    switch.tx,
                    switch.rx,
                    switch.standby,
                ))
                .await?;
        }
        self.dev
            .write(&sys::set_dio_function_cmd(
                self.config.irq_dio,
                sys::DioFunc::Irq,
                sleep_pull(self.config.irq_dio, sys::PullDrive::PullDown),
            ))
            .await?;
        // DS rev. 2.2 Table 6-28 assigns MU to bit 5 and reserves bit 4
        self.dev.write(&[0x01, 0x22, 0x6f]).await?;
        if self.dev.errors().await? != 0 {
            return Err(RadioError::InvalidConfiguration);
        }
        self.dev
            .write(&rf::set_rx_path_adv_cmd(rf::RxPath::LfPath, self.config.rx_boost))
            .await?;
        self.write_fallback_mode().await?;
        self.dev.write(&rf::set_packet_type_cmd(rf::PacketType::Lora)).await?;
        self.dev.write(&lora::set_lora_syncword_cmd(sync_word)).await?;
        self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
        self.clear_irq_status().await
    }

    fn create_modulation_params(
        &self,
        spreading_factor: SpreadingFactor,
        bw: Bandwidth,
        coding_rate: CodingRate,
        frequency_in_hz: u32,
    ) -> Result<ModulationParams, RadioError> {
        self.check_frequency(frequency_in_hz)?;
        bandwidth(bw)?;
        let long_symbol = (1u32 << spreading_factor.factor()) * 1000 >= 16 * bw.hz();
        Ok(ModulationParams {
            spreading_factor,
            bandwidth: bw,
            coding_rate,
            low_data_rate_optimize: u8::from(long_symbol),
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
        _: &ModulationParams,
    ) -> Result<PacketParams, RadioError> {
        Ok(PacketParams {
            preamble_length: preamble_length.max(1),
            implicit_header,
            payload_length,
            crc_on,
            iq_inverted,
        })
    }

    async fn ensure_ready(&mut self, mode: RadioMode) -> Result<(), RadioError> {
        if matches!(mode, RadioMode::Sleep | RadioMode::Receive(RxMode::DutyCycle(_))) {
            self.dev.wake().await?;
            ASLEEP.store(false, Ordering::Relaxed);
            self.set_standby().await?;
        }
        self.dev.ready().await
    }

    async fn set_standby(&mut self) -> Result<(), RadioError> {
        let mode = if self.tcxo_set {
            self.standby
        } else {
            sys::StandbyMode::Rc
        };
        self.dev.write(&sys::set_standby_cmd(mode)).await
    }

    async fn set_sleep(&mut self, warm: bool, _: &mut impl DelayNs) -> Result<(), RadioError> {
        note_restart(true);
        // A cold sleep loses the TCXO configuration
        self.tcxo_set &= warm;
        self.dev.send(&sys::set_sleep_cmd(false, u8::from(warm))).await
    }

    async fn set_tx_rx_buffer_base_address(&mut self, tx: usize, rx: usize) -> Result<(), RadioError> {
        // The two hardware FIFOs have fixed addresses
        if tx == 0 && rx == 0 {
            Ok(())
        } else {
            Err(RadioError::InvalidBaseAddress(tx, rx))
        }
    }

    async fn set_tx_power_and_ramp_time(
        &mut self,
        dbm: i32,
        params: Option<&ModulationParams>,
        _: bool,
    ) -> Result<(), RadioError> {
        if let Some(params) = params {
            self.check_frequency(params.frequency_in_hz)?;
        }
        let pa = (self.config.pa)(dbm).ok_or(RadioError::InvalidOutputPowerForFrequency)?;
        if pa.mode != rf::PaLfMode::LfPaFsm || pa.duty_cycle > 15 || pa.slices > 15 || !(-19..=44).contains(&pa.power) {
            return Err(RadioError::InvalidConfiguration);
        }
        // DS table 7-18. lr2021 0.15.0 places the LF duty cycle in the reserved bits of byte 2.
        // Select LF full single-ended mode and set the unused HF PA to its specified default.
        self.dev
            .write(&[0x02, 0x02, 0, (pa.duty_cycle << 4) | pa.slices, 16])
            .await?;
        self.dev
            .write(&rf::set_tx_params_cmd(pa.power, rf::RampTime::Ramp48u))
            .await
    }

    async fn set_modulation_params(&mut self, params: &ModulationParams) -> Result<(), RadioError> {
        let rate = match params.coding_rate {
            CodingRate::_4_5 => lora::LoraCr::Cr1Ham45Si,
            CodingRate::_4_6 => lora::LoraCr::Cr2Ham23Si,
            CodingRate::_4_7 => lora::LoraCr::Cr3Ham47Si,
            CodingRate::_4_8 => lora::LoraCr::Cr4Ham12Si,
        };
        let ldro = if params.low_data_rate_optimize == 0 {
            lora::Ldro::Off
        } else {
            lora::Ldro::On
        };
        self.dev
            .write(&lora::set_lora_modulation_params_cmd(
                sf(params.spreading_factor),
                bandwidth(params.bandwidth)?,
                rate,
                ldro,
                lora::LoraFilter::Auto,
            ))
            .await
    }

    async fn set_packet_params(&mut self, params: &PacketParams) -> Result<(), RadioError> {
        let header = if params.implicit_header {
            lora::HeaderType::Implicit
        } else {
            lora::HeaderType::Explicit
        };
        self.dev
            .write(&lora::set_lora_packet_params_cmd(
                params.preamble_length,
                params.payload_length,
                header,
                params.crc_on,
                params.iq_inverted,
            ))
            .await
    }

    async fn calibrate_image(&mut self, hz: u32) -> Result<(), RadioError> {
        self.check_frequency(hz)?;
        self.calibrate_front_end(hz).await
    }

    async fn set_channel(&mut self, hz: u32) -> Result<(), RadioError> {
        self.check_frequency(hz)?;
        self.tune(hz).await
    }

    async fn set_payload(&mut self, data: &[u8]) -> Result<(), RadioError> {
        self.dev.replace_tx(data).await
    }

    async fn do_tx(&mut self) -> Result<(), RadioError> {
        BREAKS.fetch_add(1, Ordering::Relaxed);
        self.dev.write(&rf::set_tx_adv_cmd(0)).await
    }

    async fn do_rx(&mut self, mode: RxMode) -> Result<(), RadioError> {
        self.received = None;
        self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
        let (symbols, format) = symbol_timeout(if let RxMode::Single(n) = mode { n } else { 0 })?;
        self.dev
            .write(&lora::set_lora_synch_timeout_cmd(symbols, format))
            .await?;
        match mode {
            RxMode::Continuous => self.dev.write(&rf::set_rx_adv_cmd(0xff_ffff)).await,
            RxMode::Single(_) => self.dev.write(&rf::set_rx_adv_cmd(0)).await,
            RxMode::DutyCycle(p) => {
                let (rx, cycle) = duty_windows(p)?;
                note_restart(true);
                // A status transaction would wake the radio during its sleep interval
                self.dev.send(&rf::set_rx_duty_cycle_cmd(rx, cycle, false, 0)).await
            }
        }
    }

    async fn get_rx_payload(&mut self, params: &PacketParams, out: &mut [u8]) -> Result<u8, RadioError> {
        self.received = None;
        let st = self.dev.packet_status().await?;
        let len = st.pkt_length();
        if params.crc_on && !st.crc() {
            self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
            return Err(RadioError::CrcMismatch);
        }
        let Some(buf) = out.get_mut(..usize::from(len)) else {
            self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
            return Err(RadioError::PayloadSizeMismatch(len.into(), out.len()));
        };
        // Continuous RX can queue two packets while the status register describes only the last
        let available = usize::from(self.dev.rx_fifo_level().await?);
        if available != buf.len() {
            self.dev.write(&sys::clear_rx_fifo_cmd()).await?;
            return Err(RadioError::PayloadSizeMismatch(buf.len(), available));
        }
        self.dev.read_fifo(buf).await?;
        self.received = Some(PacketStatus {
            rssi: -(st.rssi_pkt() as i16) / 2,
            snr: (i16::from(st.snr_pkt()) + 2) >> 2,
        });
        Ok(len)
    }

    async fn get_rx_packet_status(&mut self) -> Result<PacketStatus, RadioError> {
        self.received.ok_or(RadioError::InvalidRadioMode)
    }

    async fn get_rssi(&mut self) -> Result<i16, RadioError> {
        self.dev.rssi().await
    }

    async fn do_cad(&mut self, params: &ModulationParams, steps: u8, symbols: u8) -> Result<(), RadioError> {
        // Semtech table 6-19. For longer observations use the four-symbol threshold
        let peaks = match symbols {
            1 => [60, 60, 60, 64, 64, 66, 70, 74],
            2 => [56, 56, 56, 58, 58, 60, 64, 68],
            3 => [51, 51, 52, 54, 56, 60, 60, 65],
            4 | 8 | 16 => [51, 51, 51, 54, 56, 60, 60, 64],
            _ => return Err(RadioError::InvalidConfiguration),
        };
        let peak: u8 = peaks[(params.spreading_factor.factor() - 5) as usize];
        self.dev
            .write(&lora::set_lora_cad_params_cmd(
                symbols,
                false,
                0,
                lora::ExitMode::CadOnly,
                0,
                peak.saturating_add(steps),
            ))
            .await?;
        self.dev.write(&lora::set_lora_cad_cmd()).await
    }

    async fn set_irq_params(&mut self, mode: Option<RadioMode>) -> Result<(), RadioError> {
        self.clear_irq_status().await?;
        self.dev
            .write(&sys::set_dio_irq_config_cmd(self.config.irq_dio, irq_mask(mode)))
            .await
    }

    async fn set_tx_continuous_wave_mode(&mut self) -> Result<(), RadioError> {
        BREAKS.fetch_add(1, Ordering::Relaxed);
        self.dev.write(&rf::set_tx_test_mode_cmd(rf::TestMode::Tone)).await
    }

    async fn await_irq(&mut self) -> Result<(), RadioError> {
        self.irq.wait_for_high().await.map_err(|_| RadioError::Irq)
    }

    async fn get_irq_state(
        &mut self,
        mode: RadioMode,
        detected: Option<&mut bool>,
    ) -> Result<Option<IrqState>, RadioError> {
        self.read_irq(mode, detected, false).await
    }

    async fn process_irq_event(
        &mut self,
        mode: RadioMode,
        detected: Option<&mut bool>,
        clear: bool,
    ) -> Result<Option<IrqState>, RadioError> {
        self.read_irq(mode, detected, clear).await
    }

    async fn clear_irq_status(&mut self) -> Result<(), RadioError> {
        self.dev.write(&sys::clear_irq_cmd(u32::MAX)).await
    }

    async fn set_lora_sync_word(&mut self, sync_word: u8) -> Result<(), RadioError> {
        self.dev.write(&lora::set_lora_syncword_cmd(sync_word)).await
    }

    async fn set_xosc_standby(&mut self, on: bool) -> Result<(), RadioError> {
        let mode = if on {
            sys::StandbyMode::Xosc
        } else {
            sys::StandbyMode::Rc
        };
        self.set_standby_mode(mode).await
    }

    async fn fsk_capture_start(&mut self, hz: u32, params: &FskCapture) -> Result<(), RadioError> {
        self.capture_start(hz, params).await
    }

    async fn fsk_capture_read(&mut self, out: &mut [u8]) -> Result<Option<FskFrame>, RadioError> {
        self.capture_read(out).await
    }

    async fn fsk_capture_stats(&mut self) -> Result<FskStats, RadioError> {
        self.capture_stats().await
    }

    async fn fsk_capture_end(&mut self, sync_word: u8) -> Result<(), RadioError> {
        self.capture_end(sync_word).await
    }

    async fn check(&mut self, _sync_word: u8) -> Result<(), ChipFault> {
        let errors = self
            .dev
            .errors()
            .await
            .map_err(|_| ChipFault::Transfer { reading: "errors" })?;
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
        if packet_type != rf::PacketType::Lora as u8 {
            return Err(ChipFault::Unexpected {
                reading: "packet type",
                read: packet_type.into(),
                allowed: "0x0 (LoRa)",
            });
        }
        // Stat command status in bits 11:9, for the GetPacketType read above
        let stat = self
            .dev
            .status()
            .await
            .map_err(|_| ChipFault::Transfer { reading: "status" })?;
        let command_status = (stat >> 9) & 0x07;
        if !matches!(command_status, 2 | 3) {
            return Err(ChipFault::Unexpected {
                reading: "command status",
                read: command_status.into(),
                allowed: "0x2 or 0x3 (CMD_OK or CMD_DAT)",
            });
        }
        Ok(())
    }
}
