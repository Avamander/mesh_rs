use core::ops::Range;

use arbitrary_int::{u24, u40, u48, u56, u88};
use bitbybit::{bitenum, bitfield};

use crate::Error;

#[bitenum(u16)]
#[derive(PartialEq, Debug, defmt::Format)]
pub(crate) enum Opcode {
    GetStatus = 0x0100,
    GetVersion = 0x0101,
    GetErrors = 0x010D,
    ClearErrors = 0x010E,
    Calibrate = 0x010F,
    SetRegMode = 0x0110,
    CalibImage = 0x0111,
    SetDioAsRfSwitch = 0x0112,
    SetDioIrqParams = 0x0113,
    ClearIrq = 0x0114,
    ConfigLfClock = 0x0116,
    SetTcxoMode = 0x0117,
    Reboot = 0x0118,
    SetSleep = 0x011B,
    SetStandby = 0x011C,
    GetChipEui = 0x0125,
    DriveDioInSleepMode = 0x012A,

    WriteBuffer8 = 0x0109,
    ReadBuffer8 = 0x010A,
    ClearRxBuffer = 0x010B,

    GetPacketType = 0x0202,
    GetRxBufferStatus = 0x0203,
    GetPacketStatus = 0x0204,
    GetRssiInst = 0x0205,
    SetRx = 0x0209,
    SetTx = 0x020A,
    SetRfFrequency = 0x020B,
    SetCadParams = 0x020D,
    SetPacketType = 0x020E,
    SetModulationParams = 0x020F,
    SetPacketParams = 0x0210,
    SetTxParams = 0x0211,
    SetRxDutyCycle = 0x0214,
    SetPaConfig = 0x0215,
    StopTimeoutOnPreamble = 0x0217,
    SetCad = 0x0218,
    SetTxCw = 0x0219,
    SetLoRaSynchTimeout = 0x021B,
    SetRxBoosted = 0x0227,
    SetLoRaSyncWord = 0x022B,
    GetLoRaRxHeaderInfos = 0x0230,

    CryptoCheckEncryptedFirmwareImage = 0x050F,
    CryptoGetCheckEncryptedFirmwareImageResult = 0x0510,

    BlEraseFlash = 0x8000,
    BlWriteFlashEncrypted = 0x8003,
    BlReboot = 0x8005,
}

#[bitenum(u3)]
#[derive(Debug, PartialEq, defmt::Format)]
pub enum CommandStatus {
    /// The last command could not be executed
    Fail = 0,
    /// The last command could not be processed (wrong opcode, arguments)
    ProcessingError = 1,
    /// The last command was processed successfully
    Ok = 2,
    /// Processed successfully, and data is being transmitted in place of the IRQ status
    Data = 3,
}

impl CommandStatus {
    pub(crate) fn check(self) -> Result<bool, Error> {
        match self {
            Self::Ok => Ok(false),
            Self::Data => Ok(true),
            Self::Fail => Err(Error::Fail),
            Self::ProcessingError => Err(Error::Processing),
        }
    }
}

#[bitfield(u8, debug, defmt_fields)]
#[derive(PartialEq)]
pub struct Stat1 {
    #[bits(1..=3, r)]
    command_status: Option<CommandStatus>,
    /// At least one interrupt active
    #[bit(0, r)]
    interrupt: bool,
}

/// Origin of a reset
#[bitenum(u4)]
#[derive(Debug, PartialEq, defmt::Format)]
pub enum ResetStatus {
    /// Cleared (no active reset)
    Cleared = 0,
    /// Analog reset (Power On Reset, Brown-Out Reset)
    Analog = 1,
    /// External reset (NRESET pin)
    External = 2,
    /// System reset
    System = 3,
    /// Watchdog reset
    Watchdog = 4,
    /// Wakeup NSS toggling
    Wakeup = 5,
    /// RTC restart
    Rtc = 6,
}

/// Current mode
#[bitenum(u3)]
#[derive(Debug, PartialEq, defmt::Format)]
pub enum ChipMode {
    Sleep = 0,
    StandbyRc = 1,
    StandbyExt = 2,
    Fs = 3,
    Rx = 4,
    Tx = 5,
    WifiGnss = 6,
}

#[bitfield(u8, debug, defmt_fields)]
#[derive(PartialEq)]
pub struct Stat2 {
    /// Currently executes from flash
    #[bit(0, r)]
    flash: bool,
    #[bits(1..=3, r)]
    chip_mode: Option<ChipMode>,
    /// The ResetStatus field is cleared on the first GetStatus() command after a reset.
    /// It is not cleared by any other command.
    #[bits(4..=7, r)]
    reset_status: Option<ResetStatus>,
}

#[bitfield(u16, debug, defmt_fields)]
#[derive(PartialEq)]
pub struct Status {
    #[bits(8..=15, r)]
    stat1: Stat1,
    #[bits(0..=7, r)]
    stat2: Stat2,
}

impl Status {
    pub(crate) fn check(value: [u8; 2]) -> Result<Self, Error> {
        let s = Self::new_with_raw_value(u16::from_be_bytes(value));
        s.stat1().command_status().map_err(|_| Error::Value)?.check()?;
        Ok(s)
    }
}

#[bitfield(u16, debug)]
pub struct ErrorStat {
    /// Calibration of low frequency RC was not done. To fix it redo a calibration
    #[bit(0, r)]
    lf_rc_calib: bool,
    /// Calibration of high frequency RC was not done. To fix it redo a calibration
    #[bit(1, r)]
    hf_rc_calib: bool,
    /// Calibration of ADC was not done. To fix it redo a calibration
    #[bit(2, r)]
    adc_calib: bool,
    /// Min/max frequency calibration was not done. To fix it redo the PLL calibration
    #[bit(3, r)]
    pll_calib: bool,
    /// Calibration of the image rejection was not done. To fix it redo the image calibration
    #[bit(4, r)]
    img_calib: bool,
    /// High frequency XOSC did not start correctly. To fix it redo a reset, or send SetTcxoCmd(...)
    /// if a TCXO is connected and redo calibrations.
    #[bit(5, r)]
    hf_xosc_start: bool,
    /// Low frequency XOSC did not start correctly. To fix it redo a reset
    #[bit(6, r)]
    lf_xosc_start: bool,
    /// True when the PLL failed to lock due to an out-of-range frequency or missing PLL calibration.
    /// Redo the PLL calibration or use another frequency to recover.
    #[bit(7, r)]
    pll_lock: bool,
    /// Calibration of ADC offset was not done. To fix it redo a calibration
    #[bit(8, r)]
    rx_adc_offset: bool,
}

impl defmt::Format for ErrorStat {
    fn format(&self, fmt: defmt::Formatter) {
        use defmt::write;
        write!(fmt, "ErrorStat {{ ");
        if self.lf_rc_calib() {
            write!(fmt, "lf_rc_calib ");
        }
        if self.hf_rc_calib() {
            write!(fmt, "hf_rc_calib ");
        }
        if self.adc_calib() {
            write!(fmt, "adc_calib ");
        }
        if self.pll_calib() {
            write!(fmt, "pll_calib ");
        }
        if self.img_calib() {
            write!(fmt, "img_calib ");
        }
        if self.hf_xosc_start() {
            write!(fmt, "hf_xosc_start ");
        }
        if self.lf_xosc_start() {
            write!(fmt, "lf_xosc-start ");
        }
        if self.pll_lock() {
            write!(fmt, "pll_lock ");
        }
        if self.rx_adc_offset() {
            write!(fmt, "rx_adc_offset ");
        }
        write!(fmt, "}}");
    }
}

#[bitenum(u8)]
#[derive(Debug, PartialEq, defmt::Format)]
pub enum UseCase {
    Lr1110 = 0x01,
    Lr1120 = 0x02,
    Lr1121 = 0x03,
    Bootloader = 0xDF,
}

#[bitfield(u32, debug, defmt_fields)]
#[derive(PartialEq)]
pub struct Version {
    /// FW Major + FW Minor is the version of the internal firmware held in flash.
    /// Parts leave production test at rev 03.03.
    #[bits(0..=7, r)]
    fw_minor: u8,
    #[bits(8..=15, r)]
    fw_major: u8,
    #[bits(16..=23, r)]
    use_case: Option<UseCase>,
    /// HW Version is the version of the LR1110 hardware
    #[bits(24..=31, r)]
    hw_version: u8,
}

impl Version {
    /// Firmware version as FW Major in the high byte and FW Minor in the low byte, the bootloader version in
    /// bootloader mode.
    pub fn fw(&self) -> u16 {
        u16::from_be_bytes([self.fw_major(), self.fw_minor()])
    }
}

#[bitfield(u32, debug, default = 0)]
pub struct Interrupt {
    /// Packet transmission completed
    #[bit(2, rw)]
    tx_done: bool,
    /// Packet received
    #[bit(3, rw)]
    rx_done: bool,
    /// Preamble detected
    #[bit(4, rw)]
    preamble_detected: bool,
    /// Valid sync word / LoRa header detected
    #[bit(5, rw)]
    sync_word_header_valid: bool,
    /// LoRa header CRC error
    #[bit(6, rw)]
    header_err: bool,
    /// Packet received with error.
    /// LoRa: Wrong CRC received
    /// (G)FSK: CRC error.
    #[bit(7, rw)]
    crc_err: bool,
    /// LoRa Channel activity detection finished
    #[bit(8, rw)]
    cad_done: bool,
    /// LoRa Channel activity detected
    #[bit(9, rw)]
    cad_detected: bool,
    /// RX or TX timeout
    #[bit(10, rw)]
    timeout: bool,
    /// LR-FHSS intra-packet hopping
    #[bit(11, rw)]
    lr_fhss_hop: bool,
    #[bit(14, rw)]
    rttof_req_valid: bool,
    #[bit(15, rw)]
    rttof_req_discarded: bool,
    #[bit(16, rw)]
    rttof_resp_done: bool,
    #[bit(17, rw)]
    rttof_each_valid: bool,
    #[bit(18, rw)]
    rttof_timeout: bool,
    /// GNSS Scan finished
    #[bit(19, rw)]
    gnss_done: bool,
    /// Wi-Fi Scan finished
    #[bit(20, rw)]
    wifi_done: bool,
    /// Low Battery Detection
    #[bit(21, rw)]
    low_battery: bool,
    /// Host command error
    #[bit(22, rw)]
    cmd_error: bool,
    /// An error other than a command error occurred (see GetErrors)
    #[bit(23, rw)]
    error: bool,
    /// IRQ raised if the packet was received with a length error
    #[bit(24, rw)]
    fsk_len_error: bool,
    /// IRQ raised if the packet was received with an address error
    #[bit(25, rw)]
    fsk_addr_error: bool,
    /// Last LoRa symbol received. To be used for time-stamping the received packet.
    /// The device is still in RX mode.
    #[bit(27, rw)]
    lora_rx_timestamp: bool,
    /// Command GnssScan, GnssFetchTime, or GnssAlmanacUpdateFromSat aborted
    #[bit(28, rw)]
    gnss_abort: bool,
}

impl defmt::Format for Interrupt {
    fn format(&self, fmt: defmt::Formatter) {
        use defmt::write;
        write!(fmt, "Interrupt {{ ");
        if self.tx_done() {
            write!(fmt, "tx_done ");
        }
        if self.rx_done() {
            write!(fmt, "rx_done ");
        }
        if self.preamble_detected() {
            write!(fmt, "preamble_detected ");
        }
        if self.sync_word_header_valid() {
            write!(fmt, "sync_word_header_valid ");
        }
        if self.header_err() {
            write!(fmt, "header_err ");
        }
        if self.crc_err() {
            write!(fmt, "crc_err ");
        }
        if self.cad_done() {
            write!(fmt, "cad_done ");
        }
        if self.cad_detected() {
            write!(fmt, "cad_detected ");
        }
        if self.timeout() {
            write!(fmt, "timeout ");
        }
        if self.lr_fhss_hop() {
            write!(fmt, "lr_fhss_hop ");
        }
        if self.rttof_req_valid() {
            write!(fmt, "rttof_req_valid ");
        }
        if self.rttof_req_discarded() {
            write!(fmt, "rttof_req_discarded ");
        }
        if self.rttof_resp_done() {
            write!(fmt, "rttof_resp_done ");
        }
        if self.rttof_each_valid() {
            write!(fmt, "rttof_each_valid ");
        }
        if self.rttof_timeout() {
            write!(fmt, "rttof_timeout ");
        }
        if self.gnss_done() {
            write!(fmt, "gnss_done ");
        }
        if self.wifi_done() {
            write!(fmt, "wifi_done ");
        }
        if self.low_battery() {
            write!(fmt, "low_battery ");
        }
        if self.cmd_error() {
            write!(fmt, "cmd_error ");
        }
        if self.error() {
            write!(fmt, "error ");
        }
        if self.fsk_len_error() {
            write!(fmt, "fsk_len_error ");
        }
        if self.fsk_addr_error() {
            write!(fmt, "fsk_addr_error ");
        }
        if self.lora_rx_timestamp() {
            write!(fmt, "lora_rx_timestamp ");
        }
        if self.gnss_abort() {
            write!(fmt, "gnss_abort ");
        }
        write!(fmt, "}}");
    }
}

impl Interrupt {
    pub const ALL: Self = Self::builder()
        .with_tx_done(true)
        .with_rx_done(true)
        .with_preamble_detected(true)
        .with_sync_word_header_valid(true)
        .with_header_err(true)
        .with_crc_err(true)
        .with_cad_done(true)
        .with_cad_detected(true)
        .with_timeout(true)
        .with_lr_fhss_hop(true)
        .with_rttof_req_valid(true)
        .with_rttof_req_discarded(true)
        .with_rttof_resp_done(true)
        .with_rttof_each_valid(true)
        .with_rttof_timeout(true)
        .with_gnss_done(true)
        .with_wifi_done(true)
        .with_low_battery(true)
        .with_cmd_error(true)
        .with_error(true)
        .with_fsk_len_error(true)
        .with_fsk_addr_error(true)
        .with_lora_rx_timestamp(true)
        .with_gnss_abort(true)
        .build();
}

#[bitfield(u8, default = 0)]
#[derive(PartialEq)]
pub struct RfSwitch {
    /// DIO5
    #[bit(0, w)]
    rfsw0: bool,
    /// DIO6
    #[bit(1, w)]
    rfsw1: bool,
    /// DIO7
    #[bit(2, w)]
    rfsw2: bool,
    /// DIO8
    #[bit(3, w)]
    rfsw3: bool,
    /// DIO10
    #[bit(4, w)]
    rfsw4: bool,
}

#[bitfield(u64, default = 0)]
#[derive(PartialEq)]
pub struct RfSwitchConfig {
    /// indicates which switch is used (1) and which is not (0)
    #[bits(56..=63, rw)]
    enable: RfSwitch,
    /// state of the relevant RFSW DIO when in standby mode
    #[bits(48..=55, w)]
    standby: RfSwitch,
    /// state of the relevant RFSW DIO when in RX mode
    #[bits(40..=47, w)]
    rx: RfSwitch,
    /// state of the relevant RFSW DIO when in low power TX mode
    #[bits(32..=39, w)]
    tx: RfSwitch,
    /// state of the relevant RFSW DIO when in high power TX mode
    #[bits(24..=31, w)]
    tx_hp: RfSwitch,
    /// state of the relevant RFSW DIO when in high frequency TX mode
    #[bits(16..=23, w)]
    tx_hf: RfSwitch,
    /// state of the relevant RFSW DIO when in GNSS scanning mode
    #[bits(8..=15, w)]
    gnss: RfSwitch,
    /// state of the relevant RFSW DIO when in Wi-Fi scanning mode or high frequency RX mode
    #[bits(0..=7, w)]
    wifi: RfSwitch,
}

/// LF clock selection
#[bitenum(u2)]
#[derive(Debug, PartialEq)]
pub enum LfClkSel {
    /// Use 32.768kHz RC oscillator
    Rc = 0,
    /// Use 32.768kHz crystal oscillator
    Crystal = 1,
    /// Use externally provided 32.768kHz signal on DIO11 pin
    External = 2,
}

#[bitfield(u8, default = 0)]
pub struct LfClkConfig {
    #[bits(0..=1, w)]
    sel: LfClkSel,
    #[bit(2, w)]
    wait: bool,
}

#[bitfield(u40, default = 0)]
pub struct Sleep {
    /// 8kB of memory used for device state and firmware data retention
    #[bit(32, w)]
    retention: bool,
    /// Wake to Standby RC when the sleep timer expires, with ConfigLfClock(...) selecting the 32kHz
    /// source.
    #[bit(33, w)]
    wakeup: bool,
    /// Sleep time in 32.768kHz cycles before the automatic wake-up, so 0ms to 36.4 hours in 30.52us
    /// steps.
    #[bits(0..=31, w)]
    time: u32,
}

#[bitfield(u8, default = 0)]
pub struct Calibrate {
    #[bit(0, w)]
    lf_rc: bool,
    #[bit(1, w)]
    hf_rc: bool,
    #[bit(2, w)]
    pll: bool,
    #[bit(3, w)]
    adc: bool,
    #[bit(4, w)]
    img: bool,
    #[bit(5, w)]
    pll_tx: bool,
}

impl Calibrate {
    pub const ALL: Self = Self::new_with_raw_value(0b11_1111);
}

/// Predefined sub-GHz bands
#[derive(Clone, Debug, defmt::Format)]
pub enum Band {
    Ism430_440,
    Ism470_510,
    Ism779_787,
    Ism863_870,
    Ism902_928,
    Other(Range<u32>), // Hz
}

impl Band {
    /// Image calibration band edges
    pub(crate) fn freq(&self) -> [u8; 2] {
        match self {
            Self::Ism430_440 => [0x6b, 0x6e],
            Self::Ism470_510 => [0x75, 0x81],
            Self::Ism779_787 => [0xc1, 0xc5],
            Self::Ism863_870 => [0xd7, 0xdb],
            Self::Ism902_928 => [0xe1, 0xe9],
            Self::Other(f) => [((f.start - 1_000_000) / 4_000_000) as _, ((f.end / 4_000_000) + 1) as _],
        }
    }
}

/// Device mode between the TX and RX modes
#[bitenum(u8)]
#[derive(Debug)]
pub enum Intermediary {
    Sleep = 0,
    StandbyRc = 1,
    StandbyXosc = 2,
    Fs = 3,
}

#[bitfield(u56)]
pub struct AutoTxRx {
    /// Timeout of the second mode after the transition, in 32.768kHz RTC periods, up to 512s.
    ///
    /// 0x000000: Disables the timeout function.
    #[bits(0..=23, w)]
    timeout: u24,
    #[bits(24..=31, w)]
    intermediary: Intermediary,
    /// Transition time between the TX and RX mode, in 32.768kHz RTC periods, up to 512s.
    ///
    /// 0x000000: Direct TX to RX or RX to TX transition, skipping the intermediary mode.
    /// 0xFFFFFF: Disables AutoTxRx, which is the default.
    #[bits(32..=55, w)]
    delay: u24,
}

/// Output voltage on the TCXO supply pin VTCXO.
/// Precision varies with the setting, typically +/-50mV at the 1.8V setting.
#[bitenum(u8)]
#[derive(Debug)]
pub enum TcxoTune {
    V1p6 = 0x00,
    V1p7 = 0x01,
    V1p8 = 0x02,
    V2p2 = 0x03,
    V2p4 = 0x04,
    V2p7 = 0x05,
    V3p0 = 0x06,
    V3p3 = 0x07,
}

/// Only operates in Standby RC mode, otherwise the next GetStatus reports CMD_FAIL.
/// Entering TCXO mode is one-way, and a full chip reset restores normal XOSC operation.
#[bitfield(u32)]
pub struct TcxoMode {
    /// Maximum time for the 32MHz oscillator to start and stabilize, in 30.52us steps.
    /// If the TCXO is not detected internally by the end of it, the internal firmware raises HF_XOSC_START_ERR.
    #[bits(0..=23, w)]
    delay: u24,
    #[bits(24..=31, w)]
    tune: TcxoTune,
}

/// the modem to be used for the next RF transactions
#[bitenum(u8)]
#[derive(Debug)]
pub enum PacketType {
    None = 0,
    /// (G)FSK
    Gfsk = 1,
    LoRa = 2,
    /// Sigfox Uplink
    ///
    /// Sigfox downlink is performed using PacketType 0x01. See AN1200.73 for details.
    SigFox = 3,
    /// LR-FHSS (GMSK)
    LrFhss = 4,
    Ranging = 5,
    /// Bluetooth Low Energy beaconing compatible
    Ble = 6,
}

#[bitenum(u4, exhaustive = true)]
pub enum RssiGain {
    Zero = 0,
    P0dB5 = 1,
    P1dB0 = 2,
    P1dB5 = 3,
    P2dB0 = 4,
    P2dB5 = 5,
    P3dB0 = 6,
    P3dB5 = 7,
    N0dB5 = 15,
    N1dB0 = 14,
    N1dB5 = 13,
    N2dB0 = 12,
    N2dB5 = 11,
    N3dB0 = 10,
    N3dB5 = 9,
    N4dB0 = 8,
}

#[bitfield(u88, default = 0)]
pub struct RssiCalibration {
    /// Global offset added to the Gain Tune values, a 12-bit signed value where 1lsb = 0.5dB
    #[bits(0..=15, w)]
    gain_offset: u16,
    /// RSSI Gain Tune values. A tune is a 4-bit signed value, where 1lsb = 0.5dB
    #[bits(80..=83, w)]
    g4: RssiGain,
    #[bits(84..=87, w)]
    g5: RssiGain,
    #[bits(72..=75, w)]
    g6: RssiGain,
    #[bits(76..=79, w)]
    g7: RssiGain,
    #[bits(64..=67, w)]
    g8: RssiGain,
    #[bits(68..=71, w)]
    g9: RssiGain,
    #[bits(56..=59, w)]
    g10: RssiGain,
    #[bits(60..=63, w)]
    g11: RssiGain,
    #[bits(48..=51, w)]
    g12: RssiGain,
    #[bits(52..=55, w)]
    g13: RssiGain,
    /// High power RSSI gain tune values
    #[bits(40..=43, w)]
    g13hp1: RssiGain,
    #[bits(44..=47, w)]
    g13hp2: RssiGain,
    #[bits(32..=35, w)]
    g13hp3: RssiGain,
    #[bits(36..=39, w)]
    g13hp4: RssiGain,
    #[bits(24..=27, w)]
    g13hp5: RssiGain,
    #[bits(28..=31, w)]
    g13hp6: RssiGain,
    #[bits(16..=19, w)]
    g13hp7: RssiGain,
}

#[bitfield(u32, default = 0x00000400)]
pub struct PaConfig {
    /// size of the high power PA
    #[bits(0..=7, rw)]
    hp_sel: u8,
    /// duty cycle of each PA
    #[bits(8..=15, rw)]
    duty_cycle: u8,
    /// PA power source: 0x00 is the internal regulator, 0x01 is VBAT, required past TxPower +14.
    ///
    /// RegPaSupply is the command's second argument, so bit 16 of the big-endian word.
    /// Upstream had it on bit 24, where it collided with PaSel and left VBAT unreachable.
    #[bit(16, rw)]
    vbat: bool,
    /// Selects the high power PA
    #[bit(24, rw)]
    hp: bool,
    /// Selects the high frequency PA on RFIO_HF, the only one the 2.4 GHz band reaches.
    /// PaSel is the byte this shares with `hp`, and 0x03 is reserved, so the two are never set together.
    #[bit(25, rw)]
    hf: bool,
}

impl PaConfig {
    /// Validate `tx_power` and duty cycle for the selected PA and frequency.
    /// Each PA supports a
    /// different power range and duty-cycle ceiling, and only the high-power PA supports above
    /// +14 dBm on VBAT.
    pub fn validate(self, tx_power: i8, frequency: u32) -> Result<Self, Error> {
        let ok = match (self.hp(), self.hf()) {
            (false, false) => {
                (-17..=14).contains(&tx_power) && self.duty_cycle() <= if frequency < 400_000_000 { 0x04 } else { 0x07 }
            }
            (true, false) => {
                (-9..=22).contains(&tx_power)
                    && (tx_power <= 14 || self.vbat())
                    && self.duty_cycle() <= if self.hp_sel() >= 0x05 { 0x04 } else { 0x07 }
            }
            (false, true) => (-18..=13).contains(&tx_power) && self.duty_cycle() <= 0x04,
            (true, true) => false,
        };
        if ok { Ok(self) } else { Err(Error::Value) }
    }
}

/// PA power ramping time
#[bitenum(u8)]
#[derive(Default)]
pub enum RampTime {
    Us16 = 0x00,
    Us32 = 0x01,
    /// 48us trades RF power establishment speed against spurious emissions and meets radio
    /// standards. A 10us ramp is not compliant with Australian or New Zealand regulations.
    #[default]
    Us48 = 0x02,
    Us64 = 0x03,
    Us80 = 0x04,
    Us96 = 0x05,
    Us112 = 0x06,
    Us128 = 0x07,
    Us144 = 0x08,
    Us160 = 0x09,
    Us176 = 0x0a,
    Us192 = 0x0b,
    Us208 = 0x0c,
    Us240 = 0x0d,
    Us272 = 0x0e,
    Us304 = 0x0f,
}

#[bitfield(u16)]
pub struct TxParams {
    #[bits(0..=7, w)]
    ramp_time: RampTime,
    /// output power in dBm in a range of:
    ///
    /// * -17dBm (0xEF) to +14dBm (0x0E) by steps of 1dB if the low power PA is selected
    /// * -9dBm (0xF7) to +22dBm (0x16) by steps of 1dB if the high power PA is selected
    /// * -18dBm (0xEE) to +13dBm (0x0F) by steps of 1dB if the high frequency PA is selected
    ///
    /// Past +14dBm the PA must be supplied from VBAT, selected with SetPaConfig
    #[bits(8..=15, w)]
    tx_power: i8,
}

/// LoRa spreading factor. SF5 and SF6 are compatible with the SX126x device family.
/// SF6 can be made compatible with the SX127x family in implicit mode via a register setting
/// (The LR1110 must set bit 18 to 1 and bit 23 to 0 of the register at address 0xF20414).
#[bitenum(u8)]
pub enum SpreadingFactor {
    SF5 = 0x05,
    SF6 = 0x06,
    SF7 = 0x07,
    SF8 = 0x08,
    SF9 = 0x09,
    SF10 = 0x0A,
    SF11 = 0x0B,
    SF12 = 0x0C,
}

/// LoRa modulation bandwidth.
/// The last three are modulated only on the high-frequency path, in the
/// 2.4 GHz band, and their labels are rounded: the widths are 203.125, 406.25 and 812.5 kHz.
#[bitenum(u8)]
pub enum LoRaBandwidth {
    KHz62 = 0x03,
    KHz125 = 0x04,
    KHz250 = 0x05,
    KHz500 = 0x06,
    KHz203 = 0x0D,
    KHz406 = 0x0E,
    KHz812 = 0x0F,
}

/// Coding Rate. Long interleaver increases robustness against interferers.
///
/// The long interleaver (CR 4/5, 4/6 and 4/8) needs a payload of at least 8 bytes and at most
/// 253 with the CRC on, or 255 with it off.
#[bitenum(u3)]
pub enum CodingRate {
    /// Short Interleaver CR = 4/5 Overhead Ratio 1.25
    Short45 = 0x01,
    /// Short Interleaver CR = 4/6 Overhead Ratio 1.5
    Short46 = 0x02,
    /// Short Interleaver CR = 4/7 Overhead Ratio 1.75
    Short47 = 0x03,
    /// Short Interleaver CR = 4/8 Overhead Ratio 2
    Short48 = 0x04,
    /// Long Interleaver CR = 4/5 Overhead Ratio 1.25
    Long45 = 0x05,
    /// Long Interleaver CR = 4/6 Overhead Ratio 1.5
    Long46 = 0x06,
    /// Long Interleaver CR = 4/8 Overhead Ratio 2
    Long48 = 0x07,
}

#[bitfield(u32, default = 0)]
pub struct LoRaModulation {
    #[bits(24..=31, w)]
    sf: SpreadingFactor,
    #[bits(16..=23, w)]
    bwl: LoRaBandwidth,
    #[bits(8..=10, w)]
    cr: CodingRate,
    /// reduces the number of bits per symbol
    #[bit(0, w)]
    low_data_rate_optimize: bool,
}

#[bitfield(u48, default = 0)]
pub struct LoRaPacket {
    /// LoRa preamble length, coded on 2 bytes from 0x0001 to 0xFFFF.
    /// At least 12 is advised for
    /// SF5 and SF6, and 8 for the other spreading factors.
    #[bits(32..=47, w)]
    preamble_length: u16,
    /// defines if the header is explicit or implicit
    #[bit(24, w)]
    header_implicit: bool,
    /// Payload size in bytes to transmit, or the largest the receiver accepts.
    /// In explicit header mode 0 allows any length from 0 to 255, and N allows 1 to N with anything else raising a
    /// HeaderErr IRQ.
    /// In implicit header mode it is the exact payload length.
    #[bits(16..=23, w)]
    payload_length: u8,
    /// CRC enabled
    #[bit(8, w)]
    crc: bool,
    /// defines if the I and Q signals are inverted
    #[bit(0, w)]
    invert_iq: bool,
}

#[bitfield(u56, default = 0)]
pub struct CadParams {
    /// number of symbols used for the CAD detection
    #[bits(48..=55, w)]
    symbols: u8,
    /// DetPeak and DetMin set how hard the modem correlates against real preamble symbols.
    /// Both depend on the spreading factor, the bandwidth and the symbol count, and trade detection at
    /// sensitivity level against false detections.
    #[bits(40..=47, w)]
    det_peak: u8,
    #[bits(32..=39, w)]
    det_min: u8,
    #[bits(24..=31, w)]
    cad_exit: CadExit,
    #[bits(0..=23, w)]
    timeout: u24,
}

/// defines the action to be performed after a CAD operation
#[bitenum(u8)]
pub enum CadExit {
    /// Back to STBY_RC once the CAD finishes, whatever the activity on the channel
    Only = 0x00,
    /// On detected activity, stays in RX until a packet arrives or Timeout * 31.25us elapses
    Rx = 0x01,
    /// On a clear channel, goes into TX with Timeout as the TX timeout
    Lbt = 0x10,
}

#[bitfield(u24)]
pub struct LoRaPacketStatus {
    /// Average RSSI over the last packet received, in dBm is -RssiPkt/2
    #[bits(16..=23, r)]
    rssi: u8,
    /// Unbiased SNR of the last packet in two's complement scaled by 4, so dB is SnrPkt/4.
    /// A fixed-point divide must round to nearest, which is `(snr + 2) >> 2`.
    #[bits(8..=15, r)]
    snr: i8,
    /// RSSI of the despread LoRa signal on the last packet, negated and halved, so dBm is
    /// -SignalRssiPkt/2.
    #[bits(0..=7, r)]
    signal_rssi: i8,
}

#[bitfield(u64)]
pub struct Statistics {
    /// total number of received packets
    #[bits(48..=63, r)]
    received: u16,
    /// total number of received packets with a CRC error
    #[bits(32..=47, r)]
    crc_error: u16,
    /// (G)FSK mode: Data1 = NbPacketLengthError(15:0): number of packet with a length error.
    ///
    /// LoRa mode: Data1 = NbPktHeaderErr(15:0): number of packets with a Header error.
    #[bits(16..=31, r)]
    header_length_error: u16,
    /// LoRa mode: Data2 = NbPktFalseSync(15:0): number of false synchronizations
    #[bits(0..=15, r)]
    lora_false_sync: u16,
}

#[bitfield(u16)]
pub struct RxBufferStatus {
    /// Payload length of the last packet received, in bytes
    #[bits(8..=15, r)]
    payload_length: u8,
    /// offset in the RX buffer of the first byte received
    #[bits(0..=7, r)]
    offset: u8,
}

#[bitfield(u8)]
pub struct LoraRxHeaderInfos {
    #[bits(0..=2, r)]
    cr: Option<CodingRate>,
    #[bit(4, r)]
    crc: bool,
}

#[bitfield(u56, default = 0)]
pub struct RxDutyCycle {
    /// Maximum RX window duration in 32.768kHz RTC periods, up to 512s
    #[bits(32..=55, rw)]
    rx_period: u24,
    /// Sleep period between the RX windows, in 32.768kHz RTC periods, up to 512s
    #[bits(8..=31, rw)]
    sleep_period: u24,
    /// Device mode during the RX windows: 0 is RX for either packet type, 1 is CAD and LoRa-only,
    /// returning CMD_FAIL for (G)FSK. Optional, and 0 when not sent.
    #[bit(0, w)]
    cad: bool,
}

#[bitenum(u8)]
#[derive(Default)]
pub enum FallbackMode {
    /// Standby RC mode
    #[default]
    StandbyRc = 0x01,
    /// Standby Xosc mode
    StandbyXosc = 0x02,
    /// FS mode
    Fs = 0x03,
}

/// LNA LF0 configuration: single N, single P, or differential (the default)
#[bitenum(u4)]
#[derive(Default)]
pub enum LnaConfig {
    /// Use only RFI_N_LF0 antenna
    SingleRfiNLf0 = 0x01,
    /// Use only RFI_P_LF0 antenna
    SingleRfiPLf0 = 0x02,
    /// Configure LNA LF0 in differential mode (default)
    #[default]
    DifferentialLf0 = 0x03,
}
