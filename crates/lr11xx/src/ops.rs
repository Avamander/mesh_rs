use core::ops::Range;

use arbitrary_int::{u24, u31, u40, u48, u56, u72, u80, u88};
use bitbybit::{bitenum, bitfield};

use crate::Error;

#[bitenum(u16)]
#[derive(PartialEq, Debug, defmt::Format)]
#[allow(unused)]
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
    GetVbat = 0x0119,
    GetTemp = 0x011A,
    SetSleep = 0x011B,
    SetStandby = 0x011C,
    SetFs = 0x011D,
    GetRandomNumber = 0x0120,
    EraseInfoPage = 0x0121,
    WriteInfoPage = 0x0122,
    ReadInfoPage = 0x0123,
    GetChipEui = 0x0125,
    GetJoinEui = 0x0126,
    ReadPin = 0x0127,
    EnableSpiCrc = 0x0128,
    DriveDioInSleepMode = 0x012A,

    WriteRegmem32 = 0x0105,
    ReadRegmem32 = 0x0106,
    WriteMem8 = 0x0107,
    ReadMem8 = 0x0108,
    WriteBuffer8 = 0x0109,
    ReadBuffer8 = 0x010A,
    ClearRxBuffer = 0x010B,
    WriteRegmemMask32 = 0x010C,

    ResetStats = 0x0200,
    GetStats = 0x0201,
    GetPacketType = 0x0202,
    GetRxBufferStatus = 0x0203,
    GetPacketStatus = 0x0204,
    GetRssiInst = 0x0205,
    SetGfskSyncWord = 0x0206,
    SetLoRaPublicNetwork = 0x0208,
    SetRx = 0x0209,
    SetTx = 0x020A,
    SetRfFrequency = 0x020B,
    AutoTxRx = 0x020C,
    SetCadParams = 0x020D,
    SetPacketType = 0x020E,
    SetModulationParams = 0x020F,
    SetPacketParams = 0x0210,
    SetTxParams = 0x0211,
    SetPacketAdrs = 0x0212,
    SetRxTxFallbackMode = 0x0213,
    SetRxDutyCycle = 0x0214,
    SetPaConfig = 0x0215,
    StopTimeoutOnPreamble = 0x0217,
    SetCad = 0x0218,
    SetTxCw = 0x0219,
    SetTxInfinitePreamble = 0x021A,
    SetLoRaSynchTimeout = 0x021B,
    SetRangingAddress = 0x021C,
    SetRangingReqAddr = 0x021D,
    GetRangingResult = 0x021E,
    SetRangingRxTxDelay = 0x021F,
    SetGfskCrcParams = 0x0224,
    SetGfskWhitParams = 0x0225,
    SetRxBoosted = 0x0227,
    SetRangingParams = 0x0228,
    SetRssiCalibration = 0x0229,
    SetLoRaSyncWord = 0x022B,
    LrFhssBuildFrame = 0x022C,
    LrFhssSetSyncWord = 0x022D,
    ConfigBleBeacon = 0x022E,
    GetLoRaRxHeaderInfos = 0x0230,
    BleBeaconSend = 0x0231,

    WifiScan = 0x0300,
    WifiScanTimeLimit = 0x0301,
    WifiCountryCode = 0x0302,
    WifiCountryCodeTimeLimit = 0x0303,
    WifiGetNbResults = 0x0305,
    WifiReadResults = 0x0306,
    WifiResetCumulTiming = 0x0307,
    WifiReadCumulTiming = 0x0308,
    WifiGetNbCountryCoreResults = 0x0309,
    WifiReadCountryCodeResults = 0x030A,
    WifiConfigTimestampApPhone = 0x030B,
    WifiReadVersion = 0x0320,

    GnssReadGnssRssiTest = 0x0222,
    /// Set the constellation to use
    GnssSetConstellation = 0x0400,
    /// Read the used constellations
    GnssReadConstellation = 0x0401,
    /// Set almanac update configuration
    GnssSetAlmanacUpdate = 0x0402,
    /// Read the almanac update configuration
    GnssReadAlmanacUpdate = 0x0403,
    /// Set the frequency search space
    GnssSetFreqSearchSpace = 0x0404,
    /// Read the frequency search space
    GnssReadFreqSearchSpace = 0x0405,
    /// Read the firmware version
    GnssReadVersion = 0x0406,
    /// Read the supported constellations
    GnssReadSupportedConstellations = 0x0407,
    /// Define single or double capture
    GnssSetScanMode = 0x0408,
    GnssAutonomous = 0x0409,
    GnssAssisted = 0x040A,
    /// Launch the scan
    GnssScan = 0x040B,
    /// Get the size of the output payload
    GnssScanGetResSize = 0x040C,
    /// Read the byte stream
    GnssScanReadRes = 0x040D,
    /// Update the almanac
    GnssAlmanacUpdate = 0x040E,
    /// Read all almanacs
    GnssAlmanacRead = 0x040F,
    /// Set the assistance position
    GnssSetAssistancePosition = 0x0410,
    /// Read the assistance position
    GnssReadAssistancePosition = 0x0411,
    /// Push messages coming from the solver
    GnssPushSolverMsg = 0x0414,
    /// Push messages coming from the device management
    GnssPushDmMsg = 0x0415,
    /// Read the context
    GnssGetContextStatus = 0x0416,
    /// Get the number of satellites detected during a scan
    GnssGetNbSvDetected = 0x0417,
    /// Get the list of satellites detected during a scan
    GnssGetSvDetected = 0x0418,
    GnssGetConsumption = 0x0419,
    /// Read the almanac of given satellites
    GnssReadAlmanacPerSatellite = 0x041A,
    /// Get the number of visible SV from a date and a position
    GnssGetSvVisible = 0x041F,
    /// Get visible SV ID and corresponding doppler value
    GnssGetSvVisibleDoppler = 0x0420,
    /// Get the type of scan launched during the last scan
    GnssReadLastScanModeLaunched = 0x0426,
    /// Start the time acquisition/domulation
    GnssFetchTime = 0x0432,
    /// Read time from LR11XX
    GnssReadTime = 0x0434,
    /// Reset the internal time
    GnssResetTime = 0x0435,
    /// Reset the location and the history Doppler buffer
    GnssResetPosition = 0x0437,
    /// Read the week number rollover
    GnssReadWeekNumberRollover = 0x0438,
    /// Read demod status
    GnssReadDemodStatus = 0x0439,
    /// Read cumulative timing
    GnssReadCumulativeTiming = 0x044A,
    /// Set the GPS time
    GnssSetTime = 0x044B,
    /// Configures the time delay in sec
    GnssConfigDelayResetAp = 0x044D,
    /// Read the assisted position based on the internal doppler solver
    GnssReadDopplerSolverResult = 0x044F,
    /// Read the time delay in sec
    GnssReadDelayResetAp = 0x0453,
    /// Launches one scan to download from satellite almanac parameters broadcasted
    GnssAlmanacUpdateFromSat = 0x0454,
    /// Number of visible satellites and time since the last detected-satellite list update
    GnssReadKeepSyncStatus = 0x0456,
    /// Returns the actual state of almanac GPS and Beidou
    GnssReadAlmanacStatus = 0x0457,
    /// Configures the almanac update period
    GnssConfigAlmanacUpdatePeriod = 0x0463,
    /// Read the almanac update period
    GnssReadAlmanacUpdatePeriod = 0x0464,
    /// Returns the list of satellite for the next keep sync scan
    GnssGetSvWarmStart = 0x0466,
    GnssReadWeekNumberRollover1 = 0x0467,
    GnssReadWarmStartStatus = 0x0469,
    /// Configures the ability of the LR11xx to search almanac for each satellites
    GnssWriteBitMaskSatActivated = 0x0472,

    CryptoSelect = 0x0500,
    CryptoSetKey = 0x0502,
    CryptoDeriveKey = 0x0503,
    CryptoProcessJoinAccept = 0x0504,
    CryptoComputeAesCmac = 0x0505,
    CryptoVerifyAesCmac = 0x0506,
    CryptoAesEncrypt01 = 0x0507,
    CryptoAesEncrypt = 0x0508,
    CryptoAesDecrypt = 0x0509,
    CryptoStoreToFlash = 0x050A,
    CryptoRestoreFromFlash = 0x050B,
    CryptoSetParam = 0x050D,
    CryptoGetParam = 0x050E,
    CryptoCheckEncryptedFirmwareImage = 0x050F,
    CryptoGetCheckEncryptedFirmwareImageResult = 0x0510,

    BlEraseFlash = 0x8000,
    BlWriteFlashEncrypted = 0x8003,
    BlReboot = 0x8005,
    BlGetPin = 0x800B,
    BlGetChipEui = 0x800C,
    BlGetJoinEui = 0x800D,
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

#[bitfield(u80)]
pub struct GfskModulation {
    /// frequency deviation (Hz)
    #[bits(0..=31, w)]
    fdev: u32,
    #[bits(32..=39, w)]
    bandwidth: GfskBandwidth,
    #[bits(40..=47, w)]
    shape: GfskShape,
    /// Bit rate, read as bits/s or with the 8 LSBs as a fractional part, depending on BitRate(31)
    #[bits(48..=78, w)]
    bitrate: u31,
    /// GFSK Bitrate in bits/s is BitRate(30:0)/256
    #[bit(79, w)]
    fractional: bool,
}

/// GFSK Bandwidth filter (DSB Hertz)
#[bitenum(u8)]
pub enum GfskBandwidth {
    Hz4800 = 0x1F,
    Hz5800 = 0x17,
    Hz7300 = 0x0F,
    Hz9700 = 0x1E,
    Hz11700 = 0x16,
    Hz14600 = 0x0E,
    Hz19500 = 0x1D,
    Hz23400 = 0x15,
    Hz29300 = 0x0D,
    Hz39000 = 0x1C,
    Hz46900 = 0x14,
    Hz58600 = 0x0C,
    Hz78200 = 0x1B,
    Hz93800 = 0x13,
    Hz117300 = 0x0B,
    Hz156200 = 0x1A,
    Hz187200 = 0x12,
    Hz234300 = 0x0A,
    Hz312000 = 0x19,
    Hz373600 = 0x11,
    Hz467000 = 0x09,
}

/// filtering applied to the (G)FSK packet
#[bitenum(u8)]
pub enum GfskShape {
    None = 0x00,
    GaussianBt03 = 0x08,
    GaussianBt05 = 0x09,
    GaussianBt07 = 0x0A,
    GaussianBt1 = 0x0B,
    RaisedCosineBt07 = 0x16,
}

#[bitfield(u72, default = 0)]
pub struct GfskPacket {
    /// (G)FSK packet preamble length in bits
    #[bits(56..=71, w)]
    preamble_length_tx: u16,
    #[bits(48..=55, w)]
    preamble_detect: u8,
    /// Sync word length in bits, the word itself set by SetGfskSyncWord(...).
    /// It must be byte-aligned, otherwise up to 7 bits of the sync word appear in the payload.
    #[bits(40..=47, w)]
    sync_word_len: u8,
    #[bits(32..=39, w)]
    addr_filter: AddressFilter,
    #[bits(24..=31, w)]
    packet_type: GfskPacketType,
    /// Payload size in bytes to transmit, or the largest the receiver accepts.
    /// In explicit header mode 0 allows any length from 0 to 255, and N allows 1 to N with anything else raising a
    /// HeaderErr IRQ.
    /// In implicit header mode it is the exact payload length.
    #[bits(16..=23, w)]
    payload_len: u8,
    #[bits(8..=15, w)]
    crc_type: CrcType,
    /// SX127x/SX126x/LR11xx compatible whitening enable
    #[bit(0, w)]
    whitening: bool,
}

/// length of the incoming packet
#[bitenum(u8)]
pub enum GfskPacketType {
    /// Packet length is known on both sides, the size of the payload is not added to the packet
    Known = 0x00,
    /// Variable size, PayloadLen is the packet size, header encoded on 8 bits
    Variable = 0x01,
    /// Variable size with the header encoded on 9 bits, compatible with the SX128x
    VariableSx128x = 0x02,
}

/// Conditions reception on a peer device address.
/// Node and broadcast addresses are set with
/// SetPacketAdrs(...), and a mismatch aborts reception and raises the adrsErr flag.
#[bitenum(u8)]
pub enum AddressFilter {
    /// Address Filtering Disabled
    None = 0x00,
    /// Address Filtering activated on Node address
    RxTx = 0x01,
    /// Address Filtering activated for Rx on Node & broadcast addresses, for Tx on Node address
    RxTxBroadcast = 0x02,
}

/// Packet CRC, with polynomial and initial value set through SetGfskCrcParams(...)
#[bitenum(u8)]
pub enum CrcType {
    /// No CRC
    Off = 0x01,
    /// CRC computed on 1 byte
    OneByte = 0x00,
    /// CRC computed on 2 bytes
    TwoBytes = 0x02,
    /// CRC computed on 1 byte and inverted
    OneByteInverted = 0x04,
    /// CRC computed on 2 bytes and inverted
    TwoBytesInverted = 0x06,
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
