use lora_modulation::BaseBandModulationParams;
pub use lora_modulation::{Bandwidth, CodingRate, SpreadingFactor};

/// Errors types reported during LoRa physical layer processing
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, PartialEq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
#[allow(missing_docs)]
pub enum RadioError {
    SPI,
    Reset,
    RfSwitchRx,
    RfSwitchTx,
    Busy,
    Irq,
    DIO1,
    InvalidConfiguration,
    InvalidRadioMode,
    OpError(u8),
    InvalidBaseAddress(usize, usize),
    PayloadSizeUnexpected(usize),
    PayloadSizeMismatch(usize, usize),
    UnavailableSpreadingFactor,
    UnavailableBandwidth,
    InvalidBandwidthForFrequency,
    InvalidSF6ExplicitHeaderRequest,
    InvalidOutputPowerForFrequency,
    TransmitTimeout,
    ReceiveTimeout,
    /// A received packet failed its CRC, so it is dropped rather than delivered as a frame
    CrcMismatch,
    /// A channel activity detection raised no IRQ within its bound
    CadTimeout,
    DutyCycleUnsupported,
    RngUnsupported,
    FskUnsupported,
}

/// Fixed-length (G)FSK capture after a syncword, with the packet handler CRC and whitening off
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
pub struct FskCapture {
    /// Bit rate in bit/s
    pub bitrate: u32,
    /// Gaussian filter bandwidth-time product in tenths, 0 for no filter
    pub bt_tenths: u8,
    /// Smallest receiver bandwidth accepted, in Hz
    pub rx_bw_hz: u32,
    /// Frequency deviation in Hz
    pub fdev_hz: u32,
    /// Syncword in its `sync_bits` least significant bits, matched MSB first
    pub sync: u64,
    /// Syncword length, 1 to 64 bits
    pub sync_bits: u8,
    /// Capture length after the syncword in bytes
    pub length: u16,
}

/// One FSK capture read from the chip
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
pub struct FskFrame {
    /// RSSI at the syncword in dBm
    pub rssi_sync: i16,
    /// RSSI averaged over the capture in dBm
    pub rssi_avg: i16,
    /// Bytes read into the buffer
    pub len: usize,
}

/// Receiver counters since the capture started
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
pub struct FskStats {
    /// Captures completed
    pub received: u16,
    /// Syncword matches
    pub sync_ok: u16,
    /// Syncword detections that failed the match
    pub sync_fail: u16,
    /// Captures with a length error
    pub len_error: u16,
}

/// A chip check reading that failed or differs from the value the setup configured
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
pub enum ChipFault {
    /// The SPI transfer or BUSY wait of the reading failed
    Transfer {
        /// Name of the reading, such as "packet type"
        reading: &'static str,
    },
    /// The reading differs from the value the setup wrote or the datasheet specifies
    Mismatch {
        /// Name of the reading
        reading: &'static str,
        /// Value read from the chip
        read: u32,
        /// Value the setup wrote or the datasheet specifies
        expected: u32,
    },
    /// The reading is outside the values listed in `allowed`
    Unexpected {
        /// Name of the reading
        reading: &'static str,
        /// Value read from the chip
        read: u32,
        /// Accepted values, such as "0x1 (LoRa)"
        allowed: &'static str,
    },
}

impl core::fmt::Display for ChipFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ChipFault::Transfer { reading } => write!(f, "{reading} read failed.")?,
            ChipFault::Mismatch {
                reading,
                read,
                expected,
            } => write!(f, "{reading} {read:#x}, expected {expected:#x}.")?,
            ChipFault::Unexpected { reading, read, allowed } => write!(f, "{reading} {read:#x}, expected {allowed}.")?,
        }
        f.write_str(" Check the SPI, chip-select and BUSY wiring.")
    }
}

/// Status for a received packet
#[derive(Clone, Copy)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
#[allow(missing_docs)]
pub struct PacketStatus {
    pub rssi: i16,
    pub snr: i16,
}

/// The state of the radio
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
pub enum RadioMode {
    /// Sleep mode
    Sleep,
    /// Standby mode
    Standby,
    /// Frequency synthesis mode
    FrequencySynthesis,
    /// Transmit (TX) mode
    Transmit,
    /// Receive (RX) mode
    Receive(RxMode),
    /// Listen mode
    Listen,
    /// Channel activity detection (CAD) mode
    ChannelActivityDetection,
}

impl From<RxMode> for RadioMode {
    fn from(rx_mode: RxMode) -> Self {
        RadioMode::Receive(rx_mode)
    }
}

/// Listening mode for LoRaWAN packet detection/reception
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
pub enum RxMode {
    /// Single shot Rx Mode to listen until packet preamble is detected or RxTimeout occurs.
    /// The device will stay in RX Mode until a packet is received.
    /// Preamble length as symbols is configured via following registers:
    /// * sx126x: uses `SetLoRaSymbNumTimeout(0 < n < 255)` + `SetStopRxTimerOnPreamble(1)`
    /// * sx127x: uses `RegSymbTimeout (4 < n < 1023)`
    // TODO: Single mode with time-based timeout is available on sx126x, but not sx127x
    Single(u16),
    /// Continuous Rx mode to listen for incoming packets continuously
    Continuous,
    /// Receive in Duty Cycle mode (NB! Not supported on sx127x)
    DutyCycle(DutyCycleParams),
}

/// Modulation parameters for a send and/or receive communication channel
pub struct ModulationParams {
    /// Spreading Factor: higher value improves sensitivity at the cost of time-on-air
    pub spreading_factor: SpreadingFactor,
    /// Signal Bandwidth: lower value improves sensitivity at the cost of time-on-air
    pub bandwidth: Bandwidth,
    /// Coding Rate: controls number of redundancy bits
    pub coding_rate: CodingRate,
    /// Set to 1 to improve reliability at the cost of time-on-air.
    /// LoRaWAN enable this mode for SF11/12 at bandwidth 125kHz and SF12 at bandwidth 250kHz
    pub low_data_rate_optimize: u8,
    /// Channel frequency in Hertz
    pub frequency_in_hz: u32,
}

impl From<ModulationParams> for BaseBandModulationParams {
    fn from(value: ModulationParams) -> Self {
        Self::new(value.spreading_factor, value.bandwidth, value.coding_rate)
    }
}

/// Packet parameters for a send or receive communication channel
pub struct PacketParams {
    /// Number of LoRa symbols in the preamble (typical value are 12 for SF5/6 and 8 for SF7 to 12)
    pub preamble_length: u16,
    /// When true length, CodingRate and CRC must be known by the RX.
    /// When false, a header is automatically added to the packet allowing the RX to automatically discover the settings
    pub implicit_header: bool,
    /// Legth of the payload in number of bytes
    pub payload_length: u8,
    /// Enable CRC
    pub crc_on: bool,
    /// Use inverted chirp direction (generally used to distinguished uplink/downlink)
    pub iq_inverted: bool,
}

impl PacketParams {
    pub(crate) fn set_payload_length(&mut self, payload_length: usize) -> Result<(), RadioError> {
        if payload_length > 255 {
            return Err(RadioError::PayloadSizeUnexpected(payload_length));
        }
        self.payload_length = payload_length as u8;
        Ok(())
    }
}

/// Receive duty cycle parameters, in microseconds.
/// Each chip converts to its own time base when arming: 15.625 µs ticks on SX126x, 32.768 kHz RTC
/// steps on LR11xx.
/// RX rounds up so the window still covers the symbols it was sized for, sleep rounds down so the
/// next window opens in time.
#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(feature = "defmt-03", derive(defmt::Format))]
pub struct DutyCycleParams {
    /// receive interval (µs)
    pub rx_us: u32,
    /// sleep interval (µs)
    pub sleep_us: u32,
}
