//! Radio self-diagnostics (chip mode, health, packet counters, config registers) for the SX126x, LR11xx and LR20xx.
//! The readers use a separate SPI handle, and pure byte to struct decoders keep each chip's encodings testable.

use embedded_hal::digital::InputPin;
use embedded_hal_async::spi::SpiDevice;
use portable_atomic::{AtomicU8, Ordering};

// The radio task owns its source concretely, so an unnameable, non-`Send` future is fine here
#[allow(async_fn_in_trait)]
pub trait RadioDiagSource {
    /// Whether this chip has a diagnostics reader, with reads skipped when false
    const AVAILABLE: bool = true;

    /// Fast-cadence bucket of mode, command status, errors and packet counters, `None` on failure
    async fn read_status(&mut self) -> Option<ChipStatus>;

    /// Slow-cadence bucket: static config registers (gain, OCP, trim, sync word).
    /// `None` on failure.
    async fn read_regs(&mut self) -> Option<ChipRegs>;
}

/// Diagnostic reader for radios and boards without one
pub struct NoDiag;

impl RadioDiagSource for NoDiag {
    const AVAILABLE: bool = false;

    async fn read_status(&mut self) -> Option<ChipStatus> {
        None
    }

    async fn read_regs(&mut self) -> Option<ChipRegs> {
        None
    }
}

/// The radio chip family, which sets how the error flags are labelled
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChipFamily {
    #[default]
    Sx126x,
    Lr11xx,
    Lr20xx,
}

/// The dynamic (fast-cadence) diagnostics
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipStatus {
    /// The chip's current operating mode
    pub mode: ChipMode,
    /// The disposition of the last command the chip processed
    pub cmd_status: CmdStatus,
    /// The cause of the last chip reset, the first non-zero value read since boot. The SX126x does not report one
    pub reset: Option<ResetSource>,
    /// Calibration, oscillator and PLL flags latched since the last clear
    pub errors: DeviceErrors,
    /// Radio chip packet counters since the last stats reset
    pub stats: ChipStats,
}

/// The static (slow-cadence) diagnostics, settings that change only on a retune or reset
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipRegs {
    /// RX front-end gain setting
    pub rx_gain: RxGain,
    /// PA over-current-protection trip point, `None` where the chip does not document its register
    pub ocp: Option<Ocp>,
    pub oscillator: Oscillator,
    /// The programmed LoRa sync word (private or public network)
    pub sync_word: SyncWord,
}

/// Diagnostic buckets, each read on its own cadence and absent until its first read
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChipDiag {
    pub status: Option<ChipStatus>,
    pub regs: Option<ChipRegs>,
}

/// Chip operating mode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipMode {
    Sleep,
    StbyRc,
    StbyXosc,
    Fs,
    Rx,
    Tx,
    /// A reserved encoding
    Unknown(u8),
}

/// Last-command disposition. The SX126x reports Timeout and TxDone, and the LR11xx and LR20xx report Ok
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdStatus {
    /// A read command's data is ready for the host (LR CMD_DAT)
    DataAvailable,
    /// LR CMD_OK
    Ok,
    Timeout,
    /// Wrong opcode or arguments (LR CMD_PERR)
    ProcessingError,
    /// The command could not be executed (LR CMD_FAIL)
    ExecFailure,
    TxDone,
    /// A reserved encoding
    Unknown(u8),
}

/// The cause of the last chip reset (LR11xx `Stat2` bits 7:4, LR20xx `Stat` bits 7:4)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetSource {
    /// Power-on or brown-out reset
    Analog,
    /// NRESET pin
    Pin,
    System,
    Watchdog,
    /// Wake-up from Sleep by NSS
    NssWake,
    RtcRestart,
    Other(u8),
}

/// The 16-bit error word of latched faults, all zero when healthy. Each family numbers its flags differently
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceErrors {
    pub family: ChipFamily,
    pub bits: u16,
}

/// The chip's packet counters since its last stats reset
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChipStats {
    pub pkt_received: u16,
    pub pkt_crc_error: u16,
    pub pkt_header_error: u16,
    /// False synchronizations, counted by the LR11xx and LR20xx
    pub pkt_false_sync: Option<u16>,
}

/// RX front-end gain
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxGain {
    /// SX126x register `0x08AC` 0x96, or LR11xx `SetRxBoosted` on
    Boosted,
    /// SX126x register `0x08AC` 0x94, or LR11xx `SetRxBoosted` off
    PowerSaving,
    /// LR20xx `SetRxPath` boost level 0 to 7
    Level(u8),
    /// Any other SX126x register value
    Other(u8),
}

/// PA over-current-protection trip point
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ocp {
    /// SX126x register `0x08E7`, 2.5 mA per step
    Milliamps(u16),
    /// LR20xx PA_LF threshold, one of 64 levels the datasheet gives without a current scale
    Level(u8),
}

/// The reference oscillator
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Oscillator {
    Tcxo,
    /// A crystal with the foot capacitor trims on XTA and XTB, 11.3 pF plus 0.47 pF per step
    Crystal {
        xta: u8,
        xtb: u8,
    },
}

impl Oscillator {
    /// Kind of this oscillator, without the crystal trims
    #[must_use]
    pub fn reference(self) -> Reference {
        match self {
            Oscillator::Tcxo => Reference::Tcxo,
            Oscillator::Crystal { .. } => Reference::Crystal,
        }
    }
}

/// Kind of the radio's reference oscillator, as the radio bring-up configures the chip
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reference {
    Tcxo,
    Crystal,
}

/// [`Reference`] recorded by the radio bring-up: 0 before it runs, then 1 for a TCXO or 2 for a crystal
static REFERENCE: AtomicU8 = AtomicU8::new(0);

/// Record the reference oscillator the radio bring-up configures, called once at boot
pub fn set_reference(reference: Reference) {
    let code = match reference {
        Reference::Tcxo => 1,
        Reference::Crystal => 2,
    };
    REFERENCE.store(code, Ordering::Relaxed);
}

/// Reference oscillator recorded by the radio bring-up, `None` before it runs or on a radio that does not record it
#[must_use]
pub fn reference() -> Option<Reference> {
    match REFERENCE.load(Ordering::Relaxed) {
        1 => Some(Reference::Tcxo),
        2 => Some(Reference::Crystal),
        _ => None,
    }
}

/// Standby mode of the radio between operations
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standby {
    /// RC oscillator, with the crystal or TCXO off
    Rc,
    /// Crystal or TCXO
    Xosc,
}

/// [`Standby`] last selected: 0 before a selection, then 1 for the RC oscillator or 2 for the crystal or TCXO
static STANDBY: AtomicU8 = AtomicU8::new(0);

/// Record the standby mode written to the radio
pub fn set_standby(standby: Standby) {
    let code = match standby {
        Standby::Rc => 1,
        Standby::Xosc => 2,
    };
    STANDBY.store(code, Ordering::Relaxed);
}

/// Standby mode last written to the radio, `None` on a board that does not select it from the supply
#[must_use]
pub fn standby() -> Option<Standby> {
    match STANDBY.load(Ordering::Relaxed) {
        1 => Some(Standby::Rc),
        2 => Some(Standby::Xosc),
        _ => None,
    }
}

/// Programmed LoRa sync word
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncWord {
    /// SX126x 0x1424, LR11xx and LR20xx 0x12
    Private,
    /// SX126x 0x3444, LR11xx and LR20xx 0x34
    Public,
    Other(u16),
}

/// Decodes the SX126x `GetStatus` byte into mode (bits 6:4) and command status (bits 3:1)
#[must_use]
pub fn decode_status(byte: u8) -> (ChipMode, CmdStatus) {
    let mode = match (byte >> 4) & 0x7 {
        0x2 => ChipMode::StbyRc,
        0x3 => ChipMode::StbyXosc,
        0x4 => ChipMode::Fs,
        0x5 => ChipMode::Rx,
        0x6 => ChipMode::Tx,
        other => ChipMode::Unknown(other),
    };
    let cmd = match (byte >> 1) & 0x7 {
        0x2 => CmdStatus::DataAvailable,
        0x3 => CmdStatus::Timeout,
        0x4 => CmdStatus::ProcessingError,
        0x5 => CmdStatus::ExecFailure,
        0x6 => CmdStatus::TxDone,
        other => CmdStatus::Unknown(other),
    };
    (mode, cmd)
}

/// LR11xx and LR20xx chip mode values, shared by both families
fn lr_mode(value: u8) -> ChipMode {
    match value {
        0 => ChipMode::Sleep,
        1 => ChipMode::StbyRc,
        2 => ChipMode::StbyXosc,
        3 => ChipMode::Fs,
        4 => ChipMode::Rx,
        5 => ChipMode::Tx,
        other => ChipMode::Unknown(other),
    }
}

/// LR11xx and LR20xx command status values, shared by both families
fn lr_cmd(value: u8) -> CmdStatus {
    match value {
        0 => CmdStatus::ExecFailure,
        1 => CmdStatus::ProcessingError,
        2 => CmdStatus::Ok,
        3 => CmdStatus::DataAvailable,
        other => CmdStatus::Unknown(other),
    }
}

/// LR11xx and LR20xx reset source values, `None` for 0 (cleared)
fn lr_reset(value: u8) -> Option<ResetSource> {
    match value {
        0 => None,
        1 => Some(ResetSource::Analog),
        2 => Some(ResetSource::Pin),
        3 => Some(ResetSource::System),
        4 => Some(ResetSource::Watchdog),
        5 => Some(ResetSource::NssWake),
        6 => Some(ResetSource::RtcRestart),
        other => Some(ResetSource::Other(other)),
    }
}

/// Decodes the LR11xx `Stat1` (command status bits 3:1) and `Stat2` (reset source bits 7:4, chip mode bits 3:1)
#[must_use]
pub fn decode_lr11xx_status(stat1: u8, stat2: u8) -> (ChipMode, CmdStatus, Option<ResetSource>) {
    (
        lr_mode((stat2 >> 1) & 0x7),
        lr_cmd((stat1 >> 1) & 0x7),
        lr_reset(stat2 >> 4),
    )
}

/// Decodes the LR20xx 16-bit `Stat`: command status bits 11:9, reset source bits 7:4, chip mode bits 2:0.
/// The LR20xx reset source values 1 and 2 match the LR11xx ones, and 3 is reserved.
#[must_use]
pub fn decode_lr20xx_status(stat: u16) -> (ChipMode, CmdStatus, Option<ResetSource>) {
    let reset = match (stat >> 4) & 0xf {
        3 => Some(ResetSource::Other(3)),
        other => lr_reset(other as u8),
    };
    (lr_mode((stat & 0x7) as u8), lr_cmd(((stat >> 9) & 0x7) as u8), reset)
}

/// Three big-endian `u16` counters (received, CRC error, header error) → [`ChipStats`], with the LR11xx and LR20xx
/// false-sync count after them when present.
#[must_use]
pub fn decode_stats(data: [u8; 6], false_sync: Option<[u8; 2]>) -> ChipStats {
    ChipStats {
        pkt_received: u16::from_be_bytes([data[0], data[1]]),
        pkt_crc_error: u16::from_be_bytes([data[2], data[3]]),
        pkt_header_error: u16::from_be_bytes([data[4], data[5]]),
        pkt_false_sync: false_sync.map(u16::from_be_bytes),
    }
}

/// SX126x RX-gain register byte → [`RxGain`]
#[must_use]
pub fn decode_rx_gain(byte: u8) -> RxGain {
    match byte {
        0x96 => RxGain::Boosted,
        0x94 => RxGain::PowerSaving,
        other => RxGain::Other(other),
    }
}

/// SX126x sync-word register value → [`SyncWord`]
#[must_use]
pub fn decode_sync_word(raw: u16) -> SyncWord {
    match raw {
        0x1424 => SyncWord::Private,
        0x3444 => SyncWord::Public,
        other => SyncWord::Other(other),
    }
}

/// SX126x trim pair → [`Oscillator`]. lora-phy writes 0x2f/0x00 on TCXO boards
#[must_use]
pub fn decode_sx126x_trim(xta: u8, xtb: u8) -> Oscillator {
    if xta == 0x2f && xtb == 0x00 {
        Oscillator::Tcxo
    } else {
        Oscillator::Crystal { xta, xtb }
    }
}

/// SX126x status-command opcodes
const SX126X_GET_DEVICE_ERRORS: u8 = 0x17;
const SX126X_GET_STATS: u8 = 0x10;
/// `ReadRegister`: opcode, 16-bit address, one status byte, then the register data
const SX126X_READ_REGISTER: u8 = 0x1D;

/// Static register addresses (big-endian)
const REG_RX_GAIN: u16 = 0x08AC;
const REG_OCP: u16 = 0x08E7;
const REG_XTA_TRIM: u16 = 0x0911;
const REG_LORA_SYNCWORD: u16 = 0x0740;

/// SX126x diagnostics reader using a separate SPI handle and a read handle to BUSY.
/// Polls BUSY and declines reads if high to avoid blocking or waking the chip.
pub struct Sx126xDiag<S, B> {
    spi: S,
    busy: B,
}

impl<S: SpiDevice, B: InputPin> Sx126xDiag<S, B> {
    #[must_use]
    pub fn new(spi: S, busy: B) -> Sx126xDiag<S, B> {
        Sx126xDiag { spi, busy }
    }

    /// Executes an SPI command, returning `None` if BUSY is high or on a bus error
    async fn command(&mut self, tx: &[u8], rx: &mut [u8]) -> Option<()> {
        // Only a definite low clears the read
        if !matches!(self.busy.is_low(), Ok(true)) {
            return None;
        }
        self.spi.transfer(rx, tx).await.ok()
    }

    /// Reads one static register byte
    async fn read_reg_u8(&mut self, addr: u16) -> Option<u8> {
        let mut rx = [0u8; 5];
        let tx = [SX126X_READ_REGISTER, (addr >> 8) as u8, (addr & 0xFF) as u8, 0, 0];
        self.command(&tx, &mut rx).await?;
        Some(rx[4])
    }

    /// Reads a two-byte register pair (the address auto-increments), with data at indices 4 and 5
    async fn read_reg_u16(&mut self, addr: u16) -> Option<u16> {
        let mut rx = [0u8; 6];
        let tx = [SX126X_READ_REGISTER, (addr >> 8) as u8, (addr & 0xFF) as u8, 0, 0, 0];
        self.command(&tx, &mut rx).await?;
        Some(u16::from_be_bytes([rx[4], rx[5]]))
    }
}

impl<S: SpiDevice, B: InputPin> RadioDiagSource for Sx126xDiag<S, B> {
    async fn read_status(&mut self) -> Option<ChipStatus> {
        // GetDeviceErrors also returns the mode and command status in its status byte
        let mut de = [0u8; 4];
        self.command(&[SX126X_GET_DEVICE_ERRORS, 0, 0, 0], &mut de).await?;
        let (mode, cmd_status) = decode_status(de[1]);
        let errors = DeviceErrors {
            family: ChipFamily::Sx126x,
            bits: u16::from_be_bytes([de[2], de[3]]),
        };

        // GetStats: status byte, then three 16-bit counters
        let mut gs = [0u8; 8];
        self.command(&[SX126X_GET_STATS, 0, 0, 0, 0, 0, 0, 0], &mut gs).await?;
        let stats = decode_stats([gs[2], gs[3], gs[4], gs[5], gs[6], gs[7]], None);

        Some(ChipStatus {
            mode,
            cmd_status,
            reset: None,
            errors,
            stats,
        })
    }

    async fn read_regs(&mut self) -> Option<ChipRegs> {
        let rx_gain = decode_rx_gain(self.read_reg_u8(REG_RX_GAIN).await?);
        let ocp = Ocp::Milliamps(u16::from(self.read_reg_u8(REG_OCP).await?) * 5 / 2);
        let trims = self.read_reg_u16(REG_XTA_TRIM).await?;
        let oscillator = decode_sx126x_trim((trims >> 8) as u8, (trims & 0xFF) as u8);
        let sync_word = decode_sync_word(self.read_reg_u16(REG_LORA_SYNCWORD).await?);
        Some(ChipRegs {
            rx_gain,
            ocp: Some(ocp),
            oscillator,
            sync_word,
        })
    }
}

/// LR11xx command opcodes, two big-endian bytes
const LR11XX_GET_STATUS: [u8; 2] = [0x01, 0x00];
const LR11XX_GET_ERRORS: [u8; 2] = [0x01, 0x0D];
const LR11XX_GET_STATS: [u8; 2] = [0x02, 0x01];
/// `Stat1` command status CMD_DAT
const LR11XX_CMD_DAT: u8 = 3;

/// LR11xx diagnostics reader on a separate SPI handle.
/// A command's reply arrives in the next SPI transaction, after a `Stat1` byte whose command status must read
/// CMD_DAT, so a reply read while the chip is busy is dropped.
/// The chip has no command that reads back the sync word or the RX boost, so the reader reports the values the board
/// programs, and the OCP register address is undocumented.
pub struct Lr11xxDiag<S> {
    spi: S,
    sync_word: SyncWord,
    rx_gain: RxGain,
    oscillator: Oscillator,
    reset: Option<ResetSource>,
}

impl<S: SpiDevice> Lr11xxDiag<S> {
    /// `sync_word`, `rx_gain` and `oscillator` are the values the board programs
    #[must_use]
    pub fn new(spi: S, sync_word: SyncWord, rx_gain: RxGain, oscillator: Oscillator) -> Lr11xxDiag<S> {
        Lr11xxDiag {
            spi,
            sync_word,
            rx_gain,
            oscillator,
            reset: None,
        }
    }

    /// Send `opcode` and read its reply into `reply`, whose first byte is `Stat1`
    async fn read(&mut self, opcode: [u8; 2], reply: &mut [u8]) -> Option<()> {
        let mut stat = [0u8; 2];
        self.spi.transfer(&mut stat, &opcode).await.ok()?;
        reply.fill(0);
        self.spi.transfer_in_place(reply).await.ok()?;
        ((reply[0] >> 1) & 0x7 == LR11XX_CMD_DAT).then_some(())
    }
}

impl<S: SpiDevice> RadioDiagSource for Lr11xxDiag<S> {
    async fn read_status(&mut self) -> Option<ChipStatus> {
        // GetStatus returns Stat1 and Stat2 in its own frame, and clears the reset source
        let mut status = [0u8; 6];
        let mut request = [0u8; 6];
        request[..2].copy_from_slice(&LR11XX_GET_STATUS);
        self.spi.transfer(&mut status, &request).await.ok()?;
        let (mode, cmd_status, reset) = decode_lr11xx_status(status[0], status[1]);
        if self.reset.is_none() {
            self.reset = reset;
        }

        let mut errors = [0u8; 3];
        self.read(LR11XX_GET_ERRORS, &mut errors).await?;
        let mut stats = [0u8; 9];
        self.read(LR11XX_GET_STATS, &mut stats).await?;
        Some(ChipStatus {
            mode,
            cmd_status,
            reset: self.reset,
            errors: DeviceErrors {
                family: ChipFamily::Lr11xx,
                bits: u16::from_be_bytes([errors[1], errors[2]]),
            },
            stats: decode_stats(
                [stats[1], stats[2], stats[3], stats[4], stats[5], stats[6]],
                Some([stats[7], stats[8]]),
            ),
        })
    }

    async fn read_regs(&mut self) -> Option<ChipRegs> {
        Some(ChipRegs {
            rx_gain: self.rx_gain,
            ocp: None,
            oscillator: self.oscillator,
            sync_word: self.sync_word,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mode field (bits 6:4) and the command-status field (bits 3:1) each decode every defined
    /// encoding, flag the reserved ones, and split from the same byte without overlap.
    #[test]
    fn status_decode() {
        for (byte, mode, cmd) in [
            (0x2 << 4, ChipMode::StbyRc, CmdStatus::Unknown(0)),
            (0x3 << 4, ChipMode::StbyXosc, CmdStatus::Unknown(0)),
            (0x4 << 4, ChipMode::Fs, CmdStatus::Unknown(0)),
            (0x5 << 4, ChipMode::Rx, CmdStatus::Unknown(0)),
            (0x6 << 4, ChipMode::Tx, CmdStatus::Unknown(0)),
            (0x0 << 4, ChipMode::Unknown(0), CmdStatus::Unknown(0)),
            (0x7 << 4, ChipMode::Unknown(7), CmdStatus::Unknown(0)),
            (0x2 << 1, ChipMode::Unknown(0), CmdStatus::DataAvailable),
            (0x3 << 1, ChipMode::Unknown(0), CmdStatus::Timeout),
            (0x4 << 1, ChipMode::Unknown(0), CmdStatus::ProcessingError),
            (0x5 << 1, ChipMode::Unknown(0), CmdStatus::ExecFailure),
            (0x6 << 1, ChipMode::Unknown(0), CmdStatus::TxDone),
            // A real byte: RX mode + TxDone, with the reserved bit 7 and bit 0 both set to show
            // the split masks them out.
            (0b1101_1101, ChipMode::Rx, CmdStatus::TxDone),
        ] {
            assert_eq!(decode_status(byte), (mode, cmd), "byte {byte:#010b}");
        }
    }

    /// The three `GetStats` counters are parsed big-endian in order, not swapped or overlapped
    #[test]
    fn stats_counters_be() {
        let s = decode_stats([0x00, 0x2A, 0x01, 0x00, 0x00, 0x03], None);
        assert_eq!(s.pkt_received, 42);
        assert_eq!(s.pkt_crc_error, 256);
        assert_eq!(s.pkt_header_error, 3);
    }

    /// RX gain distinguishes the two lora-phy-written values and keeps anything else raw
    #[test]
    fn rx_gain_decode() {
        assert_eq!(decode_rx_gain(0x96), RxGain::Boosted);
        assert_eq!(decode_rx_gain(0x94), RxGain::PowerSaving);
        assert_eq!(decode_rx_gain(0x00), RxGain::Other(0));
    }

    /// The sync word decode separates the private word from the public one and keeps others raw
    #[test]
    fn sync_word_decode() {
        assert_eq!(decode_sync_word(0x1424), SyncWord::Private);
        assert_eq!(decode_sync_word(0x3444), SyncWord::Public);
        assert_eq!(decode_sync_word(0x1234), SyncWord::Other(0x1234));
    }

    /// A BUSY pin driven directly: `low` reports the chip ready, and `readable` false is a pin
    /// whose level cannot be read at all.
    struct FakeBusy {
        low: bool,
        readable: bool,
    }

    #[derive(Debug)]
    struct BusyReadFailed;
    impl embedded_hal::digital::Error for BusyReadFailed {
        fn kind(&self) -> embedded_hal::digital::ErrorKind {
            embedded_hal::digital::ErrorKind::Other
        }
    }
    impl embedded_hal::digital::ErrorType for FakeBusy {
        type Error = BusyReadFailed;
    }
    impl InputPin for FakeBusy {
        fn is_high(&mut self) -> Result<bool, BusyReadFailed> {
            self.readable.then_some(!self.low).ok_or(BusyReadFailed)
        }
        fn is_low(&mut self) -> Result<bool, BusyReadFailed> {
            self.readable.then_some(self.low).ok_or(BusyReadFailed)
        }
    }

    /// Behavior of the fake bus when the reader clocks it.
    /// `Panic` detects a transfer that must not happen: if the BUSY gate lets one through, the test fails.
    enum Bus {
        Panic,
        Ok,
        Err,
    }
    struct FakeSpi(Bus);
    impl embedded_hal::spi::ErrorType for FakeSpi {
        type Error = embedded_hal::spi::ErrorKind;
    }
    impl SpiDevice for FakeSpi {
        async fn transaction(&mut self, _ops: &mut [embedded_hal::spi::Operation<'_, u8>]) -> Result<(), Self::Error> {
            match self.0 {
                Bus::Panic => {
                    panic!("the BUSY gate let a read reach the bus")
                }
                Bus::Ok => Ok(()),
                Bus::Err => Err(embedded_hal::spi::ErrorKind::Other),
            }
        }
    }

    /// Minimal executor for the mock futures, which complete on the first poll (nothing pends).
    /// `Waker::noop` keeps it free of the `unsafe` a hand-rolled vtable would need.
    fn block_on<F: core::future::Future>(fut: F) -> F::Output {
        use core::task::{Context, Poll, Waker};
        let mut cx = Context::from_waker(Waker::noop());
        let mut fut = core::pin::pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => {
                panic!("mock diag future pended, the doubles must complete synchronously")
            }
        }
    }

    /// §8.3.1: a command must not be clocked while BUSY is high, so the gate skips the read
    /// without touching the bus, and the same for a BUSY line that cannot be read (the safe
    /// outcome with the chip in Sleep and its interface powered down, §13.1.2) and for a bus error
    /// mid-read. `Bus::Panic` confirms the skipped reads never clocked the bus.
    #[test]
    fn busy_high_skips_read() {
        for (what, low, readable, bus, want_some) in [
            ("BUSY high", false, true, Bus::Panic, false),
            ("an unreadable BUSY line", true, false, Bus::Panic, false),
            ("BUSY low", true, true, Bus::Ok, true),
            ("a bus error mid-read", true, true, Bus::Err, false),
        ] {
            let mut diag = Sx126xDiag::new(FakeSpi(bus), FakeBusy { low, readable });
            assert_eq!(block_on(diag.read_status()).is_some(), want_some, "{what}");
            assert_eq!(block_on(diag.read_regs()).is_some(), want_some, "{what}");
        }
    }
}

// Pacing for the diagnostic reads above.
// The UI publishes an interest hint, and `DiagCadence` decides how often the radio loop polls the chip for the buckets
// `RadioDiagSource` reads.

/// Screen shown by the UI, which sets how often the chip is polled
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RadioInterest {
    /// The Signal app is not open, so no diagnostic reads run
    #[default]
    NotOpen,
    /// The app is open on another tab: slow refresh, so the Radio tab has data when opened
    OtherTab,
    /// The Radio tab is active: fast refresh
    RadioTab,
}

impl RadioInterest {
    #[must_use]
    pub fn as_u8(self) -> u8 {
        match self {
            RadioInterest::NotOpen => 0,
            RadioInterest::OtherTab => 1,
            RadioInterest::RadioTab => 2,
        }
    }

    /// Decodes the atomic's value, with unknown values defaulting to `NotOpen`
    #[must_use]
    pub fn from_u8(v: u8) -> RadioInterest {
        match v {
            1 => RadioInterest::OtherTab,
            2 => RadioInterest::RadioTab,
            _ => RadioInterest::NotOpen,
        }
    }
}

/// UI interest hint, written on app and tab changes and read by the radio loop
static INTEREST: AtomicU8 = AtomicU8::new(0);

/// Publish the UI's current interest (UI side)
pub fn set_radio_interest(interest: RadioInterest) {
    INTEREST.store(interest.as_u8(), Ordering::Relaxed);
}

/// Read the UI's current interest (radio-loop side)
#[must_use]
pub fn radio_interest() -> RadioInterest {
    RadioInterest::from_u8(INTEREST.load(Ordering::Relaxed))
}

/// Dynamic-bucket interval when the app is open on another tab
const DYNAMIC_OTHER_MS: u64 = 10_000;
/// Dynamic-bucket interval when the Radio tab is active
const DYNAMIC_RADIO_MS: u64 = 1_000;
/// Static-register interval (registers change rarely)
const STATIC_MS: u64 = 60_000;

/// Diagnostic buckets due to be read this cycle
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiagDue {
    /// The fast bucket: chip mode, command status, device-error flags, packet counters
    pub dynamic: bool,
    /// The slow bucket: RX gain, OCP, crystal trim, sync word
    pub static_regs: bool,
}

impl DiagDue {
    /// Whether anything is due (nothing when the app is closed)
    #[must_use]
    pub fn any(self) -> bool {
        self.dynamic || self.static_regs
    }
}

/// Paces the diagnostic reads against UI interest.
/// The loop checks `due()` each cycle and stamps attempts (success or fail), so a failing or sleeping chip does not
/// saturate the shared bus.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiagCadence {
    last_dynamic: Option<u64>,
    last_static: Option<u64>,
}

impl DiagCadence {
    #[must_use]
    pub const fn new() -> DiagCadence {
        DiagCadence {
            last_dynamic: None,
            last_static: None,
        }
    }

    /// Returns which buckets are due.
    /// Under `NotOpen` none is, and otherwise a bucket is due when its interval elapses or it was never taken.
    #[must_use]
    pub fn due(&self, interest: RadioInterest, now_ms: u64) -> DiagDue {
        let dynamic_interval = match interest {
            RadioInterest::NotOpen => return DiagDue::default(),
            RadioInterest::OtherTab => DYNAMIC_OTHER_MS,
            RadioInterest::RadioTab => DYNAMIC_RADIO_MS,
        };
        DiagDue {
            dynamic: is_due(self.last_dynamic, now_ms, dynamic_interval),
            static_regs: is_due(self.last_static, now_ms, STATIC_MS),
        }
    }

    /// Records that the dynamic bucket was attempted at `now_ms`
    pub fn attempted_dynamic(&mut self, now_ms: u64) {
        self.last_dynamic = Some(now_ms);
    }

    /// Records that the static bucket was attempted at `now_ms`
    pub fn attempted_static(&mut self, now_ms: u64) {
        self.last_static = Some(now_ms);
    }
}

/// Whether `interval_ms` has passed since a bucket was last read, true for a bucket never read
fn is_due(last: Option<u64>, now_ms: u64, interval_ms: u64) -> bool {
    last.is_none_or(|last| now_ms.saturating_sub(last) >= interval_ms)
}

#[cfg(test)]
mod cadence_tests {
    use super::{DiagCadence, RadioInterest};

    #[test]
    fn open_app_polls_at_once() {
        let cadence = DiagCadence::new();
        // A bucket never taken is due at once, so a freshly opened app is not blank
        let due = cadence.due(RadioInterest::OtherTab, 0);
        assert!(due.dynamic && due.static_regs);
    }

    #[test]
    fn poll_intervals() {
        let mut cadence = DiagCadence::new();
        cadence.attempted_dynamic(5_000);
        cadence.attempted_static(5_000);
        // The radio tab reads the dynamic bucket every second and another tab every ten, while
        // the static bucket keeps its own one-minute interval on either.
        for (interest, at, dynamic, static_regs) in [
            (RadioInterest::RadioTab, 5_999, false, false),
            (RadioInterest::RadioTab, 6_000, true, false),
            (RadioInterest::OtherTab, 14_999, false, false),
            (RadioInterest::OtherTab, 15_000, true, false),
            (RadioInterest::RadioTab, 64_999, true, false),
            (RadioInterest::OtherTab, 64_999, true, false),
            (RadioInterest::RadioTab, 65_000, true, true),
            (RadioInterest::OtherTab, 65_000, true, true),
            // A closed app reads nothing, however long it has been since the last poll
            (RadioInterest::NotOpen, 65_000, false, false),
            (RadioInterest::NotOpen, 10_000_000, false, false),
        ] {
            let due = cadence.due(interest, at);
            assert_eq!(due.dynamic, dynamic, "{interest:?} at {at}");
            assert_eq!(due.static_regs, static_regs, "{interest:?} at {at}");
        }
    }

    #[test]
    fn deferred_read_stays_due() {
        let mut cadence = DiagCadence::new();
        cadence.attempted_dynamic(0);
        // Due at t=1000, but the caller defers past a receive window and does NOT stamp
        assert!(cadence.due(RadioInterest::RadioTab, 1_000).dynamic);
        // Due again on the next cycle because it was never taken
        assert!(cadence.due(RadioInterest::RadioTab, 1_050).dynamic);
        // Once actually taken, it waits out the interval
        cadence.attempted_dynamic(1_050);
        assert!(!cadence.due(RadioInterest::RadioTab, 1_100).dynamic);
    }
}
