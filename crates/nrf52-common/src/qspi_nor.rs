//! Async `embedded-storage` `NorFlash` driver for external QSPI NOR flash.
//!
//! [`Flash`] retains the peripheral and pins between sessions.
//! The 64 MHz clock runs only during a
//! session, and the chip remains in deep power-down between sessions.
//! All chip access goes through
//! [`Flash::session`]. Board-specific configuration consists of [`Chip`] and the six pins.
//!
//! The custom wake sequence distinguishes this driver from the HAL's driver.
//! During activation, the
//! QSPI peripheral polls the chip's status register, which deadlocks if the chip is in deep
//! power-down.
//! [`Flash::session`] activates the peripheral with the pins disconnected, reconnects
//! them, and then sends the wake command through explicit register writes (zephyr#64782).

// The anomaly-122 power-down write goes to an address the PAC does not expose
#![allow(unsafe_code)]

use embassy_nrf::gpio::{AnyPin, Pin, Port};
use embassy_nrf::qspi::{self, Frequency, Qspi, ReadOpcode, SpiMode, WriteOpcode};
use embassy_nrf::{Peri, bind_interrupts, peripherals};
use embassy_time::{Duration, Instant, Timer};
use embedded_storage_async::nor_flash::{
    ErrorType, MultiwriteNorFlash, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};

/// Smallest erasable unit, and the granularity `NorFlash::erase` works in
pub(crate) const SECTOR_SIZE: u32 = 4096;
/// Unit of the block erase `0xD8`, used for the aligned part of a longer erase
const BLOCK_SIZE: u32 = 64 * 1024;
/// Time limit for one block erase, above the 3.5 s max of the MX25R1635F in Ultra Low Power mode
const BLOCK_ERASE_LIMIT: Duration = Duration::from_secs(5);
/// Max single-operation program size: a write past a page boundary wraps to the start of the page
const PAGE_SIZE: usize = 256;

/// `RDID`: manufacturer, memory type, capacity
const READ_JEDEC_ID: u8 = 0x9F;
/// `DP`: enter deep power-down. Every command but the one below is ignored until it is woken
const DEEP_POWER_DOWN: u8 = 0xB9;
/// `RDP`: wake it again
const RELEASE_DEEP_POWER_DOWN: u8 = 0xAB;
/// `RDSR`: read status register 1, which holds the block-protect bits
const READ_STATUS: u8 = 0x05;
/// `WREN`: set the write-enable latch a status-register write, program, or erase needs first
const WRITE_ENABLE: u8 = 0x06;
/// `WRSR`: write status register 1
const WRITE_STATUS: u8 = 0x01;
/// SR1 write-in-progress bit
const STATUS_WIP: u8 = 0x01;

/// Poll limit for register-level waits, so a part that never answers fails instead of hanging
const SPIN_LIMIT: u32 = 100_000;

/// `RDID` responses read from an unresponsive or undriven bus
const NO_CHIP: [[u8; 3]; 2] = [[0x00; 3], [0xFF; 3]];

/// `PSEL.CONNECT` bit, 1 for a pin that is not connected to the peripheral
const PSEL_DISCONNECTED: u32 = 1 << 31;
/// Minimum CSN high time between commands (`SCKDELAY`), in 16 MHz periods of 62.5 ns
const SCK_DELAY: u8 = 80;

/// Board-specific flash chip parameters (pins are passed separately to [`Flash::new`])
#[derive(Clone, Copy)]
pub struct Chip {
    /// The expected `RDID` response, checked by the self-test rather than the session path, since
    /// any response shows a part is connected and the part identity only selects what is logged.
    pub jedec_id: [u8; 3],
    /// The part's name, for the self-test's line
    pub name: &'static str,
    /// Holdoff after the wake command, in CPU cycles: the part's own tRES1/tRDP plus margin
    pub wake_delay_cycles: u32,
    /// Total capacity
    pub capacity: u32,
    /// Bus clock, a fn rather than a value because embassy-nrf's `Frequency` is neither `Copy` nor `Clone`
    pub frequency: fn() -> Frequency,
    /// Opcode that reads status register 2, where `CMP` sits, or `None` on a single-register part
    pub sr2_opcode: Option<u8>,
    /// Block-protect bits in SR1, nonzero where a region rejects program and erase
    pub bp_mask: u8,
    /// `CMP` bit in status register 2, which with every `BP` bit clear protects the whole array.
    /// `None` where the part has no such bit.
    pub cmp_bit: Option<u8>,
    /// Whether a one-byte `WRSR` resets status register 2, so `CMP` clears without a second byte
    pub wrsr8_clears_sr2: bool,
    /// Opcode that writes status register 2 alone, for a part whose `WRSR` has one data byte
    #[cfg(feature = "store-qspi-8m")]
    pub sr2_write_opcode: u8,
    /// `QE` bit in status register 2, set once for quad reads and programs, or `None` for single-line access
    #[cfg(feature = "store-qspi-8m")]
    pub quad_enable: Option<u8>,
}

/// Puya's 2 MB P25Q16H: its `RDID`, and a tRES1 of 8 us (datasheet 5.3) plus margin as the wake
/// holdoff. 16 MHz single-line is verified on stock hardware.
#[cfg(not(feature = "store-qspi-8m"))]
pub const P25Q16H: Chip = Chip {
    jedec_id: [0x85, 0x60, 0x15],
    name: "P25Q16H",
    wake_delay_cycles: 64 * 30,
    capacity: 2 * 1024 * 1024,
    frequency: || Frequency::M16,
    sr2_opcode: Some(0x35),
    bp_mask: 0x7C,
    cmp_bit: Some(0x40),
    wrsr8_clears_sr2: true,
};

/// GigaDevice's 8 MB GD25Q64E: a tRES1 of 20 us (datasheet 8.6) plus margin as the wake holdoff, and quad access at
/// 32 MHz, the QSPI peripheral's maximum, where the part allows 104 MHz.
#[cfg(feature = "store-qspi-8m")]
pub const GD25Q64E: Chip = Chip {
    jedec_id: [0xC8, 0x40, 0x17],
    name: "GD25Q64E",
    wake_delay_cycles: 64 * 40,
    capacity: 8 * 1024 * 1024,
    frequency: || Frequency::M32,
    sr2_opcode: Some(0x35),
    bp_mask: 0x7C,
    cmp_bit: Some(0x40),
    wrsr8_clears_sr2: false,
    sr2_write_opcode: 0x31,
    quad_enable: Some(0x02),
};

// The store's layout ends below the self-test's scratch sector
#[cfg(not(feature = "store-qspi-8m"))]
const _: () = assert!(scratch(P25Q16H.capacity) >= firmware_common::flash_store::RESERVED.end);
#[cfg(feature = "store-qspi-8m")]
const _: () = assert!(scratch(GD25Q64E.capacity) >= firmware_common::flash_store::RESERVED.end);

// Bound here rather than board-side because the store's task needs a concrete `Flash`.
// The
// `qspi-store` feature keeps the handler out of a board with no external flash.
bind_interrupts!(struct Irqs {
    QSPI => qspi::InterruptHandler<peripherals::QSPI>;
});

/// Holds the QSPI peripheral and its six pins between sessions
pub struct Flash {
    chip: Chip,
    qspi: Peri<'static, peripherals::QSPI>,
    sck: Peri<'static, AnyPin>,
    csn: Peri<'static, AnyPin>,
    io0: Peri<'static, AnyPin>,
    io1: Peri<'static, AnyPin>,
    io2: Peri<'static, AnyPin>,
    io3: Peri<'static, AnyPin>,
}

impl Flash {
    /// Take the peripheral and the pins. Nothing reaches the part until [`session`](Flash::session)
    #[must_use]
    #[allow(clippy::too_many_arguments, reason = "each QSPI signal has its own pin type")]
    pub fn new(
        chip: Chip,
        qspi: Peri<'static, peripherals::QSPI>,
        sck: Peri<'static, impl Pin>,
        csn: Peri<'static, impl Pin>,
        io0: Peri<'static, impl Pin>,
        io1: Peri<'static, impl Pin>,
        io2: Peri<'static, impl Pin>,
        io3: Peri<'static, impl Pin>,
    ) -> Flash {
        Flash {
            chip,
            qspi,
            sck: sck.into(),
            csn: csn.into(),
            io0: io0.into(),
            io1: io1.into(),
            io2: io2.into(),
            io3: io3.into(),
        }
    }

    /// The part fitted on this board
    #[must_use]
    pub fn chip(&self) -> Chip {
        self.chip
    }

    /// Open and close a session, which leaves the part in deep power-down, for a boot that can enter
    /// System OFF before the store opens. A part that does not answer is left as it is.
    pub fn power_down(&mut self) {
        let _ = self.session();
    }

    /// The six pins in `PSEL` order, which is the order the wake routine drives them in
    fn pins(&self) -> [&Peri<'static, AnyPin>; 6] {
        [&self.sck, &self.csn, &self.io0, &self.io1, &self.io2, &self.io3]
    }

    /// Activate the interface for a session. Dropping it deactivates and powers down the part.
    /// Fallible
    /// because `Qspi::new` hangs on a missing or asleep part, so [`wake`](Flash::wake) checks it
    /// first.
    pub fn session(&mut self) -> Result<Session<'_>, Error> {
        // Keep the crystal on across everything below, including the wake's register reads,
        // so no clock-source switch occurs inside a transfer (nRF52840 anomaly 244).
        #[cfg(feature = "softdevice")]
        let hfclk = crate::softdevice::hfclk_guard();
        // Waking an already-awake part is a harmless no-op, so this is unconditional
        let id = self.wake()?;
        #[cfg(not(feature = "store-qspi-8m"))]
        let _ = id;

        let mut config = qspi::Config::default();
        config.capacity = self.chip.capacity;
        config.frequency = (self.chip.frequency)();
        // Single-line, which leaves the part's persistent QE status bit alone
        config.read_opcode = ReadOpcode::Fastread;
        config.write_opcode = WriteOpcode::Pp;
        #[cfg(feature = "store-qspi-8m")]
        if self.quad_enable(id).is_some() {
            config.read_opcode = ReadOpcode::Read4io;
            config.write_opcode = WriteOpcode::Pp4o;
        }
        config.spi_mode = SpiMode::Mode0;
        // Embassy QSPI deep power-down activation deadlocks, so use manual register writes
        config.deep_power_down = None;
        config.sck_delay = SCK_DELAY;

        let qspi = Qspi::new(
            self.qspi.reborrow(),
            Irqs,
            self.sck.reborrow(),
            self.csn.reborrow(),
            self.io0.reborrow(),
            self.io1.reborrow(),
            self.io2.reborrow(),
            self.io3.reborrow(),
            config,
        );
        Ok(Session {
            qspi,
            chip: self.chip,
            bounce: Bounce([0; PAGE_SIZE]),
            #[cfg(feature = "softdevice")]
            _hfclk: hfclk,
        })
    }

    /// Wake the part from deep power-down manually and check that it responds.
    /// Activates with the
    /// pins disconnected so the status poll cannot deadlock on a sleeping part, reconnects them, then
    /// sends the wake command. The `RDID` that follows is the gate, run under bounded waits.
    fn wake(&self) -> Result<[u8; 3], Error> {
        use embassy_nrf::pac;
        use pac::gpio::vals as gpio;
        use pac::qspi::vals as qspi_vals;
        use pac::shared::regs::Psel;

        let r = pac::QSPI;
        let psel = [
            r.psel().sck(),
            r.psel().csn(),
            r.psel().io0(),
            r.psel().io1(),
            r.psel().io2(),
            r.psel().io3(),
        ];

        // Pre-drive the pins so the part receives the manual wake command below
        for pin in self.pins() {
            let block = match pin.port() {
                Port::Port0 => pac::P0,
                Port::Port1 => pac::P1,
            };
            block.outset().write(|w| w.0 = 1 << pin.pin());
            block.pin_cnf(pin.pin() as usize).write(|w| {
                w.set_dir(gpio::Dir::Output);
                w.set_drive(gpio::Drive::H0h1);
            });
        }
        for reg in psel {
            reg.write_value(Psel(PSEL_DISCONNECTED));
        }

        r.ifconfig0().write(|w| {
            w.set_addrmode(qspi_vals::Addrmode::_24bit);
            // Hardware DPM off, replaced by this routine
            w.set_dpmenable(false);
            w.set_ppsize(qspi_vals::Ppsize::_256bytes);
            w.set_readoc(qspi_vals::Readoc::Fastread);
            w.set_writeoc(qspi_vals::Writeoc::Pp);
        });
        r.ifconfig1().write(|w| {
            w.set_sckdelay(SCK_DELAY);
            w.set_dpmen(false);
            w.set_spimode(qspi_vals::Spimode::Mode0);
            w.set_sckfreq((self.chip.frequency)() as u8);
        });

        // Activating with the pins disconnected always succeeds, reading back a zeroed status
        r.enable().write(|w| w.set_enable(true));
        r.events_ready().write_value(0);
        r.tasks_activate().write_value(1);
        let activated = wait_ready(r);

        for (reg, pin) in psel.into_iter().zip(self.pins()) {
            reg.write_value(pin.psel_bits());
        }

        let woken = activated.and_then(|()| {
            instruction(r, RELEASE_DEEP_POWER_DOWN, qspi_vals::Length::_1b)?;
            cortex_m::asm::delay(self.chip.wake_delay_cycles);
            // The gate: an id off an unresponsive or floating bus is not a part
            instruction(r, READ_JEDEC_ID, qspi_vals::Length::_4b)?;
            let dat = r.cinstrdat0().read().0;
            let id = [dat as u8, (dat >> 8) as u8, (dat >> 16) as u8];
            if NO_CHIP.contains(&id) {
                return Err(Error::Unresponsive);
            }
            #[cfg(feature = "store-qspi-8m")]
            if let Some(bit) = self.quad_enable(id) {
                self.set_quad_enable(r, bit)?;
            }
            Ok(id)
        });

        // Deactivate cleanly for the driver to take over
        r.tasks_deactivate().write_value(1);
        // nRF52840 anomaly 122: an undocumented register write fully powers QSPI down
        // SAFETY: a fixed MMIO address in the QSPI block, written after deactivation and aliased
        // by no Rust object.
        unsafe { core::ptr::write_volatile(0x4002_9054 as *mut u32, 1) };
        r.enable().write(|w| w.set_enable(false));

        woken
    }

    /// The `QE` bit for quad access to the part that returned `id`.
    /// `None` for a part other than the [`Chip`], whose status registers are never written.
    #[cfg(feature = "store-qspi-8m")]
    fn quad_enable(&self, id: [u8; 3]) -> Option<u8> {
        self.chip.quad_enable.filter(|_| id == self.chip.jedec_id)
    }

    /// Read-modify-write status register 2 to set the non-volatile `QE` bit when clear
    #[cfg(feature = "store-qspi-8m")]
    fn set_quad_enable(&self, r: embassy_nrf::pac::qspi::Qspi, bit: u8) -> Result<(), Error> {
        use embassy_nrf::pac::qspi::vals::Length;

        let Some(sr2_opcode) = self.chip.sr2_opcode else {
            return Err(Error::QuadEnable);
        };
        let sr2 = read_status(r, sr2_opcode)?;
        if sr2 & bit != 0 {
            return Ok(());
        }
        instruction(r, WRITE_ENABLE, Length::_1b)?;
        r.cinstrdat0().write(|w| w.0 = u32::from(sr2 | bit));
        instruction(r, self.chip.sr2_write_opcode, Length::_2b)?;
        // The write is self-timed, 30 ms at most on the GD25Q64E
        for _ in 0..SPIN_LIMIT {
            if read_status(r, READ_STATUS)? & STATUS_WIP == 0 {
                break;
            }
        }
        if read_status(r, sr2_opcode)? & bit == 0 {
            return Err(Error::QuadEnable);
        }
        Ok(())
    }
}

/// Bounded wait for QSPI ready, so early boot cannot hang on a part that is not there
fn wait_ready(r: embassy_nrf::pac::qspi::Qspi) -> Result<(), Error> {
    for _ in 0..SPIN_LIMIT {
        if r.events_ready().read() != 0 {
            return Ok(());
        }
    }
    Err(Error::Unresponsive)
}

/// Send a custom instruction with `WIPWAIT` and `WREN` clear, so it never polls a sleeping or unresponsive part
fn instruction(
    r: embassy_nrf::pac::qspi::Qspi,
    opcode: u8,
    length: embassy_nrf::pac::qspi::vals::Length,
) -> Result<(), Error> {
    r.events_ready().write_value(0);
    r.cinstrconf().write(|w| {
        w.set_opcode(opcode);
        w.set_length(length);
        w.set_lio2(true);
        w.set_lio3(true);
        w.set_wipwait(false);
        w.set_wren(false);
        w.set_lfen(false);
        w.set_lfstop(false);
    });
    wait_ready(r)
}

/// Read the status register selected by `opcode`, which the part also returns during an erase or program
fn read_status(r: embassy_nrf::pac::qspi::Qspi, opcode: u8) -> Result<u8, Error> {
    instruction(r, opcode, embassy_nrf::pac::qspi::vals::Length::_2b)?;
    Ok(r.cinstrdat0().read().0 as u8)
}

/// Word-aligned staging buffer, because EasyDMA panics on an unaligned one
#[repr(align(4))]
struct Bounce([u8; PAGE_SIZE]);

/// An active session, and the only way to reach the part
pub struct Session<'d> {
    qspi: Qspi<'d>,
    chip: Chip,
    bounce: Bounce,
    /// nRF52840 anomaly 244: holds the HF crystal on for the session so the stack cannot switch the
    /// clock source mid-transfer and corrupt the data. Dropped last, after the power-down below.
    /// `None` when no SoftDevice is running to switch it.
    #[cfg(feature = "softdevice")]
    _hfclk: Option<crate::softdevice::HfclkGuard>,
}

impl Session<'_> {
    /// Read the JEDEC id
    pub async fn jedec_id(&mut self) -> Result<[u8; 3], Error> {
        let mut id = [0u8; 3];
        // Three bytes at most: embassy-nrf truncates a response longer than four
        self.qspi.custom_instruction(READ_JEDEC_ID, &[], &mut id).await?;
        Ok(id)
    }

    /// Clear the write protection the part may have powered up with, so a following erase or program
    /// succeeds.
    /// A protected part rejects program and erase while still serving reads, so a format
    /// runs yet nothing changes.
    /// Protection is the `BP` bits in SR1, plus a `CMP` bit inverting their
    /// map on a part with a second status register, both read where the [`Chip`] has them.
    /// A `WRSR`
    /// of zeros clears them, in one byte where the short form resets SR2 or two bytes otherwise.
    /// An 8 MB part has a separate SR2 write, which clears `CMP` alone.
    /// The
    /// read-back distinguishes a part locked in hardware or by an OTP bit from one that unlocked.
    pub(crate) async fn clear_block_protection(&mut self) -> Result<Unprotect, Error> {
        let chip = self.chip;
        let mut sr = [0u8; 1];
        self.qspi.custom_instruction(READ_STATUS, &[], &mut sr).await?;
        let sr2 = self.read_sr2(chip.sr2_opcode).await?;
        if protection_clear(&chip, sr[0], sr2) {
            return Ok(Unprotect::AlreadyClear);
        }
        // Mask `CMP` out of `sr2` so `QE` is written back, and the next instruction waits for the self-timed write
        #[cfg(feature = "store-qspi-8m")]
        if let Some(bit) = chip.cmp_bit
            && sr2 & bit != 0
        {
            self.qspi.custom_instruction(WRITE_ENABLE, &[], &mut []).await?;
            self.qspi
                .custom_instruction(chip.sr2_write_opcode, &[sr2 & !bit], &mut [])
                .await?;
        }
        self.qspi.custom_instruction(WRITE_ENABLE, &[], &mut []).await?;
        // A part whose one-byte WRSR does not reset SR2 takes both bytes at once, so CMP clears with them
        let payload: &[u8] = if chip.cmp_bit.is_some() && !chip.wrsr8_clears_sr2 && cfg!(not(feature = "store-qspi-8m"))
        {
            &[0x00, 0x00]
        } else {
            &[0x00]
        };
        self.qspi.custom_instruction(WRITE_STATUS, payload, &mut []).await?;
        // WRSR is self-timed, so let it finish before reading back whether the clear took
        self.wait_idle().await?;
        self.qspi.custom_instruction(READ_STATUS, &[], &mut sr).await?;
        let sr2 = self.read_sr2(chip.sr2_opcode).await?;
        if protection_clear(&chip, sr[0], sr2) {
            Ok(Unprotect::Cleared)
        } else {
            Ok(Unprotect::Stuck)
        }
    }

    /// Erase the 64 KiB block at `at`, which must be a multiple of [`BLOCK_SIZE`], and wait for its end.
    /// embassy-nrf erases 4 KiB sectors only, so the `ERASESTART` task is started through the registers.
    async fn erase_block(&mut self, at: u32) -> Result<(), Error> {
        use embassy_nrf::pac;
        use pac::qspi::vals::Len;

        // The bounded wait below must not include an earlier erase or program
        self.wait_idle().await?;
        let r = pac::QSPI;
        r.erase().ptr().write_value(at);
        r.erase().len().write(|w| w.set_len(Len::_64kb));
        r.events_ready().write_value(0);
        r.tasks_erasestart().write_value(1);
        // READY reports the start of the erase, and the part's WIP bit its end
        wait_ready(r)?;
        self.wait_idle().await
    }

    /// Wait until the part has finished its erase or program, for at most [`BLOCK_ERASE_LIMIT`].
    /// `Qspi::custom_instruction` sets `WIPWAIT`, which has no time limit, so the status is read with `WIPWAIT` clear.
    async fn wait_idle(&mut self) -> Result<(), Error> {
        let deadline = Instant::now() + BLOCK_ERASE_LIMIT;
        loop {
            if read_status(embassy_nrf::pac::QSPI, READ_STATUS)? & STATUS_WIP == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Error::Unresponsive);
            }
            Timer::after_millis(1).await;
        }
    }

    /// Read status register 2 where the part has one, else a zero that reads as no `CMP`
    async fn read_sr2(&mut self, opcode: Option<u8>) -> Result<u8, Error> {
        match opcode {
            Some(op) => {
                let mut hi = [0u8; 1];
                self.qspi.custom_instruction(op, &[], &mut hi).await?;
                Ok(hi[0])
            }
            None => Ok(0),
        }
    }
}

/// Whether the block-protect bits and any `CMP` read clear, the state a whole-array write needs
fn protection_clear(chip: &Chip, sr1: u8, sr2: u8) -> bool {
    if sr1 & chip.bp_mask != 0 {
        return false;
    }
    match chip.cmp_bit {
        Some(bit) => sr2 & bit == 0,
        None => true,
    }
}

/// Result of clearing the block protection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unprotect {
    /// No protect bit was set
    AlreadyClear,
    /// A protect bit was set and is now cleared
    Cleared,
    /// A protect bit was set and would not clear, the part locked in hardware or by an OTP bit
    Stuck,
}

/// Flash interface errors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The peripheral's own report
    Qspi(qspi::Error),
    /// An offset or length that does not meet the write or erase granularity
    NotAligned,
    /// A range running past the end of the part
    OutOfBounds,
    /// Absent, unresponsive, or miswired. A value rather than a hang, so early boot can report it
    Unresponsive,
    /// `QE` read clear after its write, so the part rejects quad access
    #[cfg(feature = "store-qspi-8m")]
    QuadEnable,
}

impl From<qspi::Error> for Error {
    fn from(err: qspi::Error) -> Error {
        Error::Qspi(err)
    }
}

/// A one-word reason for a console line, naming the fault without pulling the error's `Debug`
pub(crate) fn err_reason(e: &Error) -> &'static str {
    match e {
        Error::Qspi(_) => "peripheral error",
        Error::NotAligned => "misaligned",
        Error::OutOfBounds => "out of bounds",
        Error::Unresponsive => "unresponsive",
        #[cfg(feature = "store-qspi-8m")]
        Error::QuadEnable => "quad enable bit not set",
    }
}

impl NorFlashError for Error {
    fn kind(&self) -> NorFlashErrorKind {
        match self {
            Error::Qspi(qspi::Error::OutOfBounds) => NorFlashErrorKind::OutOfBounds,
            Error::Qspi(_) => NorFlashErrorKind::Other,
            Error::NotAligned => NorFlashErrorKind::NotAligned,
            Error::OutOfBounds => NorFlashErrorKind::OutOfBounds,
            Error::Unresponsive => NorFlashErrorKind::Other,
            #[cfg(feature = "store-qspi-8m")]
            Error::QuadEnable => NorFlashErrorKind::Other,
        }
    }
}

impl ErrorType for Session<'_> {
    type Error = Error;
}

impl ReadNorFlash for Session<'_> {
    /// Byte read granularity: the hardware reads words, and the bounce buffer hides it
    const READ_SIZE: usize = 1;

    async fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Error> {
        let mut done = 0;
        while done < bytes.len() {
            let target = offset as usize + done;
            // The word this lands in, and how far into it
            let word = target & !3;
            let skip = target - word;
            let want = (bytes.len() - done).min(PAGE_SIZE - skip);
            let span = (skip + want).next_multiple_of(4);

            self.qspi.read(word as u32, &mut self.bounce.0[..span]).await?;
            bytes[done..done + want].copy_from_slice(&self.bounce.0[skip..skip + want]);
            done += want;
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.chip.capacity as usize
    }
}

impl NorFlash for Session<'_> {
    /// Word write granularity for DMA, though the part itself takes single bytes
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = SECTOR_SIZE as usize;

    async fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Error> {
        // Checked here because the peripheral panics rather than reporting
        if !offset.is_multiple_of(Self::WRITE_SIZE as u32) || !bytes.len().is_multiple_of(Self::WRITE_SIZE) {
            return Err(Error::NotAligned);
        }
        if u64::from(offset) + bytes.len() as u64 > u64::from(self.chip.capacity) {
            return Err(Error::OutOfBounds);
        }
        let mut done = 0;
        while done < bytes.len() {
            let target = offset as usize + done;
            // Cut at the page boundary, past which a write wraps
            let room = PAGE_SIZE - (target % PAGE_SIZE);
            let take = (bytes.len() - done).min(room);

            self.bounce.0[..take].copy_from_slice(&bytes[done..done + take]);
            self.qspi.write(target as u32, &self.bounce.0[..take]).await?;
            done += take;
        }
        Ok(())
    }

    async fn erase(&mut self, from: u32, to: u32) -> Result<(), Error> {
        if from > to || to > self.chip.capacity {
            return Err(Error::OutOfBounds);
        }
        if !from.is_multiple_of(SECTOR_SIZE) || !to.is_multiple_of(SECTOR_SIZE) {
            return Err(Error::NotAligned);
        }
        let mut at = from;
        while at < to {
            if at.is_multiple_of(BLOCK_SIZE) && to - at >= BLOCK_SIZE {
                self.erase_block(at).await?;
                at += BLOCK_SIZE;
            } else {
                self.qspi.erase(at).await?;
                at += SECTOR_SIZE;
            }
        }
        Ok(())
    }
}

/// Bits can be cleared again before the sector is erased
impl MultiwriteNorFlash for Session<'_> {}

impl Drop for Session<'_> {
    /// Put the part into deep power-down using explicit register writes, as during wake-up, so
    /// `WIPWAIT` never polls a part that is entering sleep.
    /// Send the command while QSPI is still active, before `Qspi::drop` deactivates it.
    fn drop(&mut self) {
        use embassy_nrf::pac;
        use pac::qspi::vals as qspi_vals;

        let _ = instruction(pac::QSPI, DEEP_POWER_DOWN, qspi_vals::Length::_1b);
    }
}

/// Final flash sector used by the self-test, outside the store range
#[must_use]
pub const fn scratch(capacity: u32) -> u32 {
    capacity - SECTOR_SIZE
}

/// Self-test: name the part, erase a sector, and round-trip a write crossing a page boundary at an
/// unaligned offset.
/// Two sessions, since the second is the only one exercising the wake path from a
/// genuinely asleep part. Console-triggered, not run at boot.
pub async fn self_test(flash: &mut Flash) {
    let chip = flash.chip();
    {
        let mut session = match flash.session() {
            Ok(session) => session,
            Err(err) => {
                defmt::warn!(
                    "flash: self-test FAILED: nothing answered on the bus ({=str})",
                    err_reason(&err)
                );
                return;
            }
        };
        let outcome = run_self_test(&mut session, chip).await;
        // The drop powers down the part and stops the 64 MHz clock
        drop(session);

        match outcome {
            Ok(()) => defmt::info!("flash: self-test passed"),
            Err(SelfTestFailure::Flash(err)) => {
                defmt::warn!("flash: self-test FAILED: the chip errored ({=str})", err_reason(&err));
                return;
            }
            Err(SelfTestFailure::Data) => {
                defmt::warn!("flash: self-test FAILED: the chip answered, and answered wrong (see above)");
                return;
            }
        }
    }

    let started = Instant::now();
    // Answering at all here is the part answering the wake
    let woken = match flash.session() {
        Ok(mut session) => {
            let id = session.jedec_id().await;
            drop(session);
            id
        }
        Err(err) => Err(err),
    };
    let took = started.elapsed().as_micros();

    match woken {
        Ok(id) if id == chip.jedec_id => {
            defmt::info!("flash: woke from deep power-down in {=u64} us", took);
        }
        Ok(id) => defmt::warn!(
            "flash: woke but answered {=u8:02x} {=u8:02x} {=u8:02x}, not itself",
            id[0],
            id[1],
            id[2]
        ),
        Err(err) => defmt::warn!("flash: wake FAILED ({=str})", err_reason(&err)),
    }
}

/// Self-test failure modes: the part reporting an error, against the part answering wrong
#[derive(Debug)]
enum SelfTestFailure {
    Flash(Error),
    Data,
}

impl From<Error> for SelfTestFailure {
    fn from(err: Error) -> SelfTestFailure {
        SelfTestFailure::Flash(err)
    }
}

use SelfTestFailure::Data as SelfTestFailed;

async fn run_self_test(session: &mut Session<'_>, chip: Chip) -> Result<(), SelfTestFailure> {
    let id = session.jedec_id().await?;
    let known = if id == chip.jedec_id { chip.name } else { "UNKNOWN" };
    defmt::info!(
        "flash: JEDEC {=u8:02x} {=u8:02x} {=u8:02x} ({=str}), {=u32} KiB",
        id[0],
        id[1],
        id[2],
        known,
        chip.capacity / 1024
    );
    // Logged, not fatal, as the geometry checks below still apply to any part that responded
    if id != chip.jedec_id {
        defmt::warn!(
            "flash: WARNING unexpected JEDEC id, expected {=u8:02x} {=u8:02x} {=u8:02x}",
            chip.jedec_id[0],
            chip.jedec_id[1],
            chip.jedec_id[2]
        );
    }

    let scratch = scratch(chip.capacity);
    session.erase(scratch, scratch + SECTOR_SIZE).await?;
    let mut buf = [0u8; 64];
    session.read(scratch, &mut buf).await?;
    if buf.iter().any(|&b| b != 0xFF) {
        defmt::warn!("flash: erased sector did not read back blank");
        return Err(SelfTestFailed);
    }

    // Write a page and a half at an odd offset to exercise page boundaries and the bounce buffer
    let mut pattern = [0u8; 384];
    for (i, byte) in pattern.iter_mut().enumerate() {
        *byte = (i % 251) as u8;
    }
    session.write(scratch, &pattern).await?;

    let mut read_back = [0u8; 381];
    session.read(scratch + 3, &mut read_back).await?;
    if read_back[..] != pattern[3..] {
        let at = read_back
            .iter()
            .zip(&pattern[3..])
            .position(|(a, b)| a != b)
            .unwrap_or(0);
        defmt::warn!("flash: read-back differs at byte {=usize}", at);
        return Err(SelfTestFailed);
    }

    session.erase(scratch, scratch + SECTOR_SIZE).await?;
    session.read(scratch, &mut buf).await?;
    if buf.iter().any(|&b| b != 0xFF) {
        defmt::warn!("flash: sector did not erase back to blank");
        return Err(SelfTestFailed);
    }
    Ok(())
}
