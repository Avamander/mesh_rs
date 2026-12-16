//! Flash access above 16 MiB on an ESP32-S3 with a 32 MiB quad SPI part.
//!
//! The ROM calls behind `esp-storage` send 3-byte addresses, so they reach only the lower 16 MiB.
//! [`WideFlash`] passes addresses below 16 MiB to [`FlashStorage`] and sends the 4-byte opcodes for the rest on SPI1.
//! Those opcodes (fast read `0x0C`, page program `0x12`, sector erase `0x21`) are the set ESP-IDF's generic driver
//! uses for W25Q256, GD25Q256 and XM25QH256D.
//! Each transaction runs from IRAM with interrupts off, and a program or erase waits for the write-in-progress bit to
//! clear before it returns, so no instruction fetch reaches the flash while it is busy.
//! The second core must be stopped, as for `esp-storage`.

use embedded_storage::nor_flash::{ErrorType, NorFlash, ReadNorFlash};
use esp_hal::peripherals::SPI1;
use esp_storage::{FlashStorage, FlashStorageError};

/// First address the ROM calls cannot reach
const WIDE_BASE: u32 = 1 << 24;
const SECTOR: u32 = FlashStorage::SECTOR_SIZE;
const PAGE: u32 = 256;
/// SPI1 data buffer `W0` to `W15`, in bytes
const BUFFER: u32 = 64;

const WRITE_ENABLE: u32 = 0x06;
const READ_STATUS: u32 = 0x05;
const FAST_READ_4B: u32 = 0x0C;
const PAGE_PROGRAM_4B: u32 = 0x12;
const SECTOR_ERASE_4B: u32 = 0x21;
/// Status register write-in-progress bit
const WIP: u32 = 1 << 0;
/// Dummy clocks between the fast read's address and its data
const FAST_READ_DUMMY: u32 = 8;
/// Status reads before a program or erase is reported as timed out.
/// One read is 16 clocks plus setup, about 1 µs, and a W25Q256 sector erase takes up to 400 ms.
const BUSY_POLLS: u32 = 4_000_000;

// SPI1 `CMD`
const CMD_USR: u32 = 1 << 18;
const CMD_FLASH_PE: u32 = 1 << 17;
// SPI1 `USER`
const USR_COMMAND: u32 = 1 << 31;
const USR_ADDR: u32 = 1 << 30;
const USR_DUMMY: u32 = 1 << 29;
const USR_MISO: u32 = 1 << 28;
const USR_MOSI: u32 = 1 << 27;
const USER_PHASES: u32 = USR_COMMAND | USR_ADDR | USR_DUMMY | USR_MISO | USR_MOSI | (0b11 << 24) | (0xF << 12);
// SPI1 `CTRL`: every multi-line and octal read, command and address mode, plus `FASTRD_MODE`
const CTRL_LINES: u32 = (1 << 24) | (1 << 23) | (1 << 20) | (1 << 14) | (0x3F << 4);
const CTRL_FASTRD_MODE: u32 = 1 << 13;
// SPI1 `CACHE_FCTRL`: `CACHE_USR_CMD_4BYTE`, and the dual and quad data and address modes
const FCTRL_4BYTE: u32 = 1 << 1;
const FCTRL_LINES: u32 = 0x3F << 3;

/// One SPI1 user transaction in single-line mode
#[derive(Clone, Copy)]
struct Op {
    command: u32,
    /// 32-bit address phase
    address: Option<u32>,
    dummy: u32,
    /// Bytes written from the buffer
    mosi: u32,
    /// Bytes read into the buffer
    miso: u32,
    /// Program or erase, which sets `FLASH_PE` and polls the status register to completion
    busy: bool,
}

/// Run `op` on SPI1 with `words` as `W0` to `W15`, returning `false` on a busy timeout.
/// Every register access is inlined, so the function makes no call into flash.
#[esp_hal::ram]
#[allow(unsafe_code, reason = "SPI1 user registers are written as raw bit patterns")]
fn transact(op: Op, words: &mut [u32; 16]) -> bool {
    let spi = SPI1::regs();
    let ctrl = spi.ctrl().read().bits();
    let user = spi.user().read().bits();
    let user1 = spi.user1().read().bits();
    let user2 = spi.user2().read().bits();
    let fctrl = spi.cache_fctrl().read().bits();

    spi.ctrl().write(|w| unsafe { w.bits((ctrl & !CTRL_LINES) | CTRL_FASTRD_MODE) });
    let mut phases = USR_COMMAND;
    let mut user1_bits = 0;
    let mut fctrl_bits = fctrl & !(FCTRL_LINES | FCTRL_4BYTE);
    if let Some(address) = op.address {
        phases |= USR_ADDR;
        user1_bits |= 31 << 26;
        fctrl_bits |= FCTRL_4BYTE;
        spi.addr().write(|w| unsafe { w.bits(address) });
    }
    if op.dummy > 0 {
        phases |= USR_DUMMY;
        user1_bits |= (op.dummy - 1) & 0x3F;
    }
    if op.mosi > 0 {
        phases |= USR_MOSI;
        spi.mosi_dlen().write(|w| unsafe { w.bits(op.mosi * 8 - 1) });
        for (i, word) in words.iter().enumerate() {
            spi.w(i).write(|w| unsafe { w.bits(*word) });
        }
    }
    if op.miso > 0 {
        phases |= USR_MISO;
        spi.miso_dlen().write(|w| unsafe { w.bits(op.miso * 8 - 1) });
    }
    spi.cache_fctrl().write(|w| unsafe { w.bits(fctrl_bits) });
    spi.user().write(|w| unsafe { w.bits((user & !USER_PHASES) | phases) });
    spi.user1().write(|w| unsafe { w.bits(user1_bits) });
    spi.user2().write(|w| unsafe { w.bits((7 << 28) | op.command) });
    spi.cmd().write(|w| unsafe { w.bits(CMD_USR | if op.busy { CMD_FLASH_PE } else { 0 }) });
    while spi.cmd().read().bits() != 0 {}

    if op.miso > 0 {
        for (i, word) in words.iter_mut().enumerate() {
            *word = spi.w(i).read().bits();
        }
    }

    let mut done = true;
    if op.busy {
        // Status reads use the same registers, with the address and dummy phases off
        spi.cache_fctrl().write(|w| unsafe { w.bits(fctrl & !(FCTRL_LINES | FCTRL_4BYTE)) });
        spi.user().write(|w| unsafe { w.bits((user & !USER_PHASES) | USR_COMMAND | USR_MISO) });
        spi.user1().write(|w| unsafe { w.bits(0) });
        spi.user2().write(|w| unsafe { w.bits((7 << 28) | READ_STATUS) });
        spi.miso_dlen().write(|w| unsafe { w.bits(7) });
        done = false;
        let mut polls = 0;
        while polls < BUSY_POLLS {
            spi.cmd().write(|w| unsafe { w.bits(CMD_USR) });
            while spi.cmd().read().bits() != 0 {}
            if spi.w(0).read().bits() & WIP == 0 {
                done = true;
                break;
            }
            polls += 1;
        }
    }

    spi.ctrl().write(|w| unsafe { w.bits(ctrl) });
    spi.user().write(|w| unsafe { w.bits(user) });
    spi.user1().write(|w| unsafe { w.bits(user1) });
    spi.user2().write(|w| unsafe { w.bits(user2) });
    spi.cache_fctrl().write(|w| unsafe { w.bits(fctrl) });
    done
}

/// Run `op` with interrupts off
fn run(op: Op, words: &mut [u32; 16]) -> Result<(), FlashStorageError> {
    if critical_section::with(|_| transact(op, words)) {
        Ok(())
    } else {
        Err(FlashStorageError::IoTimeout)
    }
}

/// Set the write-enable latch, then run a program or erase
fn run_write(op: Op, words: &mut [u32; 16]) -> Result<(), FlashStorageError> {
    let enable = Op {
        command: WRITE_ENABLE,
        address: None,
        dummy: 0,
        mosi: 0,
        miso: 0,
        busy: false,
    };
    critical_section::with(|_| transact(enable, &mut [0; 16]) && transact(op, words))
        .then_some(())
        .ok_or(FlashStorageError::IoTimeout)
}

/// Internal flash with 3-byte ROM access below 16 MiB and 4-byte SPI1 access above
pub struct WideFlash {
    low: FlashStorage<'static>,
}

impl WideFlash {
    /// Clear the status register's block protection, which the ROM path does before each write
    #[must_use]
    #[allow(unsafe_code, reason = "the ROM unlock routine is an extern C function")]
    pub fn new(low: FlashStorage<'static>) -> WideFlash {
        // SAFETY: the ROM routine takes no arguments and runs from ROM with interrupts off
        let rc = critical_section::with(|_| unsafe { esp_rom_sys::rom::spiflash::esp_rom_spiflash_unlock() });
        if rc != 0 {
            defmt::warn!("flash: status register unlock failed: {}", rc);
        }
        WideFlash { low }
    }

    /// The ROM-path driver, for the partitions below 16 MiB
    pub fn low(&mut self) -> &mut FlashStorage<'static> {
        &mut self.low
    }

    fn check(&self, offset: u32, len: usize) -> Result<(), FlashStorageError> {
        let capacity = self.low.capacity() as u64;
        if u64::from(offset) + len as u64 > capacity {
            return Err(FlashStorageError::OutOfBounds);
        }
        Ok(())
    }
}

/// Split `[offset, offset + len)` at 16 MiB into the ROM part and the 4-byte part
fn split(offset: u32, len: usize) -> (usize, u32) {
    let low = WIDE_BASE.saturating_sub(offset).min(len as u32) as usize;
    (low, offset + low as u32)
}

impl ErrorType for WideFlash {
    type Error = FlashStorageError;
}

impl ReadNorFlash for WideFlash {
    const READ_SIZE: usize = <FlashStorage<'static> as ReadNorFlash>::READ_SIZE;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.check(offset, bytes.len())?;
        let (low, mut at) = split(offset, bytes.len());
        let (low_bytes, wide_bytes) = bytes.split_at_mut(low);
        if !low_bytes.is_empty() {
            ReadNorFlash::read(&mut self.low, offset, low_bytes)?;
        }
        for chunk in wide_bytes.chunks_mut(BUFFER as usize) {
            let mut words = [0u32; 16];
            run(
                Op {
                    command: FAST_READ_4B,
                    address: Some(at),
                    dummy: FAST_READ_DUMMY,
                    mosi: 0,
                    miso: chunk.len() as u32,
                    busy: false,
                },
                &mut words,
            )?;
            for (byte, value) in chunk.iter_mut().zip(words.iter().flat_map(|w| w.to_le_bytes())) {
                *byte = value;
            }
            at += chunk.len() as u32;
        }
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.low.capacity()
    }
}

impl NorFlash for WideFlash {
    const WRITE_SIZE: usize = <FlashStorage<'static> as NorFlash>::WRITE_SIZE;
    const ERASE_SIZE: usize = <FlashStorage<'static> as NorFlash>::ERASE_SIZE;

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.check(offset, bytes.len())?;
        if offset as usize % Self::WRITE_SIZE != 0 || bytes.len() % Self::WRITE_SIZE != 0 {
            return Err(FlashStorageError::NotAligned);
        }
        let (low, mut at) = split(offset, bytes.len());
        let (low_bytes, mut rest) = bytes.split_at(low);
        if !low_bytes.is_empty() {
            NorFlash::write(&mut self.low, offset, low_bytes)?;
        }
        while !rest.is_empty() {
            // A page program wraps at its 256-byte page, so no chunk crosses one
            let room = (PAGE - at % PAGE).min(BUFFER) as usize;
            let (chunk, tail) = rest.split_at(room.min(rest.len()));
            let mut words = [u32::MAX; 16];
            for (word, piece) in words.iter_mut().zip(chunk.chunks(4)) {
                let mut le = [0xFF; 4];
                le[..piece.len()].copy_from_slice(piece);
                *word = u32::from_le_bytes(le);
            }
            run_write(
                Op {
                    command: PAGE_PROGRAM_4B,
                    address: Some(at),
                    dummy: 0,
                    mosi: chunk.len() as u32,
                    miso: 0,
                    busy: true,
                },
                &mut words,
            )?;
            at += chunk.len() as u32;
            rest = tail;
        }
        Ok(())
    }

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        if from > to {
            return Err(FlashStorageError::OutOfBounds);
        }
        self.check(from, (to - from) as usize)?;
        if from % SECTOR != 0 || to % SECTOR != 0 {
            return Err(FlashStorageError::NotAligned);
        }
        let split_at = to.min(from.max(WIDE_BASE));
        if from < split_at {
            NorFlash::erase(&mut self.low, from, split_at)?;
        }
        let mut sector = split_at;
        while sector < to {
            run_write(
                Op {
                    command: SECTOR_ERASE_4B,
                    address: Some(sector),
                    dummy: 0,
                    mosi: 0,
                    miso: 0,
                    busy: true,
                },
                &mut [0; 16],
            )?;
            sector += SECTOR;
        }
        Ok(())
    }
}
