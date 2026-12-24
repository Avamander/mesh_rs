#![cfg_attr(not(test), no_std)]
//! Async SPI driver for the WCH CH390D/H 10/100 Ethernet MAC+PHY controller with 16 KB internal
//! SRAM.
//!
//! Uses the DM9051-compatible SPI protocol: each transaction begins with a 1-byte opcode (the
//! 7-bit register address for reads, or `addr | 0x80` for writes) followed by data bytes.
//! Streaming reads and writes to [`regs::MRCMD`] and [`regs::MWCMD`] access the internal packet
//! FIFOs.

pub mod regs;

#[cfg(feature = "embassy-net")]
pub mod net;

use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::spi::{Operation, SpiDevice};

/// Maximum Ethernet frame length including the 4-byte FCS appended by the controller
pub const MAX_FRAME_WITH_FCS: usize = 1536;

/// Standard Ethernet frame length excluding the 4-byte FCS
pub const MTU: usize = 1514;

/// PHY power-down time in milliseconds during [`Ch390::init`]
const PHY_POWER_DOWN_MS: u32 = 100;

/// CH390 driver error
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error<E> {
    /// SPI bus error
    Spi(E),
    /// Product ID register did not match [`regs::PRODUCT_ID`]
    WrongChip { product_id: u16 },
    /// RX FIFO read pointer lost alignment, and the receiver and FIFO have been reset
    FifoDesync { ready_byte: u8 },
    /// Frame length exceeded [`MAX_FRAME_WITH_FCS`], the caller's buffer, or [`MTU`]
    FrameTooLong { len: usize },
    /// Received frame had error bits set in its status byte and was discarded
    ReceiveError { status: u8 },
    /// Previous transmission is still in progress
    TransmitBusy,
}

impl<E> From<E> for Error<E> {
    fn from(e: E) -> Error<E> {
        Error::Spi(e)
    }
}

/// Chip vendor, product, and revision identifiers
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Identity {
    pub vendor_id: u16,
    pub product_id: u16,
    pub revision: u8,
}

/// PHY link state and speed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Link {
    pub up: bool,
    /// Link speed in Mbps (`10` or `100`, valid when `up` is true)
    pub speed_mbps: u8,
}

/// Interrupt output pin polarity
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IrqPolarity {
    #[default]
    ActiveHigh,
    ActiveLow,
}

/// WCH CH390 Ethernet controller driver over an SPI device and delay implementation
pub struct Ch390<SPI, D> {
    spi: SPI,
    delay: D,
}

impl<SPI: SpiDevice, D: DelayNs> Ch390<SPI, D> {
    pub const fn new(spi: SPI, delay: D) -> Ch390<SPI, D> {
        Ch390 { spi, delay }
    }

    /// Read one register
    pub async fn read_reg(&mut self, reg: u8) -> Result<u8, Error<SPI::Error>> {
        let mut value = [0u8; 1];
        self.spi
            .transaction(&mut [Operation::Write(&[reg]), Operation::Read(&mut value)])
            .await?;
        Ok(value[0])
    }

    /// Write one register
    pub async fn write_reg(&mut self, reg: u8, value: u8) -> Result<(), Error<SPI::Error>> {
        self.spi
            .transaction(&mut [Operation::Write(&[regs::write_opcode(reg), value])])
            .await?;
        Ok(())
    }

    /// Read `out.len()` consecutive registers starting at `reg`
    async fn read_regs(&mut self, reg: u8, out: &mut [u8]) -> Result<(), Error<SPI::Error>> {
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = self.read_reg(reg + i as u8).await?;
        }
        Ok(())
    }

    /// Read the vendor ID, product ID, and revision registers
    pub async fn identity(&mut self) -> Result<Identity, Error<SPI::Error>> {
        let mut id = [0u8; 5];
        self.read_regs(regs::VIDL, &mut id).await?;
        Ok(Identity {
            vendor_id: u16::from_le_bytes([id[0], id[1]]),
            product_id: u16::from_le_bytes([id[2], id[3]]),
            revision: id[4],
        })
    }

    /// Reset the controller, verify its product ID, power-cycle the PHY, and configure `mac` and `irq_polarity`
    ///
    /// Accepts unicast frames for `mac` and broadcast frames while filtering out other multicast
    /// traffic.
    ///
    /// # Errors
    /// Returns [`Error::WrongChip`] if the product ID does not match [`regs::PRODUCT_ID`], or
    /// [`Error::Spi`] on bus failure.
    pub async fn init(&mut self, mac: &[u8; 6], irq_polarity: IrqPolarity) -> Result<(), Error<SPI::Error>> {
        self.write_reg(regs::NCR, regs::NCR_RST).await?;
        // NCR_RST self-clears, so wait 1 ms for the reset to complete
        self.delay.delay_ms(1).await;

        let id = self.identity().await?;
        if id.product_id != regs::PRODUCT_ID {
            return Err(Error::WrongChip {
                product_id: id.product_id,
            });
        }

        // Power-cycle the PHY because NCR_RST does not reset PHYPD (CH390DS1 5.19).
        // The datasheet has no minimum power-down time.
        self.write_reg(regs::GPR, regs::GPR_PHYPD).await?;
        self.delay.delay_ms(PHY_POWER_DOWN_MS).await;
        // Allow the 100 µs required by the datasheet after power-up before the next access
        self.write_reg(regs::GPR, 0).await?;
        self.delay.delay_ms(1).await;

        self.write_reg(regs::MLEDCR, regs::MLEDCR_MODE1).await?;
        self.write_reg(
            regs::INTCR,
            match irq_polarity {
                IrqPolarity::ActiveHigh => regs::INTCR_PP_ACTIVE_HIGH,
                IrqPolarity::ActiveLow => regs::INTCR_PP_ACTIVE_LOW,
            },
        )
        .await?;

        for (i, &byte) in mac.iter().enumerate() {
            self.write_reg(regs::PAR + i as u8, byte).await?;
        }
        // Set only bit 63 in the multicast hash table to accept broadcast frames
        for i in 0..8u8 {
            self.write_reg(regs::MAR + i, if i == 7 { 0x80 } else { 0x00 }).await?;
        }

        // Clear latched interrupt flags and enable link-change and frame-received interrupts
        self.write_reg(regs::ISR, regs::ISR_CLEAR).await?;
        self.write_reg(regs::IMR, regs::IMR_PAR | regs::IMR_LNKCHGI | regs::IMR_PRI)
            .await?;
        self.write_reg(regs::RCR, regs::RCR_DIS_CRC | regs::RCR_RXEN).await?;
        Ok(())
    }

    /// Read current PHY link status and speed
    pub async fn link(&mut self) -> Result<Link, Error<SPI::Error>> {
        let nsr = self.read_reg(regs::NSR).await?;
        Ok(Link {
            up: nsr & regs::NSR_LINKST != 0,
            // NSR_SPEED is 1 for 10 Mbps and 0 for 100 Mbps
            speed_mbps: if nsr & regs::NSR_SPEED != 0 { 10 } else { 100 },
        })
    }

    /// Read the next Ethernet frame (excluding the 4-byte FCS) into `out`
    ///
    /// Returns `Ok(None)` when the RX FIFO is empty.
    /// Damaged or oversized frames are drained from
    /// the FIFO before returning an error so subsequent reads are frame-aligned.
    ///
    /// # Errors
    /// Returns [`Error::FifoDesync`] if the ready byte is invalid (after resetting the RX FIFO),
    /// [`Error::ReceiveError`] or [`Error::FrameTooLong`] if a frame was discarded, or
    /// [`Error::Spi`] on bus failure.
    pub async fn receive(&mut self, out: &mut [u8]) -> Result<Option<usize>, Error<SPI::Error>> {
        // Read MRCMDX twice without advancing the FIFO pointer, as the first read latches the byte
        self.read_reg(regs::MRCMDX).await?;
        let ready = self.read_reg(regs::MRCMDX).await?;
        if ready == regs::PKT_NONE {
            return Ok(None);
        }
        if ready & regs::PKT_ERR_MASK != 0 {
            self.recover_fifo().await?;
            return Err(Error::FifoDesync { ready_byte: ready });
        }

        // 4-byte RX header: ready byte, receive status (RSR), and little-endian byte length
        let mut header = [0u8; 4];
        self.read_mem(&mut header).await?;
        let status = header[1];
        let len = usize::from(u16::from_le_bytes([header[2], header[3]]));

        if !(4..=MAX_FRAME_WITH_FCS).contains(&len) {
            // An invalid length means the FIFO pointer is corrupt, so reset rather than drain
            self.recover_fifo().await?;
            return Err(Error::FrameTooLong { len });
        }
        // Strip the 4-byte FCS appended by the controller
        let frame_len = len - 4;
        if status & regs::RSR_ERR_BITS != 0 || frame_len > out.len() {
            self.drain(len).await?;
            return if status & regs::RSR_ERR_BITS != 0 {
                Err(Error::ReceiveError { status })
            } else {
                Err(Error::FrameTooLong { len })
            };
        }

        self.read_mem(&mut out[..frame_len]).await?;
        self.drain(4).await?; // Discard the 4-byte FCS
        Ok(Some(frame_len))
    }

    /// Transmit a single Ethernet frame (the controller appends the FCS and pads short frames)
    ///
    /// # Errors
    /// Returns [`Error::FrameTooLong`] if `frame.len() > MTU`, [`Error::TransmitBusy`] if the
    /// previous transmission does not complete in time, or [`Error::Spi`] on bus failure.
    pub async fn transmit(&mut self, frame: &[u8]) -> Result<(), Error<SPI::Error>> {
        if frame.len() > MTU {
            return Err(Error::FrameTooLong { len: frame.len() });
        }
        // Wait for any in-progress transmission to finish before writing to the TX FIFO
        let mut spins = 0;
        while self.read_reg(regs::TCR).await? & regs::TCR_TXREQ != 0 {
            spins += 1;
            if spins > 100 {
                return Err(Error::TransmitBusy);
            }
            self.delay.delay_us(100).await;
        }

        self.spi
            .transaction(&mut [
                Operation::Write(&[regs::write_opcode(regs::MWCMD)]),
                Operation::Write(frame),
            ])
            .await?;

        let len = frame.len() as u16;
        self.write_reg(regs::TXPLL, (len & 0xFF) as u8).await?;
        self.write_reg(regs::TXPLH, (len >> 8) as u8).await?;
        let tcr = self.read_reg(regs::TCR).await?;
        self.write_reg(regs::TCR, tcr | regs::TCR_TXREQ).await?;
        Ok(())
    }

    /// Read `out.len()` bytes from the RX FIFO
    async fn read_mem(&mut self, out: &mut [u8]) -> Result<(), Error<SPI::Error>> {
        self.spi
            .transaction(&mut [Operation::Write(&[regs::MRCMD]), Operation::Read(out)])
            .await?;
        Ok(())
    }

    /// Discard `len` bytes from the RX FIFO to keep the read pointer aligned to the next frame
    async fn drain(&mut self, len: usize) -> Result<(), Error<SPI::Error>> {
        let mut scratch = [0u8; 64];
        let mut left = len;
        while left > 0 {
            let take = left.min(scratch.len());
            self.read_mem(&mut scratch[..take]).await?;
            left -= take;
        }
        Ok(())
    }

    /// Stop the receiver, reset the RX FIFO pointers, and re-enable reception
    async fn recover_fifo(&mut self) -> Result<(), Error<SPI::Error>> {
        self.write_reg(regs::RCR, 0).await?;
        self.write_reg(regs::MPTRCR, regs::MPTRCR_RESET).await?;
        self.delay.delay_ms(1).await;
        self.write_reg(regs::RCR, regs::RCR_DIS_CRC | regs::RCR_RXEN).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
