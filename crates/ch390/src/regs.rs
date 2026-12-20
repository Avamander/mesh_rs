//! CH390 register definitions and bitmasks (DM9051-compatible register map)

/// Network control register (software reset, duplex, loopback)
pub const NCR: u8 = 0x00;
/// Software reset (self-clearing)
pub const NCR_RST: u8 = 1 << 0;

/// Network status register (link, speed, TX complete, RX overflow)
pub const NSR: u8 = 0x01;
/// Internal PHY speed bit (`1` = 10 Mbps, `0` = 100 Mbps)
pub const NSR_SPEED: u8 = 1 << 7;
/// Internal PHY link-up bit
pub const NSR_LINKST: u8 = 1 << 6;

/// Transmit control register
pub const TCR: u8 = 0x02;
/// Request transmission of the current TX FIFO frame (self-clearing)
pub const TCR_TXREQ: u8 = 1 << 0;

/// Receive control register
pub const RCR: u8 = 0x05;
/// Discard frames with CRC errors
pub const RCR_DIS_CRC: u8 = 1 << 4;
/// Enable receiver
pub const RCR_RXEN: u8 = 1 << 0;

/// Receive status register bits (second byte of each RX frame header)
pub const RSR_RF: u8 = 1 << 7;
pub const RSR_LCS: u8 = 1 << 5;
pub const RSR_RWTO: u8 = 1 << 4;
pub const RSR_PLE: u8 = 1 << 3;
pub const RSR_AE: u8 = 1 << 2;
pub const RSR_CE: u8 = 1 << 1;
pub const RSR_FOE: u8 = 1 << 0;
/// Bitmask of all receive error flags in the RX frame status byte
pub const RSR_ERR_BITS: u8 = RSR_RF | RSR_LCS | RSR_RWTO | RSR_PLE | RSR_AE | RSR_CE | RSR_FOE;

/// Physical address registers (6-byte MAC address, `0x10..=0x15`)
pub const PAR: u8 = 0x10;
/// Multicast address hash table registers (8 bytes, `0x16..=0x1D`, bit 63 enables broadcast)
pub const MAR: u8 = 0x16;

/// General purpose register, whose bit 0 PHYPD is set by power-on reset
pub const GPR: u8 = 0x1F;
/// PHY power-down: `1` keeps the PHY in sleep mode, `0` powers it up
pub const GPR_PHYPD: u8 = 1 << 0;

/// Vendor ID low byte (followed by VIDH, PIDL, PIDH, and CHIPR)
pub const VIDL: u8 = 0x28;
/// Expected CH390 product ID (`0x9151`)
pub const PRODUCT_ID: u16 = 0x9151;

/// Interrupt pin control register (output drive and polarity)
pub const INTCR: u8 = 0x39;
/// Push-pull output, active high
pub const INTCR_PP_ACTIVE_HIGH: u8 = 0x00;
/// Push-pull output, active low
pub const INTCR_PP_ACTIVE_LOW: u8 = 0x01;

/// Memory pointer control register
pub const MPTRCR: u8 = 0x55;
/// Reset RX and TX FIFO address pointers
pub const MPTRCR_RESET: u8 = 0x01;

/// LED control register
pub const MLEDCR: u8 = 0x57;
/// LED mode 1 (separate link and activity outputs)
pub const MLEDCR_MODE1: u8 = 0x81;

/// Memory data pre-fetch register (reads current RX FIFO byte without advancing the pointer)
pub const MRCMDX: u8 = 0x70;
/// Memory data read command register (streams from RX FIFO and advances the read pointer)
pub const MRCMD: u8 = 0x72;
/// RX read pointer high byte
pub const MRRH: u8 = 0x75;
/// High byte of the RX FIFO start address (`0x0C00`)
pub const RX_FIFO_START_HIGH: u8 = 0x0C;
/// Memory data write command register (streams into TX FIFO)
pub const MWCMD: u8 = 0x78;
/// Transmit packet length low and high byte registers
pub const TXPLL: u8 = 0x7C;
pub const TXPLH: u8 = 0x7D;

/// Interrupt status register (write 1 to clear)
pub const ISR: u8 = 0x7E;
/// Bitmask of all clearable interrupt flags
pub const ISR_CLEAR: u8 = 0x2F;

/// Interrupt mask register
pub const IMR: u8 = 0x7F;
/// Enable automatic FIFO pointer wrap within the TX/RX regions
pub const IMR_PAR: u8 = 1 << 7;
/// Enable link status change interrupt
pub const IMR_LNKCHGI: u8 = 1 << 5;
/// Enable packet received interrupt
pub const IMR_PRI: u8 = 1 << 0;

/// [`MRCMDX`] status value when no frame is pending in the RX FIFO
pub const PKT_NONE: u8 = 0x00;
/// [`MRCMDX`] status value when a frame is ready in the RX FIFO
pub const PKT_READY: u8 = 0x01;
/// Bitmask for invalid [`MRCMDX`] status bits indicating FIFO pointer desynchronization
pub const PKT_ERR_MASK: u8 = 0xFE;

/// Return the SPI write opcode for `reg` (`reg | 0x80`)
#[must_use]
pub const fn write_opcode(reg: u8) -> u8 {
    reg | 0x80
}
