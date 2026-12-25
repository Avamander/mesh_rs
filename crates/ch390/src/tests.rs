//! Unit tests for [`Ch390`] register and FIFO operations using a scripted [`SpiDevice`]

use super::*;
use embassy_futures::block_on;
use embedded_hal_async::spi::ErrorKind;
use std::vec::Vec;

/// Recorded SPI transaction containing written bytes and total read byte count
#[derive(Debug, PartialEq, Eq)]
struct Txn {
    wrote: Vec<u8>,
    read: usize,
}

/// Scripted CH390 SPI device backed by a register table and RX FIFO byte stream
struct MockSpi {
    /// Register values indexed by register address
    regs: [u8; 256],
    /// Queued RX FIFO bytes returned on [`regs::MRCMD`] reads
    fifo: Vec<u8>,
    fifo_at: usize,
    txns: Vec<Txn>,
}

impl MockSpi {
    fn new() -> MockSpi {
        let mut regs = [0u8; 256];
        // Populate default vendor, product, and revision registers for `init`
        regs[usize::from(regs::VIDL)] = 0xCB;
        regs[usize::from(regs::VIDL) + 1] = 0x1C;
        regs[usize::from(regs::VIDL) + 2] = (regs::PRODUCT_ID & 0xFF) as u8;
        regs[usize::from(regs::VIDL) + 3] = (regs::PRODUCT_ID >> 8) as u8;
        regs[usize::from(regs::VIDL) + 4] = 0x02;
        MockSpi {
            regs,
            fifo: Vec::new(),
            fifo_at: 0,
            txns: Vec::new(),
        }
    }

    fn with_fifo(mut self, bytes: &[u8]) -> MockSpi {
        self.fifo = bytes.to_vec();
        self
    }

    /// Return all single-register writes in order as `(reg, value)`
    fn writes(&self) -> Vec<(u8, u8)> {
        self.txns
            .iter()
            .filter(|t| t.wrote.len() == 2 && t.wrote[0] & 0x80 != 0 && t.read == 0)
            .map(|t| (t.wrote[0] & 0x7F, t.wrote[1]))
            .collect()
    }

    fn wrote_reg(&self, reg: u8) -> Option<u8> {
        self.txns
            .iter()
            .rev()
            .filter(|t| t.wrote.len() == 2 && t.wrote[0] & 0x80 != 0 && t.read == 0)
            .find(|t| t.wrote[0] & 0x7F == reg)
            .map(|t| t.wrote[1])
    }
}

impl embedded_hal_async::spi::ErrorType for MockSpi {
    type Error = ErrorKind;
}

impl SpiDevice for MockSpi {
    async fn transaction(&mut self, operations: &mut [Operation<'_, u8>]) -> Result<(), Self::Error> {
        let mut wrote = Vec::new();
        let mut read = 0usize;
        for op in operations.iter_mut() {
            match op {
                Operation::Write(w) => wrote.extend_from_slice(w),
                Operation::Read(r) => {
                    read += r.len();
                    // Dispatch between streaming RX FIFO reads (MRCMD) and register reads
                    match wrote.first().copied() {
                        Some(regs::MRCMD) => {
                            let end = self.fifo_at + r.len();
                            assert!(end <= self.fifo.len(), "the driver read past the scripted FIFO");
                            r.copy_from_slice(&self.fifo[self.fifo_at..end]);
                            self.fifo_at = end;
                        }
                        Some(reg) => r.fill(self.regs[usize::from(reg)]),
                        None => panic!("a read with no opcode before it"),
                    }
                }
                _ => panic!("this driver uses only Write and Read"),
            }
        }
        self.txns.push(Txn { wrote, read });
        Ok(())
    }
}

struct NoDelay;

impl DelayNs for NoDelay {
    async fn delay_ns(&mut self, _ns: u32) {}
}

fn driver(spi: MockSpi) -> Ch390<MockSpi, NoDelay> {
    Ch390::new(spi, NoDelay)
}

const MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

#[test]
fn write_sets_opcode_top_bit() {
    let mut d = driver(MockSpi::new());
    block_on(d.write_reg(0x05, 0x11)).unwrap();
    block_on(d.read_reg(0x05)).unwrap();

    assert_eq!(d.spi.txns[0].wrote, std::vec![0x85, 0x11]);
    assert_eq!(d.spi.txns[0].read, 0);
    assert_eq!(d.spi.txns[1].wrote, std::vec![0x05]);
    assert_eq!(d.spi.txns[1].read, 1);
}

#[test]
fn identity_little_endian() {
    let mut d = driver(MockSpi::new());
    let id = block_on(d.identity()).unwrap();
    assert_eq!(id.vendor_id, 0x1CCB);
    assert_eq!(id.product_id, regs::PRODUCT_ID);
    assert_eq!(id.revision, 0x02);
}

/// Reset, MAC, multicast hash and interrupt mask are all written before RX is enabled
#[test]
fn init_write_order() {
    let mut d = driver(MockSpi::new());
    block_on(d.init(&MAC, IrqPolarity::ActiveHigh)).unwrap();
    let writes = d.spi.writes();

    assert_eq!(writes[0], (regs::NCR, regs::NCR_RST), "reset comes first");
    for (i, &byte) in MAC.iter().enumerate() {
        assert_eq!(d.spi.wrote_reg(regs::PAR + i as u8), Some(byte));
    }
    // Only the broadcast bit is set in the multicast hash table
    for i in 0..8u8 {
        assert_eq!(
            d.spi.wrote_reg(regs::MAR + i),
            Some(if i == 7 { 0x80 } else { 0x00 }),
            "hash byte {i}"
        );
    }
    assert_eq!(d.spi.wrote_reg(regs::RCR), Some(regs::RCR_DIS_CRC | regs::RCR_RXEN));

    let pos = |reg: u8| writes.iter().position(|(r, _)| *r == reg).expect("written");
    assert_eq!(
        d.spi.wrote_reg(regs::GPR).map(|v| v & regs::GPR_PHYPD),
        Some(0),
        "PHY powered up"
    );
    assert!(pos(regs::GPR) < pos(regs::RCR), "PHY powered up before receiver");
    assert!(pos(regs::PAR) < pos(regs::RCR), "address before receiver");
    assert!(pos(regs::IMR) < pos(regs::RCR), "interrupts before receiver");
    assert!(
        pos(regs::ISR) < pos(regs::IMR),
        "latched status cleared before the mask is enabled"
    );
}

/// A product ID mismatch returns `Error::WrongChip` and leaves RX disabled
#[test]
fn init_rejects_wrong_chip_id() {
    let mut spi = MockSpi::new();
    spi.regs[usize::from(regs::VIDL) + 2] = 0x00;
    spi.regs[usize::from(regs::VIDL) + 3] = 0x00;
    let mut d = driver(spi);
    assert_eq!(
        block_on(d.init(&MAC, IrqPolarity::ActiveHigh)),
        Err(Error::WrongChip { product_id: 0 })
    );
    assert!(d.spi.wrote_reg(regs::RCR).is_none(), "the receiver was never enabled");
}

#[test]
fn empty_fifo_returns_none() {
    let mut d = driver(MockSpi::new());
    let mut buf = [0u8; MTU];
    assert_eq!(block_on(d.receive(&mut buf)).unwrap(), None);
}

/// The 4-byte FCS is also drained from the FIFO
#[test]
fn receive_strips_fcs() {
    let payload: Vec<u8> = (0..60u8).collect();
    let mut fifo = std::vec![regs::PKT_READY, 0x00];
    // 60 payload + 4 FCS
    fifo.extend_from_slice(&64u16.to_le_bytes());
    fifo.extend_from_slice(&payload);
    fifo.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let mut spi = MockSpi::new().with_fifo(&fifo);
    spi.regs[usize::from(regs::MRCMDX)] = regs::PKT_READY;
    let mut d = driver(spi);

    let mut buf = [0u8; MTU];
    let n = block_on(d.receive(&mut buf)).unwrap().expect("a frame");
    assert_eq!(n, 60, "the FCS is not part of the frame");
    assert_eq!(&buf[..n], &payload[..]);
    assert_eq!(
        d.spi.fifo_at,
        fifo.len(),
        "the checksum was read past, not left in the FIFO"
    );
}

/// The RX FIFO pointers are reset before RX restarts
#[test]
fn bad_ready_byte_resets() {
    let mut spi = MockSpi::new();
    spi.regs[usize::from(regs::MRCMDX)] = 0xAA;
    let mut d = driver(spi);

    let mut buf = [0u8; MTU];
    assert_eq!(
        block_on(d.receive(&mut buf)),
        Err(Error::FifoDesync { ready_byte: 0xAA })
    );

    let writes = d.spi.writes();
    let recovery: Vec<(u8, u8)> = writes
        .iter()
        .copied()
        .filter(|(r, _)| [regs::RCR, regs::MPTRCR].contains(r))
        .collect();
    assert_eq!(
        recovery,
        std::vec![
            (regs::RCR, 0),
            (regs::MPTRCR, regs::MPTRCR_RESET),
            (regs::RCR, regs::RCR_DIS_CRC | regs::RCR_RXEN),
        ],
        "the receiver is stopped, MPTRCR resets the RX pointers, then it is started again"
    );
}

/// The frame following the drained one is read aligned
#[test]
fn damaged_frame_drained() {
    let mut fifo = std::vec![regs::PKT_READY, regs::RSR_CE];
    fifo.extend_from_slice(&64u16.to_le_bytes());
    fifo.extend(core::iter::repeat_n(0x5A, 64));
    // Valid second frame to verify FIFO alignment after draining the damaged frame
    let mut second = std::vec![regs::PKT_READY, 0x00];
    second.extend_from_slice(&68u16.to_le_bytes());
    second.extend(core::iter::repeat_n(0x11, 68));
    fifo.extend_from_slice(&second);

    let mut spi = MockSpi::new().with_fifo(&fifo);
    spi.regs[usize::from(regs::MRCMDX)] = regs::PKT_READY;
    let mut d = driver(spi);

    let mut buf = [0u8; MTU];
    assert_eq!(
        block_on(d.receive(&mut buf)),
        Err(Error::ReceiveError { status: regs::RSR_CE })
    );
    let n = block_on(d.receive(&mut buf)).unwrap().expect("the next frame");
    assert_eq!(n, 64);
    assert!(buf[..n].iter().all(|&b| b == 0x11));
}

#[test]
fn oversized_frame_drained() {
    let mut fifo = std::vec![regs::PKT_READY, 0x00];
    fifo.extend_from_slice(&204u16.to_le_bytes());
    fifo.extend(core::iter::repeat_n(0x77, 204));

    let mut spi = MockSpi::new().with_fifo(&fifo);
    spi.regs[usize::from(regs::MRCMDX)] = regs::PKT_READY;
    let mut d = driver(spi);

    let mut small = [0u8; 100];
    assert_eq!(block_on(d.receive(&mut small)), Err(Error::FrameTooLong { len: 204 }));
    assert_eq!(d.spi.fifo_at, fifo.len(), "the whole frame left the FIFO");
}

/// A header length above `MAX_FRAME_WITH_FCS` counts as impossible
#[test]
fn impossible_length_resets_pointer() {
    let mut fifo = std::vec![regs::PKT_READY, 0x00];
    fifo.extend_from_slice(&9000u16.to_le_bytes());

    let mut spi = MockSpi::new().with_fifo(&fifo);
    spi.regs[usize::from(regs::MRCMDX)] = regs::PKT_READY;
    let mut d = driver(spi);

    let mut buf = [0u8; MTU];
    assert_eq!(block_on(d.receive(&mut buf)), Err(Error::FrameTooLong { len: 9000 }));
    assert_eq!(
        d.spi.wrote_reg(regs::MPTRCR),
        Some(regs::MPTRCR_RESET),
        "the pointer was reset"
    );
}

/// The frame goes to `MWCMD`, and `TCR_TXREQ` is set after the length registers
#[test]
fn transmit_write_order() {
    let frame: Vec<u8> = core::iter::repeat_n(0xA5, 500).collect();
    let mut d = driver(MockSpi::new());
    block_on(d.transmit(&frame)).unwrap();

    let fifo_write = d
        .spi
        .txns
        .iter()
        .find(|t| t.wrote.first() == Some(&regs::write_opcode(regs::MWCMD)))
        .expect("the frame went into the FIFO");
    assert_eq!(&fifo_write.wrote[1..], &frame[..]);

    assert_eq!(d.spi.wrote_reg(regs::TXPLL), Some(0xF4), "500 & 0xFF");
    assert_eq!(d.spi.wrote_reg(regs::TXPLH), Some(0x01), "500 >> 8");
    assert_eq!(d.spi.wrote_reg(regs::TCR), Some(regs::TCR_TXREQ));

    let writes = d.spi.writes();
    let pos = |reg: u8| writes.iter().position(|(r, _)| *r == reg).expect("written");
    assert!(
        pos(regs::TXPLH) < pos(regs::TCR),
        "the length is set before the go-ahead"
    );
}

#[test]
fn transmit_rejects_oversized() {
    let frame = std::vec![0u8; MTU + 1];
    let mut d = driver(MockSpi::new());
    assert_eq!(block_on(d.transmit(&frame)), Err(Error::FrameTooLong { len: MTU + 1 }));
    assert!(d.spi.txns.is_empty());
}

/// A `TCR_TXREQ` that never clears returns `Error::TransmitBusy`
#[test]
fn transmit_busy_times_out() {
    let mut spi = MockSpi::new();
    spi.regs[usize::from(regs::TCR)] = regs::TCR_TXREQ;
    let mut d = driver(spi);
    assert_eq!(block_on(d.transmit(&[0u8; 60])), Err(Error::TransmitBusy));
}

/// `NSR_SPEED` clear is 100 Mbps and set is 10 Mbps
#[test]
fn link_speed_bit_inverted() {
    let mut spi = MockSpi::new();
    spi.regs[usize::from(regs::NSR)] = regs::NSR_LINKST;
    let mut d = driver(spi);
    assert_eq!(
        block_on(d.link()).unwrap(),
        Link {
            up: true,
            speed_mbps: 100
        }
    );

    let mut spi = MockSpi::new();
    spi.regs[usize::from(regs::NSR)] = regs::NSR_LINKST | regs::NSR_SPEED;
    let mut d = driver(spi);
    assert_eq!(block_on(d.link()).unwrap().speed_mbps, 10);

    let mut d = driver(MockSpi::new());
    assert!(!block_on(d.link()).unwrap().up);
}
