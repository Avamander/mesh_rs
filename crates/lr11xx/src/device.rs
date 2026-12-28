use crate::{
    Error, Result,
    ops::{self, Opcode, Status},
};
use embedded_hal::digital::{Error as _, InputPin, OutputPin};
use embedded_hal_async::{
    delay::DelayNs,
    digital::Wait,
    spi::{self, Error as _, SpiDevice},
};

pub struct Lr11xx<S, B> {
    spi: S,
    busy: B,
}

impl<S, B: InputPin> Lr11xx<S, B> {
    /// Pulse NRESET and wait for startup, returning whether BUSY went low (indicating the chip
    /// reached Standby RC) or `false` on timeout.
    /// Call before [`Lr11xx::new`], whose status read requires the chip to be out of reset.
    /// NRESET is active low, so releasing it drives high.
    pub async fn reset<O: OutputPin, D: DelayNs>(nreset: &mut O, busy: &mut B, delay: &mut D) -> bool {
        let _ = nreset.set_low();
        delay.delay_ms(1).await;
        let _ = nreset.set_high();
        for _ in 0..100 {
            if busy.is_low().unwrap_or(false) {
                return true;
            }
            delay.delay_ms(5).await;
        }
        false
    }
}

impl<S: SpiDevice<u8>, B: InputPin + Wait> Lr11xx<S, B> {
    /// Requires SPI MODE_0, with MOSI held low on a plain read
    pub async fn new(spi: S, busy: B) -> Result<Self> {
        let mut dev = Self { spi, busy };
        let (status, interrupt) = dev.status().await?;
        defmt::debug!("status: {}", status);
        defmt::debug!("interrupt: {}", interrupt);
        let version = dev.version().await?;
        defmt::debug!("version: {}", version);
        if version.use_case().is_err()
            || status.stat1().command_status().is_err()
            || status.stat2().chip_mode().is_err()
            || status.stat2().reset_status().is_err()
        {
            Err(Error::Fail)
        } else {
            Ok(dev)
        }
    }

    pub async fn wait(&mut self) -> Result<()> {
        self.busy.wait_for_low().await.map_err(|e| Error::Busy(e.kind()))
    }

    pub fn busy(&mut self) -> Result<bool> {
        Ok(self.busy.is_high().map_err(|e| Error::Busy(e.kind()))?)
    }

    pub(crate) async fn transaction(&mut self, operations: &mut [spi::Operation<'_, u8>]) -> Result<()> {
        self.transaction_no_wait(operations).await?;
        self.wait().await?;
        Ok(())
    }

    /// Runs the SPI frame without waiting for BUSY after it, for SetSleep, which holds BUSY high during all of sleep,
    /// and for commands with a time limit on the wait.
    /// The chip accepts a command only while BUSY is low (LR1121 UM 3), so the frame waits for that.
    /// A sleeping chip never lowers BUSY on its own and needs [`Self::wake`].
    pub(crate) async fn transaction_no_wait(&mut self, operations: &mut [spi::Operation<'_, u8>]) -> Result<()> {
        self.wait().await?;
        self.spi
            .transaction(operations)
            .await
            .map_err(|e| Error::Spi(e.kind()))?;
        Ok(())
    }

    /// Wakes the chip from sleep and waits for BUSY to go low
    pub(crate) async fn wake(&mut self) -> Result<()> {
        self.wake_no_wait().await?;
        self.wait().await
    }

    /// Sends a GetStatus frame without a wait for BUSY, whose NSS edge ends the sleep that holds BUSY high.
    /// The status read is discarded.
    pub(crate) async fn wake_no_wait(&mut self) -> Result<()> {
        let mut stat = [0; 2];
        let op = Opcode::GetStatus.raw_value().to_be_bytes();
        self.spi
            .transaction(&mut [spi::Operation::Transfer(&mut stat, &op)])
            .await
            .map_err(|e| Error::Spi(e.kind()))
    }

    pub(crate) async fn cmd(&mut self, op: Opcode) -> Result<Status> {
        defmt::trace!("cmd {}", op);
        let mut stat = [0; 2];
        let op = op.raw_value().to_be_bytes();
        self.transaction(&mut [spi::Operation::Transfer(&mut stat, &op)])
            .await?;
        Status::check(stat)
    }

    pub(crate) async fn write(&mut self, op: Opcode, args: &[u8]) -> Result<Status> {
        defmt::trace!("write {}", op);
        let mut stat = [0; 2];
        let op = op.raw_value().to_be_bytes();
        self.transaction(&mut [spi::Operation::Transfer(&mut stat, &op), spi::Operation::Write(args)])
            .await?;
        Status::check(stat)
    }

    pub(crate) async fn write_no_wait(&mut self, op: Opcode, args: &[u8]) -> Result<Status> {
        defmt::trace!("write {}", op);
        let mut stat = [0; 2];
        let op = op.raw_value().to_be_bytes();
        self.transaction_no_wait(&mut [spi::Operation::Transfer(&mut stat, &op), spi::Operation::Write(args)])
            .await?;
        Status::check(stat)
    }

    pub(crate) async fn write_data(&mut self, op: Opcode, args: &[u8], data: &[u8]) -> Result<Status> {
        defmt::trace!("write data {}", op);
        let mut stat = [0; 2];
        let op = op.raw_value().to_be_bytes();
        self.transaction(&mut [
            spi::Operation::Transfer(&mut stat, &op),
            spi::Operation::Write(args),
            spi::Operation::Write(data),
        ])
        .await?;
        Status::check(stat)
    }

    pub(crate) async fn read(&mut self, buf: &mut [u8]) -> Result<ops::Stat1> {
        let mut stat = [0; 1];
        const NOP: [u8; 1] = [0x00];
        self.transaction(&mut [spi::Operation::Transfer(&mut stat, &NOP), spi::Operation::Read(buf)])
            .await?;
        let stat = ops::Stat1::new_with_raw_value(stat[0]);
        defmt::trace!("read {}", stat);
        if !stat.command_status().map_err(|_| Error::Value)?.check()? {
            // No data to read from a previous OpCode
            Err(Error::Processing)
        } else {
            Ok(stat)
        }
    }
}
