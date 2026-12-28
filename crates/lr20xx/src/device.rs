//! BUSY handshake, command responses and direct FIFO transactions

use embassy_time::{Duration, with_timeout};
use embedded_hal_async::{
    digital::Wait,
    spi::{Operation, SpiDevice},
};
use lora_phy::mod_params::RadioError;
use lr2021::{
    cmd::{cmd_common, cmd_lora, cmd_regmem, cmd_system},
    status::{CmdStatus, Intr, Status},
};

pub struct Lr20xx<S, B> {
    spi: S,
    busy: B,
}

impl<S: SpiDevice, B: Wait> Lr20xx<S, B> {
    /// SPI mode 0. The board controls NRESET separately
    pub fn new(spi: S, busy: B) -> Self {
        Self { spi, busy }
    }

    pub(crate) async fn ready(&mut self) -> Result<(), RadioError> {
        with_timeout(Duration::from_millis(100), self.busy.wait_for_low())
            .await
            .map_err(|_| RadioError::Busy)?
            .map_err(|_| RadioError::Busy)
    }

    /// Hold NSS low for at least 100 µs to wake the chip (DS §4.4.1)
    pub async fn wake(&mut self) -> Result<(), RadioError> {
        self.spi
            .transaction(&mut [
                Operation::Write(&cmd_system::get_status_req()),
                Operation::DelayNs(100_000),
            ])
            .await
            .map_err(|_| RadioError::SPI)?;
        self.ready().await
    }

    pub(crate) async fn send(&mut self, command: &[u8]) -> Result<(), RadioError> {
        self.ready().await?;
        self.spi.write(command).await.map_err(|_| RadioError::SPI)
    }

    /// GetStatus returns the preceding write's result and pending IRQs in the same frame
    pub async fn interrupts(&mut self) -> Result<Intr, RadioError> {
        self.ready().await?;
        let mut frame = [0; 6];
        frame[..2].copy_from_slice(&cmd_system::get_status_req());
        self.spi
            .transfer_in_place(&mut frame)
            .await
            .map_err(|_| RadioError::SPI)?;
        check_status(&frame)?;
        Ok(Intr::from_slice(&frame[2..]))
    }

    pub(crate) async fn write(&mut self, command: &[u8]) -> Result<(), RadioError> {
        self.send(command).await?;
        self.interrupts().await?;
        Ok(())
    }

    pub(crate) async fn read(&mut self, command: &[u8], response: &mut [u8]) -> Result<(), RadioError> {
        self.send(command).await?;
        self.response(response).await
    }

    /// Read the response to the preceding command.
    /// Read responses start with STAT and require a second NSS assertion after BUSY falls.
    async fn response(&mut self, response: &mut [u8]) -> Result<(), RadioError> {
        self.ready().await?;
        response.fill(0);
        self.spi
            .transfer_in_place(response)
            .await
            .map_err(|_| RadioError::SPI)?;
        if check_status(response)? != CmdStatus::Data {
            return Err(RadioError::InvalidRadioMode);
        }
        Ok(())
    }

    pub async fn version(&mut self) -> Result<(u8, u8), RadioError> {
        let mut frame = [0; 4];
        self.read(&cmd_system::get_version_req(), &mut frame).await?;
        Ok((frame[2], frame[3]))
    }

    pub(crate) async fn load_patch(&mut self) -> Result<(), RadioError> {
        const IMAGE: &[u8; 563 * 4] = include_bytes!("../vendor/lr2021-pram.bin");
        const BLOCK_BYTES: usize = 32 * 4;
        // GetVersion distinguishes the LR2021 ROM from the other LR20xx parts
        if self.version().await? != (1, 0x18) {
            return Err(RadioError::InvalidConfiguration);
        }
        let mut address = 0x801000u32;
        for block in IMAGE.chunks(BLOCK_BYTES) {
            let [_, a, b, c] = address.to_be_bytes();
            self.write_data(&[0x01, 0x04, a, b, c], block).await?;
            address += block.len() as u32;
        }
        self.write(&[0x01, 0x2d, 0]).await?;
        let mut response = [0; 10];
        self.read(&cmd_regmem::read_reg_mem32_req(0x800ff8, 2), &mut response)
            .await?;
        // Bits 23:8 of the second word identify the patch type and version (DS §22.3.2)
        if response[2..6] != IMAGE[..4] || response[7..9] != IMAGE[5..7] {
            return Err(RadioError::InvalidConfiguration);
        }
        Ok(())
    }

    pub(crate) async fn take_interrupts(&mut self) -> Result<Intr, RadioError> {
        let mut rsp = [0; 6];
        self.read(&cmd_system::get_and_clear_irq_req(), &mut rsp).await?;
        Ok(Intr::from_slice(&rsp[2..]))
    }

    /// Sticky oscillator, PLL and calibration errors reported by GetErrors
    pub async fn errors(&mut self) -> Result<u16, RadioError> {
        let mut rsp = [0; 4];
        self.read(&cmd_system::get_errors_req(), &mut rsp).await?;
        Ok(u16::from_be_bytes([rsp[2], rsp[3]]))
    }

    /// The packet type GetPacketType reports, with the values of SetPacketType (0 is LoRa)
    pub async fn packet_type(&mut self) -> Result<u8, RadioError> {
        let mut rsp = cmd_common::PacketTypeRsp::new();
        self.read(&cmd_common::get_packet_type_req(), rsp.as_mut()).await?;
        Ok(rsp.packet_type())
    }

    /// The 16-bit `Stat` word from GetStatus: command status, reset source and chip mode (DS §6.7.1).
    /// GetStatus clears the reset source.
    pub async fn status(&mut self) -> Result<u16, RadioError> {
        self.ready().await?;
        let mut frame = [0; 6];
        frame[..2].copy_from_slice(&cmd_system::get_status_req());
        self.spi
            .transfer_in_place(&mut frame)
            .await
            .map_err(|_| RadioError::SPI)?;
        Ok(u16::from_be_bytes([frame[0], frame[1]]))
    }

    /// GetLoraRxStats counters: received, CRC error, header error and false sync, in the DS §9.9.8 byte order
    pub async fn lora_rx_stats(&mut self) -> Result<[u16; 4], RadioError> {
        let mut rsp = [0; 10];
        self.read(&cmd_lora::get_lora_rx_stats_req(), &mut rsp).await?;
        Ok(core::array::from_fn(|i| {
            u16::from_be_bytes([rsp[2 + 2 * i], rsp[3 + 2 * i]])
        }))
    }

    /// The PA_LF OCP threshold level, register 0x00F40300 bits 24:19 (DS §23.7)
    pub async fn ocp_lf_level(&mut self) -> Result<u8, RadioError> {
        let mut rsp = [0; 6];
        self.read(&cmd_regmem::read_reg_mem32_req(0x00F4_0300, 1), &mut rsp)
            .await?;
        let word = u32::from_be_bytes([rsp[2], rsp[3], rsp[4], rsp[5]]);
        Ok(((word >> 19) & 0x3f) as u8)
    }

    /// Assign the event recorded by timestamp slot `index` (DS §7.3.6)
    pub async fn set_timestamp_source(
        &mut self,
        index: cmd_common::TimestampIndex,
        source: cmd_common::TimestampSource,
    ) -> Result<(), RadioError> {
        self.write(&cmd_common::set_timestamp_source_cmd(index, source)).await
    }

    /// HF clock ticks at 32 MHz from the slot `index` event to the NSS falling edge of the GetTimestampValue request
    /// (DS §7.3.7).
    pub async fn timestamp_value(&mut self, index: cmd_common::TimestampIndex) -> Result<u32, RadioError> {
        let mut rsp = cmd_common::TimestampValueRsp::new();
        self.read(&cmd_common::get_timestamp_value_req(index), rsp.as_mut())
            .await?;
        Ok(rsp.timestamp())
    }

    /// [`Self::timestamp_value`] with `clock` read after the BUSY check and after the request transaction, so the two
    /// readings bracket the NSS falling edge that ends the count.
    /// Returns the two readings and the ticks.
    pub async fn timestamp_value_bracketed(
        &mut self,
        index: cmd_common::TimestampIndex,
        mut clock: impl FnMut() -> u64,
    ) -> Result<(u64, u64, u32), RadioError> {
        self.ready().await?;
        let before = clock();
        self.spi
            .write(&cmd_common::get_timestamp_value_req(index))
            .await
            .map_err(|_| RadioError::SPI)?;
        let after = clock();
        let mut rsp = cmd_common::TimestampValueRsp::new();
        self.response(rsp.as_mut()).await?;
        Ok((before, after, rsp.timestamp()))
    }

    pub async fn standby(&mut self, mode: cmd_system::StandbyMode) -> Result<(), RadioError> {
        self.write(&cmd_system::set_standby_cmd(mode)).await
    }

    /// Enter sleep with RAM retention and the 32 kHz clock off, which leaves BUSY high until [`Self::wake`]
    pub async fn sleep(&mut self) -> Result<(), RadioError> {
        self.send(&cmd_system::set_sleep_cmd(false, 1)).await
    }

    /// Enter sleep without retention and with the 32 kHz clock off (DS §6.3.1).
    /// BUSY is high until [`Self::wake`] or a reset.
    pub async fn sleep_cold(&mut self) -> Result<(), RadioError> {
        self.send(&cmd_system::set_sleep_cmd(false, 0)).await
    }

    /// The frequency error of the last received packet in Hz, GetLoraPacketStatus bytes 8 to 10 as a signed 24-bit
    /// value (DS §9.9.9).
    pub async fn freq_offset_hz(&mut self) -> Result<i32, RadioError> {
        let mut rsp = [0; 11];
        self.read(&cmd_lora::get_lora_packet_status_req(), &mut rsp).await?;
        Ok(i32::from_be_bytes([rsp[8], rsp[9], rsp[10], 0]) >> 8)
    }

    pub async fn rssi(&mut self) -> Result<i16, RadioError> {
        let mut rsp = cmd_common::RssiInstRsp::new();
        self.read(&cmd_common::get_rssi_inst_req(), rsp.as_mut()).await?;
        Ok(-(rsp.rssi() as i16) / 2)
    }

    pub(crate) async fn packet_status(&mut self) -> Result<cmd_lora::LoraPacketStatusRsp, RadioError> {
        let mut rsp = cmd_lora::LoraPacketStatusRsp::new();
        self.read(&cmd_lora::get_lora_packet_status_req(), rsp.as_mut()).await?;
        Ok(rsp)
    }

    pub(crate) async fn replace_tx(&mut self, data: &[u8]) -> Result<(), RadioError> {
        if data.len() > u8::MAX as usize {
            return Err(RadioError::PayloadSizeUnexpected(data.len()));
        }
        self.write(&cmd_system::clear_tx_fifo_cmd()).await?;
        self.write_data(&[0, 2], data).await
    }

    async fn write_data(&mut self, header: &[u8], data: &[u8]) -> Result<(), RadioError> {
        self.ready().await?;
        self.spi
            .transaction(&mut [Operation::Write(header), Operation::Write(data)])
            .await
            .map_err(|_| RadioError::SPI)?;
        self.interrupts().await?;
        Ok(())
    }

    pub(crate) async fn rx_fifo_level(&mut self) -> Result<u16, RadioError> {
        let mut rsp = cmd_system::RxFifoLevelRsp::new();
        self.read(&cmd_system::get_rx_fifo_level_req(), rsp.as_mut()).await?;
        Ok(rsp.level())
    }

    pub(crate) async fn read_fifo(&mut self, data: &mut [u8]) -> Result<(), RadioError> {
        self.ready().await?;
        self.spi
            .transaction(&mut [Operation::Write(&[0, 1]), Operation::Read(data)])
            .await
            .map_err(|_| RadioError::SPI)?;
        self.interrupts().await?;
        Ok(())
    }
}

fn check_status(frame: &[u8]) -> Result<CmdStatus, RadioError> {
    let status = Status::from_slice(frame).cmd();
    match status {
        CmdStatus::Data | CmdStatus::Ok => Ok(status),
        _ => Err(RadioError::OpError(frame[0] >> 1 & 7)),
    }
}
