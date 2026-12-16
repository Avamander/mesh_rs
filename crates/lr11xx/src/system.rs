//! LR11xx system configuration, status, buffer access, interrupt, and power-management commands

use crate::{
    Lr11xx, Result,
    ops::{self, Opcode, Status},
};
use embedded_hal::digital::InputPin;
use embedded_hal_async::{
    digital::Wait,
    spi::{self, SpiDevice},
};

impl<S: SpiDevice<u8>, B: InputPin + Wait> Lr11xx<S, B> {
    /// Returns the stat1 and stat2 status flags and the interrupt flags, then clears stat2 ResetStatus
    pub async fn status(&mut self) -> Result<(Status, ops::Interrupt)> {
        let mut ret = [0; 6];
        let op = Opcode::GetStatus.raw_value().to_be_bytes();
        self.transaction(&mut [spi::Operation::Transfer(&mut ret, &op)]).await?;
        let status = Status::new_with_raw_value(u16::from_be_bytes([ret[0], ret[1]]));
        let interrupt = u32::from_be_bytes(ret[2..].try_into().unwrap());
        Ok((status, ops::Interrupt::new_with_raw_value(interrupt)))
    }

    /// returns the version of the LR1110
    pub async fn version(&mut self) -> Result<ops::Version> {
        self.cmd(Opcode::GetVersion).await?;
        let mut data = [0; 4];
        self.read(&mut data).await?;
        Ok(ops::Version::new_with_raw_value(u32::from_be_bytes(data)))
    }

    /// Returns the error flags raised since the last ClearErrors or since startup
    pub async fn errors(&mut self) -> Result<ops::ErrorStat> {
        self.cmd(Opcode::GetErrors).await?;
        let mut data = [0; 2];
        self.read(&mut data).await?;
        Ok(ops::ErrorStat::new_with_raw_value(u16::from_be_bytes(data)))
    }

    /// Clears every pending error flag, since they cannot be cleared individually
    pub async fn clear_errors(&mut self) -> Result<Status> {
        self.cmd(Opcode::ClearErrors).await
    }

    /// writes a block of bytes into the radio TX buffer
    pub async fn write_buffer8(&mut self, data: &[u8]) -> Result<Status> {
        debug_assert!(data.len() <= 255);
        self.write(Opcode::WriteBuffer8, data).await
    }

    /// Reads a block of bytes from the radio RX buffer at the given offset.
    /// The RX buffer is a ring buffer.
    pub async fn read_buffer8(&mut self, offset: u8, data: &mut [u8]) -> Result<Status> {
        debug_assert!(data.len() <= 255);
        let status = self.write(Opcode::ReadBuffer8, &[offset, data.len() as _]).await?;
        self.read(data).await?;
        Ok(status)
    }

    /// Writes zeroes over the whole radio RX buffer, so a read cannot return the previous packet
    pub async fn clear_rx_buffer(&mut self) -> Result<Status> {
        self.cmd(Opcode::ClearRxBuffer).await
    }

    pub async fn chip_eui(&mut self) -> Result<[u8; 8]> {
        self.cmd(Opcode::GetChipEui).await?;
        let mut data = [0; 8];
        self.read(&mut data).await?;
        Ok(data)
    }

    /// configures which interrupt signal should be activated on the DIO9 and/or DIO11 interrupt pin (referred to as IRQ
    /// pin 1 and/or 2).
    pub async fn set_dio_irq(
        &mut self,
        irq1: ops::Interrupt, // dio9
        irq2: ops::Interrupt, // dio11
    ) -> Result<Status> {
        self.write_data(
            Opcode::SetDioIrqParams,
            &irq1.raw_value().to_be_bytes(),
            &irq2.raw_value().to_be_bytes(),
        )
        .await
    }

    /// clears the selected interrupt signals by writing a 1 in the respective bit
    pub async fn clear_irq(&mut self, clear: ops::Interrupt) -> Result<Status> {
        self.write(Opcode::ClearIrq, &clear.raw_value().to_be_bytes()).await
    }

    /// Each Cfg bit corresponds to the state of the RFSW output for that particular mode
    pub async fn set_dio_as_rf_switch(&mut self, cfg: ops::RfSwitchConfig) -> Result<Status> {
        self.write(Opcode::SetDioAsRfSwitch, &cfg.raw_value().to_be_bytes())
            .await
    }

    /// Enables pull-ups or pull-downs on the configured RF switch and IRQ DIOs so they hold the switch state through
    /// sleep without being driven.
    /// The direction follows the DIO state in config RC mode, and wake-up restores push/pull and drops the pulls.
    pub async fn drive_dio_in_sleep_mode(&mut self, enable: bool) -> Result<Status> {
        self.write(Opcode::DriveDioInSleepMode, &[enable as u8]).await
    }

    /// Automatically switch on the DC-DC converter.
    /// Only works in Standby RC mode, otherwise the next GetStatus reports CMD_FAIL.
    pub async fn set_reg_mode(&mut self, auto: bool) -> Result<Status> {
        self.write(Opcode::SetRegMode, &[auto as _]).await
    }

    /// Configures the 32kHz source
    pub async fn config_lf_clock(&mut self, config: ops::LfClkConfig) -> Result<Status> {
        self.write(Opcode::ConfigLfClock, &config.raw_value().to_be_bytes())
            .await
    }

    /// Configures the chip for a connected TCXO
    pub async fn set_tcxo_mode(&mut self, tcxo_mode: ops::TcxoMode) -> Result<Status> {
        self.write(Opcode::SetTcxoMode, &tcxo_mode.raw_value().to_be_bytes())
            .await
    }

    /// triggers a restart of the LR1110 firmware
    pub async fn reboot(&mut self, stay_in_bootloader: bool) -> Result<Status> {
        self.write(Opcode::Reboot, &[if stay_in_bootloader { 3 } else { 0 }])
            .await
    }

    /// puts the device in Powerdown or Sleep mode, and configures the timeout for automatic wake-up
    ///
    /// BUSY stays high throughout sleep, so the frame is accepted but the usual trailing wait is skipped, otherwise it
    /// could never complete.
    pub async fn set_sleep(&mut self, sleep: ops::Sleep) -> Result<Status> {
        self.write_no_wait(Opcode::SetSleep, &sleep.raw_value().to_be_bytes())
            .await
    }

    /// calibrates the requested blocks defined by the CalibParams parameter
    pub async fn calibrate(&mut self, calibrate: ops::Calibrate) -> Result<Status> {
        self.write(Opcode::Calibrate, &calibrate.raw_value().to_be_bytes())
            .await
    }

    /// Image calibration over the band's frequency range on the RFI_N/P_LF sub-GHz path
    pub async fn calib_image(&mut self, band: ops::Band) -> Result<Status> {
        self.write(Opcode::CalibImage, &band.freq()).await
    }

    /// sets the device in standby mode with the chosen 32MHz oscillator
    ///
    /// • 0x00: Selects internal RC oscillator (Standby RC mode) • 0x01: Selects external Xtal/TCXO oscillator (Standby
    /// Xosc mode).
    pub async fn standby(&mut self, xosc: bool) -> Result<Status> {
        self.write(Opcode::SetStandby, &[xosc as _]).await
    }
}
