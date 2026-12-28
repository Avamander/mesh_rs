//! LR11xx bootloader and image check commands for program memory updates (AN1200.57).
//!
//! Image data is passed in SPI wire order, which is the byte order of Semtech's `.bin` files: big-endian 32-bit words.

use crate::{
    Error, Lr11xx, Result,
    ops::{Opcode, UseCase},
};
use embedded_hal::digital::InputPin;
use embedded_hal_async::{delay::DelayNs, digital::Wait, spi::SpiDevice};

/// Image bytes per `WriteFlashEncrypted` or `CryptoCheckEncryptedFirmwareImage` command, 64 words
pub const CHUNK_BYTES: usize = 256;

/// `EraseFlash` holds BUSY high for just under 2.5 s (AN1200.57 2.6), so the limit has 2.5 s of margin
const ERASE_LIMIT_MS: u32 = 5_000;

/// Boot time limit after a reboot, covering the image signature check
const BOOT_LIMIT_MS: u32 = 1_000;

/// BUSY polling interval while waiting on a long command
const POLL_MS: u32 = 5;

impl<S: SpiDevice<u8>, B: InputPin + Wait> Lr11xx<S, B> {
    /// Polls BUSY until it is low, returning `Error::Timeout` after `limit_ms`
    async fn wait_limited<D: DelayNs>(&mut self, delay: &mut D, limit_ms: u32) -> Result<()> {
        let mut waited = 0;
        while self.busy()? {
            if waited >= limit_ms {
                return Err(Error::Timeout);
            }
            delay.delay_ms(POLL_MS).await;
            waited += POLL_MS;
        }
        Ok(())
    }

    /// Returns the bootloader version, or `Error::Bootloader` when the chip runs a transceiver image
    pub async fn bootloader_version(&mut self) -> Result<u16> {
        let version = self.version().await?;
        if version.use_case() != Ok(UseCase::Bootloader) {
            return Err(Error::Bootloader);
        }
        Ok(version.fw())
    }

    /// Reboots a chip running a transceiver image, into the bootloader if `stay_in_bootloader` is set.
    /// A chip with BUSY high may be asleep, so it is woken first.
    pub async fn reboot<D: DelayNs>(&mut self, delay: &mut D, stay_in_bootloader: bool) -> Result<()> {
        if self.busy()? {
            self.wake_no_wait().await?;
            delay.delay_ms(1).await;
            self.wait_limited(delay, BOOT_LIMIT_MS).await?;
        }
        // The status describes the command before the reboot, so an error in it does not skip the wait
        let status = self
            .write_no_wait(Opcode::Reboot, &[if stay_in_bootloader { 3 } else { 0 }])
            .await;
        delay.delay_ms(1).await;
        self.wait_limited(delay, BOOT_LIMIT_MS).await?;
        status.map(|_| ())
    }

    /// Reboots a chip running a transceiver image into the bootloader and returns the bootloader version
    pub async fn enter_bootloader<D: DelayNs>(&mut self, delay: &mut D) -> Result<u16> {
        self.reboot(delay, true).await?;
        self.bootloader_version().await
    }

    /// Erases the program memory, which takes just under 2.5 s
    pub async fn erase_flash<D: DelayNs>(&mut self, delay: &mut D) -> Result<()> {
        self.write_no_wait(Opcode::BlEraseFlash, &[]).await?;
        // BUSY rises after NSS, so a poll in the same instant would read the erase as finished
        delay.delay_ms(1).await;
        self.wait_limited(delay, ERASE_LIMIT_MS).await
    }

    /// Writes up to [`CHUNK_BYTES`] of an encrypted image at `offset`, which the chip decrypts and programs in about
    /// 3.6 ms before BUSY falls.
    pub async fn write_flash_encrypted(&mut self, offset: u32, data: &[u8]) -> Result<()> {
        debug_assert!(data.len() <= CHUNK_BYTES && data.len().is_multiple_of(4));
        self.write_data(Opcode::BlWriteFlashEncrypted, &offset.to_be_bytes(), data)
            .await?;
        Ok(())
    }

    /// Reboots from the bootloader, starting the image when its signature verifies unless `stay_in_bootloader` is set
    pub async fn bootloader_reboot<D: DelayNs>(&mut self, delay: &mut D, stay_in_bootloader: bool) -> Result<()> {
        self.write_no_wait(Opcode::BlReboot, &[if stay_in_bootloader { 3 } else { 0 }])
            .await?;
        delay.delay_ms(1).await;
        self.wait_limited(delay, BOOT_LIMIT_MS).await
    }

    /// Sends up to [`CHUNK_BYTES`] of an encrypted image at `offset` to the image check of a chip in transceiver mode
    pub async fn check_image_chunk(&mut self, offset: u32, data: &[u8]) -> Result<()> {
        debug_assert!(data.len() <= CHUNK_BYTES && data.len().is_multiple_of(4));
        self.write_data(Opcode::CryptoCheckEncryptedFirmwareImage, &offset.to_be_bytes(), data)
            .await?;
        Ok(())
    }

    /// Returns whether the image sent through [`Self::check_image_chunk`] passed the check
    pub async fn check_image_result(&mut self) -> Result<bool> {
        self.cmd(Opcode::CryptoGetCheckEncryptedFirmwareImageResult).await?;
        let mut data = [0];
        self.read(&mut data).await?;
        // 1 is a passed check and 0 a failed one (LR1110 UM Table 11-30), so a floating MISO reading 0xFF fails
        Ok(data[0] == 1)
    }
}
