//! Flash storage record for radio PHY calibration data
//!
//! Restoring saved calibration data at boot allows the radio PHY to perform a fast partial
//! calibration instead of a full calibration.
//! The record header validates magic, format version, and CRC-32 integrity before the payload is passed to the PHY
//! driver, which performs its own hardware and version checks and falls back to a full calibration if the data is
//! rejected.

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};
use mesh_core::proto::meshcore::vendor::Crc32;

const MAGIC: [u8; 4] = *b"MCPC";
const VERSION: u8 = 1;
/// magic(4) | version(1) | pad(3) | crc32(4 LE), ahead of the payload
const HEADER_LEN: usize = 12;

/// Result of reading a PHY calibration sector. Only [`Stored::Valid`] populates `payload`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// Valid calibration record matching the expected version and CRC-32
    Valid,
    /// Erased sector or unrecognised magic bytes
    Absent,
    /// Checksum mismatch, unsupported version, or flash read error
    Corrupt,
}

/// Reads the stored calibration record at `offset` into `payload`
pub fn read<F: ReadNorFlash>(flash: &mut F, offset: u32, payload: &mut [u8]) -> Stored {
    let mut header = [0u8; HEADER_LEN];
    if flash.read(offset, &mut header).is_err() {
        return Stored::Corrupt;
    }
    if header[..4] != MAGIC {
        return Stored::Absent;
    }
    if header[4] != VERSION {
        return Stored::Corrupt;
    }
    if flash.read(offset + HEADER_LEN as u32, payload).is_err() {
        payload.fill(0);
        return Stored::Corrupt;
    }
    let mut crc = Crc32::new();
    crc.write(payload);
    if crc.finish().to_le_bytes() != header[8..12] {
        payload.fill(0);
        return Stored::Corrupt;
    }
    Stored::Valid
}

/// Erases the sector at `offset` and writes `payload` with a magic, version, and CRC-32 header
pub fn write<F: NorFlash>(flash: &mut F, offset: u32, sector_size: u32, payload: &[u8]) -> bool {
    if HEADER_LEN + payload.len() > sector_size as usize {
        return false;
    }
    let mut crc = Crc32::new();
    crc.write(payload);
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(&MAGIC);
    header[4] = VERSION;
    header[8..12].copy_from_slice(&crc.finish().to_le_bytes());
    flash.erase(offset, offset + sector_size).is_ok()
        && flash.write(offset, &header).is_ok()
        && flash.write(offset + HEADER_LEN as u32, payload).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTOR: usize = 128;
    const PAYLOAD: [u8; 16] = [0xA5; 16];

    /// 1-sector RAM mock flash (erased reads as 0xFF)
    struct FakeFlash {
        page: [u8; SECTOR],
    }

    impl embedded_storage::nor_flash::ErrorType for FakeFlash {
        type Error = embedded_storage::nor_flash::NorFlashErrorKind;
    }

    impl ReadNorFlash for FakeFlash {
        const READ_SIZE: usize = 1;
        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            let at = offset as usize;
            bytes.copy_from_slice(&self.page[at..at + bytes.len()]);
            Ok(())
        }
        fn capacity(&self) -> usize {
            self.page.len()
        }
    }

    impl NorFlash for FakeFlash {
        const WRITE_SIZE: usize = 4;
        const ERASE_SIZE: usize = SECTOR;
        fn erase(&mut self, _from: u32, _to: u32) -> Result<(), Self::Error> {
            self.page = [0xFF; SECTOR];
            Ok(())
        }
        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            let at = offset as usize;
            self.page[at..at + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
    }

    /// Sector contents at boot
    #[derive(Clone, Copy)]
    enum Sector {
        Erased,
        Written,
        /// Written, then one byte of it rots
        Rotted(usize),
    }

    fn sector(kind: Sector) -> FakeFlash {
        let mut flash = FakeFlash { page: [0xFF; SECTOR] };
        if matches!(kind, Sector::Written | Sector::Rotted(_)) {
            assert!(
                write(&mut flash, 0, SECTOR as u32, &PAYLOAD),
                "the write reached the flash"
            );
        }
        if let Sector::Rotted(at) = kind {
            flash.page[at] ^= 0xFF;
        }
        flash
    }

    /// Only a payload that is present, complete, and in the format this build reads reaches the PHY
    #[test]
    fn read_outcomes() {
        let cases: [(&str, Sector, usize, Stored); 5] = [
            (
                "a calibration this chip stored",
                Sector::Written,
                PAYLOAD.len(),
                Stored::Valid,
            ),
            (
                "a chip that has never calibrated",
                Sector::Erased,
                PAYLOAD.len(),
                Stored::Absent,
            ),
            (
                "a record a later build wrote",
                Sector::Rotted(4),
                PAYLOAD.len(),
                Stored::Corrupt,
            ),
            (
                "a PHY requesting a longer payload",
                Sector::Written,
                PAYLOAD.len() + 4,
                Stored::Corrupt,
            ),
            (
                "a rotted payload byte",
                Sector::Rotted(HEADER_LEN + 3),
                PAYLOAD.len(),
                Stored::Corrupt,
            ),
        ];
        for (what, kind, len, expected) in cases {
            let mut flash = sector(kind);
            let mut payload = [0u8; PAYLOAD.len() + 4];
            let payload = &mut payload[..len];
            assert_eq!(read(&mut flash, 0, payload), expected, "{what}");
            if expected == Stored::Valid {
                assert_eq!(payload, PAYLOAD, "{what}: the payload comes back whole");
            } else {
                assert_ne!(payload, PAYLOAD, "{what}: nothing is passed to the PHY");
            }
        }
    }
}
