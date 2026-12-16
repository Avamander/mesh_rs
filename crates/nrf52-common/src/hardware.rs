//! SoC identity information from FICR and UICR.
//!
//! FICR is programmed at the factory, while UICR is programmed by the tool that flashes the
//! bootloader. These values cannot change while the node runs, so they are read once and retained.
//! [`FicrFacts`] exposes the register contents to both bring-up images and status views.

use embassy_nrf::pac;

/// The chip's 64-bit factory id, as the boards suffix a node name with. Two FICR words, low first
#[must_use]
pub fn device_id() -> [u8; 8] {
    let ficr = pac::FICR;
    let mut id = [0u8; 8];
    id[..4].copy_from_slice(&ficr.deviceid(0).read().to_le_bytes());
    id[4..].copy_from_slice(&ficr.deviceid(1).read().to_le_bytes());
    id
}

/// The factory's 48-bit device address, which the BLE identity address mixes with the node key.
///
/// DEVICEADDR is 48 bits over two words, the low one first, with only the low half of the second
/// word used.
#[must_use]
pub fn device_addr() -> [u8; 6] {
    let ficr = pac::FICR;
    let mut addr = [0u8; 6];
    addr[..4].copy_from_slice(&ficr.deviceaddr(0).read().to_le_bytes());
    addr[4..].copy_from_slice(&ficr.deviceaddr(1).read().to_le_bytes()[..2]);
    addr
}

/// Facts about this chip recorded in FICR and the MBR.
/// `u32::MAX` is the erased value that each of these registers reads when it was never programmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FicrFacts {
    /// INFO.PART: the part number written out in hex digits, so `0x52840` is an nRF52840
    pub part: u32,
    /// INFO.VARIANT: four ASCII characters, the first in the high byte
    pub variant: u32,
    /// INFO.PACKAGE
    pub package: u32,
    /// INFO.RAM and INFO.FLASH, both already in KiB
    pub ram_kb: u32,
    pub flash_kb: u32,
    /// CODEPAGESIZE: the flash erase granularity, which is the size one stored page occupies
    pub code_page_size: u32,
    /// DEVICEID, the 64-bit factory serial (`DEVICEID[1]` in the high word)
    pub device_id: u64,
    /// DEVICEADDR in wire order, and whether DEVICEADDRTYPE marks it random rather than an assigned
    /// public address.
    /// This is the factory address, which differs from the address a node with an identity advertises.
    pub device_addr: [u8; 6],
    pub device_addr_random: bool,
    /// UICR.NRFFW[0]: where the bootloader starts, which is the upper limit for an app image.
    /// Unprogrammed on a chip flashed without a bootloader.
    pub bootloader_addr: u32,
}

impl FicrFacts {
    #[must_use]
    pub fn read() -> FicrFacts {
        let ficr = pac::FICR;
        let info = ficr.info();
        FicrFacts {
            part: info.part().read().0,
            variant: info.variant().read(),
            package: info.package().read().0,
            ram_kb: info.ram().read().0,
            flash_kb: info.flash().read().0,
            code_page_size: ficr.codepagesize().read(),
            device_id: u64::from(ficr.deviceid(0).read()) | (u64::from(ficr.deviceid(1).read()) << 32),
            device_addr: device_addr(),
            device_addr_random: ficr.deviceaddrtype().read().deviceaddrtype()
                == pac::ficr::vals::Deviceaddrtype::Random,
            bootloader_addr: pac::UICR.nrffw(0).read(),
        }
    }

    /// Log the chip facts every board's bring-up reports, on the shared console.
    /// Each board reports its own flash contents after this, since only the layout differs.
    pub fn report(&self) {
        let addr = self.device_addr;
        defmt::info!(
            "nrf52 part {=u32:#x} variant {=u32:#x} ram {=u32} KiB flash {=u32} KiB page {=u32} B",
            self.part,
            self.variant,
            self.ram_kb,
            self.flash_kb,
            self.code_page_size
        );
        defmt::info!("device id {=u64:#018x}", self.device_id);
        defmt::info!(
            "device addr {=u8:02x}:{=u8:02x}:{=u8:02x}:{=u8:02x}:{=u8:02x}:{=u8:02x}",
            addr[5],
            addr[4],
            addr[3],
            addr[2],
            addr[1],
            addr[0]
        );
        defmt::info!("bootloader at {=u32:#x}", self.bootloader_addr);
    }
}
