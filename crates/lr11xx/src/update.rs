//! LR11xx transceiver image selection and the program memory update sequence of AN1200.57.
//!
//! Only images accepted by the factory bootloader V1 are ever selected or written.
//! Bootloader V2 prevents rollback, so the bootloader updater and the images that require V2 are excluded.

use crate::{Error, Lr11xx, bootloader::CHUNK_BYTES, ops::UseCase};
use embedded_hal::digital::InputPin;
use embedded_hal_async::{delay::DelayNs, digital::Wait, spi::SpiDevice};

/// Largest transceiver image in bytes, above the 245280 bytes of the largest V1 image
pub const IMAGE_MAX: u32 = 300 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Debug, defmt::Format)]
pub enum Chip {
    Lr1110,
    Lr1120,
    Lr1121,
}

impl Chip {
    /// Chip of a transceiver image use case, `None` for the bootloader
    pub fn from_use_case(use_case: UseCase) -> Option<Self> {
        match use_case {
            UseCase::Lr1110 => Some(Self::Lr1110),
            UseCase::Lr1120 => Some(Self::Lr1120),
            UseCase::Lr1121 => Some(Self::Lr1121),
            UseCase::Bootloader => None,
        }
    }

    /// Chip of a bootloader version, V1 or V2
    pub fn from_bootloader(bootloader: u16) -> Option<Self> {
        match bootloader {
            0x6500 | 0x1001 => Some(Self::Lr1110),
            0x2000 | 0x2001 => Some(Self::Lr1120),
            0x2100 | 0x2101 => Some(Self::Lr1121),
            _ => None,
        }
    }

    /// Lower-case part name, as used in image file names
    pub fn name(self) -> &'static str {
        match self {
            Self::Lr1110 => "lr1110",
            Self::Lr1120 => "lr1120",
            Self::Lr1121 => "lr1121",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Lr1110, Self::Lr1120, Self::Lr1121]
            .into_iter()
            .find(|chip| chip.name() == name)
    }

    /// Bootloader V1 version and the transceiver images it accepts (SWTL001 compatibility matrix)
    fn v1(self) -> (u16, &'static [u16]) {
        match self {
            Self::Lr1110 => (0x6500, &[0x0307, 0x0308, 0x0401]),
            Self::Lr1120 => (0x2000, &[0x0101, 0x0102, 0x0201]),
            Self::Lr1121 => (0x2100, &[0x0101, 0x0102, 0x0103]),
        }
    }

    /// Factory bootloader V1 version
    pub fn bootloader_v1(self) -> u16 {
        self.v1().0
    }

    /// First transceiver image with `CryptoCheckEncryptedFirmwareImage` (AN1200.57 2.2)
    fn image_check_since(self) -> u16 {
        match self {
            Self::Lr1110 => 0x0308,
            Self::Lr1120 | Self::Lr1121 => 0x0102,
        }
    }

    /// Whether a chip running transceiver image `running` can check an image before it is erased
    pub fn has_image_check(self, running: u16) -> bool {
        running >= self.image_check_since()
    }

    /// Whether transceiver image `image` is newer than every image accepted by bootloader V1, so it runs on bootloader
    /// V2.
    /// Bootloader V2 prevents rollback, so an older image runs on bootloader V1.
    pub fn runs_on_bootloader_v2(self, image: u16) -> bool {
        self.v1().1.iter().all(|&accepted| image > accepted)
    }

    /// Whether `bootloader` accepts transceiver image `image`, which holds only for bootloader V1
    pub fn accepts(self, bootloader: u16, image: u16) -> bool {
        let (v1, images) = self.v1();
        bootloader == v1 && images.contains(&image)
    }
}

/// Returns the newest of `offered` that bootloader V1 accepts and that is newer than `running`
pub fn select(chip: Chip, running: u16, offered: impl IntoIterator<Item = u16>) -> Option<u16> {
    offered
        .into_iter()
        .filter(|&image| image > running && chip.accepts(chip.bootloader_v1(), image))
        .max()
}

/// Encrypted transceiver image read in chunks at increasing offsets
#[allow(async_fn_in_trait, reason = "one implementor per build, never boxed")]
#[allow(
    clippy::len_without_is_empty,
    reason = "the update rejects an empty image by its length"
)]
pub trait ImageSource {
    type Error;

    /// Image length in bytes, a multiple of 4
    fn len(&self) -> u32;

    /// Fills `chunk` with the image bytes at `offset`
    async fn read(&mut self, offset: u32, chunk: &mut [u8]) -> Result<(), Self::Error>;
}

impl ImageSource for &[u8] {
    type Error = core::convert::Infallible;

    fn len(&self) -> u32 {
        <[u8]>::len(self) as u32
    }

    async fn read(&mut self, offset: u32, chunk: &mut [u8]) -> Result<(), Self::Error> {
        let start = offset as usize;
        if let Some(data) = self.get(start..start + chunk.len()) {
            chunk.copy_from_slice(data);
        }
        Ok(())
    }
}

/// Offsets and lengths of the commands that carry an image of `len` bytes, the last one shorter than
/// [`CHUNK_BYTES`] when `len` is not a multiple of it.
pub fn chunks(len: u32) -> impl Iterator<Item = (u32, usize)> {
    (0..len)
        .step_by(CHUNK_BYTES)
        .map(move |offset| (offset, (len - offset).min(CHUNK_BYTES as u32) as usize))
}

#[derive(Debug, defmt::Format)]
pub enum UpdateError<E> {
    /// The image is empty, longer than [`IMAGE_MAX`] or its length is not a multiple of 4
    Length,
    /// The chip reports a transceiver image for another chip, or an unknown bootloader
    WrongChip,
    /// The bootloader does not accept the target image
    Rejected { bootloader: u16 },
    /// The image check of the running transceiver image failed
    CheckFailed,
    /// A radio command failed at the named step
    Radio { step: Step, error: Error },
    /// The image source failed at `offset`
    Source { offset: u32, error: E },
    /// The chip stayed in the bootloader after the final reboot, so the image signature did not verify
    NotStarted,
    /// The chip started another transceiver image than the target
    Version { found: u16 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, defmt::Format)]
pub enum Step {
    Version,
    Check,
    EnterBootloader,
    Erase,
    Write { offset: u32 },
    Reboot,
}

fn radio<E>(step: Step) -> impl FnOnce(Error) -> UpdateError<E> {
    move |error| UpdateError::Radio { step, error }
}

/// Runs `CryptoCheckEncryptedFirmwareImage` over `source` on a chip in transceiver mode, which leaves the program
/// memory untouched (AN1200.57 2.2).
pub async fn check<S, B, I>(dev: &mut Lr11xx<S, B>, source: &mut I) -> Result<(), UpdateError<I::Error>>
where
    S: SpiDevice<u8>,
    B: InputPin + Wait,
    I: ImageSource,
{
    let len = source.len();
    if len == 0 || !len.is_multiple_of(4) || len > IMAGE_MAX {
        return Err(UpdateError::Length);
    }
    let mut buf = [0; CHUNK_BYTES];
    for (offset, size) in chunks(len) {
        let chunk = &mut buf[..size];
        source
            .read(offset, chunk)
            .await
            .map_err(|error| UpdateError::Source { offset, error })?;
        dev.check_image_chunk(offset, chunk).await.map_err(radio(Step::Check))?;
    }
    match dev.check_image_result().await.map_err(radio(Step::Check))? {
        true => Ok(()),
        false => Err(UpdateError::CheckFailed),
    }
}

/// Writes transceiver image `image` of `chip` from `source` (AN1200.57 2.5 to 2.8).
///
/// A chip found in the bootloader is updated without a reboot first, so an interrupted update can be repeated.
/// Nothing is erased unless the bootloader accepts the image.
/// A failure after the erase leaves the chip in the bootloader.
pub async fn flash<S, B, D, I>(
    dev: &mut Lr11xx<S, B>,
    delay: &mut D,
    source: &mut I,
    chip: Chip,
    image: u16,
) -> Result<(), UpdateError<I::Error>>
where
    S: SpiDevice<u8>,
    B: InputPin + Wait,
    D: DelayNs,
    I: ImageSource,
{
    let len = source.len();
    if len == 0 || !len.is_multiple_of(4) || len > IMAGE_MAX {
        return Err(UpdateError::Length);
    }
    let version = dev.version().await.map_err(radio(Step::Version))?;
    let bootloader = match version.use_case() {
        Ok(UseCase::Bootloader) => version.fw(),
        Ok(use_case) if Chip::from_use_case(use_case) == Some(chip) => dev
            .enter_bootloader(delay)
            .await
            .map_err(radio(Step::EnterBootloader))?,
        _ => return Err(UpdateError::WrongChip),
    };
    if Chip::from_bootloader(bootloader) != Some(chip) {
        return Err(UpdateError::WrongChip);
    }
    if !chip.accepts(bootloader, image) {
        return Err(UpdateError::Rejected { bootloader });
    }
    dev.erase_flash(delay).await.map_err(radio(Step::Erase))?;
    let mut buf = [0; CHUNK_BYTES];
    for (offset, size) in chunks(len) {
        let chunk = &mut buf[..size];
        source
            .read(offset, chunk)
            .await
            .map_err(|error| UpdateError::Source { offset, error })?;
        dev.write_flash_encrypted(offset, chunk)
            .await
            .map_err(radio(Step::Write { offset }))?;
    }
    dev.bootloader_reboot(delay, false).await.map_err(radio(Step::Reboot))?;
    let started = dev.version().await.map_err(radio(Step::Version))?;
    match started.use_case() {
        Ok(UseCase::Bootloader) => Err(UpdateError::NotStarted),
        Ok(use_case) if Chip::from_use_case(use_case) != Some(chip) => Err(UpdateError::WrongChip),
        Err(_) => Err(UpdateError::WrongChip),
        Ok(_) if started.fw() != image => Err(UpdateError::Version { found: started.fw() }),
        Ok(_) => Ok(()),
    }
}
