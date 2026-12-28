//! LR11xx radio service boot: program memory updates with the radio task stopped.
//!
//! A service boot starts when the retained service request is set, or when the chip reports the bootloader use case
//! at bring-up because an earlier update was interrupted.
//! The request is cleared as the service boot starts, so a crash returns the next boot to normal operation.
//! The image comes either from the resource server, fetched and verified by the updates task into one buffer, or
//! from `meshcore-companion` over the companion file transfer, written to the chip as it arrives.
//! The outcome is stored in the retained record and logged once by the next boot.
//! A recovery service boot never reboots after a failure, since the chip stays in the bootloader and the next boot
//! would repeat the attempt, so it waits and tries again.

use alloc::boxed::Box;
use core::cell::Cell;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_time::{Delay, Duration, Timer, with_timeout};
use embedded_hal::digital::InputPin;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::spi::SpiDevice;
use lr11xx::Lr11xx;
pub use lr11xx::bootloader::CHUNK_BYTES;
pub use lr11xx::ops::{UseCase, Version};
use lr11xx::update::{self, ImageSource, UpdateError};
pub use lr11xx::update::{Chip, IMAGE_MAX};
use sha2::{Digest, Sha256};

/// Retained record length in bytes, which fits the 12 bytes left in the T1000-E retained region
pub const RECORD_LEN: usize = 8;

const MAGIC: [u8; 2] = *b"RS";

/// Limit of a requested service boot that has not erased the chip
const REQUEST_LIMIT: Duration = Duration::from_secs(600);

/// Longest gap between companion chunks before the transfer counts as stopped
const STREAM_IDLE_LIMIT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq, Debug, defmt::Format)]
pub enum Source {
    /// Newest image listed in the signed resource manifest
    Server,
    /// Image sent by `meshcore-companion radio-firmware`
    Companion,
}

/// Image named by `radio firmware receive`, with its length and SHA-256
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Announced {
    pub image: u16,
    pub bytes: u32,
    pub sha256: [u8; 32],
}

/// Service request for the next boot.
/// A companion service boot waits for the host to repeat `radio firmware receive`, so the record stays small.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request {
    Server,
    Companion,
}

impl Request {
    pub fn source(&self) -> Source {
        match self {
            Self::Server => Source::Server,
            Self::Companion => Source::Companion,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, defmt::Format)]
pub enum Reason {
    /// The resource server or the manifest could not be reached within the service boot limit
    Unreachable,
    /// The manifest lists no newer image for the chip
    NoImage,
    /// The received image does not match its announced SHA-256
    Digest,
    /// `CryptoCheckEncryptedFirmwareImage` failed on the running image
    Check,
    /// The bootloader does not accept the image, detail is the bootloader version
    Rejected,
    /// The chip reports a different part than the image expects
    WrongChip,
    /// A radio command failed
    Radio,
    /// The image transfer stopped before its end
    Interrupted,
    /// The image signature did not verify, so the chip stayed in the bootloader
    NotStarted,
    /// The chip started another image version, detail is that version
    Version,
    /// The signed manifest failed verification or could not be parsed
    Manifest,
    /// The image buffer could not be claimed, or the image length is invalid
    Memory,
    /// `meshcore-companion` sent no image within the service boot limit
    Abandoned,
}

impl Reason {
    const ALL: [Self; 13] = [
        Self::Unreachable,
        Self::NoImage,
        Self::Digest,
        Self::Check,
        Self::Rejected,
        Self::WrongChip,
        Self::Radio,
        Self::Interrupted,
        Self::NotStarted,
        Self::Version,
        Self::Manifest,
        Self::Memory,
        Self::Abandoned,
    ];

    fn code(self) -> u8 {
        self as u8 + 2
    }

    fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|reason| reason.code() == code)
    }

    /// Whether repeating the update cannot succeed with the same chip and image
    fn permanent(self) -> bool {
        matches!(self, Self::Rejected | Self::WrongChip)
    }

    /// Log text for the condition and the next step
    pub fn text(self) -> &'static str {
        match self {
            Self::Unreachable => "resource server unreachable. Check the network and run radio firmware update again.",
            Self::NoImage => "no newer image published for this chip",
            Self::Digest => "received image does not match its SHA-256. Run the update again.",
            Self::Check => "image check failed on the chip, nothing was erased",
            Self::Rejected => "bootloader does not accept the image, nothing was erased",
            Self::WrongChip => "image is for another chip, nothing was erased",
            Self::Radio => "radio command failed. Run the update again.",
            Self::Interrupted => "image transfer stopped. Run the update again.",
            Self::NotStarted => "image signature did not verify, the chip is in the bootloader. Run the update again.",
            Self::Version => "chip started another image version",
            Self::Manifest => "resource manifest failed verification, nothing was erased",
            Self::Memory => "image does not fit in memory or its length is invalid, nothing was erased",
            Self::Abandoned => "no image arrived from meshcore-companion, nothing was erased",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, defmt::Format)]
pub enum Outcome {
    Installed { chip: Chip, image: u16 },
    Failed { reason: Reason, detail: u16 },
}

/// Service request and outcome in the board's reset-surviving RAM
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
struct Record {
    request: Option<Request>,
    outcome: Option<Outcome>,
}

fn chip_code(chip: Chip) -> u8 {
    match chip {
        Chip::Lr1110 => 1,
        Chip::Lr1120 => 2,
        Chip::Lr1121 => 3,
    }
}

fn chip_from_code(code: u8) -> Option<Chip> {
    [Chip::Lr1110, Chip::Lr1120, Chip::Lr1121]
        .into_iter()
        .find(|&chip| chip_code(chip) == code)
}

fn check_byte(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0x5a, |acc, b| acc ^ b)
}

impl Record {
    /// Layout: magic, request kind, outcome code, image or outcome detail, chip, check byte
    fn encode(&self) -> [u8; RECORD_LEN] {
        let mut out = [0; RECORD_LEN];
        out[..2].copy_from_slice(&MAGIC);
        out[2] = match self.request {
            None => 0,
            Some(Request::Server) => 1,
            Some(Request::Companion) => 2,
        };
        match self.outcome {
            None => {}
            Some(Outcome::Installed { chip, image }) => {
                out[3] = 1;
                out[4..6].copy_from_slice(&image.to_be_bytes());
                out[6] = chip_code(chip);
            }
            Some(Outcome::Failed { reason, detail }) => {
                out[3] = reason.code();
                out[4..6].copy_from_slice(&detail.to_be_bytes());
            }
        }
        out[RECORD_LEN - 1] = check_byte(&out[..RECORD_LEN - 1]);
        out
    }

    fn decode(bytes: &[u8; RECORD_LEN]) -> Self {
        if bytes[..2] != MAGIC || bytes[RECORD_LEN - 1] != check_byte(&bytes[..RECORD_LEN - 1]) {
            return Self::default();
        }
        let word = u16::from_be_bytes([bytes[4], bytes[5]]);
        let request = match bytes[2] {
            1 => Some(Request::Server),
            2 => Some(Request::Companion),
            _ => None,
        };
        let outcome = match bytes[3] {
            0 => None,
            1 => chip_from_code(bytes[6]).map(|chip| Outcome::Installed { chip, image: word }),
            code => Reason::from_code(code).map(|reason| Outcome::Failed { reason, detail: word }),
        };
        Self { request, outcome }
    }
}

type Store = Mutex<CriticalSectionRawMutex, Cell<Option<(fn() -> [u8; RECORD_LEN], fn(&[u8; RECORD_LEN]))>>>;

/// Reader and writer of the retained record in the chip crate
static STORE: Store = Mutex::new(Cell::new(None));

/// Install the chip crate's retained record reader and writer, once at boot before the radio bring-up
pub fn install(load: fn() -> [u8; RECORD_LEN], save: fn(&[u8; RECORD_LEN])) {
    STORE.lock(|slot| slot.set(Some((load, save))));
}

fn read() -> Record {
    STORE
        .lock(Cell::get)
        .map(|(load, _)| Record::decode(&load()))
        .unwrap_or_default()
}

fn write(record: Record) {
    if let Some((_, save)) = STORE.lock(Cell::get) {
        save(&record.encode());
    }
}

/// Store a service request for the next boot, returning `false` when the board has no retained record
pub fn request(request: Request) -> bool {
    if STORE.lock(Cell::get).is_none() {
        return false;
    }
    write(Record {
        request: Some(request),
        outcome: None,
    });
    true
}

/// Take the stored service request, clearing it so a crash during the service boot returns to normal operation
pub fn take_request() -> Option<Request> {
    let record = read();
    if record.request.is_some() {
        write(Record {
            request: None,
            ..record
        });
    }
    record.request
}

/// Take the outcome of the last service boot, clearing it so it is logged once
pub fn take_outcome() -> Option<Outcome> {
    let record = read();
    if record.outcome.is_some() {
        write(Record {
            outcome: None,
            ..record
        });
    }
    record.outcome
}

fn store_outcome(outcome: Outcome) {
    write(Record {
        request: None,
        outcome: Some(outcome),
    });
}

/// Log the outcome of the last service boot, once at the next boot
pub fn log_outcome() {
    match take_outcome() {
        Some(Outcome::Installed { chip, image }) => {
            defmt::info!("radio firmware: {=str} {=u16:#06x} installed", chip.name(), image);
        }
        Some(Outcome::Failed { reason, detail: 0 }) => {
            defmt::warn!("radio firmware update failed: {=str}", reason.text());
        }
        Some(Outcome::Failed { reason, detail }) => {
            defmt::warn!(
                "radio firmware update failed ({=u16:#06x}): {=str}",
                detail,
                reason.text()
            );
        }
        None => {}
    }
}

/// Chip and image state of a running service boot
#[derive(Clone, Copy, PartialEq, Eq, Debug, defmt::Format)]
pub struct Want {
    pub chip: Chip,
    /// Running transceiver image, `None` when the chip is in the bootloader
    pub running: Option<u16>,
    pub source: Source,
    /// Started by a command and limited to [`REQUEST_LIMIT`], otherwise a recovery of a chip in the bootloader
    pub requested: bool,
}

static WANT: Mutex<CriticalSectionRawMutex, Cell<Option<Want>>> = Mutex::new(Cell::new(None));

/// State of the running service boot, read by the updates task and the companion file transfer
pub fn wanted() -> Option<Want> {
    WANT.lock(Cell::get)
}

/// Signalled when a service boot sets [`wanted`]
static STARTED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Wait for a service boot to set [`wanted`], for the updates task that starts before the radio bring-up
pub async fn started() {
    STARTED.wait().await;
}

/// `GetVersion` reply read at bring-up
static VERSION: Mutex<CriticalSectionRawMutex, Cell<Option<Version>>> = Mutex::new(Cell::new(None));

/// Store the `GetVersion` reply read at bring-up, for the `radio firmware` console report
pub fn set_radio_version(version: Version) {
    VERSION.lock(|slot| slot.set(Some(version)));
}

/// `GetVersion` reply read at bring-up, `None` before the bring-up read it
pub fn radio_version() -> Option<Version> {
    VERSION.lock(Cell::get)
}

/// Chip of a `GetVersion` reply and its running transceiver image, `None` for the image when the chip is in the
/// bootloader.
pub fn identify(version: Version) -> Option<(Chip, Option<u16>)> {
    match version.use_case() {
        Ok(UseCase::Bootloader) => Chip::from_bootloader(version.fw()).map(|chip| (chip, None)),
        Ok(use_case) => Chip::from_use_case(use_case).map(|chip| (chip, Some(version.fw()))),
        Err(_) => None,
    }
}

/// Image fetched by the updates task and verified against the signed manifest
pub struct ServerImage {
    pub image: u16,
    pub data: Box<[u8]>,
}

static SERVER_IMAGE: Signal<CriticalSectionRawMutex, Result<ServerImage, Reason>> = Signal::new();

/// Deliver the fetched image, or the reason no image could be fetched, to the service task
pub fn offer_server_image(image: Result<ServerImage, Reason>) {
    SERVER_IMAGE.signal(image);
}

/// Fetch requests from the service task to the updates task after the first offer
static REFETCH: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Wait until the service task asks for another image, for the updates task after an offer
pub async fn wait_refetch() {
    REFETCH.wait().await;
}

/// Companion transfer state of a service boot
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    /// Waiting for `radio firmware receive`
    Announce,
    /// Waiting for `FILE_PUT` of the announced image
    Begin(Announced),
    /// The image is being written, so a new announcement is refused
    Write,
}

static PHASE: Mutex<CriticalSectionRawMutex, Cell<Phase>> = Mutex::new(Cell::new(Phase::Announce));

/// Announced image accepted by `FILE_PUT`, which starts the erase
static BEGIN: Signal<CriticalSectionRawMutex, Announced> = Signal::new();

/// Answer to `radio firmware receive`
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Announce {
    /// The service boot waits for `FILE_PUT` of the announced image
    Ready,
    /// An image is being written
    Busy,
    /// No companion service boot is running
    Idle,
}

/// Deliver a companion announcement to a running service boot, replacing an announcement that has not started
pub fn announce(announced: Announced) -> Announce {
    if !wanted().is_some_and(|want| want.source == Source::Companion) {
        return Announce::Idle;
    }
    PHASE.lock(|phase| match phase.get() {
        Phase::Write => Announce::Busy,
        Phase::Announce | Phase::Begin(_) => {
            phase.set(Phase::Begin(announced));
            Announce::Ready
        }
    })
}

/// Start writing the announced image on `FILE_PUT`, returning `false` when no image of `len` bytes was announced
pub fn begin(len: u32) -> bool {
    PHASE.lock(|phase| match phase.get() {
        Phase::Begin(announced) if announced.bytes == len => {
            phase.set(Phase::Write);
            CHUNKS.clear();
            BEGIN.signal(announced);
            true
        }
        _ => false,
    })
}

/// Image bytes from the companion file transfer at `offset`, `None` when the transfer stopped
pub struct Chunk {
    pub offset: u32,
    pub len: u16,
    pub data: [u8; CHUNK_BYTES],
}

/// Queued companion chunks.
/// Acknowledgements count written bytes, so with the host's 3 * 173 byte window the queue holds at most 2 full chunks
/// during the erase and 1 afterwards, and the third slot is margin.
static CHUNKS: Channel<CriticalSectionRawMutex, Option<Chunk>, 3> = Channel::new();

/// Pass the next companion chunk to the service task, waiting while the chip programs the previous one
pub async fn push_chunk(chunk: Option<Chunk>) {
    CHUNKS.send(chunk).await;
}

/// Pass the next companion chunk to the service task without waiting, returning `false` when the queue is full
pub fn try_push_chunk(chunk: Option<Chunk>) -> bool {
    CHUNKS.try_send(chunk).is_ok()
}

/// Drop the queued companion chunks, so a new transfer starts from an empty queue
pub fn clear_chunks() {
    CHUNKS.clear();
}

/// Progress of a companion transfer reported by the service task
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Progress {
    /// Image bytes written to the chip
    Written(u32),
    /// The update ended, after the final reboot and version read on success
    Done(Result<(), Reason>),
}

/// Function called with each [`Progress`] report
type ProgressCallback = fn(Progress);

/// Progress callback of the companion file transfer
static PROGRESS: Mutex<CriticalSectionRawMutex, Cell<Option<ProgressCallback>>> = Mutex::new(Cell::new(None));

/// Install the progress callback of the companion file transfer, called from the service task
pub fn on_progress(progress: ProgressCallback) {
    PROGRESS.lock(|slot| slot.set(Some(progress)));
}

fn report(progress: Progress) {
    if let Some(callback) = PROGRESS.lock(Cell::get) {
        callback(progress);
    }
}

/// Companion image stream checked against its announced length and SHA-256
struct Stream {
    announced: Announced,
    digest: Sha256,
}

impl ImageSource for Stream {
    type Error = Reason;

    fn len(&self) -> u32 {
        self.announced.bytes
    }

    /// Reads follow the writes of every earlier chunk, so `offset` bytes are on the chip
    async fn read(&mut self, offset: u32, chunk: &mut [u8]) -> Result<(), Reason> {
        if offset > 0 {
            report(Progress::Written(offset));
        }
        self.take(offset, chunk).await
    }
}

impl Stream {
    async fn take(&mut self, offset: u32, chunk: &mut [u8]) -> Result<(), Reason> {
        let Ok(Some(next)) = with_timeout(STREAM_IDLE_LIMIT, CHUNKS.receive()).await else {
            return Err(Reason::Interrupted);
        };
        let data = next.data.get(..next.len as usize).ok_or(Reason::Interrupted)?;
        if next.offset != offset || data.len() != chunk.len() {
            return Err(Reason::Interrupted);
        }
        chunk.copy_from_slice(data);
        self.digest.update(data);
        // Withhold the last chunk on a mismatch, so the chip never receives a complete image
        if offset + chunk.len() as u32 == self.announced.bytes {
            let digest: [u8; 32] = self.digest.clone().finalize().into();
            if digest != self.announced.sha256 {
                return Err(Reason::Digest);
            }
        }
        Ok(())
    }
}

fn failure<E>(error: UpdateError<E>, source_reason: fn(E) -> Reason) -> Outcome {
    let (reason, detail) = match error {
        UpdateError::Length => (Reason::Memory, 0),
        UpdateError::WrongChip => (Reason::WrongChip, 0),
        UpdateError::Rejected { bootloader } => (Reason::Rejected, bootloader),
        UpdateError::CheckFailed => (Reason::Check, 0),
        UpdateError::Radio { step, error } => {
            defmt::warn!("radio firmware: {} failed: {}", step, error);
            (Reason::Radio, 0)
        }
        UpdateError::Source { offset, error } => {
            defmt::warn!("radio firmware: image source failed at offset {=u32}", offset);
            (source_reason(error), 0)
        }
        UpdateError::NotStarted => (Reason::NotStarted, 0),
        UpdateError::Version { found } => (Reason::Version, found),
    };
    Outcome::Failed { reason, detail }
}

/// Run the service boot on the chip found at bring-up, store the outcome and request a reboot.
///
/// `version` is the `GetVersion` reply read at bring-up, `request` the request taken from the retained record, and
/// `server` whether the board fetches images from the resource server.
pub async fn serve<S, B>(mut dev: Lr11xx<S, B>, version: Version, request: Option<Request>, server: bool)
where
    S: SpiDevice<u8>,
    B: InputPin + Wait,
{
    let Some((chip, running)) = identify(version) else {
        defmt::error!(
            "radio service boot: unknown chip, version {=u32:#010x}",
            version.raw_value()
        );
        return;
    };
    let source = match request {
        Some(request) => request.source(),
        None if server => Source::Server,
        None => Source::Companion,
    };
    match running {
        Some(image) => defmt::info!(
            "radio service boot: {=str} image {=u16:#06x}, {}",
            chip.name(),
            image,
            source
        ),
        None => defmt::warn!(
            "radio service boot: {=str} in bootloader {=u16:#06x}, radio disabled until firmware is written",
            chip.name(),
            version.fw()
        ),
    }
    let requested = request.is_some();
    WANT.lock(|slot| {
        slot.set(Some(Want {
            chip,
            running,
            source,
            requested,
        }))
    });
    STARTED.signal(());
    let outcome = match source {
        Source::Server => serve_server(&mut dev, chip, running, requested).await,
        Source::Companion => serve_companion(&mut dev, chip, requested).await,
    };
    WANT.lock(|slot| slot.set(None));
    store_outcome(outcome);
    crate::node::maintenance::request_reboot();
}

/// First wait of a recovery service boot before it fetches or waits for an image again
const RECOVERY_BACKOFF: Duration = Duration::from_secs(600);

/// Longest wait between recovery attempts, which bounds the program memory erases to a few per day
const RECOVERY_BACKOFF_MAX: Duration = Duration::from_secs(24 * 3600);

/// Log a failed attempt of a recovery service boot, with `detail` only when it is set
fn log_recovery_failure(reason: Reason, detail: u16) {
    match detail {
        0 => defmt::error!(
            "radio firmware update failed: {=str} The radio stays off until an image is written.",
            reason.text()
        ),
        _ => defmt::error!(
            "radio firmware update failed ({=u16:#06x}): {=str} The radio stays off until an image is written.",
            detail,
            reason.text()
        ),
    }
}

/// Log a failed recovery attempt and wait before the next one, or forever when no attempt can succeed
async fn recovery_wait(outcome: Outcome, backoff: &mut Duration) {
    let Outcome::Failed { reason, detail } = outcome else {
        return;
    };
    log_recovery_failure(reason, detail);
    if reason.permanent() {
        core::future::pending::<()>().await;
    }
    defmt::info!("radio firmware: next attempt in {=u64} minutes", backoff.as_secs() / 60);
    Timer::after(*backoff).await;
    *backoff = (*backoff * 2).min(RECOVERY_BACKOFF_MAX);
}

/// Write the image fetched by the updates task, after the image check when the running image has one
async fn write_server_image<S, B>(
    dev: &mut Lr11xx<S, B>,
    chip: Chip,
    running: Option<u16>,
    image: ServerImage,
) -> Outcome
where
    S: SpiDevice<u8>,
    B: InputPin + Wait,
{
    let mut data: &[u8] = &image.data;
    if let Some(running) = running
        && chip.has_image_check(running)
        && let Err(error) = update::check(dev, &mut data).await
    {
        return failure(error, |never| match never {});
    }
    let mut data: &[u8] = &image.data;
    defmt::info!(
        "radio firmware: writing {=str} image {=u16:#06x}",
        chip.name(),
        image.image
    );
    match update::flash(dev, &mut Delay, &mut data, chip, image.image).await {
        Ok(()) => Outcome::Installed {
            chip,
            image: image.image,
        },
        Err(error) => failure(error, |never| match never {}),
    }
}

/// Returns the outcome to store before the reboot.
/// A requested service boot ends after one offer or [`REQUEST_LIMIT`], and a recovery service boot repeats until an
/// image is installed, since a reboot would return to it.
async fn serve_server<S, B>(dev: &mut Lr11xx<S, B>, chip: Chip, running: Option<u16>, requested: bool) -> Outcome
where
    S: SpiDevice<u8>,
    B: InputPin + Wait,
{
    if requested {
        return match with_timeout(REQUEST_LIMIT, SERVER_IMAGE.wait()).await {
            Ok(Ok(image)) => write_server_image(dev, chip, running, image).await,
            Ok(Err(reason)) => Outcome::Failed { reason, detail: 0 },
            Err(_) => Outcome::Failed {
                reason: Reason::Unreachable,
                detail: 0,
            },
        };
    }
    let mut backoff = RECOVERY_BACKOFF;
    loop {
        let outcome = match SERVER_IMAGE.wait().await {
            Ok(image) => write_server_image(dev, chip, running, image).await,
            Err(reason) => Outcome::Failed { reason, detail: 0 },
        };
        if let Outcome::Installed { .. } = outcome {
            return outcome;
        }
        recovery_wait(outcome, &mut backoff).await;
        REFETCH.signal(());
    }
}

/// Wait for an announced image and its `FILE_PUT`, within [`REQUEST_LIMIT`] when `requested`
async fn wait_begin(requested: bool) -> Option<Announced> {
    PHASE.lock(|phase| phase.set(Phase::Announce));
    BEGIN.reset();
    defmt::info!("radio service boot: waiting for meshcore-companion radio-firmware");
    if requested {
        with_timeout(REQUEST_LIMIT, BEGIN.wait()).await.ok()
    } else {
        Some(BEGIN.wait().await)
    }
}

/// Receive and write one companion image, reporting the end of the transfer to the host
async fn write_companion_image<S, B>(dev: &mut Lr11xx<S, B>, chip: Chip, announced: Announced) -> Outcome
where
    S: SpiDevice<u8>,
    B: InputPin + Wait,
{
    defmt::info!(
        "radio firmware: receiving {=str} image {=u16:#06x}, {=u32} bytes",
        chip.name(),
        announced.image,
        announced.bytes
    );
    let mut stream = Stream {
        announced,
        digest: Sha256::new(),
    };
    let outcome = match update::flash(dev, &mut Delay, &mut stream, chip, announced.image).await {
        Ok(()) => Outcome::Installed {
            chip,
            image: announced.image,
        },
        Err(error) => failure(error, |reason| reason),
    };
    report(Progress::Done(match outcome {
        Outcome::Installed { .. } => Ok(()),
        Outcome::Failed { reason, .. } => Err(reason),
    }));
    outcome
}

/// Returns the outcome to store before the reboot.
/// A requested service boot ends after one image or [`REQUEST_LIMIT`] without one, and a recovery service boot waits
/// for the host to send another image after a failure.
async fn serve_companion<S, B>(dev: &mut Lr11xx<S, B>, chip: Chip, requested: bool) -> Outcome
where
    S: SpiDevice<u8>,
    B: InputPin + Wait,
{
    loop {
        let Some(announced) = wait_begin(requested).await else {
            return Outcome::Failed {
                reason: Reason::Abandoned,
                detail: 0,
            };
        };
        let outcome = write_companion_image(dev, chip, announced).await;
        if requested || matches!(outcome, Outcome::Installed { .. }) {
            return outcome;
        }
        if let Outcome::Failed { reason, detail } = outcome {
            log_recovery_failure(reason, detail);
        }
    }
}
