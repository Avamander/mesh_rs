//! Node-side vendor companion frames, including outbound pushes and inbound command dispatch.
//!
//! All boards share this module.
//! Build-specific commands and frames use the [`VendorHook`] installed at boot.
//! Without a hook, they are answered as unknown or unsupported.
//!
//! The module is independent of the companion server, so a repeater can link it directly.

use core::cell::{Cell, RefCell};

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use mesh_core::budget::{PROFILE, Profile};
use mesh_core::proto::meshcore::cli::{self, Expect, Invalid};
use mesh_core::proto::meshcore::companion::{
    CMD_RUN_CLI_COMMAND, ERR_CODE_UNSUPPORTED_CMD, RESP_CODE_CLI_REPLY, RESP_CODE_ERR,
};
use mesh_core::proto::meshcore::vendor as codec;
use portable_atomic::{AtomicBool, Ordering};

use crate::console::ConsoleCommand;
use crate::link::Frame;

mod config_report;
pub mod fmt;
mod net;
mod power;
#[cfg(test)]
mod tests;

use config_report::config_report;
pub use config_report::{config_comment, config_line, config_text};
use fmt::{OnOff, Persisted};
#[cfg(feature = "login")]
use net::login_settings;
#[cfg(feature = "net")]
use net::wifi_prop;
pub use power::SleepBlockers;
use power::{adc_report, battery_report, power_gnss_fix_interval, power_policy, power_saving, power_sleep_after};

/// Additions a build makes to the console and the vendor frames every node serves.
/// Installed once at boot with [`install`], and every method has a default that adds nothing.
pub trait VendorHook: Sync {
    /// A non-blank console line the shared grammar does not read.
    /// `None` leaves it an unknown
    /// command, and must log nothing, since a frame CLI caller then discards what was captured.
    fn line(&self, _line: &[u8]) -> Option<Outcome> {
        None
    }

    /// A vendor frame the shared dispatch does not serve. `None` leaves it the shared answer
    fn frame(&self, _frame: &codec::VendorFrame<'_>) -> Option<Outcome> {
        None
    }

    /// Log the `config` report lines specific to this build, before the engine settings
    fn config_report(&self) {}

    /// This build's clause at the end of the `storage` mount line
    fn storage_line(&self, _line: &mut LogLine) {}

    /// Log the `power-policy` report lines specific to this build, before the reset cause
    fn power_report(&self) {}

    /// Further sleep blockers of this build, for the `powersaving` report
    fn sleep_blockers(&self, _blockers: &mut SleepBlockers<'_>) {}
}

/// Serves the commands and frames every node serves, and nothing more
impl VendorHook for () {}

const NO_HOOK: &dyn VendorHook = &();

static HOOK: Mutex<CriticalSectionRawMutex, Cell<&'static dyn VendorHook>> = Mutex::new(Cell::new(NO_HOOK));

/// Install the build's hook, once at boot before the console link or a companion runs a line
pub fn install(hook: &'static dyn VendorHook) {
    HOOK.lock(|slot| slot.set(hook));
}

/// The hook in force, copied out so no lock is held while it runs
fn hook() -> &'static dyn VendorHook {
    HOOK.lock(Cell::get)
}

/// Vendor push frames buffered for the link task.
/// Colour captures are the biggest stream, and the
/// T-Deck profile's deeper queue keeps the panel loop from stalling per chunk.
const VENDOR_PUSH_DEPTH: usize = match PROFILE {
    Profile::Tdeck => 12,
    Profile::Baseline | Profile::Wio => 8,
};

/// Outbound vendor pushes, drained by whichever task owns the link.
/// Log lines, the GNSS tap and a
/// capture's chunks all share it.
static PUSHES: Channel<CriticalSectionRawMutex, Frame, VENDOR_PUSH_DEPTH> = Channel::new();

/// Set once a link task exists.
/// Without one the queue would fill and never drain, so producers drop
/// instead of blocking forever.
static ATTACHED: AtomicBool = AtomicBool::new(false);

/// The link task, once: claim the push queue
pub fn attach() {
    ATTACHED.store(true, Ordering::Relaxed);
}

/// The link task: the next frame to write out
pub fn next_push() -> impl Future<Output = Frame> {
    PUSHES.receive()
}

/// Queues a push, waiting for queue capacity.
/// Use this variant when dropped frames are
/// unacceptable.
/// A capture cannot report missing data, so this waits until the link queue has
/// capacity.
pub async fn push(frame: Frame) {
    if ATTACHED.load(Ordering::Relaxed) {
        PUSHES.send(frame).await;
    }
}

/// Queue a push, dropping it if the queue is full. For producers that must not perturb their task
pub fn try_push(frame: Frame) -> bool {
    ATTACHED.load(Ordering::Relaxed) && PUSHES.try_send(frame).is_ok()
}

/// A history page's CBOR rows, which the link streams as BEGIN, the rows in chunks, END
pub struct HistoryBytes {
    /// Whether the page reaches the conversation's oldest row
    pub complete: bool,
    pub rows: u16,
    pub bytes: alloc::vec::Vec<u8>,
}

/// The page a history request was answered with, awaited by the link task that streams it out
static HISTORY: Signal<CriticalSectionRawMutex, HistoryBytes> = Signal::new();

/// Queue a history page for the link task to stream in its own pacing
pub fn stream_history(page: HistoryBytes) {
    HISTORY.signal(page);
}

/// Await the next history page (one select arm of the link pump)
pub fn wait_history() -> impl Future<Output = HistoryBytes> {
    HISTORY.wait()
}

/// Frame `payload` if it fits, else `None`. A payload over the frame limit is rejected by every peer
fn frame(payload: &[u8]) -> Option<Frame> {
    Frame::from_slice(payload).ok()
}

/// Bytes a frame-CLI reply capture grows to, well past any console report.
/// The reply is split
/// across as many frames as it needs, so this only bounds the heap a runaway command could claim.
const CLI_CAPTURE_MAX: usize = 4096;

/// While [`run_captured`] runs a `CMD_RUN_CLI_COMMAND` line, console log lines are captured here, joined by
/// newlines into the one reply, instead of the push queue.
/// It is held in a critical-section mutex, and the capture window does not cross an await.
struct Capture {
    armed: bool,
    buf: alloc::vec::Vec<u8>,
}

impl Capture {
    const fn new() -> Capture {
        Capture {
            armed: false,
            buf: alloc::vec::Vec::new(),
        }
    }

    /// Append one line, separated from any earlier line by a newline.
    /// A line that would pass the
    /// ceiling is left out whole, never cut partway.
    fn push_line(&mut self, line: &[u8]) {
        let sep = usize::from(!self.buf.is_empty());
        if self.buf.len() + sep + line.len() > CLI_CAPTURE_MAX {
            return;
        }
        if sep == 1 {
            self.buf.push(b'\n');
        }
        self.buf.extend_from_slice(line);
    }
}

static CLI_CAPTURE: Mutex<CriticalSectionRawMutex, RefCell<Capture>> = Mutex::new(RefCell::new(Capture::new()));

/// Append `line` to the frame-CLI capture when one is armed, returning whether it was captured
fn capture_line(line: &[u8]) -> bool {
    CLI_CAPTURE.lock(|c| {
        let mut c = c.borrow_mut();
        if c.armed {
            c.push_line(line);
            true
        } else {
            false
        }
    })
}

/// Returns whether a frame-CLI reply capture is armed.
/// Streaming and signal-driven handlers check `captured` and return a console-only error because a
/// single reply frame cannot await a signal.
#[must_use]
pub fn captured() -> bool {
    CLI_CAPTURE.lock(|c| c.borrow().armed)
}

/// A streaming or signal-driven command's reply on the frame CLI, whose output reaches the console
/// link only.
/// Under capture it logs the condition and returns `true` so the caller skips its
/// signal. On the console it returns `false` and the signal is armed.
#[must_use]
pub fn console_only() -> bool {
    if captured() {
        log("Error: runs on the console link only");
        true
    } else {
        false
    }
}

/// Reply to a console command that this board has no hardware or task for
pub const UNSUPPORTED: &str = cli::BOARD_UNSUPPORTED;

/// Log the composed rejection of a recognized key's value
pub fn log_invalid(invalid: Invalid) {
    let mut line = LogLine::new();
    let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{invalid}"));
    log(line.as_str());
}

/// The reply to a line neither the engine nor the console reads
fn unrecognized(line: &[u8]) -> &'static str {
    core::str::from_utf8(line).map_or(cli::UNKNOWN_COMMAND, cli::unrecognized)
}

/// Run a console `line` for the frame CLI, collecting its reply.
/// Returns `None` when the line does not match a console command.
/// The capture is armed only across the synchronous dispatch, which does not await.
pub fn run_captured(line: &[u8]) -> Option<alloc::string::String> {
    arm_capture();
    let ran = dispatch(line);
    let lines = take_capture();
    ran.map(|_| lines)
}

/// Collect the console lines logged until [`take_capture`]
fn arm_capture() {
    CLI_CAPTURE.lock(|c| {
        let mut c = c.borrow_mut();
        c.armed = true;
        c.buf.clear();
    });
}

/// End a capture and return its lines, joined by newlines
fn take_capture() -> alloc::string::String {
    // Move the buffer out to free the heap allocation while idle
    let buf = CLI_CAPTURE.lock(|c| {
        let mut c = c.borrow_mut();
        c.armed = false;
        core::mem::take(&mut c.buf)
    });
    alloc::string::String::from_utf8_lossy(&buf).into_owned()
}

/// Settings rejected from a remote admin, since each gives access beyond the admin CLI
const LOCAL_SETTINGS: [&[u8]; 2] = [b"prv.key", b"pin"];

/// Run a remote admin's `set` or `get` line for a board setting, returning its reply.
/// Returns `None` for any other command or an unknown setting.
#[must_use]
pub fn run_remote_setting(line: &str) -> Option<alloc::string::String> {
    let line = line.as_bytes();
    let mut words = crate::console::words(line);
    if !matches!(words.next()?, b"set" | b"get") {
        return None;
    }
    if LOCAL_SETTINGS.contains(&words.next()?) {
        return Some("Error: not available over the mesh".into());
    }
    run_captured(line)
}

/// Queue a log line, dropping it if the queue is full, so diagnostics do not perturb their task.
/// A
/// line produced while a frame-CLI reply is collected joins that reply instead of the link.
pub fn log(line: &str) -> bool {
    capture_line(line.as_bytes()) || push_vendor(codec::SUB_LOG, line.as_bytes())
}

/// Queue a log line, awaiting room in the queue, for console output that cannot lose a line.
/// A line produced while a frame-CLI reply is collected joins that reply instead of the link.
pub async fn log_all(line: &str) {
    if capture_line(line.as_bytes()) {
        return;
    }
    if let Some(f) = vendor_frame(codec::SUB_LOG, line.as_bytes()) {
        push(f).await;
    }
}

/// Queue a vendor push, dropping it if the line overflows the frame or the queue is full
fn push_vendor(sub: u8, line: &[u8]) -> bool {
    vendor_frame(sub, line).is_some_and(try_push)
}

/// Vendor push frame of `line`, or `None` if the line overflows the frame
fn vendor_frame(sub: u8, line: &[u8]) -> Option<Frame> {
    let mut f = Frame::new();
    codec::encode_vendor_push_into(&mut f, sub, line).then_some(f)
}

/// Queue an already-encoded push, awaiting room. For a stream that cannot lose a frame
pub async fn emit(encoded: &[u8]) {
    if let Some(f) = frame(encoded) {
        push(f).await;
    }
}

/// Queue an already-encoded push, dropping it if the queue is full.
/// For a producer that must not
/// stall, such as a tap, which is a copy whose sequence numbers show any gap.
pub fn try_emit(encoded: &[u8]) -> bool {
    frame(encoded).is_some_and(try_push)
}

/// Whether a push is queued for the link task
#[must_use]
pub fn push_queued() -> bool {
    !PUSHES.is_empty()
}

/// A queued push if one is waiting, which the link task uses to flush before taking the link down
pub fn try_next_push() -> Option<Frame> {
    PUSHES.try_receive().ok()
}

/// Wait until the link task has taken every queued push, before a step the caller might not
/// return from. This shows the line left this queue, not that USB accepted it.
pub async fn flushed() {
    while !PUSHES.is_empty() {
        embassy_time::Timer::after(embassy_time::Duration::from_millis(2)).await;
    }
}

/// Tests only: alias with the intent spelled out at the call sites that empty the queue
#[cfg(test)]
pub(crate) fn drain() -> Option<Frame> {
    try_next_push()
}

/// Longest log line one frame holds: the cap less the opcode and subcommand
pub const LOG_MAX: usize = mesh_core::proto::meshcore::companion::MAX_FRAME_SIZE - 2;

/// Payload bytes a sequenced push holds: the cap less opcode, subcommand and sequence.
/// The bound
/// for a capture chunk and a GNSS tap frame alike.
pub const PUSH_CHUNK: usize = mesh_core::proto::meshcore::companion::MAX_FRAME_SIZE - codec::PUSH_HEADER_LEN;

/// A log line built in place, so producing one never allocates.
/// Longer text makes `write!` fail
/// rather than truncate.
pub struct LogLine {
    buf: [u8; LOG_MAX],
    len: usize,
}

impl Default for LogLine {
    fn default() -> Self {
        LogLine::new()
    }
}

impl LogLine {
    #[must_use]
    pub const fn new() -> Self {
        LogLine {
            buf: [0; LOG_MAX],
            len: 0,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl core::fmt::Write for LogLine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        let dst = self.buf.get_mut(self.len..end).ok_or(core::fmt::Error)?;
        dst.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Lines of a `config` report collected from the settings stored outside the engine
static ENGINE_CONFIG: Signal<CriticalSectionRawMutex, alloc::string::String> = Signal::new();

/// Wait for the lines of a `config` report, which the engine loop passes to [`send_config_report`]
pub fn wait_config_report() -> impl Future<Output = alloc::string::String> {
    ENGINE_CONFIG.wait()
}

/// Maximum time to wait for space in the push queue when sending a multi-line reply.
/// Because the engine loop sends multi-line replies, a stalled link drops the rest instead of blocking the loop.
const REPLY_ROOM_WAIT: embassy_time::Duration = embassy_time::Duration::from_secs(2);

/// Send the collected `config` lines, the engine's lines and the closing `config end` to the console link
pub async fn send_config_report(collected: &str, engine: &[alloc::string::String]) {
    let lines = collected
        .lines()
        .chain(engine.iter().map(alloc::string::String::as_str));
    for line in lines.chain(["config end"]) {
        if !push_reply(vendor_frame(codec::SUB_LOG, line.as_bytes())).await {
            break;
        }
    }
}

/// Queue one frame of a multi-line reply, returning `false` if no room was available within [`REPLY_ROOM_WAIT`]
async fn push_reply(f: Option<Frame>) -> bool {
    match f {
        Some(f) => embassy_time::with_timeout(REPLY_ROOM_WAIT, push(f)).await.is_ok(),
        None => true,
    }
}

/// A frame CLI line a companionless link intercepted, holding the command text after the opcode.
/// One slot, since the host waits for each reply before sending the next.
static ENGINE_CLI: Signal<CriticalSectionRawMutex, Frame> = Signal::new();

/// Intercept a `CMD_RUN_CLI_COMMAND` frame on a link with no companion server, passing the text
/// after the opcode to the engine loop, which answers the one `RESP_CODE_CLI_REPLY` frame.
/// This is
/// how a repeater's local admin CLI reaches the engine, and any other frame is left unclaimed.
pub fn try_run_cli(payload: &[u8]) -> bool {
    if payload.first() != Some(&CMD_RUN_CLI_COMMAND) {
        return false;
    }
    // The bytes past the opcode are the whole CLI line.
    // The inbound frame already fit the cap, so
    // dropping the opcode leaves a line that fits.
    if let Ok(line) = Frame::from_slice(&payload[1..]) {
        ENGINE_CLI.signal(line);
    }
    true
}

/// The engine loop waits here for the next frame CLI line a companionless link intercepted
pub fn wait_cli() -> impl Future<Output = Frame> {
    ENGINE_CLI.wait()
}

/// Handle frame CLI commands and `config` reports using only the firmware console on a node without an engine
pub async fn serve_console_cli() -> ! {
    loop {
        let line = match embassy_futures::select::select(wait_cli(), wait_config_report()).await {
            embassy_futures::select::Either::First(line) => line,
            embassy_futures::select::Either::Second(collected) => {
                send_config_report(&collected, &[]).await;
                continue;
            }
        };
        let (prefix, bare) = cli::split_reply_prefix(core::str::from_utf8(&line).unwrap_or(""));
        push_cli_reply(prefix.as_bytes(), false, &[], bare.as_bytes()).await;
    }
}

/// Answer a frame CLI line on the push queue for a link with no companion server.
/// The engine's text
/// is used when it handled the line, else the firmware console, else the unrecognized-line reply.
/// The reflected `xx|` prefix leads each frame, and a reply longer than one frame continues across
/// more, each awaiting queue room so none is dropped.
pub async fn push_cli_reply(prefix: &[u8], handled: bool, engine_text: &[u8], bare: &[u8]) {
    let reply = if handled {
        engine_text.to_vec()
    } else {
        run_captured(bare)
            .map(alloc::string::String::into_bytes)
            .unwrap_or_else(|| unrecognized(bare).as_bytes().to_vec())
    };
    let Some(reply) = cli::frame_cli_reply(core::str::from_utf8(bare).unwrap_or(""), reply) else {
        return;
    };
    for mut framed in mesh_core::proto::meshcore::cli::split_cli_reply(prefix, &reply) {
        framed.insert(0, RESP_CODE_CLI_REPLY);
        if !push_reply(frame(&framed)).await {
            break;
        }
    }
}

/// Follow-up action required from the caller after dispatching a frame
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Handled
    Done,
    /// Reboot into the bootloader once the reply has drained
    Dfu,
    /// The frame was not a vendor command, so answer `ERR_CODE_UNSUPPORTED_CMD`
    Unsupported,
}

/// Whether an inbound frame uses the vendor opcode.
/// A board with a companion server routes other frames to it, and a board without one answers
/// [`unsupported`].
#[must_use]
pub fn is_vendor(payload: &[u8]) -> bool {
    payload.first() == Some(&codec::CMD_VENDOR)
}

/// The reply to a frame nothing here or in a companion server handles
#[must_use]
pub fn unsupported() -> Option<Frame> {
    frame(&[RESP_CODE_ERR, ERR_CODE_UNSUPPORTED_CMD])
}

/// Run one inbound frame, opcode byte included.
/// A frame served nowhere here is offered to the
/// installed hook, and board-specific work is left to [`Outcome`].
pub fn handle(payload: &[u8]) -> Outcome {
    if !is_vendor(payload) {
        return Outcome::Unsupported;
    }
    match codec::decode(true, &payload[1..]) {
        Ok(codec::VendorFrame::ConsoleLine(line)) => run_line(line),
        Ok(codec::VendorFrame::DiscoveryGet) => {
            discovery_report();
            Outcome::Done
        }
        Ok(codec::VendorFrame::DiscoverySet { enable }) => {
            crate::discovery::set(enable);
            discovery_report();
            Outcome::Done
        }
        // A scan while discovery is off gets the settings report, which shows the app the reason
        Ok(codec::VendorFrame::ChannelScan) => {
            if crate::discovery::enabled() {
                crate::channel_scan::start();
            } else {
                discovery_report();
            }
            Outcome::Done
        }
        Ok(codec::VendorFrame::ChannelAdd(name)) => {
            // A valid public-channel name is installed by the engine loop, which has the free
            // slot to report back. A non-public name is rejected here.
            let queued =
                mesh_core::proto::meshcore::transport::is_hashtag_channel_name(name) && crate::channel_scan::add(name);
            if !queued {
                try_emit(&codec::encode_channel_add_result(codec::ChannelAddStatus::BadName, 0));
            }
            Outcome::Done
        }
        Ok(other) => hook().frame(&other).unwrap_or_else(|| unclaimed(&other)),
        Err(_) => Outcome::Unsupported,
    }
}

/// The answer to a frame no hook served
fn unclaimed(frame: &codec::VendorFrame<'_>) -> Outcome {
    match frame {
        // Nothing here owns a slot, so the command is answered rather than left to time out.
        // The bytes of a file whose start was already declined have nowhere to go.
        codec::VendorFrame::FileList(_) | codec::VendorFrame::FileRemove(_) | codec::VendorFrame::FilePut { .. } => {
            answer_file(codec::FileStatus::NoSlot)
        }
        codec::VendorFrame::FileData { .. } | codec::VendorFrame::FileStop => Outcome::Done,
        _ => Outcome::Unsupported,
    }
}

/// Answer with the current public-channel discovery settings, whether enabled and whether a write
/// survives a reboot.
fn discovery_report() {
    try_emit(&codec::encode_discovery_report(
        crate::discovery::enabled(),
        crate::discovery::settings_persist(),
    ));
}

/// Emit an immediate `FileDone` status when a file command cannot be forwarded to the SD task
pub fn answer_file(status: codec::FileStatus) -> Outcome {
    try_emit(&codec::encode_file_done(status));
    Outcome::Done
}

/// Parse and execute a console command line
pub fn run_line(line: &[u8]) -> Outcome {
    dispatch(line).unwrap_or_else(|| {
        // Ignore blank lines (bare Enter), but reply to unrecognised non-empty commands
        if !line.iter().all(u8::is_ascii_whitespace) {
            log(unrecognized(line));
        }
        Outcome::Done
    })
}

/// Execute a console line, returning `None` when it is blank or does not match a command here or in the hook
fn dispatch(line: &[u8]) -> Option<Outcome> {
    match ConsoleCommand::parse(line)? {
        ConsoleCommand::Unparsed => return hook().line(line),
        ConsoleCommand::Rejected(invalid) => log_invalid(invalid),
        // Answered before the erase, since the reset that follows takes the link with it
        ConsoleCommand::WipeIdentity => {
            log(if crate::maintenance::request_factory_reset() {
                "OK - erasing, the node reboots"
            } else {
                UNSUPPORTED
            });
        }
        ConsoleCommand::StorageFormatConfirm => {
            log("OK - formatting, the node reboots when done. If it does not, run `storage`");
            crate::flash_store::request_format();
        }
        ConsoleCommand::StorageFormat => {
            log("storage: this erases all flash data. Type `storage-format confirm` to proceed");
        }
        ConsoleCommand::StorageStatus => storage_report(),
        // The frame CLI's caller only receives the reply, so the maintenance task resets once it has been sent
        ConsoleCommand::Dfu if captured() => match crate::dfu::dfu_entry() {
            Some(enter) => {
                log("ok");
                let _ = crate::maintenance::request_dfu(enter);
            }
            None => {
                let _ = console_only();
            }
        },
        ConsoleCommand::Dfu => {
            // The confirmation is the last write on the port before the reset into the bootloader
            log("ok");
            return Some(Outcome::Dfu);
        }
        // The maintenance task resets once this reply has left the push queue
        ConsoleCommand::OtaCoded => match crate::dfu::ota_dfu_entry(mesh_core::DfuPhy::Coded) {
            Ok(enter) => {
                log(cli::OTA_CODED_OK);
                let _ = crate::maintenance::request_dfu(enter);
            }
            Err(reply) => {
                log(reply);
            }
        },
        ConsoleCommand::Identify => {
            log(crate::dfu::identity());
        }
        ConsoleCommand::Radio => radio_report(),
        ConsoleCommand::Cad => cad_report(),
        ConsoleCommand::Battery => battery_report(),
        #[cfg(feature = "battery-assume")]
        ConsoleCommand::BatteryAssume(cmd) => power::battery_assume(cmd),
        #[cfg(feature = "battery-floor")]
        ConsoleCommand::BatteryFloor(cmd) => power::battery_floor(cmd),
        ConsoleCommand::Adc(cmd) => adc_report(cmd),
        ConsoleCommand::SetPrivateKey(key) => set_private_key(key),
        ConsoleCommand::Tz(cmd) => tz_command(cmd),
        #[cfg(feature = "net")]
        ConsoleCommand::WifiProp(prop) => wifi_prop(prop),
        #[cfg(not(feature = "net"))]
        ConsoleCommand::WifiProp(_) => {
            log(UNSUPPORTED);
        }
        ConsoleCommand::Config => config_report(),
        #[cfg(feature = "login")]
        ConsoleCommand::Login(set) => login_settings(set),
        ConsoleCommand::PowerPolicy(policy) => power_policy(policy),
        ConsoleCommand::PowerSaving(on) => power_saving(on),
        ConsoleCommand::Discovery(on) => discovery_settings(on),
        ConsoleCommand::PowerSleepAfter(secs) => power_sleep_after(secs),
        ConsoleCommand::PowerGnssFixInterval(secs) => power_gnss_fix_interval(secs),
        #[cfg(feature = "watchdog-bench")]
        ConsoleCommand::Wedge(stall) => {
            log("OK - stalling, the watchdog resets the node");
            crate::watchdog::request_wedge(stall);
        }
    }
    Some(Outcome::Done)
}

/// Check a console key import, then pass it to the maintenance task, which writes the record and
/// reboots onto it.
/// The owner's `key.import` setting permits it, as it permits an app's import.
fn set_private_key(key: Option<[u8; 64]>) {
    use core::fmt::Write;
    use mesh_core::proto::meshcore::identity::{ExpandedKey, SigningKey};

    let Some(key) = key else {
        log("Error: prv.key is 128 hex digits");
        return;
    };
    if !crate::identity_key::import_allowed() {
        log("Error: key import is disabled on this node");
        return;
    }
    let Some(public_key) = SigningKey::from_expanded(&ExpandedKey(key)).map(|k| k.public_key()) else {
        log("Error: prv.key is not a usable node key");
        return;
    };
    if !crate::maintenance::request_key_import(key) {
        log(UNSUPPORTED);
        return;
    }
    let mut line = LogLine::new();
    let _ = write!(line, "OK - writing key for ");
    for b in &public_key[..4] {
        let _ = write!(line, "{:02x}", u32::from(*b));
    }
    let _ = write!(line, "..., the node reboots onto it");
    log(line.as_str());
}

/// Execute a `tz` console command.
/// Updates go through [`crate::tz`], which persists the setting
/// and notifies the UI, and manual timezone updates disable `follow_network`.
fn tz_command(cmd: crate::console::TzCommand) {
    use crate::console::TzCommand;
    match cmd {
        TzCommand::Set(Ok(rule)) => {
            crate::tz::set_manual(rule);
            log("OK");
        }
        TzCommand::Set(Err(err)) => {
            let mut line = LogLine::new();
            let _ = core::fmt::Write::write_fmt(
                &mut line,
                format_args!(
                    "Error: tz must be a POSIX rule such as EET-2EEST,M3.5.0/3,M10.5.0/4, bad {}",
                    err.word()
                ),
            );
            log(line.as_str());
        }
        TzCommand::Get => tz_report(),
        TzCommand::SetNetwork(on) => {
            crate::tz::set_follow_network(on);
            log("OK");
        }
        TzCommand::GetNetwork => {
            log(if crate::tz::state().follow_network { "on" } else { "off" });
        }
        TzCommand::Offset(set) => tz_offset(set),
    }
}

/// Format the `get tz` response: the active rule, current offset and abbreviation, and source
fn tz_report() {
    let state = crate::tz::state();
    let mut line = LogLine::new();
    let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{}, ", state.rule));
    match crate::wall_clock::seeded_wall_clock_unix() {
        Some(now) => {
            let offset = crate::tz::offset_at(now).secs;
            let magnitude = offset.unsigned_abs();
            let _ = core::fmt::Write::write_fmt(
                &mut line,
                format_args!(
                    "now UTC{}{:02}:{:02} {}",
                    if offset < 0 { '-' } else { '+' },
                    magnitude / 3600,
                    magnitude % 3600 / 60,
                    state.rule.abbrev_at(i64::from(now)),
                ),
            );
        }
        None => {
            let _ = core::fmt::Write::write_str(&mut line, "clock not set");
        }
    }
    let _ = core::fmt::Write::write_str(
        &mut line,
        match state.source {
            mesh_core::tz::TzSource::Manual => ", set manually",
            mesh_core::tz::TzSource::Network => ", from network",
            mesh_core::tz::TzSource::Unset => ", default",
        },
    );
    log(line.as_str());
}

/// Handle `set tz.offset <hours>` and `get tz.offset` for companion app compatibility.
/// Setting an offset stores a fixed rule, and is rejected when the stored rule has daylight saving or the node
/// follows the network time zone.
/// Reading it returns the offset currently in effect (including daylight saving time).
fn tz_offset(set: Option<i32>) {
    const HOURS: Expect = Expect::Range {
        lo: -12,
        hi: 14,
        unit: "hours",
    };
    if let Some(secs) = set {
        if !HOURS.contains(i64::from(secs), 3600) {
            log_invalid(Invalid::new("tz.offset", HOURS));
            return;
        }
        // An app writes its own offset on each connection, which replaces only a fixed offset or the unset state
        let state = crate::tz::state();
        let follows = state.follow_network && state.source != mesh_core::tz::TzSource::Unset;
        if state.rule.has_dst() || follows {
            log("Error: tz.offset is not applied over a daylight-saving rule or the network time zone");
            return;
        }
        crate::tz::set_manual(mesh_core::tz::TzRule::fixed(secs));
        log("OK");
        return;
    }
    // Fall back to the standard-time offset when the wall clock has not been seeded
    let secs = crate::wall_clock::seeded_wall_clock_unix().map_or_else(
        || crate::tz::state().rule.std_offset_secs(),
        |now| crate::tz::offset_at(now).secs,
    );
    let mut line = LogLine::new();
    let _ = core::fmt::Write::write_fmt(&mut line, format_args!("{}", DecimalHours(secs)));
    log(line.as_str());
}

/// Seconds shown as signed hours with the fraction only when there is one (`5.5`, `-3`, `5.75`),
/// to the thousandth of an hour.
struct DecimalHours(i32);

impl core::fmt::Display for DecimalHours {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let magnitude = self.0.unsigned_abs();
        if self.0 < 0 {
            f.write_str("-")?;
        }
        write!(f, "{}", magnitude / 3600)?;
        let mut milli = (magnitude % 3600) * 1000 / 3600;
        if milli != 0 {
            f.write_str(".")?;
        }
        while milli != 0 {
            write!(f, "{}", milli / 100)?;
            milli = (milli % 100) * 10;
        }
        Ok(())
    }
}

/// Report whether public-channel discovery is enabled, or turn it on or off, mirroring the
/// observer's console form.
/// A set applies live and stores the setting through the same path that a vendor frame uses.
fn discovery_settings(on: Option<bool>) {
    use core::fmt::Write;

    if let Some(on) = on {
        crate::discovery::set(on);
    }
    let mut line = LogLine::new();
    let _ = write!(
        line,
        "{}{}{}",
        if on.is_some() { "OK - discovery " } else { "" },
        OnOff(crate::discovery::enabled()),
        Persisted(crate::discovery::settings_persist()),
    );
    log(line.as_str());
}

/// Emit the `storage` report: mount status followed by flash wear and error counters since boot.
/// Reads the published storage state directly so it works both streamed and under CLI capture.
fn storage_report() {
    use core::fmt::Write;

    let mut state = LogLine::new();
    match crate::flash_store::mount_state_current() {
        Some(s) => {
            let _ = write!(state, "storage: {}", crate::store_words::mount_line(s));
            hook().storage_line(&mut state);
        }
        None => {
            let _ = write!(state, "storage: flash did not respond");
        }
    }
    log(state.as_str());

    if let Some((health, stats)) = crate::flash_window::flash_health_latest() {
        let mut line = LogLine::new();
        let _ = write!(
            line,
            "storage: {} erases, {} writes, {} reads, {} corrupt records, {} full, {} dropped",
            health.erases,
            health.writes,
            health.reads,
            stats.crc_errors,
            stats.full_events,
            crate::flash_store::writes_dropped(),
        );
        log(line.as_str());
    }
}

/// Report traffic, channel, and standby mode lines for each radio transport
fn radio_report() {
    for transport in 0..crate::transport::TRANSPORTS {
        let mut traffic = LogLine::new();
        let mut channel = LogLine::new();
        if crate::transport::write_report(transport, &mut traffic, &mut channel) {
            log(traffic.as_str());
            log(channel.as_str());
        }
    }
    if let Some(standby) = crate::radiodiag::standby() {
        log(match standby {
            crate::radiodiag::Standby::Rc => "radio: Standby RC between operations",
            crate::radiodiag::Standby::Xosc => "radio: Standby XOSC between operations",
        });
    }
}

/// The channel half of the radio report alone: the noise floor, the listen-before-talk results
/// and the ambient CAD calibration, one line per radio.
fn cad_report() {
    for transport in 0..crate::transport::TRANSPORTS {
        let mut traffic = LogLine::new();
        let mut channel = LogLine::new();
        if crate::transport::write_report(transport, &mut traffic, &mut channel) {
            log(channel.as_str());
        }
    }
}
