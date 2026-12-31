//! Companion-link pump over a byte stream.
//!
//! The frame format and parser are in [`mesh_core::proto::meshcore::companion::framing`].

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::{Channel, Receiver, Sender};
pub use mesh_core::proto::meshcore::companion::framing::{
    Deframer, HEADER_LEN, PARTIAL_TIMEOUT_MS, SYNC_FROM_NODE, SYNC_TO_NODE, fits, header,
};
use mesh_core::proto::meshcore::companion::{MAX_FRAME_SIZE, MAX_REPLY_FRAME_SIZE};

/// Payload of one app-to-node or vendor frame, inline so the link never allocates
pub type Frame = heapless::Vec<u8, MAX_FRAME_SIZE>;
/// Payload of one companion reply or push frame
pub type ReplyFrame = heapless::Vec<u8, MAX_REPLY_FRAME_SIZE>;

/// Queue depth between the pump and a companion driver, each direction
pub const COMPANION_DEPTH: usize = 4;

/// Inbound event from [`pump`] to the companion driver: link attachment state or a non-vendor frame
pub enum LinkCompanionEvent {
    /// Host attached, so the driver may open a session
    Attached,
    /// Host detached, so the driver closes its session
    Detached,
    /// Non-vendor frame to dispatch as a companion command
    Frame(Frame),
}

/// The link pump's interface to a companion driver.
/// The pump routes non-vendor frames and lifecycle
/// events to `inbound`, and writes the driver's `outbound` replies alongside its vendor pushes,
/// keeping the link one multiplexed protocol.
pub struct Companion {
    pub inbound: LinkCompanionSender,
    pub outbound: LinkReplyReceiver,
}

/// A board's two companion channels, one per direction, connecting the link pump and serial
/// companion driver.
pub type LinkCompanionChannel = Channel<CriticalSectionRawMutex, LinkCompanionEvent, COMPANION_DEPTH>;
pub type LinkReplyChannel = Channel<CriticalSectionRawMutex, ReplyFrame, COMPANION_DEPTH>;

/// Pump end, driver end: non-vendor frames and lifecycle flow pump to driver
pub type LinkCompanionSender = Sender<'static, CriticalSectionRawMutex, LinkCompanionEvent, COMPANION_DEPTH>;
pub type LinkCompanionReceiver = Receiver<'static, CriticalSectionRawMutex, LinkCompanionEvent, COMPANION_DEPTH>;

/// Driver end, pump end: reply frames flow driver to pump
pub type LinkReplySender = Sender<'static, CriticalSectionRawMutex, ReplyFrame, COMPANION_DEPTH>;
pub type LinkReplyReceiver = Receiver<'static, CriticalSectionRawMutex, ReplyFrame, COMPANION_DEPTH>;

/// Transport for the companion link: USB CDC, USB-Serial-JTAG or UART.
/// Platform crates implement this interface without adding HAL dependencies to `firmware-common`.
/// The suspend/resume methods release drivers that prevent MCU sleep.
#[allow(async_fn_in_trait)]
pub trait LinkIo {
    /// Read what is available.
    /// `Err` means the pipe closed, and [`pump`] then waits on [`reopen`](Self::reopen) instead of polling.
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()>;

    /// Write every byte.
    /// `Err` is dropped, because a reply nobody is reading does not justify stalling the pump.
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ()>;

    /// Whether this link sends the logs, which one link of a board does
    fn sends_logs(&self) -> bool {
        true
    }

    /// Finish the previous log frame, returning whether the port accepts another one.
    /// [`pump`] takes log bytes from the queue only after `log_ready` returns `true`.
    /// A transport whose writes wait for a host limits that wait here, since logs are sent without a request.
    async fn log_ready(&mut self) -> bool {
        true
    }

    /// Write one log frame after [`log_ready`](Self::log_ready) returned `true`, using the same wait limit.
    /// After `Err`, the pump does not send another log until the next one is queued.
    async fn write_log(&mut self, frame: &[u8]) -> Result<(), ()> {
        self.write_all(frame).await
    }

    /// Wait until a host is attached again.
    /// Returns at once by default for an always-open pipe (a UART has no notion of a peer).
    async fn reopen(&mut self) {}

    /// Whether the driver can be suspended now. The default is `false` for unsupported transports.
    /// USB consoles also return `false` while a host is attached.
    fn may_suspend(&self) -> bool {
        false
    }

    /// Release the driver before its clocks stop, keeping the peripheral so [`resume`] can rebuild
    /// it. A no-op by default.
    fn suspend(&mut self) {}

    /// Rebuild the driver [`suspend`](Self::suspend) released. A no-op by default
    fn resume(&mut self) {}

    /// Wait for activity that should resume a suspended transport, such as a byte on the UART RX
    /// pin or a USB host connection. The default implementation waits indefinitely.
    fn wake(&mut self) -> impl Future<Output = ()> {
        core::future::pending()
    }
}

/// A [`LinkIo`] over a byte pipe whose halves implement `embedded-io-async`, so a family crate
/// passes in its split UART or USB device and this crate refers to no HAL type.
/// A write flushes, so a reply does not wait in the transmit FIFO.
/// Does not send logs, since `IoLink` serves a link beside the console.
#[cfg(feature = "link-io")]
pub struct IoLink<R, W> {
    rx: R,
    tx: W,
}

#[cfg(feature = "link-io")]
impl<R, W> IoLink<R, W> {
    #[must_use]
    pub fn new(rx: R, tx: W) -> IoLink<R, W> {
        IoLink { rx, tx }
    }
}

#[cfg(feature = "link-io")]
impl<R, W> LinkIo for IoLink<R, W>
where
    R: embedded_io_async::Read,
    W: embedded_io_async::Write,
{
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        // A zero-length read is the pipe at end of file, so `pump` reopens rather than spinning
        match self.rx.read(buf).await {
            Ok(0) | Err(_) => Err(()),
            Ok(n) => Ok(n),
        }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ()> {
        self.tx.write_all(bytes).await.map_err(|_| ())?;
        self.tx.flush().await.map_err(|_| ())
    }

    fn sends_logs(&self) -> bool {
        false
    }
}

/// The link ran a command the board answers by rebooting
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DfuRequested;

/// Serve the companion end of a link on a node without an identity.
/// Frame CLI lines are answered from the firmware console, and every other companion command as unsupported.
pub async fn serve_without_identity(inbound: LinkCompanionReceiver, outbound: LinkReplySender) -> ! {
    use mesh_core::proto::meshcore::companion::{ERR_CODE_UNSUPPORTED_CMD, RESP_CODE_ERR};

    let answer = async {
        loop {
            if let LinkCompanionEvent::Frame(frame) = inbound.receive().await
                && !crate::vendor::try_run_cli(&frame)
                && let Ok(reply) = ReplyFrame::from_slice(&[RESP_CODE_ERR, ERR_CODE_UNSUPPORTED_CMD])
            {
                outbound.send(reply).await;
            }
        }
    };
    match embassy_futures::select::select(answer, crate::vendor::serve_console_cli()).await {
        embassy_futures::select::Either::First(never) | embassy_futures::select::Either::Second(never) => never,
    }
}

/// Drive a companion link.
/// Vendor frames are dispatched directly.
/// When `companion` is provided, non-vendor frames are forwarded to the companion driver and its replies are
/// multiplexed onto the same transport.
/// Otherwise non-vendor frames are answered with `UNSUPPORTED` or handled as CLI commands.
/// Returns only when a command requests entry into the bootloader.
pub async fn pump<I: LinkIo>(io: &mut I, companion: Option<&Companion>) -> DfuRequested {
    use embassy_futures::select::{Either3, Either4, select3, select4};

    crate::vendor::attach();
    crate::usb_data::note_link_serving(true);
    let mut deframer = Deframer::new(SYNC_TO_NODE);
    let mut buf = [0u8; 64];
    // Use a sleep-gate subscription to suspend the console driver when sleep is allowed
    let mut gate = crate::power::SleepGate::light_sleep();
    // The driver opens its session on the first frame, not on attach, so a bus that is always up
    // (USB-Serial-JTAG) counts no live session while no host program has it open.
    loop {
        // A USB off request applies once every queued reply and push has been sent
        if crate::usb_data::pending_off()
            && !crate::vendor::push_queued()
            && companion.is_none_or(|c| c.outbound.is_empty())
        {
            crate::usb_data::apply_pending();
        }
        // The driver's next reply payload, or a future that never completes when no companion driver is provided
        let reply = async {
            match companion {
                Some(c) => c.outbound.receive().await,
                None => core::future::pending::<ReplyFrame>().await,
            }
        };
        // Resolves when a log is queued, on the link that sends them
        let sends_logs = io.sends_logs();
        let log = async {
            if sends_logs {
                crate::devlog::wait().await;
            } else {
                core::future::pending::<()>().await;
            }
        };
        // Read before the read borrows the transport: whether it can shed its driver right now
        let can_suspend = io.may_suspend();
        let inbound = select4(
            io.read(&mut buf),
            crate::vendor::next_push(),
            crate::vendor::wait_history(),
            reply,
        );
        // A transport that can release its driver races the link against the sleep gate, suspending
        // as soon as the node may sleep.
        // One that cannot keeps serving and re-checks after the next event.
        // The defmt ring drains only between whole frames, so log bytes never split a frame.
        // A USB off request wakes the loop so the check above runs.
        if can_suspend {
            let pending = crate::usb_data::wait_pending();
            match select4(inbound, log, gate.wait_may_sleep(), pending).await {
                Either4::First(got) => {
                    if serve_inbound(io, companion, &mut deframer, &buf, got).await {
                        break;
                    }
                }
                Either4::Second(()) => drain_devlog(io).await,
                Either4::Third(()) => suspend_console(io, &mut gate).await,
                Either4::Fourth(()) => {}
            }
        } else {
            match select3(inbound, log, crate::usb_data::wait_pending()).await {
                Either3::First(got) => {
                    if serve_inbound(io, companion, &mut deframer, &buf, got).await {
                        break;
                    }
                }
                Either3::Second(()) => drain_devlog(io).await,
                Either3::Third(()) => {}
            }
        }
    }
    // The caller resets the board, so write the settings and records still queued
    crate::flash_store::drain_writes(crate::flash_store::DRAIN_TIMEOUT).await;
    DfuRequested
}

/// Handle an inbound link event.
/// Return whether a command requested entry into the bootloader.
async fn serve_inbound<I: LinkIo>(
    io: &mut I,
    companion: Option<&Companion>,
    deframer: &mut Deframer,
    buf: &[u8],
    got: embassy_futures::select::Either4<Result<usize, ()>, Frame, crate::vendor::HistoryBytes, ReplyFrame>,
) -> bool {
    use embassy_futures::select::Either4;

    use crate::vendor::{self, Outcome};

    match got {
        Either4::First(Ok(n)) => {
            // Treat each received byte as activity and restart the console idle timer
            crate::power::note_console_activity();
            let mut outcome = Outcome::Done;
            deframer.feed(now_ms(), &buf[..n], |payload| {
                if vendor::is_vendor(payload) {
                    // The last vendor frame in this read sets the outcome.
                    // Only `Dfu` and `Unsupported` are handled here, and neither continues through the companion
                    // path.
                    outcome = vendor::handle(payload);
                } else if let Some(c) = companion {
                    // Forward companion frames to the driver, dropped if its queue is full so the app can retry
                    if let Ok(frame) = Frame::from_slice(payload) {
                        let _ = c.inbound.try_send(LinkCompanionEvent::Frame(frame));
                    }
                } else if !vendor::try_run_cli(payload) {
                    // With no companion, a non-vendor frame is a frame-CLI line for repeater admin,
                    // routed to the engine. Anything else is unsupported.
                    outcome = Outcome::Unsupported;
                }
            });
            match outcome {
                Outcome::Done => {}
                Outcome::Unsupported => {
                    if let Some(reply) = vendor::unsupported() {
                        write(io, &reply).await;
                    }
                }
                Outcome::Dfu => {
                    // Send the bootloader identification reply before the caller closes the link
                    drain(io).await;
                    return true;
                }
            }
        }
        // End the session after a read failure and wait for the port to reopen
        Either4::First(Err(())) => {
            // Discard any partial frame from the departed host so it does not leak into the next session
            *deframer = Deframer::new(SYNC_TO_NODE);
            if let Some(c) = companion {
                c.inbound.send(LinkCompanionEvent::Detached).await;
            }
            crate::usb_data::note_link_serving(false);
            io.reopen().await;
            crate::usb_data::note_link_serving(true);
            if let Some(c) = companion {
                c.inbound.send(LinkCompanionEvent::Attached).await;
            }
        }
        Either4::Second(frame) => write(io, &frame).await,
        Either4::Third(page) => write_history(io, page).await,
        Either4::Fourth(payload) => write(io, &payload).await,
    }
    false
}

/// Suspend the console driver until transport activity or a power-mode change requires it.
/// Bytes received while suspended are lost, so the first UART keypress only wakes the console.
async fn suspend_console<I: LinkIo>(io: &mut I, gate: &mut crate::power::SleepGate) {
    use embassy_futures::select::{Either, select};

    crate::power::note_console_suspended(true);
    // A suspended console sends nothing, so a USB off request applies at once
    crate::usb_data::note_link_serving(false);
    io.suspend();
    // Transport activity restarts the idle timer to keep the console available.
    // A power-mode change only resumes the driver.
    if let Either::Second(()) = select(gate.wait_awake(), io.wake()).await {
        crate::power::note_console_activity();
    }
    io.resume();
    crate::usb_data::note_link_serving(true);
    crate::power::note_console_suspended(false);
}

/// Stream one history page: BEGIN, its CBOR rows in chunks, END.
/// The writes use the link's pacing, so a slow host stalls this pump and not the storage task that read the page.
async fn write_history<I: LinkIo>(io: &mut I, page: crate::vendor::HistoryBytes) {
    use mesh_core::proto::meshcore::vendor as codec;

    let crate::vendor::HistoryBytes { complete, rows, bytes } = page;
    write(io, &codec::encode_history_begin(complete, rows, bytes.len() as u32)).await;
    for (seq, chunk) in bytes.chunks(crate::vendor::PUSH_CHUNK).enumerate() {
        write(io, &codec::encode_history_chunk(seq as u8, chunk)).await;
    }
    write(io, &codec::encode_history_end()).await;
}

/// Header then payload, so a frame needs no copy of its body
async fn write<I: LinkIo>(io: &mut I, payload: &[u8]) {
    if !fits(SYNC_FROM_NODE, payload) {
        return;
    }
    let _ = io.write_all(&header(SYNC_FROM_NODE, payload)).await;
    let _ = io.write_all(payload).await;
}

/// Push out whatever is already queued, without waiting for more
async fn drain<I: LinkIo>(io: &mut I) {
    while let Some(frame) = crate::vendor::try_next_push() {
        write(io, &frame).await;
    }
}

/// Send the queued logs, each frame in one write.
/// Nothing is queued on a board without the serial logger.
async fn drain_devlog<I: LinkIo>(io: &mut I) {
    let mut frame = [0u8; crate::devlog::FRAME_LEN];
    while io.log_ready().await {
        let len = crate::devlog::next_frame(&mut frame);
        if len == 0 || io.write_log(&frame[..len]).await.is_err() {
            break;
        }
    }
}

fn now_ms() -> u32 {
    embassy_time::Instant::now().as_millis() as u32
}
