//! USB Serial/JTAG transport for the companion link.
//!
//! The link task is the only writer of the port, so a log is never sent inside a frame.
//! The panic handler writes to the port directly, with interrupts masked.

use embassy_executor::Spawner;
use embedded_io_async::{Read, Write};
use esp_hal::Async;
use esp_hal::peripherals::USB_DEVICE;
use esp_hal::time::{Duration, Instant};
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx, UsbSerialJtagTx};
use firmware_common::devlog::FRAME_LEN;
use firmware_common::link::{Companion, LinkCompanionSender, LinkIo, LinkReplyReceiver};

/// Transmit FIFO size in bytes, sent as one USB packet
const PACKET_LEN: usize = 64;

/// Longest wait for a host to read a log frame
const LOG_TIMEOUT: embassy_time::Duration = embassy_time::Duration::from_millis(250);

/// Longest wait of the panic handler for a host to read the transmit FIFO
const PANIC_TIMEOUT: Duration = Duration::from_millis(50);

/// Whether the transmit FIFO accepts bytes, which it does not while no host reads a full packet
fn fifo_free() -> bool {
    USB_DEVICE::regs()
        .ep1_conf()
        .read()
        .serial_in_ep_data_free()
        .bit_is_set()
}

/// Write `bytes` from the panic handler, returning false when no host reads them
pub(crate) fn write_blocking(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| {
        if !fifo_free() && !flush_blocking() {
            return false;
        }
        // SAFETY: the field takes any byte value
        #[allow(unsafe_code)]
        USB_DEVICE::regs().ep1().write(|w| unsafe { w.rdwr_byte().bits(byte) });
        true
    })
}

/// Send the FIFO as a packet and wait until a host has read it, returning false after a timeout
pub(crate) fn flush_blocking() -> bool {
    USB_DEVICE::regs().ep1_conf().modify(|_, w| w.wr_done().set_bit());
    let start = Instant::now();
    while !fifo_free() {
        if start.elapsed() > PANIC_TIMEOUT {
            return false;
        }
    }
    true
}

pub struct Link {
    /// Active RX and TX drivers.
    /// Drop both during sleep-listening to release their wake locks, then rebuild them from the
    /// peripheral when resuming.
    halves: Option<(UsbSerialJtagRx<'static, Async>, UsbSerialJtagTx<'static, Async>)>,
    /// Whether this link claimed the logs
    logs: bool,
    /// Log frame last started
    log: [u8; FRAME_LEN],
    /// Bytes of `log` not yet in the FIFO, as start and end offsets
    unsent: core::ops::Range<usize>,
}

impl Link {
    #[must_use]
    pub fn new(rx: UsbSerialJtagRx<'static, Async>, tx: UsbSerialJtagTx<'static, Async>) -> Link {
        Link {
            halves: Some((rx, tx)),
            logs: firmware_common::devlog::claim(),
            log: [0; FRAME_LEN],
            unsent: 0..0,
        }
    }

    /// Send the rest of the last log frame and wait until the FIFO is free.
    /// A cancelled call continues at the next packet, since the driver fills the FIFO before its first wait.
    async fn finish_log(&mut self) -> Result<(), ()> {
        let (_, tx) = self.halves.as_mut().ok_or(())?;
        if fifo_free() && self.unsent.is_empty() {
            return Ok(());
        }
        while !self.unsent.is_empty() {
            // The driver does not check for space, so wait until a host has read the previous packet
            if !fifo_free() {
                tx.flush().await.map_err(|_| ())?;
            }
            let start = self.unsent.start;
            let end = self.unsent.end.min(start + PACKET_LEN);
            self.unsent.start = end;
            tx.write_all(&self.log[start..end]).await.map_err(|_| ())?;
        }
        tx.flush().await.map_err(|_| ())
    }
}

impl LinkIo for Link {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        match &mut self.halves {
            Some((rx, _)) => rx.read(buf).await.map_err(|_| ()),
            // Treat an unexpected read while the console is paused as a closed port
            None => Err(()),
        }
    }

    /// An unfinished log frame is completed first, so a host does not read `bytes` as the rest of it
    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ()> {
        self.finish_log().await?;
        let (_, tx) = self.halves.as_mut().ok_or(())?;
        tx.write_all(bytes).await.map_err(|_| ())?;
        tx.flush().await.map_err(|_| ())
    }

    fn sends_logs(&self) -> bool {
        self.logs
    }

    /// A full FIFO means that no program on a host reads the port
    async fn log_ready(&mut self) -> bool {
        self.halves.is_some()
            && fifo_free()
            && matches!(
                embassy_time::with_timeout(LOG_TIMEOUT, self.finish_log()).await,
                Ok(Ok(()))
            )
    }

    /// Write `frame` within [`LOG_TIMEOUT`], returning `Err(())` on timeout or if a prior frame has unsent packets.
    /// Callers must check [`log_ready`](Self::log_ready) first so any prior partial frame finishes before queuing
    /// another.
    /// The timeout bounds the wait so the link task can enter light sleep when no host is attached.
    /// Packets remaining after a timeout are sent before the next write.
    async fn write_log(&mut self, frame: &[u8]) -> Result<(), ()> {
        if !self.unsent.is_empty() {
            return Err(());
        }
        self.log[..frame.len()].copy_from_slice(frame);
        self.unsent = 0..frame.len();
        embassy_time::with_timeout(LOG_TIMEOUT, self.finish_log())
            .await
            .map_err(|_| ())?
    }

    /// Allow the console to pause only when no USB host is attached.
    /// Use the host state reported by the USB frame sampler.
    fn may_suspend(&self) -> bool {
        !firmware_common::power::usb_host_attached()
    }

    /// Drop the halves, releasing the wake locks the `UsbSerialJtagRx` and `UsbSerialJtagTx` hold
    fn suspend(&mut self) {
        self.halves = None;
        self.unsent = 0..0;
    }

    #[allow(unsafe_code)]
    fn resume(&mut self) {
        // SAFETY: `suspend` dropped the only halves, so USB_DEVICE has no other live owner here
        let device = unsafe { USB_DEVICE::steal() };
        self.halves = Some(UsbSerialJtag::new(device).into_async().split());
    }

    /// Wait for the frame sampler to detect a USB host, checking every ten seconds.
    /// A suspended console has no light-sleep wake, so the timer wakes let the sampler keep looking.
    async fn wake(&mut self) {
        while !firmware_common::power::usb_host_attached() {
            embassy_time::Timer::after(embassy_time::Duration::from_secs(10)).await;
        }
    }
}

/// Drive the link until a command requests the bootloader, then reboot into it.
/// When companion channels are supplied, the link also runs the phone-app frame protocol, so the frame CLI reaches the
/// node over serial as it does over BLE.
pub async fn run(link: &mut Link, companion: Option<&Companion>) -> ! {
    firmware_common::link::pump(link, companion).await;
    crate::reset::full_system_reset()
}

#[embassy_executor::task]
async fn console_task(mut link: Link) -> ! {
    run(&mut link, None).await
}

#[embassy_executor::task]
async fn console_companion_task(mut link: Link, inbound: LinkCompanionSender, outbound: LinkReplyReceiver) -> ! {
    // This task owns `Companion`, so the reference passed to `pump` remains valid until `pump` returns without
    // requiring a static allocation.
    let companion = Companion { inbound, outbound };
    run(&mut link, Some(&companion)).await
}

/// Take the port, build the console and put it on the executor. **Call it directly behind `esp_rtos::start`**, the
/// first point a task can be taken: everything below reports through it.
pub fn spawn(spawner: Spawner, usb_device: USB_DEVICE<'static>) {
    let (rx, tx) = UsbSerialJtag::new(usb_device).into_async().split();
    spawner.spawn(console_task(Link::new(rx, tx)).expect("companion link"));
    // The queue has an owner from the spawn, not from the first poll: `main` boots on before the link task runs, and
    // lines logged in between would be dropped as unclaimed.
    firmware_common::vendor::attach();
}

/// Like [`spawn`], with the pump wired to a companion driver over the companion channels, so opcode-66 frame-CLI
/// commands run through the node instead of returning an unsupported reply.
pub fn spawn_with_companion(
    spawner: Spawner,
    usb_device: USB_DEVICE<'static>,
    inbound: LinkCompanionSender,
    outbound: LinkReplyReceiver,
) {
    let (rx, tx) = UsbSerialJtag::new(usb_device).into_async().split();
    spawner.spawn(console_companion_task(Link::new(rx, tx), inbound, outbound).expect("companion link"));
    firmware_common::vendor::attach();
}
