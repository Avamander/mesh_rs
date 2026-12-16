//! USB Serial/JTAG transport for the companion link.
//!
//! Both halves go through the peripheral rather than `esp_println`, so a frame cannot interleave with the logging
//! backend's writes on the same FIFO.

use embassy_executor::Spawner;
use embedded_io_async::{Read, Write};
use esp_hal::Async;
use esp_hal::peripherals::USB_DEVICE;
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx, UsbSerialJtagTx};
use firmware_common::link::{Companion, LinkCompanionSender, LinkIo, LinkReplyReceiver};

pub struct Link {
    /// Active RX and TX drivers.
    /// Drop both during sleep-listening to release their wake locks, then rebuild them from the
    /// peripheral when resuming.
    halves: Option<(UsbSerialJtagRx<'static, Async>, UsbSerialJtagTx<'static, Async>)>,
}

impl Link {
    #[must_use]
    pub fn new(rx: UsbSerialJtagRx<'static, Async>, tx: UsbSerialJtagTx<'static, Async>) -> Link {
        Link { halves: Some((rx, tx)) }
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

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let (_, tx) = self.halves.as_mut().ok_or(())?;
        tx.write_all(bytes).await.map_err(|_| ())?;
        tx.flush().await.map_err(|_| ())
    }

    /// Allow the console to pause only when no USB host is attached.
    /// Use the host state reported by the USB frame sampler.
    fn may_suspend(&self) -> bool {
        !firmware_common::power::usb_host_attached()
    }

    /// Drop the halves, releasing the wake locks the `UsbSerialJtagRx` and `UsbSerialJtagTx` hold
    fn suspend(&mut self) {
        self.halves = None;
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
