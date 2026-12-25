//! Companion links over UART0 and an optional UART1 interface.
//!
//! UART0 connects through the board's USB-serial bridge.
//! A board can route a separate companion link through another serial interface on UART1.
//!
//! Suspending the console releases its RX and TX drivers and their wake locks, then configures RX
//! as a low-level GPIO wake source.
//! The first character wakes the chip and is lost, and subsequent characters are read normally.
#![allow(unsafe_code)]

use core::sync::atomic::{AtomicBool, Ordering};

use embassy_executor::Spawner;
use embedded_io_async::{Read, Write};
use esp_hal::Async;
use esp_hal::gpio::interconnect::{PeripheralInput, PeripheralOutput};
use esp_hal::gpio::{Event, Input, InputConfig, Pull};
use esp_hal::peripherals::{UART0, UART1};
use esp_hal::time::{Duration, Instant};
use esp_hal::uart::{Config, Uart, UartRx, UartTx};
use firmware_common::link::{Companion, IoLink, LinkCompanionSender, LinkIo, LinkReplyReceiver};

/// The bridge, flasher and companion tool expect a fixed baud rate of 115200
const BAUD: u32 = 115_200;

/// Transmit FIFO fill level in bytes up to which the panic handler adds bytes, below the 128 bytes of every chip
const FIFO_FILL: usize = 100;

/// Longest wait of the panic handler for the transmit FIFO, which empties in 11 ms at [`BAUD`]
const PANIC_TIMEOUT: Duration = Duration::from_millis(50);

/// Set when the UART0 link claimed the logs
static SENDS_LOGS: AtomicBool = AtomicBool::new(false);

/// Whether logs are sent over UART0.
/// Always `true` on the classic ESP32, which does not have a USB port.
pub(crate) fn sends_logs() -> bool {
    cfg!(feature = "esp32") || SENDS_LOGS.load(Ordering::Relaxed)
}

/// Set while the UART0 link is suspended
static SUSPENDED: AtomicBool = AtomicBool::new(false);

/// Reopen UART0 for the panic handler if its link is suspended.
/// Suspension stops the UART0 clocks and disconnects U0TXD, so the FIFO is not sent.
pub(crate) fn reopen_blocking() {
    if !SUSPENDED.swap(false, Ordering::Acquire) {
        return;
    }
    // SAFETY: `suspend` dropped both drivers, and no task runs after a panic
    let (uart, tx) = unsafe { (UART0::steal(), U0Txd::steal()) };
    if let Ok(uart) = Uart::new(uart, Config::default().with_baudrate(BAUD)) {
        // Dropping the driver would stop the clocks again
        core::mem::forget(uart.with_tx(tx));
    }
}

/// Wait until the transmit FIFO has at most `level` bytes, returning false after a timeout
fn wait_fifo(level: usize) -> bool {
    let start = Instant::now();
    while usize::from(UART0::regs().status().read().txfifo_cnt().bits()) > level {
        if start.elapsed() > PANIC_TIMEOUT {
            return false;
        }
    }
    true
}

/// Write `bytes` from the panic handler, returning false when the FIFO does not empty
pub(crate) fn write_blocking(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| {
        let free = wait_fifo(FIFO_FILL);
        if free {
            // SAFETY: the field takes any byte value
            UART0::regs().fifo().write(|w| unsafe { w.rxfifo_rd_byte().bits(byte) });
        }
        free
    })
}

/// Wait until the FIFO is empty, since the reset after a panic discards its bytes
pub(crate) fn flush_blocking() -> bool {
    wait_fifo(0)
}

/// The chip's U0RXD pad, routed to the driver and listened on by the RX wake once it has let go
#[cfg(feature = "esp32")]
type U0Rxd = esp_hal::peripherals::GPIO3<'static>;
#[cfg(feature = "esp32s3")]
type U0Rxd = esp_hal::peripherals::GPIO44<'static>;
#[cfg(feature = "esp32p4")]
type U0Rxd = esp_hal::peripherals::GPIO38<'static>;

/// The chip's U0TXD pad
#[cfg(feature = "esp32")]
type U0Txd = esp_hal::peripherals::GPIO1<'static>;
#[cfg(feature = "esp32s3")]
type U0Txd = esp_hal::peripherals::GPIO43<'static>;
#[cfg(feature = "esp32p4")]
type U0Txd = esp_hal::peripherals::GPIO37<'static>;

/// Initialize UART0 at the console baud rate on its own pads and split it into RX and TX drivers.
/// The pads are named explicitly: `Uart::new` ties the RX input to a constant high level, so a
/// driver built without `with_rx` never receives a byte.
fn open_uart0(uart: UART0<'static>) -> (UartRx<'static, Async>, UartTx<'static, Async>) {
    // SAFETY: the U0TXD and U0RXD pads belong to the console, and no board claims them elsewhere
    let (tx, rx) = unsafe { (U0Txd::steal(), U0Rxd::steal()) };
    Uart::new(uart, Config::default().with_baudrate(BAUD))
        .expect("console uart")
        .with_tx(tx)
        .with_rx(rx)
        .into_async()
        .split()
}

/// UART0 companion link that releases its drivers while suspended.
/// RX wake uses the MCU U0RXD pad, which must match the board bridge wiring.
pub struct Link {
    halves: Option<(UartRx<'static, Async>, UartTx<'static, Async>)>,
    /// Whether this link claimed the logs
    logs: bool,
}

impl Link {
    fn new(uart: UART0<'static>) -> Link {
        let logs = firmware_common::devlog::claim();
        SENDS_LOGS.store(logs, Ordering::Relaxed);
        Link {
            halves: Some(open_uart0(uart)),
            logs,
        }
    }

    /// Reopen UART0 after suspension
    fn open() -> (UartRx<'static, Async>, UartTx<'static, Async>) {
        // SAFETY: `suspend` dropped both drivers before resume, so UART0 has no live owner
        open_uart0(unsafe { UART0::steal() })
    }
}

impl LinkIo for Link {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        match &mut self.halves {
            Some((rx, _)) => Read::read(rx, buf).await.map_err(|_| ()),
            // Return an error for an unexpected read while the console is suspended
            None => Err(()),
        }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ()> {
        let (_, tx) = self.halves.as_mut().ok_or(())?;
        tx.write_all(bytes).await.map_err(|_| ())?;
        Write::flush(tx).await.map_err(|_| ())
    }

    fn sends_logs(&self) -> bool {
        self.logs
    }

    /// Allow suspension because activity on the RX pin can wake the console
    fn may_suspend(&self) -> bool {
        true
    }

    /// Drop the halves, releasing the `UartRx` and `UartTx` wake locks
    fn suspend(&mut self) {
        self.halves = None;
        SUSPENDED.store(true, Ordering::Release);
    }

    fn resume(&mut self) {
        SUSPENDED.store(false, Ordering::Release);
        self.halves = Some(Self::open());
    }

    async fn wake(&mut self) {
        // SAFETY: `suspend` dropped both drivers, so the peripheral has released U0RXD
        let mut rx = Input::new(unsafe { U0Rxd::steal() }, InputConfig::default().with_pull(Pull::Up));
        // The start bit pulls the idle-high RX line low, and a waiting pin ends a light sleep
        rx.wait_for(Event::LowLevel).await;
    }
}

/// Drive one link until a command requests the bootloader, then reboot into it.
/// With `companion` channels the link also runs the phone-app frame protocol.
pub async fn run<L: LinkIo>(link: &mut L, companion: Option<&Companion>) -> ! {
    firmware_common::link::pump(link, companion).await;
    crate::reset::full_system_reset()
}

#[embassy_executor::task]
async fn console_task(mut link: Link) -> ! {
    run(&mut link, None).await
}

#[embassy_executor::task]
async fn console_companion_task(mut link: Link, inbound: LinkCompanionSender, outbound: LinkReplyReceiver) -> ! {
    // This task owns `Companion`, so the reference passed to `pump` remains valid until `pump` returns
    let companion = Companion { inbound, outbound };
    run(&mut link, Some(&companion)).await
}

/// Initialize and spawn the console immediately after `esp_rtos::start`, when spawning tasks
/// becomes possible, so it can receive subsequent boot logs.
pub fn spawn(spawner: Spawner, uart: UART0<'static>) {
    spawner.spawn(console_task(Link::new(uart)).expect("companion link"));
    // Claim the log queue now, before the task's first poll, so logs emitted during the rest of
    // boot are queued instead of dropped.
    firmware_common::vendor::attach();
}

/// [`spawn`] with the pump wired to the companion channels, so the bridge carries the companion frame protocol beside
/// the console and the logs.
pub fn spawn_with_companion(
    spawner: Spawner,
    uart: UART0<'static>,
    inbound: LinkCompanionSender,
    outbound: LinkReplyReceiver,
) {
    spawner.spawn(console_companion_task(Link::new(uart), inbound, outbound).expect("companion link"));
    firmware_common::vendor::attach();
}

#[embassy_executor::task]
async fn uart1_task(mut link: IoLink<UartRx<'static, Async>, UartTx<'static, Async>>) -> ! {
    run(&mut link, None).await
}

/// Initialize UART1 over the `tx` and `rx` pins and spawn its link.
/// The link is always open, since a UART has no peer to suspend for.
pub fn spawn_uart1(
    spawner: Spawner,
    uart: UART1<'static>,
    tx: impl PeripheralOutput<'static>,
    rx: impl PeripheralInput<'static>,
) {
    let (rx, tx) = Uart::new(uart, Config::default().with_baudrate(BAUD))
        .expect("uart1 link")
        .with_tx(tx)
        .with_rx(rx)
        .into_async()
        .split();
    spawner.spawn(uart1_task(IoLink::new(rx, tx)).expect("uart1 link"));
}
