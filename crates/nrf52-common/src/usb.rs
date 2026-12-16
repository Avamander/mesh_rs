//! USB CDC-ACM transport for the companion link.
//!
//! The USB function is split into a device task and a [`LinkIo`] driven by the shared link pump.
//! This module handles the 1200-baud touch because it is a line-coding event on the same endpoint.
//! Boards that do not detect the touch require a double-tap instead.

use core::pin::pin;
use core::sync::atomic::{AtomicBool, Ordering};

use embassy_executor::Spawner;
use embassy_nrf::interrupt::typelevel::Binding;
use embassy_nrf::usb::vbus_detect::HardwareVbusDetect;
#[cfg(feature = "softdevice")]
use embassy_nrf::usb::vbus_detect::SoftwareVbusDetect;
use embassy_nrf::{Peri, interrupt, peripherals};
#[cfg(feature = "softdevice")]
use embassy_sync::once_lock::OnceLock;
use embassy_time::{Duration, Timer};

use embassy_futures::poll_once;
use embassy_futures::select::{Either, select};
use embassy_nrf::usb::vbus_detect::VbusDetect;
use embassy_usb::class::cdc_acm::{CdcAcmClass, ControlChanged, Receiver, Sender, State};
use embassy_usb::{Builder, UsbDevice};
use firmware_common::link::{Companion, LinkCompanionSender, LinkIo, LinkReplyReceiver};
use static_cell::StaticCell;

pub type Driver<V> = embassy_nrf::usb::Driver<'static, V>;

/// Set once the host enables the CDC interface
static CONFIGURED: AtomicBool = AtomicBool::new(false);

/// Whether a host has opened the port. Writes before this are discarded by the disabled endpoint
#[must_use]
pub fn host_connected() -> bool {
    CONFIGURED.load(Ordering::Relaxed)
}

/// The link's end of the port. `on_touch` is the board's reboot into serial DFU
pub struct Link<V: VbusDetect + 'static> {
    tx: Sender<'static, Driver<V>>,
    rx: Receiver<'static, Driver<V>>,
    control: ControlChanged<'static>,
    on_touch: fn() -> !,
    /// DTR as last read, so a falling edge is distinguished from other line-state changes
    dtr: bool,
    /// Whether the next [`reopen`](LinkIo::reopen) waits out the host's driver binding, set by an endpoint error and
    /// cleared by a DTR fall on a port that is still configured.
    settle: bool,
}

impl<V: VbusDetect + 'static> LinkIo for Link<V> {
    /// A DTR fall ends the companion session, as a host program closing the port drops DTR.
    /// A host that pulses DTR mid-session restarts the session, which keeps the message ring but drops the in-flight
    /// reply correlations.
    /// A host that never asserts DTR keeps the session until the endpoint fails.
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, ()> {
        loop {
            match select(self.control.control_changed(), self.rx.read_packet(buf)).await {
                Either::First(()) => {
                    let dtr = self.rx.dtr();
                    // Standard 1200 baud bootloader touch
                    if self.rx.line_coding().data_rate() == 1200 && !dtr {
                        (self.on_touch)();
                    }
                    let fell = self.dtr && !dtr;
                    self.dtr = dtr;
                    if fell {
                        defmt::info!("usb: DTR dropped, ending the serial session");
                        self.settle = false;
                        return Err(());
                    }
                }
                Either::Second(Ok(n)) => return Ok(n),
                Either::Second(Err(_)) => {
                    self.settle = true;
                    return Err(());
                }
            }
        }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), ()> {
        // 63-byte packets keep a full-size write from needing a zero-length terminator
        for chunk in bytes.chunks(63) {
            self.tx.write_packet(chunk).await.map_err(|_| ())?;
        }
        Ok(())
    }

    async fn reopen(&mut self) {
        let mut connection = pin!(self.rx.wait_connection());
        // A bus reset also drops DTR but leaves the port to be configured again, so it settles too
        if poll_once(connection.as_mut()).is_pending() {
            self.settle = true;
            connection.await;
        }
        CONFIGURED.store(true, Ordering::Relaxed);
        if self.settle {
            // The host binds its driver and opens the port well after configuration, and bytes written into that window
            // are dropped host-side.
            // Hold the backlog until a program can have the port open.
            Timer::after(Duration::from_secs(3)).await;
        }
    }
}

pub struct Parts<V: VbusDetect + 'static> {
    pub usb: UsbDevice<'static, Driver<V>>,
    pub link: Link<V>,
}

/// The serial number the Nordic bootloader reports, so a host identifies the board by one string in the app and in DFU:
/// the low half of `DEVICEADDR[1]` with the random-static address bits set, then all of `DEVICEADDR[0]`, as 12
/// upper-case hex digits with the high nibble first.
fn serial_number() -> &'static str {
    static SERIAL: StaticCell<[u8; 12]> = StaticCell::new();
    const HEX: [u8; 16] = *b"0123456789ABCDEF";

    let addr = crate::hardware::device_addr();
    let high = u16::from_le_bytes([addr[4], addr[5]]) | 0xC000;
    let low = u32::from_le_bytes([addr[0], addr[1], addr[2], addr[3]]);
    let mut digits = [0u8; 12];
    for (i, digit) in digits[..4].iter_mut().rev().enumerate() {
        *digit = HEX[usize::from((high >> (4 * i)) & 0xF)];
    }
    for (i, digit) in digits[4..].iter_mut().rev().enumerate() {
        *digit = HEX[(low >> (4 * i)) as usize & 0xF];
    }
    let stored: &'static [u8; 12] = SERIAL.init(digits);
    core::str::from_utf8(stored).unwrap_or("")
}

/// Build the USB device with one CDC-ACM function.
/// `vid`/`pid` and `product` are the board's, so it keeps the identity a host already has for it.
pub fn build<V: VbusDetect + 'static>(
    driver: Driver<V>,
    vid: u16,
    pid: u16,
    product: &'static str,
    on_touch: fn() -> !,
) -> Parts<V> {
    static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static MSOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 64]> = StaticCell::new();
    static STATE: StaticCell<State> = StaticCell::new();

    let mut config = embassy_usb::Config::new(vid, pid);
    config.manufacturer = Some("meshcore-rs");
    config.product = Some(product);
    config.serial_number = Some(serial_number());
    config.max_packet_size_0 = 64;

    let mut builder = Builder::new(
        driver,
        config,
        CONFIG_DESC.init([0; 256]),
        BOS_DESC.init([0; 256]),
        MSOS_DESC.init([0; 256]),
        CONTROL_BUF.init([0; 64]),
    );
    let class = CdcAcmClass::new(&mut builder, STATE.init(State::new()), 64);
    let (tx, rx, control) = class.split_with_control();

    Parts {
        usb: builder.build(),
        link: Link {
            tx,
            rx,
            control,
            on_touch,
            dtr: false,
            settle: true,
        },
    }
}

/// Drive the link until a command requests the bootloader, then reboot into it
pub(crate) async fn run<V: VbusDetect + 'static>(link: &mut Link<V>) -> ! {
    link.reopen().await;
    firmware_common::link::pump(link, None).await;
    (link.on_touch)()
}

/// [`run`] with companion channels, allowing the frame CLI to run over the CDC console as it does over BLE
async fn run_companion<V: VbusDetect + 'static>(
    link: &mut Link<V>,
    inbound: LinkCompanionSender,
    outbound: LinkReplyReceiver,
) -> ! {
    link.reopen().await;
    // This task owns `Companion`, so the reference passed to `pump` remains valid until `pump` returns without
    // requiring a static allocation.
    let companion = Companion { inbound, outbound };
    firmware_common::link::pump(link, Some(&companion)).await;
    (link.on_touch)()
}

/// The source of the USB driver's bus-power state.
/// Without the SoftDevice the `POWER` peripheral raises `USBDETECTED`/`USBREMOVED`/`USBPWRRDY` itself.
/// With the stack enabled the same three arrive as SoC events.
/// One enum rather than a feature-swapped alias, so every bin builds under either feature set.
pub enum Vbus {
    Hardware(HardwareVbusDetect),
    #[cfg(feature = "softdevice")]
    Software(&'static SoftwareVbusDetect),
}

impl VbusDetect for Vbus {
    fn is_usb_detected(&self) -> bool {
        match self {
            Vbus::Hardware(hw) => hw.is_usb_detected(),
            #[cfg(feature = "softdevice")]
            Vbus::Software(sw) => {
                if STACK_OWNS_POWER.load(Ordering::Relaxed) {
                    sw.is_usb_detected()
                } else {
                    embassy_nrf::pac::POWER.usbregstatus().read().vbusdetect()
                }
            }
        }
    }

    async fn wait_power_ready(&mut self) -> Result<(), ()> {
        match self {
            Vbus::Hardware(hw) => hw.wait_power_ready().await,
            #[cfg(feature = "softdevice")]
            Vbus::Software(sw) => loop {
                if STACK_OWNS_POWER.load(Ordering::Relaxed) {
                    return sw.wait_power_ready().await;
                }
                let status = embassy_nrf::pac::POWER.usbregstatus().read();
                if status.outputrdy() {
                    return Ok(());
                }
                if !status.vbusdetect() {
                    return Err(());
                }
                Timer::after(Duration::from_millis(2)).await;
            },
        }
    }
}

/// The USB driver a board builds once its bus-power view is [`Vbus`], which is every board here
pub type BoardDriver = Driver<Vbus>;

/// USB identity of a board, and the bootloader that a 1200-baud touch on the port enters.
/// The identity is per board, because a host identifies the board by it, and the rest of the console is shared.
pub struct Console {
    pub vid: u16,
    pub pid: u16,
    pub product: &'static str,
    /// Reboot into this board's bootloader, whichever one it runs
    pub on_touch: fn() -> !,
    /// The reply to the `identify` line, the literal `firmware_common::identity!` builds in the board crate,
    /// since `CARGO_PKG_NAME` only names the board when it expands there.
    pub identity: &'static str,
}

/// The bindings a board's `bind_interrupts!` must provide for [`spawn`]: `USBD` always, and the bus-power interrupt
/// only where the app owns `POWER`.
#[cfg(not(feature = "softdevice"))]
pub trait ConsoleIrqs:
    Binding<interrupt::typelevel::USBD, embassy_nrf::usb::InterruptHandler<peripherals::USBD>>
    + Binding<interrupt::typelevel::CLOCK_POWER, embassy_nrf::usb::vbus_detect::InterruptHandler>
    + Copy
    + 'static
{
}

#[cfg(not(feature = "softdevice"))]
impl<T> ConsoleIrqs for T where
    T: Binding<interrupt::typelevel::USBD, embassy_nrf::usb::InterruptHandler<peripherals::USBD>>
        + Binding<interrupt::typelevel::CLOCK_POWER, embassy_nrf::usb::vbus_detect::InterruptHandler>
        + Copy
        + 'static
{
}

#[cfg(feature = "softdevice")]
pub trait ConsoleIrqs:
    Binding<interrupt::typelevel::USBD, embassy_nrf::usb::InterruptHandler<peripherals::USBD>> + Copy + 'static
{
}

#[cfg(feature = "softdevice")]
impl<T> ConsoleIrqs for T where
    T: Binding<interrupt::typelevel::USBD, embassy_nrf::usb::InterruptHandler<peripherals::USBD>> + Copy + 'static
{
}

/// Build the console and put both its tasks on the executor. **Call it as early as the board can**, behind
/// `embassy_nrf::init` and the 32 MHz crystal USBD runs on, since everything below reports through it.
/// Under the stack this is also the read of `POWER` that seeds the bus-power view.
pub(crate) fn spawn(
    spawner: Spawner,
    usbd: Peri<'static, peripherals::USBD>,
    irqs: impl ConsoleIrqs,
    console: Console,
) {
    let parts = build_parts(usbd, irqs, console);
    spawner.spawn(usb_task(parts.usb).expect("usb"));
    // One task both ways: inbound commands, and the log lines, captures and taps going out
    spawner.spawn(link_task(parts.link).expect("companion link"));
    // The queue has an owner from the spawn, not from the first poll: `main` boots on before the link task runs, and
    // lines logged in between would be dropped as unclaimed.
    firmware_common::vendor::attach();
}

/// [`spawn`] with the link pump connected to a companion driver through the supplied channels, so opcode-66 frame-CLI
/// commands run through the node instead of returning an unsupported reply.
pub(crate) fn spawn_with_companion(
    spawner: Spawner,
    usbd: Peri<'static, peripherals::USBD>,
    irqs: impl ConsoleIrqs,
    console: Console,
    inbound: LinkCompanionSender,
    outbound: LinkReplyReceiver,
) {
    let parts = build_parts(usbd, irqs, console);
    spawner.spawn(usb_task(parts.usb).expect("usb"));
    spawner.spawn(link_companion_task(parts.link, inbound, outbound).expect("companion link"));
    firmware_common::vendor::attach();
}

/// Build the USB device and console link, shared by [`spawn`] and [`spawn_with_companion`]
fn build_parts(usbd: Peri<'static, peripherals::USBD>, irqs: impl ConsoleIrqs, console: Console) -> Parts<Vbus> {
    #[cfg(not(feature = "softdevice"))]
    let vbus = Vbus::Hardware(HardwareVbusDetect::new(irqs));
    #[cfg(feature = "softdevice")]
    let vbus = Vbus::Software(software_vbus());
    build(
        Driver::new(usbd, irqs, vbus),
        console.vid,
        console.pid,
        console.product,
        console.on_touch,
    )
}

/// [`spawn`] for a board running the Nordic Secure Bootloader: name what the `identify` line answers with, then bring
/// the console up.
/// Set before the console can receive a command, so the first `identify` a host sends is answered by the board, not the
/// fallback of an unnamed image.
pub fn spawn_secure(
    spawner: Spawner,
    usbd: Peri<'static, peripherals::USBD>,
    irqs: impl ConsoleIrqs,
    console: Console,
) {
    firmware_common::dfu::set_identity(console.identity);
    crate::reset::register_dfu();
    spawn(spawner, usbd, irqs, console);
}

/// [`spawn_secure`] with companion channels, for a board serving the frame CLI over its CDC console
pub fn spawn_secure_with_companion(
    spawner: Spawner,
    usbd: Peri<'static, peripherals::USBD>,
    irqs: impl ConsoleIrqs,
    console: Console,
    inbound: LinkCompanionSender,
    outbound: LinkReplyReceiver,
) {
    firmware_common::dfu::set_identity(console.identity);
    crate::reset::register_dfu();
    spawn_with_companion(spawner, usbd, irqs, console, inbound, outbound);
}

/// A diagnostic line over defmt, decoded off the USB console by the daemon and flasher
pub fn log_line(line: impl AsRef<str>) {
    defmt::info!("{=str}", line.as_ref());
}

/// The software view of bus power, seeded from the hardware before the SoftDevice takes `POWER`
#[cfg(feature = "softdevice")]
static SOFTWARE_VBUS: OnceLock<SoftwareVbusDetect> = OnceLock::new();

/// Set once the stack owns `POWER`.
/// Until then the driver reads the live registers, so a cable change during boot is seen.
/// Afterwards the SoC events keep the software view current.
#[cfg(feature = "softdevice")]
static STACK_OWNS_POWER: AtomicBool = AtomicBool::new(false);

/// Whether `POWER` writes must go through the SoftDevice, for code that changes the power mode after boot
#[cfg(feature = "softdevice")]
#[must_use]
pub(crate) fn stack_owns_power() -> bool {
    STACK_OWNS_POWER.load(Ordering::Relaxed)
}

/// Transfer the bus-power view to the SoftDevice: one last live read into the software view,
/// which the SoC events and the supply poll update from here.
/// Call right before enabling the SoftDevice.
#[cfg(feature = "softdevice")]
pub(crate) fn stack_takes_power() {
    let vbus = software_vbus();
    let status = embassy_nrf::pac::POWER.usbregstatus().read();
    vbus.detected(status.vbusdetect());
    if status.outputrdy() {
        vbus.ready();
    }
    // Initialize power-source state from the same reading, and SoC events and polling update it afterwards
    crate::supply::verdict(status.vbusdetect());
    STACK_OWNS_POWER.store(true, Ordering::Relaxed);
}

/// The software view of bus power.
/// The **first** call reads the real state, so it must happen while `POWER` is still the app's (where the board builds
/// its USB driver, or in the pre-enable bring-up).
/// Every later call returns that view, since `USBREGSTATUS` is the SoftDevice's by then.
#[cfg(feature = "softdevice")]
pub(crate) fn software_vbus() -> &'static SoftwareVbusDetect {
    if let Some(seeded) = SOFTWARE_VBUS.try_get() {
        return seeded;
    }
    let mut status = embassy_nrf::pac::POWER.usbregstatus().read();
    // The 3.3 V regulator reports ready a little after the bus reads as powered.
    // Seeding across that gap leaves the driver waiting on a `USBPWRRDY` SoC event, which needs the SoftDevice enabled.
    for _ in 0..1000 {
        if !status.vbusdetect() || status.outputrdy() {
            break;
        }
        cortex_m::asm::delay(64_000);
        status = embassy_nrf::pac::POWER.usbregstatus().read();
    }
    SOFTWARE_VBUS.get_or_init(|| SoftwareVbusDetect::new(status.vbusdetect(), status.outputrdy()))
}

/// Time boot waits for a host to enumerate the console before continuing without one
const SETTLE: Duration = Duration::from_millis(1500);

/// Run the executor for the boot's first slice, so the console enumerates before the rest of boot blocks it out.
/// Nothing [`spawn`] put on the executor runs until `main` awaits.
/// Returns as soon as the host configures the port, times out after [`SETTLE`], and skips both with nothing plugged in.
pub async fn settle() {
    if !crate::supply::bus_powered() {
        return;
    }
    let deadline = embassy_time::Instant::now() + SETTLE;
    while !host_connected() && embassy_time::Instant::now() < deadline {
        Timer::after(Duration::from_millis(2)).await;
    }
}

/// Forward SoftDevice USB power events to the supply detector, which manages the USB driver state, external power
/// status, and USBD HFXO clock request.
/// Events provide immediate edge notifications while `USBREGSTATUS` polling reconciles state.
#[cfg(feature = "softdevice")]
pub(crate) fn on_soc_event(event: nrf_softdevice::SocEvent) {
    use nrf_softdevice::SocEvent;

    match event {
        SocEvent::PowerUsbDetected => crate::supply::verdict(true),
        SocEvent::PowerUsbRemoved => crate::supply::verdict(false),
        SocEvent::PowerUsbPowerReady => crate::supply::power_ready(),
        _ => {}
    }
}

#[embassy_executor::task]
pub async fn usb_task(mut usb: embassy_usb::UsbDevice<'static, BoardDriver>) -> ! {
    usb.run().await
}

#[embassy_executor::task]
pub async fn link_task(mut link: Link<Vbus>) -> ! {
    run(&mut link).await
}

#[embassy_executor::task]
pub(crate) async fn link_companion_task(
    mut link: Link<Vbus>,
    inbound: LinkCompanionSender,
    outbound: LinkReplyReceiver,
) -> ! {
    run_companion(&mut link, inbound, outbound).await
}

/// Reboot into DFU if no host ever configures USB.
/// For a bring-up bin, where a cable is attached and no USB configuration means the image is not running. **Not** for a
/// node, whose normal state may be a battery in a pocket with no host at all, where it would reboot a working board
/// every 3 minutes.
#[embassy_executor::task]
pub async fn deadman_task(reset: fn() -> !) {
    Timer::after(Duration::from_secs(180)).await;
    if !host_connected() {
        reset();
    }
}
