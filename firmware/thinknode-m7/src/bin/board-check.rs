#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
//! Hardware bring-up diagnostic: probes each bus and prints the previous boot state.
//!
//! Because the board has no screen, output goes only to the USB console.
//! It reports four values that cannot be known at build time: the flash and PSRAM chip IDs,
//! whether the LR1110 comes out of reset, and whether the CH390D responds without a reset line.
//! It then checks that Wi-Fi finds access points again after a restart.
//! It also blinks the two LEDs at distinct rates so their case labels can be verified visually.

extern crate alloc;

use defmt::info;
use embassy_executor::Spawner;
use embassy_time::{Duration, Timer};
use embedded_hal::digital::OutputPin as _;
use embedded_hal_async::spi::{Operation, SpiDevice as _};
use esp_common::net::wifi;
use esp_hal::clock::CpuClock;
use esp_hal::efuse;
use esp_hal::gpio::{Input, Output};
use esp_hal::peripherals::WIFI;
use esp_hal::rtc_cntl::reset_reason;
use esp_hal::system::Cpu;
use esp_hal::timer::timg::TimerGroup;
use firmware_common::wifiscan::{self, ScanState};
use lr11xx::Lr11xx;
use thinknode_m7::{board, flash, identity, led, panic};

// Default app descriptor required by the esp-idf bootloader
esp_bootloader_esp_idf::esp_app_desc!();

/// First of the CH390D's identity registers: vendor ID, product ID, then the die revision.
/// An access is one opcode byte then the data, and for a read the opcode is the register number itself, where a write
/// would set bit 7.
const CH390_VIDL: u8 = 0x28;
/// The product ID value on a CH390
const CH390_PID: u16 = 0x9151;

/// One CH390D register, or `None` if the transfer itself failed
async fn ch390_reg(spi: &mut board::SpiDev, reg: u8) -> Option<u8> {
    let mut byte = [0u8; 1];
    let read = spi
        .transaction(&mut [Operation::Write(&[reg]), Operation::Read(&mut byte)])
        .await
        .is_ok();
    read.then_some(byte[0])
}

/// The silicon's identity, its last reset cause, and the flash and PSRAM sizes the module fits.
/// eFuses are one-time programmed, so the base MAC distinguishes two otherwise identical boards
/// across reflashes.
fn report_chip(flash: esp_hal::peripherals::FLASH<'static>) {
    let revision = efuse::chip_revision();
    let mac = efuse::base_mac_address();
    info!(
        "esp32-s3 rev {=u8}.{=u8}, package {=u8}, base mac {}",
        revision.major,
        revision.minor,
        efuse::read_field_le::<u8>(efuse::PKG_VERSION),
        firmware_common::addr_fmt::Mac::from_slice(mac.as_bytes()),
    );
    match reset_reason(Cpu::ProCpu) {
        Some(reason) => info!("reset cause {}", defmt::Debug2Format(&reason)),
        None => defmt::warn!("reset cause not recognised"),
    }

    let capacity = esp_storage::FlashStorage::new(flash).capacity();
    info!(
        "flash {=usize} B; store {=u32:#x}..{=u32:#x}, identity sector {=u32:#x}",
        capacity,
        flash::STORAGE_BASE,
        flash::STORAGE_BASE + flash::STORAGE_LEN,
        identity::FLASH_OFFSET,
    );
    if (capacity as u32) < identity::FLASH_OFFSET + identity::SECTOR_SIZE {
        defmt::error!("the partition table runs past the end of this part");
    }

    for (i, region) in esp_alloc::HEAP.stats().region_stats.iter().enumerate() {
        if let Some(r) = region {
            info!("heap region {=usize}: {=usize} B free of {=usize}", i, r.free, r.size);
        }
    }
}

/// A returned version and EUI confirm that SPI, BUSY and the reset line match the pin map
async fn report_radio(spi: board::SpiDev, mut reset: Output<'static>, mut busy: Input<'static>) {
    if !firmware_common::lr11xx::hard_reset(&mut reset, &mut busy).await {
        defmt::error!("lr1110: BUSY never dropped after reset");
        return;
    }
    let mut radio = match Lr11xx::new(spi, busy).await {
        Ok(radio) => radio,
        Err(err) => {
            defmt::error!("lr1110 did not answer: {}", err);
            return;
        }
    };
    match radio.version().await {
        Ok(v) => info!(
            "lr1110 hw {=u8:#04x} fw {=u8}.{=u8}",
            v.hw_version(),
            v.fw_major(),
            v.fw_minor(),
        ),
        Err(err) => defmt::error!("lr1110 version read failed: {}", err),
    }
    match radio.chip_eui().await {
        Ok(eui) => info!("lr1110 eui {=[u8]:02x}", eui),
        Err(err) => defmt::error!("lr1110 eui read failed: {}", err),
    }
}

/// Read the controller's identity cold, before any reset.
/// The variant brings out no reset line, so a chip that responds only after `NCR.RST` would need a software reset on
/// this board.
async fn report_eth(mut spi: board::SpiDev, int: &Input<'static>) {
    let mut id = [0u8; 5];
    for (i, byte) in id.iter_mut().enumerate() {
        match ch390_reg(&mut spi, CH390_VIDL + i as u8).await {
            Some(value) => *byte = value,
            None => {
                defmt::error!("ch390d: spi transfer failed");
                return;
            }
        }
    }
    let vendor = u16::from_le_bytes([id[0], id[1]]);
    let product = u16::from_le_bytes([id[2], id[3]]);
    if product == CH390_PID {
        info!(
            "ch390d: vendor {=u16:#06x} product {=u16:#06x} rev {=u8:#04x}, int line {=str}",
            vendor,
            product,
            id[4],
            if int.is_high() { "high" } else { "low" },
        );
    } else {
        defmt::error!(
            "ch390d: product id {=u16:#06x}, expected {=u16:#06x}",
            product,
            CH390_PID
        );
    }
}

/// Number of access points found by a scan on a new Wi-Fi controller, or `None` if the controller or the scan failed.
/// The controller is dropped before the return, which powers the modem domain off.
async fn scan_once(wifi: &mut WIFI<'static>) -> Option<usize> {
    let mut controller = match wifi::controller(wifi.reborrow(), wifi::window_profile()) {
        Ok(controller) => controller,
        Err(err) => {
            defmt::error!("wifi: failed to start controller ({})", err);
            return None;
        }
    };
    wifi::scan(&mut controller).await;
    (wifiscan::state() == ScanState::Done).then(|| wifiscan::with(<[_]>::len))
}

/// Check that Wi-Fi still receives after a random draw made between two controllers.
/// A draw that enables the PHY while the modem domain is off corrupts the baseband registers restored by the next
/// controller, which then finds no access points.
async fn check_wifi_restart(mut wifi: WIFI<'static>) {
    let before = scan_once(&mut wifi).await;
    if firmware_common::random::draw_u32().is_none() {
        defmt::error!("wifi restart: FAIL, no random source");
        return;
    }
    let after = scan_once(&mut wifi).await;
    match (before, after) {
        (Some(0), _) => defmt::warn!("wifi restart: not checked, no access point in range"),
        (Some(before), Some(after)) if after > 0 => {
            info!(
                "wifi restart: PASS, {=usize} then {=usize} access points",
                before, after
            );
        }
        (Some(before), Some(_)) => {
            defmt::error!("wifi restart: FAIL, {=usize} then 0 access points", before);
        }
        _ => defmt::error!("wifi restart: FAIL, scan did not finish"),
    }
}

#[embassy_executor::task]
async fn button_task(mut button: Input<'static>) {
    loop {
        button.wait_for_falling_edge().await;
        info!("button pressed");
        button.wait_for_rising_edge().await;
        info!("button released");
    }
}

/// Blinks the two LEDs at different rates, so the pin of each LED is visible on the case
#[embassy_executor::task]
async fn led_task(mut status: led::Led, mut activity: led::Led) {
    let mut tick = 0u32;
    loop {
        let _ = status.set_state((tick % 8 < 4).into());
        let _ = activity.set_state(tick.is_multiple_of(2).into());
        tick = tick.wrapping_add(1);
        Timer::after(Duration::from_millis(125)).await;
    }
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // Painted before any deep call chain runs, so the heartbeat can measure the stack peak
    esp_common::census::paint_stack();
    thinknode_m7::init_heap(peripherals.PSRAM);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    // UART console used by this binary, spawned on the first executor
    esp_common::uart::spawn(spawner, peripherals.UART0);

    // The WCH bridge's port exists even while the MCU is down, so this wait lets a serial monitor
    // attach before the banner.
    Timer::after_secs(1).await;

    info!(
        "thinknode-m7 board-check v{=str}, built at unix {=str}",
        mesh_core::proto::meshcore::FIRMWARE_VERSION_NUMBER,
        env!("BUILD_UNIX_EPOCH"),
    );

    if let Some(msg) = panic::take_panic() {
        defmt::error!("previous panic: {=str}", msg);
        panic::log_last_backtrace();
    } else {
        info!("no previous panic");
    }
    report_chip(peripherals.FLASH);

    let (radio_reset, _irq, radio_busy) =
        board::radio_lines(peripherals.GPIO39, peripherals.GPIO38, peripherals.GPIO13);
    report_radio(
        board::radio_spi(
            peripherals.SPI2,
            peripherals.GPIO11,
            peripherals.GPIO9,
            peripherals.GPIO10,
            peripherals.GPIO12,
        ),
        radio_reset,
        radio_busy,
    )
    .await;

    let eth_int = board::eth_int(peripherals.GPIO45);
    report_eth(
        board::eth_spi(
            peripherals.SPI3,
            peripherals.GPIO47,
            peripherals.GPIO14,
            peripherals.GPIO48,
            peripherals.GPIO21,
        ),
        &eth_int,
    )
    .await;

    esp_common::random::install();
    check_wifi_restart(peripherals.WIFI).await;

    spawner.spawn(button_task(board::button(peripherals.GPIO4)).expect("spawn button"));
    let (status, activity) = led::claim(peripherals.LEDC, peripherals.GPIO3, peripherals.GPIO46);
    spawner.spawn(led_task(status, activity).expect("spawn leds"));
    // No panel or store receives the census, so the once-a-minute log line is its only output
    spawner.spawn(esp_common::census::heartbeat_silent().expect("spawn heartbeat"));

    loop {
        Timer::after_secs(3600).await;
    }
}
