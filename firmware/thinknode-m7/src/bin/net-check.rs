#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
//! Network bring-up diagnostic: verifies link, DHCP lease, DNS resolution, and SNTP clock sync.
//!
//! Checks four runtime steps in sequence: link up, DHCP lease acquisition, DNS lookup, and SNTP
//! time query.
//! If any step fails, the node has no working uplink and the console output identifies the failing
//! step.

extern crate alloc;

use defmt::info;
use embassy_executor::Spawner;
use embassy_time::Timer;
use esp_hal::clock::CpuClock;
use esp_hal::efuse;
use esp_hal::timer::timg::TimerGroup;
use firmware_common::addr_fmt::Ipv4;
use thinknode_m7::{net, panic};

// Default app descriptor required by the esp-idf bootloader
esp_bootloader_esp_idf::esp_app_desc!();

/// Board MAC address read from the eFuse base MAC.
/// One-time programmed, so two M7s on a segment do not collide and a DHCP reservation survives a reflash.
#[cfg(feature = "eth")]
fn board_mac() -> [u8; 6] {
    efuse::base_mac_address()
        .as_bytes()
        .try_into()
        .expect("the base MAC is six bytes")
}

/// Populate the in-memory Wi-Fi credentials from the build-time environment.
/// This diagnostic does not mount flash storage, so credentials apply only to the current run.
#[cfg(feature = "wifi")]
fn seed_credentials(ssid: &str, password: &str) {
    use firmware_common::netcfg::{self, Field, Set, Value};

    let value = |text: &str| Value::from_slice(text.as_bytes()).unwrap_or_default();
    netcfg::apply(&Set::Text(Field::Ssid, value(ssid)));
    netcfg::apply(&Set::Text(Field::Password, value(password)));
}

/// The stack requires a seed its TCP sequence numbers cannot be predicted from.
/// The eFuse MAC is fixed per board, so the boot time is mixed in.
/// Neither is secret, but together they differ between runs.
fn stack_seed() -> u64 {
    let mac = efuse::base_mac_address();
    let mut seed = [0u8; 8];
    seed[..6].copy_from_slice(mac.as_bytes());
    u64::from_le_bytes(seed) ^ embassy_time::Instant::now().as_ticks()
}

#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    esp_common::census::paint_stack();
    thinknode_m7::init_heap(peripherals.PSRAM);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    esp_common::uart::spawn(spawner, peripherals.UART0);
    // The WCH bridge's port exists even while the MCU is down, so this wait lets a serial monitor
    // attach before the banner.
    Timer::after_secs(1).await;

    info!(
        "thinknode-m7 net-check v{=str}, link {=str}",
        mesh_core::proto::meshcore::FIRMWARE_VERSION_NUMBER,
        if cfg!(feature = "eth") { "eth" } else { "wifi" },
    );
    if let Some(msg) = panic::take_panic() {
        defmt::error!("previous panic: {=str}", msg);
    }

    let seed = stack_seed();
    // Use the build-time node name because this diagnostic does not mount flash storage
    let name = thinknode_m7::node_config::config().node_name;

    #[cfg(feature = "eth")]
    let stack = {
        let spi = thinknode_m7::board::eth_spi(
            peripherals.SPI3,
            peripherals.GPIO47,
            peripherals.GPIO14,
            peripherals.GPIO48,
            peripherals.GPIO21,
        );
        match net::eth::start(spawner, spi, board_mac(), name, seed).await {
            Ok(stack) => stack,
            Err(err) => {
                defmt::error!("eth: {:?}", defmt::Debug2Format(&err));
                loop {
                    Timer::after_secs(60).await;
                }
            }
        }
    };

    #[cfg(feature = "wifi")]
    let stack = {
        // Read the build-time credentials (not persisted because flash storage is not mounted)
        let (ssid, password) = thinknode_m7::node_config::WIFI;
        if ssid.is_empty() {
            defmt::error!("wifi: this image was built with no WIFI_SSID");
        }
        seed_credentials(ssid, password);
        net::wifi::start(spawner, peripherals.WIFI, name, seed)
    };

    net::wait_for_address(stack).await;

    // Each step the uplink depends on is reported separately, since each failure has a different
    // fix.
    let leased = net::offer_from_dhcp(stack)
        .await
        .map(|offer| offer.ntp)
        .unwrap_or_default();
    info!("dhcp: the lease names {=usize} ntp server(s)", leased.len());
    // Every leased server is queried, since a lease names a second one for when the first is down
    let mut answered = false;
    for &address in &leased {
        let [a, b, c, d] = address;
        match net::sntp_query(stack, embassy_net::IpAddress::v4(a, b, c, d)).await {
            Some(phase) => {
                info!("sntp: {=u64} unix from {}", phase.reference_unix_us / 1_000_000, Ipv4(address));
                answered = true;
                break;
            }
            None => defmt::error!("sntp: {} gave no usable reply", Ipv4(address)),
        }
    }
    // The pool is queried only when the lease does not specify a server, since a network running
    // its own server may have no route out at all.
    if leased.is_empty() {
        match net::resolve(stack, net::DEFAULT_NTP_HOST).await {
            Some(server) => {
                info!("dns: {=str} resolved", net::DEFAULT_NTP_HOST);
                match net::sntp_query(stack, server).await {
                    Some(phase) => {
                        info!("sntp: {=u64} unix", phase.reference_unix_us / 1_000_000);
                        answered = true;
                    }
                    None => defmt::error!("sntp: no usable reply"),
                }
            }
            None => defmt::error!("dns: {=str} did not resolve", net::DEFAULT_NTP_HOST),
        }
    }
    if !answered {
        defmt::error!("sntp: no server gave a time");
    }

    info!("net-check completed, staying connected");
    loop {
        Timer::after_secs(60).await;
        if let Some(cfg) = stack.config_v4() {
            info!("net: still {}", Ipv4(cfg.address.address().octets()));
        } else {
            defmt::warn!("net: the lease is gone");
        }
    }
}
