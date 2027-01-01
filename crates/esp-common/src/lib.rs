#![no_std]
//! Shared hardware integration for ESP32, ESP32-S3, and ESP32-P4 boards.
//!
//! Select the target SoC by enabling exactly one of the `esp32`, `esp32s3`, or `esp32p4` features.
//! SoC-level peripherals and tasks are defined in this crate, while board-specific pin mappings and schematics are
//! defined in the individual board crates.

#[cfg(not(any(feature = "esp32", feature = "esp32s3", feature = "esp32p4")))]
compile_error!("esp-common needs exactly one chip feature: esp32, esp32s3 or esp32p4");

#[cfg(any(
    all(feature = "esp32", feature = "esp32s3"),
    all(feature = "esp32", feature = "esp32p4"),
    all(feature = "esp32s3", feature = "esp32p4"),
))]
compile_error!("esp-common takes one chip feature, and more than one is set");

extern crate alloc;

#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod battery;
#[cfg(all(feature = "esp32s3", feature = "headless-node"))]
pub mod battery_hold;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod bus;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod census;
#[cfg(feature = "cell-time")]
pub mod cell_capture;
pub mod clock;
#[cfg(feature = "esp32s3")]
pub mod cpu_speed;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod entropy;
pub mod flash;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod hardware;
#[cfg(feature = "esp32s3")]
pub mod headless;
#[cfg(all(feature = "esp32s3", feature = "headless-node"))]
pub mod headless_node;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod heap;
#[cfg(all(any(feature = "esp32s3", feature = "esp32p4"), feature = "hwcrypto"))]
pub mod hwcrypto;
#[cfg(feature = "esp32s3")]
pub mod led;
#[cfg(feature = "esp32")]
pub mod maintenance;
#[cfg(all(any(feature = "esp32s3", feature = "esp32p4"), feature = "net"))]
pub mod net;
#[cfg(all(feature = "esp32s3", feature = "status-panel"))]
pub mod panel;
pub mod panic;
#[cfg(all(feature = "esp32s3", any(feature = "ble", feature = "wifi")))]
pub mod phycal;
pub mod power_off;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod psram;
#[cfg(feature = "esp32s3")]
pub mod pwm;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod radio;
#[cfg(any(feature = "esp32", feature = "esp32s3"))]
pub mod rail;
pub mod random;
pub mod reset;
pub mod sleep;
pub mod storage;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod supply;
pub mod tasks;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
mod tsens;
#[cfg(any(feature = "esp32", feature = "esp32s3", feature = "esp32p4"))]
pub mod uart;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod usb;
#[cfg(any(feature = "esp32s3", feature = "esp32p4"))]
pub mod usb_present;
pub mod watchdog;
#[cfg(feature = "wide-flash")]
pub mod wide_flash;
