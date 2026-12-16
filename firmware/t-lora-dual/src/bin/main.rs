#![no_std]
#![no_main]
#![deny(
    clippy::mem_forget,
    reason = "mem::forget is generally not safe to do with esp_hal types, especially those \
    holding buffers for the duration of a data transfer."
)]
#![deny(clippy::large_stack_frames)]
//! T-Lora Dual cross-band bridge binary repeating frames between the EU/UK Narrow sub-GHz mesh
//! and the 2.4 GHz LoRa mesh, using the default firmware configuration (no build extension).

use embassy_executor::Spawner;

// Default app descriptor required by the esp-idf bootloader
esp_bootloader_esp_idf::esp_app_desc!();

#[allow(
    clippy::large_stack_frames,
    reason = "it's not unusual to allocate larger buffers etc. in main"
)]
#[esp_rtos::main]
async fn main(spawner: Spawner) -> ! {
    t_lora_dual::bridge::run::<(), ()>(spawner, |_, _| {}).await
}
