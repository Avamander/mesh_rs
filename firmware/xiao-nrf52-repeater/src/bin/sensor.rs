#![no_std]
#![no_main]
//! XIAO nRF52840 sensor node binary using the default firmware configuration (no build extension)

use embassy_executor::Spawner;

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    xiao_nrf52_repeater::run_sensor::<(), ()>(spawner, |_, _| {}).await
}
