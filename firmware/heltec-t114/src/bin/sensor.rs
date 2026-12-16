#![no_std]
#![no_main]
//! Heltec Mesh Node T114 sensor node binary using the default firmware configuration (no build extension)

use embassy_executor::Spawner;

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    heltec_t114::run_sensor::<(), ()>(spawner, |_, _| {}).await
}
