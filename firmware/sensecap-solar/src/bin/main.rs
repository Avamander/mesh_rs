#![no_std]
#![no_main]
//! SenseCAP Solar Node repeater binary using the default firmware configuration (no build extension)
//! with the GNSS power rail kept disabled.

use embassy_executor::Spawner;

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    sensecap_solar::run::<(), ()>(spawner, sensecap_solar::gnss::disable, |_, _| {}).await
}
