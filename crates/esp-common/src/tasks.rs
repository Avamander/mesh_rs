//! Embassy task wrappers for the node's shared firmware loops.
//!
//! Every board that runs a node spawns these wrappers identically.
//! They are defined here rather than in `firmware-common` because `#[embassy_executor::task]` needs a concrete,
//! non-generic signature using the chip's types.

/// The console's `wipe-identity` and the companion's factory reset erase the node's persistent state and identity, then
/// reboot into onboarding.
/// Also serves the companion's plain reboot.
#[embassy_executor::task]
pub async fn identity_wipe_task() -> ! {
    firmware_common::maintenance::serve(&mut Board).await
}

/// ESP32 implementation of the maintenance interface.
/// The identity partition shares flash with the store but lies outside the store window, so the store's erase also
/// erases the identity.
struct Board;

impl firmware_common::maintenance::WipeBoard for Board {
    fn reset_scope(&self) -> firmware_common::maintenance::ResetScope {
        firmware_common::maintenance::ResetScope::SharedFlash
    }

    fn reset() -> ! {
        crate::reset::full_system_reset()
    }
}

/// Reconcile the active power mode with policy, idle timer, and supply state, sleeping the panel and stopping the GNSS
/// receiver on `SleepListen` entry and publishing mode transitions.
#[embassy_executor::task]
pub async fn power_task(channels: firmware_common::power::PowerChannels) -> ! {
    firmware_common::power::power_loop(channels).await
}
