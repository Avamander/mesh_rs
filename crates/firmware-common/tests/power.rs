//! The power module's statics on the host: the settings, idle clock, boot restore and advertising
//! mapping.

extern crate alloc;

// Include the store modules used to persist power settings
#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
mod records;

#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
mod flash_store;

#[path = "../src/lora/transport.rs"]
#[allow(dead_code)]
mod transport;

#[path = "../src/platform/usb_data.rs"]
#[allow(dead_code)]
mod usb_data;

#[path = "../src/platform/power.rs"]
// The loop and its channels have no caller in this standalone compile
#[allow(dead_code, unused_imports)]
mod power;

/// The engine loop's wake on a supply change, with no loop running here
mod readings {
    pub fn note_supply_change() {}
}

/// The position intake as the loop's fix window reads it, which no fix ever reaches here
mod position {
    pub fn fixed_at() -> Option<embassy_time::Instant> {
        None
    }
}

/// Stub clock sync awaited by a fix window, never pending in tests
mod wall_clock {
    pub fn gnss_sync_pending() -> bool {
        false
    }
}

use alloc::vec::Vec;

use flash_store::MountState;
use mesh_core::proto::meshcore::NodeSetting;
use power::{PowerPolicy, apply_power_settings, store_power_policy, store_sleep_listen_secs};
use records::{ConfigKey, ConfigValue};

/// Set the simulated flash-store mount state to mounted or blank
fn mount(mounted: bool) {
    flash_store::set_mount_state(if mounted {
        MountState::Mounted
    } else {
        MountState::NeedsFormat(flash_store::ChipContents::Blank)
    });
}

/// Drain every queued config write, including settings still waiting for their settle delay
fn drained_configs() -> alloc::vec::Vec<ConfigValue> {
    flash_store::flush_pending_config();
    let mut out = alloc::vec::Vec::new();
    while let Some(write) = flash_store::try_next_write() {
        if let flash_store::StorageWrite::Config(record) = write {
            out.push(record.value);
        }
    }
    out
}

/// The whole headless setting path in one test, since the settings, mount flag and write queue are
/// process-global and split across tests would race: boot restore, a set with a store, a set with
/// none.
#[test]
fn headless_settings_persist() {
    // Unit tests in `power` run in the same binary and share these statics
    let _guard = power::test_guard();
    power::reset_for_test();
    let secs = core::num::NonZeroU32::new;
    // Boot restore, skipping the settings that are not ours rather than matching on position
    apply_power_settings(&[
        NodeSetting::PowerPolicy(PowerPolicy::SleepListen.as_u8()),
        NodeSetting::SleepListenSecs(secs(45)),
        NodeSetting::MultiAcks(3),
    ]);
    assert_eq!(power::power_policy(), PowerPolicy::SleepListen);
    assert_eq!(power::sleep_listen_secs(), secs(45));

    // An unknown policy byte falls back to Auto
    apply_power_settings(&[NodeSetting::PowerPolicy(200)]);
    assert_eq!(power::power_policy(), PowerPolicy::Auto);
    assert_eq!(
        power::sleep_listen_secs(),
        secs(45),
        "unlisted settings retain their previous values"
    );

    // External power suspends the default period, which a `gps firstfix` record repeats, and not an operator's period
    power::set_gnss_acquisition(true, 0);
    power::note_power_source(power::PowerSource::Plugged);
    let acquisition = NodeSetting::GnssAcquisition {
        periodic: true,
        first_fix_secs: 1800,
    };
    apply_power_settings(core::slice::from_ref(&acquisition));
    assert_eq!(power::gnss_period_secs(), None, "the default period is suspended");
    apply_power_settings(&[NodeSetting::GnssFixIntervalSecs(secs(7200)), acquisition]);
    assert_eq!(power::gnss_period_secs(), secs(7200), "the operator's period applies");

    // Without supply sensing, external power is a result of no battery operation from the cell voltage
    #[cfg(feature = "battery-assume")]
    {
        power::note_power_source(power::PowerSource::Unknown);
        power::declare_supply(power::SupplySense::Unsensed);
        let _ = power::take_wake_for_test();
        for (assumed, external) in [(None, false), (Some(false), true), (Some(true), false)] {
            let before = power::on_external_power();
            power::note_battery_assumed(assumed);
            assert_eq!(power::on_external_power(), external, "detection result {assumed:?}");
            assert_eq!(power::take_wake_for_test(), before != external, "wake for {assumed:?}");
        }
        power::note_battery_assumed(None);
        power::declare_supply(power::SupplySense::Sensed);
    }

    mount(true);
    let _ = drained_configs();

    store_power_policy(PowerPolicy::Battery);
    assert_eq!(power::power_policy(), PowerPolicy::Battery, "in force now");
    store_sleep_listen_secs(secs(90));
    assert_eq!(power::sleep_listen_secs(), secs(90));

    let filed = drained_configs();
    assert_eq!(
        filed,
        alloc::vec![
            ConfigValue::PowerPolicy(PowerPolicy::Battery.as_u8()),
            ConfigValue::SleepListenSecs(90),
        ],
    );
    // Each files under its own key, or one would overwrite the other in the store
    assert_eq!(filed[0].key(), ConfigKey::PowerPolicy);
    assert_eq!(filed[1].key(), ConfigKey::SleepListenSecs);
    // Boot restore reads back the values filed in storage
    apply_power_settings(&filed.iter().map(ConfigValue::to_setting).collect::<Vec<_>>());
    assert_eq!(power::power_policy(), PowerPolicy::Battery);
    assert_eq!(power::sleep_listen_secs(), secs(90));
    assert!(power::settings_persist(), "the settings are reported as persisting");

    // With no store the setting takes effect but queues nothing, lasting only until reboot
    mount(false);
    let _ = drained_configs();

    store_power_policy(PowerPolicy::AlwaysFull);
    assert_eq!(power::power_policy(), PowerPolicy::AlwaysFull, "in force now");
    store_sleep_listen_secs(secs(15));
    assert_eq!(power::sleep_listen_secs(), secs(15));

    assert!(drained_configs().is_empty(), "nothing queued with no store");
    assert!(
        !power::settings_persist(),
        "the settings are reported as not persisting, for the console reply"
    );
}
