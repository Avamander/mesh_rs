//! Boot sequence between mounting the store and starting the engine.
//!
//! Every node board runs the same six steps in a fixed order.
//! The node name is resolved before the
//! engine consumes the identity, persisted settings are applied before the engine and radio task
//! read them, and state replay completes before the engine processes input.

use alloc::string::String;

use mesh_core::RadioConfig;
use mesh_core::proto::meshcore::identity::Identity;
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{NoFilter, PacketFilter};

use crate::BoardConfig;
use crate::addon::{AddonSet, SavedRecords, WithAddons};
use crate::engine::Engine;
use crate::flash_store::{ExtSlot, QueuePart, SingleKey};
use crate::store_task::{Boot, BootExt};

/// Boot records of a build's extension `X` together with those of the add-on set `A`
pub struct AddonRecords<A: AddonSet, X = ()> {
    pub inner: X,
    saved: SavedRecords<A>,
}

impl<A: AddonSet, X: Default> Default for AddonRecords<A, X> {
    fn default() -> Self {
        AddonRecords {
            inner: X::default(),
            saved: SavedRecords::default(),
        }
    }
}

impl<A: AddonSet, X: BootExt> BootExt for AddonRecords<A, X> {
    const SINGLES: &'static [SingleKey] = X::SINGLES;
    const QUEUES: &'static [QueuePart] = X::QUEUES;

    fn record(&mut self, slot: ExtSlot, bytes: &[u8]) {
        if let ExtSlot::Contacts(key) = &slot
            && self.saved.collect(key, bytes)
        {
            return;
        }
        self.inner.record(slot, bytes);
    }

    fn offered(&mut self) {
        self.inner.offered();
    }

    fn finish(&mut self, mounted: bool) {
        self.inner.finish(mounted);
    }
}

impl<A: AddonSet, X> AddonRecords<A, X> {
    /// Pass the stored records to the add-ons of `filter`, after [`open_node`] and before the engine's first step
    pub fn restore<F>(&mut self, filter: &WithAddons<A, F>) {
        filter.restore(core::mem::take(&mut self.saved));
    }
}

/// A node built from what the store held, ready for its task to be spawned
pub struct NodeBoot<F: PacketFilter = NoFilter> {
    pub engine: Engine<F>,
    pub state: State,
    /// Name used by the mesh advert, the companion and any BLE advert
    pub node_name: String,
    /// The modulation preset the radio task and the engine's airtime model are both built from
    pub radio_preset: RadioConfig,
}

/// Settles the name, overlays the persisted settings, builds the engine and replays the store into
/// it.
///
/// `cfg` is patched in place, so the caller's copy is the one to pass to the radio task.
/// Returns before anything is spawned: the replay completes synchronously so a restored node is
/// addressable from its first packet.
/// Records of build-specific features, such as the packet filter, are left in `boot.ext` for the build to restore
/// afterwards.
pub fn open_node<X, F: PacketFilter>(
    boot: &mut Boot<X>,
    cfg: &mut BoardConfig,
    mut identity: Identity,
    name_suffix: [u8; 2],
) -> NodeBoot<F> {
    let (node_name, radio_preset) = open_settings(boot, cfg, name_suffix);
    identity.name = node_name.clone().into_bytes();
    // The companion hosts sign with this one copy, which an import moves for all of them
    crate::identity_key::seat_signing_key(&identity);

    let (mut engine, mut state) = crate::engine::build(identity, cfg, radio_preset, alloc::vec::Vec::new());
    // After the engine build, which stores the preset's carrier rather than the repeat carrier
    #[cfg(feature = "client-repeat")]
    crate::client_repeat::restore(cfg, &radio_preset, &boot.settings);
    // Stored state is applied exactly like user commands
    crate::replay::all(&mut engine, &mut state, boot);

    NodeBoot {
        engine,
        state,
        node_name,
        radio_preset,
    }
}

/// Settles the name and applies the persisted settings that need no identity, returning the name and the radio preset.
/// [`open_node`] calls this first, and a node without an identity calls it alone.
pub fn open_settings<X>(boot: &mut Boot<X>, cfg: &mut BoardConfig, name_suffix: [u8; 2]) -> (String, RadioConfig) {
    crate::wall_clock::note_build_epoch(cfg.build_epoch);
    // Use the stored name if present, or generate and persist one from the suffix on first boot
    let node_name = crate::replay::resolve_name(&boot.settings, cfg.node_name, name_suffix);
    crate::node_name::set(node_name.as_bytes());

    // Set before the replay in `open_node`, so a position read between here and the first fix returns the
    // last known position rather than nothing.
    crate::position::restore_last_known(boot.last_fix.take());

    cfg.overlay_settings(&boot.settings);
    // Whether an app may replace the key, set before a companion session can request it
    crate::identity_key::set_import_allowed(crate::identity_key::import_allowed_from_settings(&boot.settings));
    // The modulation preset is not a `BoardConfig` field, so a persisted `SET_RADIO_PARAMS` is
    // overlaid onto the build default separately, and survives the reboot rather than reverting.
    let radio_preset = crate::config::radio_preset_with_persisted_params(RadioConfig::default(), &boot.settings);

    // The login server's credentials, set before the engine builds so its login server starts with
    // them, and before a console line can change one.
    // A node with nothing stored falls back to the passwords its config names, so a room's defaults apply and a
    // repeater runs no login server.
    #[cfg(feature = "login")]
    crate::login::restore(boot.login.take(), cfg.admin_password, cfg.guest_password);

    // The network this board joins, in force before the station arm or a console line can read it.
    // A node that was never given credentials gets the defaults, which join nothing.
    #[cfg(feature = "net")]
    crate::netcfg::restore(boot.wifi.take());

    // The carrier this board settled on last time, in force before the radio loop builds its
    // calibration, so a node comes back working rather than stepping to it from centre again.
    crate::radio::restore_freqcal(boot.freqcal.take());

    // The battery-ADC trim a bench operator set, in force before the first gauge sample, so a
    // trimmed board reads true from its first reading rather than at the divider's nominal ratio.
    crate::battery::restore_adc_cal(boot.adc_cal.take().map(|r| r.milli));

    // Restore the `battery assume` voltage before the first battery sample
    #[cfg(feature = "battery-assume")]
    crate::battery::restore_assume(&boot.settings);

    // Restore discovery settings before UI or companion access, defaulting to disabled
    crate::discovery::restore(boot.discovery.take());

    // The traffic totals from before this boot, in force before the engine loop takes a step, so
    // the first status read is the lifetime figure rather than a node that has never sent anything.
    crate::durable::restore_stats(boot.stats.take());

    (node_name, radio_preset)
}
