//! Contact persistence gates and self-telemetry refresh under the engine loop

extern crate std;

use super::*;
use alloc::boxed::Box;
use alloc::vec;
use mesh_core::proto::meshcore::advert::Role;
use mesh_core::proto::meshcore::companion::{CONTACT_FLAG_FAVOURITE, CONTACT_FLAG_REMOTE_CLI};
use mesh_core::proto::meshcore::header::Path;
use mesh_core::proto::meshcore::state::{ContactInfo, GpsLocation, contact_name};
use mesh_core::proto::meshcore::transport::RxScope;
use mesh_core::records::{ACTIVITY_QUANTUM_SECS, PersistFp, contact_fingerprint};

/// Held by a test that uses the write queue or the mount state, which are global to the binary
pub(crate) fn store_guard() -> std::sync::MutexGuard<'static, ()> {
    static STORE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    STORE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Take everything the write queue holds, so each step of a sequence checks its own writes alone
fn drain() -> Vec<StorageWrite> {
    let mut out = Vec::new();
    while let Some(w) = crate::flash_store::try_next_write() {
        out.push(w);
    }
    out
}

fn contact(pk: [u8; 32], name: &[u8], blob: Option<Vec<u8>>) -> ContactInfo {
    ContactInfo {
        public_key: pk,
        name: contact_name(name),
        role: Role::Chat,
        flags: 0,
        last_advert_ts: 0,
        gps: None,
        lastmod: 0,
        last_seen: 0,
        last_active: None,
        last_dm_secs: None,
        sync_since: 0,
        shared_secret: None,
        out_path: None,
        advert_payload: blob,
    }
}

/// An advert event with only the public key.
/// `persist_contact_change` reads the rest from the contact table, so the other fields are inert.
fn advert(pk: [u8; 32]) -> Event {
    Event::Advert {
        public_key: pk,
        name: Box::default(),
        adv_type: 0,
        last_advert_ts: 0,
        lastmod: 0,
        is_new: true,
        lat: None,
        lon: None,
        flags: 0,
        out_path: None,
        route: mesh_core::proto::meshcore::RxRoute::Direct,
        snr: None,
    }
}

fn blob_payload(writes: &[StorageWrite]) -> &[u8] {
    writes
        .iter()
        .find_map(|w| match w {
            StorageWrite::AdvertBlob { record, .. } => Some(record.payload.as_slice()),
            _ => None,
        })
        .expect("a blob write")
}

#[test]
fn write_gating() {
    let _guard = store_guard();
    let _ = drain();
    // Evictions queue their flash removal only where a store is mounted, as on a board
    crate::flash_store::set_mount_state(crate::flash_store::MountState::Mounted);
    let pk = [7u8; 32];
    let mut state = State::default();
    let mut fps = ContactPersist::default();
    state.contacts.push(contact(pk, b"alice", Some(vec![1, 2, 3])));

    // A first advert files the contact record and its raw advert verbatim
    persist_contact_change(&state, &advert(pk), &mut fps);
    let writes = drain();
    assert!(
        matches!(
            writes.as_slice(),
            [StorageWrite::Contact(_), StorageWrite::AdvertBlob { .. }]
        ),
        "first advert writes record + blob, got {writes:?}"
    );
    assert_eq!(blob_payload(&writes), &[1, 2, 3]);

    // A bare refresh (new advert bytes from a newer timestamp, same content) rewrites neither.
    // The blob gate hashes the advert content, not its clock or signature.
    state.contacts[0].last_advert_ts = 999;
    state.contacts[0].advert_payload = Some(vec![9, 9, 9]);
    persist_contact_change(&state, &advert(pk), &mut fps);
    assert!(drain().is_empty(), "a content-preserving refresh writes nothing");

    // A rename is real advert content: both the record and the blob are rewritten
    state.contacts[0].name = contact_name(b"alice-2");
    state.contacts[0].advert_payload = Some(vec![4, 5, 6]);
    persist_contact_change(&state, &advert(pk), &mut fps);
    let writes = drain();
    assert!(matches!(
        writes.as_slice(),
        [StorageWrite::Contact(_), StorageWrite::AdvertBlob { .. }]
    ));
    assert_eq!(blob_payload(&writes), &[4, 5, 6]);

    // A favourite toggle changes the record but not the advert content, so no blob rewrite
    state.contacts[0].flags = 1;
    persist_contact_change(&state, &advert(pk), &mut fps);
    assert!(matches!(drain().as_slice(), [StorageWrite::Contact(_)]));

    // Every bit of the flags byte gates the record, so a remote-CLI grant on a favourite rewrites it
    let granted = CONTACT_FLAG_FAVOURITE | CONTACT_FLAG_REMOTE_CLI;
    state.contacts[0].flags = granted;
    persist_contact_change(&state, &advert(pk), &mut fps);
    let writes = drain();
    assert!(
        matches!(writes.as_slice(), [StorageWrite::Contact(r)] if r.flags == Some(granted)),
        "a flag above bit 0 writes the record with the whole byte and no blob, got {writes:?}"
    );

    // A learned path is not an advert, so it rewrites the record without touching the blob
    state.contacts[0].out_path = Some(Path::new(1, vec![0xAB]).unwrap());
    persist_contact_change(&state, &Event::PathLearned { peer: pk }, &mut fps);
    assert!(matches!(drain().as_slice(), [StorageWrite::Contact(_)]));

    // Eviction drops the contact, and the storage task erases the blob under the same key
    persist_contact_change(&state, &Event::ContactEvicted { public_key: pk }, &mut fps);
    assert!(matches!(drain().as_slice(), [StorageWrite::ContactRemove(_)]));

    // A contact persisted without an advert blob stores a newly arrived blob, record unchanged
    let bob = [3u8; 32];
    state.contacts.push(contact(bob, b"bob", None));
    fps.fps.insert(
        key_prefix(&bob),
        PersistFp {
            record: contact_fingerprint(state.contact(&bob).unwrap()) as u32,
            blob: None,
            last_active: None,
        },
    );
    state.contacts.last_mut().unwrap().advert_payload = Some(vec![8, 8, 8]);
    persist_contact_change(&state, &advert(bob), &mut fps);
    assert!(matches!(drain().as_slice(), [StorageWrite::AdvertBlob { .. }]));

    // Boot seeds the fingerprints from the restored table (each contact's record fingerprint,
    // no blob), so a restored contact's first advert does not re-queue the stored
    // `ContactRecord`, and with the fingerprint present an eviction removes it from flash.
    let _ = drain();
    let carol = [5u8; 32];
    let dave = [6u8; 32];
    state.contacts.push(contact(carol, b"carol", None));
    state.contacts.push(contact(dave, b"dave", None));
    for pk in [carol, dave] {
        fps.fps.insert(
            key_prefix(&pk),
            PersistFp {
                record: contact_fingerprint(state.contact(&pk).unwrap()) as u32,
                blob: None,
                last_active: None,
            },
        );
    }

    // A restored contact's unchanged first advert rewrites nothing, and files no blob
    persist_contact_change(&state, &advert(carol), &mut fps);
    assert!(
        drain().is_empty(),
        "a restored contact's unchanged first advert must not rewrite the stored record"
    );

    // A material change (rename) does write the record
    let carol_idx = state.contacts.iter().position(|c| c.public_key == carol).unwrap();
    state.contacts[carol_idx].name = contact_name(b"carol-2");
    persist_contact_change(&state, &advert(carol), &mut fps);
    assert!(
        matches!(drain().as_slice(), [StorageWrite::Contact(_)]),
        "a changed restored contact writes its record"
    );

    // `dave` was seeded and never persisted this session, so the seed alone has to
    // let an eviction remove it from flash.
    persist_contact_change(&state, &Event::ContactEvicted { public_key: dave }, &mut fps);
    assert!(
        matches!(drain().as_slice(), [StorageWrite::ContactRemove(_)]),
        "evicting a seeded-only contact queues its flash removal"
    );

    // A demote is not an eviction: the record and its fingerprint are kept, so nothing is queued
    // and an unchanged re-promotion writes nothing. Only a real change re-files.
    let grace = [0x3Cu8; 32];
    state.contacts.push(contact(grace, b"grace", None));
    persist_contact_change(&state, &advert(grace), &mut fps);
    assert!(matches!(drain().as_slice(), [StorageWrite::Contact(_)]));
    let demoted = Event::ContactDemoted {
        contact: alloc::boxed::Box::new(ContactSnapshot::from(state.contact(&grace).unwrap())),
    };
    persist_contact_change(&state, &demoted, &mut fps);
    assert!(drain().is_empty(), "a demote keeps the flash record and queues nothing");
    assert!(
        fps.fps.contains_key(&key_prefix(&grace)),
        "and keeps the fingerprint, so a re-promotion has nothing to write"
    );
    persist_contact_change(&state, &advert(grace), &mut fps);
    assert!(drain().is_empty(), "an unchanged re-promotion writes nothing");
    let grace_idx = state.contacts.iter().position(|c| c.public_key == grace).unwrap();
    state.contacts[grace_idx].name = contact_name(b"grace-2");
    persist_contact_change(&state, &advert(grace), &mut fps);
    assert!(
        matches!(drain().as_slice(), [StorageWrite::Contact(_)]),
        "a changed re-promotion re-files the record"
    );

    // A command-driven mutation announces `ContactStored`.
    // The engine persists the record from its own table like the path-learned arm, record only and never the advert
    // blob, and the fingerprint gate collapses an unchanged repeat.
    let erin = [9u8; 32];
    // `erin` also holds an advert blob, which the non-advert `ContactStored` arm never files
    state.contacts.push(contact(erin, b"erin", Some(vec![1, 2, 3])));
    persist_contact_change(&state, &Event::ContactStored { public_key: erin }, &mut fps);
    assert!(
        matches!(drain().as_slice(), [StorageWrite::Contact(_)]),
        "a command mutation writes the record and never the advert blob"
    );

    // A repeat announcement writes nothing once the record fingerprint is set
    persist_contact_change(&state, &Event::ContactStored { public_key: erin }, &mut fps);
    assert!(
        drain().is_empty(),
        "an unchanged ContactStored repeat is collapsed by the fingerprint gate"
    );

    // A real change (rename) re-files the record, without a blob
    let erin_idx = state.contacts.iter().position(|c| c.public_key == erin).unwrap();
    state.contacts[erin_idx].name = contact_name(b"erin-2");
    persist_contact_change(&state, &Event::ContactStored { public_key: erin }, &mut fps);
    assert!(
        matches!(drain().as_slice(), [StorageWrite::Contact(_)]),
        "a changed ContactStored re-files its record"
    );

    // A `ContactStored` for a key absent from the table persists nothing
    persist_contact_change(&state, &Event::ContactStored { public_key: [0xAB; 32] }, &mut fps);
    assert!(
        drain().is_empty(),
        "a ContactStored for an untracked key writes nothing"
    );

    // DM traffic moves a peer up the LRU without changing anything material.
    // The record stores that stamp, rewritten once the stored one falls a whole quantum behind, one write per day.
    let _ = drain();
    let frank = [0x2Au8; 32];
    state.contacts.push(contact(frank, b"frank", None));
    let frank_idx = state.contacts.len() - 1;
    let filed = 1_000_000u32;
    state.contacts[frank_idx].last_active = core::num::NonZeroU32::new(filed);
    // The first sighting files the record and sets both gates
    persist_contact_change(&state, &advert(frank), &mut fps);
    assert!(matches!(drain().as_slice(), [StorageWrite::Contact(_)]));

    // A DM just inside the quantum queues no write
    state.contacts[frank_idx].last_active = core::num::NonZeroU32::new(filed + ACTIVITY_QUANTUM_SECS - 1);
    persist_contact_change(&state, &dm_from(frank), &mut fps);
    assert!(
        drain().is_empty(),
        "activity inside the quantum leaves the stored stamp alone"
    );

    // One second past it, the record is rewritten
    let caught_up_at = filed + ACTIVITY_QUANTUM_SECS;
    state.contacts[frank_idx].last_active = core::num::NonZeroU32::new(caught_up_at);
    persist_contact_change(&state, &dm_from(frank), &mut fps);
    let caught_up = drain();
    assert!(
        matches!(
            caught_up.as_slice(),
            [StorageWrite::Contact(r)] if r.last_active == Some(caught_up_at)
        ),
        "a quantum of activity rewrites the record with the newer stamp, got {caught_up:?}"
    );

    // And the next DM straight after is inside the new quantum again
    persist_contact_change(&state, &dm_from(frank), &mut fps);
    assert!(
        drain().is_empty(),
        "the catch-up re-arms the quantum rather than writing per message"
    );

    // A DM from a peer with no contact writes nothing
    persist_contact_change(&state, &dm_from([0xCD; 32]), &mut fps);
    assert!(drain().is_empty(), "a DM from a stranger persists nothing");

    // The fingerprint gate folds position to COARSE_E6: jitter inside one cell writes nothing,
    // and only a cell crossing writes both, split exactly on the boundary.
    let _ = drain();
    let heidi = [13u8; 32];
    let base_lat = 59_440_000;
    let base_lon = 24_750_000;
    let half = crate::records::COARSE_E6 / 2;
    let mut h = contact(heidi, b"heidi", Some(vec![1, 2, 3]));
    h.gps = Some(GpsLocation {
        lat: base_lat,
        lon: base_lon,
        updated_ts: 0,
    });
    state.contacts.push(h);
    persist_contact_change(&state, &advert(heidi), &mut fps);
    assert!(
        matches!(
            drain().as_slice(),
            [StorageWrite::Contact(_), StorageWrite::AdvertBlob { .. }]
        ),
        "the first sighting always files both"
    );

    let heidi_idx = state.contacts.len() - 1;
    for (lat, lon) in [
        (base_lat + 1_234, base_lon),
        (base_lat + half - 1, base_lon),
        (base_lat, base_lon + half - 1),
    ] {
        state.contacts[heidi_idx].gps = Some(GpsLocation {
            lat,
            lon,
            updated_ts: 0,
        });
        persist_contact_change(&state, &advert(heidi), &mut fps);
        assert!(
            drain().is_empty(),
            "jitter inside one cell writes nothing, at {lat},{lon}"
        );
    }

    state.contacts[heidi_idx].gps = Some(GpsLocation {
        lat: base_lat + half,
        lon: base_lon,
        updated_ts: 0,
    });
    persist_contact_change(&state, &advert(heidi), &mut fps);
    assert!(
        matches!(
            drain().as_slice(),
            [StorageWrite::Contact(_), StorageWrite::AdvertBlob { .. }]
        ),
        "a cell crossing rewrites both, split exactly on the boundary"
    );

    // A fingerprint moves only where the queue took the write, so a sighting rejected by a full
    // queue leaves nothing recorded and the next one files the record.
    while crate::flash_store::try_persist(StorageWrite::ContactRemove([0xFF; 8])) {}
    let ivan = [0x5Eu8; 32];
    state.contacts.push(contact(ivan, b"ivan", None));
    persist_contact_change(&state, &advert(ivan), &mut fps);
    assert!(
        !fps.fps.contains_key(&key_prefix(&ivan)),
        "a rejected record records no fingerprint"
    );
    let _ = drain();
    persist_contact_change(&state, &advert(ivan), &mut fps);
    assert!(
        matches!(drain().as_slice(), [StorageWrite::Contact(_)]),
        "the retry files the record the full queue rejected"
    );
}

/// Frames transmitted in `out`, which is emptied
fn sent_frames(out: &mut Vec<Output<Proto>>) -> Vec<Vec<u8>> {
    out.drain(..)
        .filter_map(|o| match o {
            Output::Tx { frame, .. } => Some(frame.bytes),
            _ => None,
        })
        .collect()
}

/// Published readings reach a peer's telemetry request, and a withdrawn one is absent from the next reply.
/// A full table rejects a new entry and accepts an update.
#[test]
fn published_readings_in_replies() {
    use crate::readings::{self, PublishError};
    use mesh_core::proto::meshcore::Config;
    use mesh_core::proto::meshcore::identity::Identity;
    use mesh_core::proto::meshcore::response::{LPP_TEMPERATURE, Record};

    fn receive(engine: &mut Engine, state: &RefCell<State>, frame: &[u8], now: u64, out: &mut Vec<Output<Proto>>) {
        engine.handle(&mut *state.borrow_mut(), Input::RawRx { frame, meta: None, now }, out);
    }
    fn command(engine: &mut Engine, state: &RefCell<State>, cmd: Command, now: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        engine.handle(&mut *state.borrow_mut(), Input::AppCmd { cmd, now }, &mut out);
        sent_frames(&mut out)
    }

    let ident = |seed: u8, role| Identity::from_seed(&[seed; 32], role, vec![b'n', seed], 2).unwrap();
    let (node_ident, peer_ident) = (ident(2, Role::Repeater), ident(1, Role::Chat));
    let (node_key, peer_key) = (node_ident.public_key(), peer_ident.public_key());
    let (mut node, node_state) = Engine::<NoFilter>::new(node_ident, Config::default());
    let (mut peer, peer_state) = Engine::<NoFilter>::new(peer_ident, Config::default());
    let (node_state, peer_state) = (RefCell::new(node_state), RefCell::new(peer_state));
    // A repeater grants a guest the base class only, so the peer has a read-only grant
    node_state
        .borrow_mut()
        .set_acl(peer_key, mesh_core::proto::meshcore::login::PERM_READ_ONLY);
    for advert in command(&mut node, &node_state, Command::Advertise, 10) {
        receive(&mut peer, &peer_state, &advert, 20, &mut Vec::new());
    }
    for advert in command(&mut peer, &peer_state, Command::Advertise, 10) {
        receive(&mut node, &node_state, &advert, 20, &mut Vec::new());
    }

    let mut last = None;
    let mut now = 1_000;
    // The `(channel, raw)` pairs of the temperatures in the node's next telemetry reply
    let mut reported = || {
        now += 1_000;
        let mut out = Vec::new();
        refresh_self_readings(&mut node, &node_state, now, &mut last, &mut NoHooks, &mut out);
        let request = Command::RequestTelemetry {
            to: node_key,
            token: None,
        };
        for frame in command(&mut peer, &peer_state, request, now) {
            receive(&mut node, &node_state, &frame, now, &mut out);
        }
        let mut heard = Vec::new();
        for frame in sent_frames(&mut out) {
            receive(&mut peer, &peer_state, &frame, now, &mut heard);
        }
        let readings = heard
            .into_iter()
            .find_map(|o| match o {
                Output::Deliver(Event::Telemetry { readings, .. }) => Some(readings),
                _ => None,
            })
            .expect("a telemetry reply");
        readings
            .iter()
            .filter_map(Record::as_scalar)
            .filter(|r| r.type_id == LPP_TEMPERATURE)
            .map(|r| (r.channel, r.raw))
            .collect::<Vec<_>>()
    };

    readings::publish(2, LPP_TEMPERATURE, 215).unwrap();
    readings::publish(3, LPP_TEMPERATURE, -40).unwrap();
    assert_eq!(reported(), [(2, 215), (3, -40)]);
    readings::withdraw(2, LPP_TEMPERATURE);
    assert_eq!(reported(), [(3, -40)]);

    let cap = mesh_core::budget::PUBLISHED_READINGS;
    for channel in (4u8..).take(cap - 1) {
        readings::publish(channel, LPP_TEMPERATURE, 0).unwrap();
    }
    assert_eq!(readings::publish(200, LPP_TEMPERATURE, 0), Err(PublishError::Full));
    assert_eq!(readings::publish(3, LPP_TEMPERATURE, 5), Ok(()));
    let full = reported();
    assert_eq!((full.len(), full[0]), (cap, (3, 5)));
}

/// An inbound plain DM.
/// `persist_contact_change` reads the peer from the table, so the body is inert.
fn dm_from(pk: [u8; 32]) -> Event {
    Event::Text {
        from: pk,
        timestamp: 0,
        text: Vec::new(),
        route: mesh_core::proto::meshcore::RxRoute::Flood { hops: 0, hash_size: 1 },
        snr: None,
        scope: RxScope::Unscoped,
    }
}
