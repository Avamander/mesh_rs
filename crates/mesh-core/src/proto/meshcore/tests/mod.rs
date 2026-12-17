//! MeshCore protocol unit tests, split by area.
//! The shared node and delivery helpers are defined here.

mod acks;
mod adverts;
mod channel_discovery;
mod clock_tower;
mod config;
mod contacts;
mod forwarding;
mod groups;
mod ingest;
mod logins;
mod multipart;
mod neighbours;
mod raw_control;
mod region_channels;
mod regions;
mod telemetry_provider;
mod texts;
mod timers;
mod traces;

use super::state::Session;
use super::*;
use alloc::vec;

fn ident(seed: u8, role: Role) -> Identity {
    Identity::from_seed(&[seed; 32], role, vec![b'n', seed], 2).unwrap()
}

/// Create a node with the flash contact tier disabled, even when enabled by the build budget
fn resident_node(identity: Identity, cfg: Config) -> (MeshCoreProto, State) {
    let (mut proto, state) = MeshCoreProto::new(identity, cfg);
    proto.set_cold_contacts(false);
    (proto, state)
}

fn reply_bytes(out: &[Action<Event>]) -> Vec<u8> {
    out.iter()
        .find_map(|a| match a {
            Action::Reply(f) => Some(f.bytes.clone()),
            _ => None,
        })
        .expect("a Reply frame was produced")
}

fn deliver(out: &[Action<Event>]) -> Option<&Event> {
    out.iter().find_map(|a| match a {
        Action::Deliver(e) => Some(e),
        _ => None,
    })
}

// B ingests A's advert, which resolves A's 1-byte source hash and caches the DM secret
fn learn_each_other(
    a_proto: &mut MeshCoreProto,
    a_state: &mut State,
    b_proto: &mut MeshCoreProto,
    b_state: &mut State,
) {
    let mut adv_out = Vec::new();
    a_proto.build(Command::Advertise, a_state, 10, &mut adv_out).unwrap();
    b_proto.ingest_first(
        Frame::parse(&reply_bytes(&adv_out)).unwrap(),
        None,
        b_state,
        20,
        &mut Vec::new(),
    );
}

// All Deliver events from a build/handle output, for commands that produce more than one
fn delivered(out: &[Action<Event>]) -> Vec<&Event> {
    out.iter()
        .filter_map(|a| match a {
            Action::Deliver(e) => Some(e),
            _ => None,
        })
        .collect()
}
