//! Host-run fan-out checks: an event reaches every attached consumer, an outbound frame reaches
//! every radio, and a full queue drops for that consumer alone.

#[path = "../src/node/fanout.rs"]
#[allow(dead_code)] // the board-only constructors read as unreachable from this harness
mod fanout;
// The fan-out sizes its drop report by the transport count this module owns
#[path = "../src/lora/transport.rs"]
#[allow(dead_code)]
mod transport;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Channel;
use fanout::{CompanionSinks, CompanionTransport, DroppedBy, DroppedTx, forward_event, tee_frame};
use mesh_core::proto::meshcore::Event;
use mesh_core::proto::meshcore::contact_name;

type Chan<const N: usize> = Channel<CriticalSectionRawMutex, Event, N>;

fn ev(tag: u32) -> Event {
    Event::Advert {
        public_key: [7; 32],
        name: contact_name(b"peer").into(),
        adv_type: 1,
        last_advert_ts: tag,
        lastmod: 0,
        is_new: false,
        lat: None,
        lon: None,
        flags: 0,
        out_path: None,
        route: mesh_core::proto::meshcore::RxRoute::Direct,
        snr: None,
    }
}

/// Both get their own copy, a single consumer receives the event un-cloned, and no consumers
/// attached is a quiet no-op.
#[test]
fn forward_reaches_attached() {
    static COMPANION: Chan<8> = Channel::new();
    static UI: Chan<16> = Channel::new();
    let cases = [
        (true, true, 1u32),
        (true, false, 2),
        (false, true, 3),
        (false, false, 4),
    ];
    for (companion, ui, tag) in cases {
        let dropped = forward_event(
            companion.then(|| CompanionSinks::new().with(CompanionTransport::Ble, COMPANION.sender())),
            ui.then(|| UI.sender()),
            ev(tag),
        );
        assert_eq!(dropped, DroppedBy::default());
        assert_eq!(
            COMPANION.try_receive().ok(),
            companion.then(|| ev(tag)),
            "the companion receives its copy exactly when attached"
        );
        assert_eq!(
            UI.try_receive().ok(),
            ui.then(|| ev(tag)),
            "the UI receives its copy exactly when attached"
        );
    }
}

#[test]
fn full_ui_queue_drops_ui_copy() {
    static COMPANION: Chan<2> = Channel::new();
    static UI: Chan<2> = Channel::new();
    // Fill the UI queue, leaving the companion side open
    UI.try_send(ev(0)).unwrap();
    UI.try_send(ev(0)).unwrap();
    let sinks = CompanionSinks::new().with(CompanionTransport::Ble, COMPANION.sender());
    let dropped = forward_event(Some(sinks), Some(UI.sender()), ev(5));
    assert_eq!(
        dropped,
        DroppedBy {
            ui: true,
            ..DroppedBy::default()
        }
    );
    assert_eq!(COMPANION.try_receive().unwrap(), ev(5));
    assert_eq!(UI.try_receive().unwrap(), ev(0));
}

type TxChan<const N: usize> = Channel<CriticalSectionRawMutex, Vec<u8>, N>;

/// A broadcast is keyed on every band, so both radios take their own copy of the same bytes
#[test]
fn tee_reaches_every_radio() {
    static SUB_GHZ: TxChan<4> = Channel::new();
    static WIDE_BAND: TxChan<4> = Channel::new();
    let dropped = tee_frame(&[SUB_GHZ.sender(), WIDE_BAND.sender()], vec![1, 2, 3]);
    assert_eq!(dropped, DroppedTx::default());
    assert_eq!(SUB_GHZ.try_receive().unwrap(), vec![1, 2, 3]);
    assert_eq!(WIDE_BAND.try_receive().unwrap(), vec![1, 2, 3]);
}

/// Whichever of the two queues is full, the other band receives the frame
#[test]
fn full_radio_queue_drops_copy() {
    static FIRST: TxChan<1> = Channel::new();
    static SECOND: TxChan<1> = Channel::new();
    for full_is_first in [true, false] {
        let (full, open) = if full_is_first {
            (&FIRST, &SECOND)
        } else {
            (&SECOND, &FIRST)
        };
        full.try_send(vec![0]).unwrap();
        let dropped = tee_frame(&[FIRST.sender(), SECOND.sender()], vec![9]);
        assert_eq!(dropped, DroppedTx([full_is_first, !full_is_first]));
        assert_eq!(open.try_receive().unwrap(), vec![9], "the open band keyed it");
        assert_eq!(
            full.try_receive().unwrap(),
            vec![0],
            "the full band holds its earlier frame"
        );
    }
}
