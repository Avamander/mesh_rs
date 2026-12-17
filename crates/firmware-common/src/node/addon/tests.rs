//! Two small add-ons run through the engine and its loop, and the delivery of an alert between engines

use alloc::boxed::Box;
use alloc::format;
use alloc::vec;

use embassy_futures::select::{Either, select};
use embassy_time::Timer;
use mesh_core::proto::meshcore::advert::Role;
use mesh_core::proto::meshcore::identity::Identity;
use mesh_core::proto::meshcore::login::{PERM_ADMIN, PERM_ALERTS_HIGH, PERM_ALERTS_LOW};
use mesh_core::proto::meshcore::{Config, NoFilter};
use mesh_core::{Input, Output, RxMeta};

use super::*;
use crate::BoardConfig;
use crate::engine::{Engine, NoHooks, NoPanel, Proto, engine_loop_with};
use crate::flash_store::{ChipContents, MountState, set_mount_state, try_next_write};

/// Time from the creation of [`Timed`] to its tick
const DELAY: Duration = Duration::from_millis(400);

/// Posts to the channel on a received advert, and stores the argument of its admin line
struct Echo {
    record: Vec<u8>,
}

impl Addon for Echo {
    const NAME: &'static str = "echo";

    fn new() -> Self {
        Echo { record: Vec::new() }
    }

    fn restore(&mut self, record: &[u8]) {
        self.record = record.to_vec();
    }

    fn on_event(&mut self, cx: &mut Cx<'_>, ev: &Event) {
        if matches!(ev, Event::Advert { .. }) {
            cx.send(post("advert")).unwrap();
        }
    }

    fn run_cli(&mut self, cx: &mut CliCx<'_, '_>, args: &str) -> Option<String> {
        if args.is_empty() {
            return Some(format!("echo has {}", core::str::from_utf8(&self.record).unwrap()));
        }
        cx.save(args.as_bytes()).unwrap();
        Some(String::from("saved"))
    }
}

/// Posts to the channel once its time has come
struct Timed {
    due: Option<Instant>,
}

impl Addon for Timed {
    const NAME: &'static str = "timed";

    fn new() -> Self {
        Timed {
            due: Some(Instant::now() + DELAY),
        }
    }

    fn tick(&mut self, cx: &mut Cx<'_>) {
        if self.due.is_some_and(|at| at <= cx.now()) {
            self.due = None;
            cx.send(post("tick")).unwrap();
        }
    }

    fn next_due(&self) -> Option<Instant> {
        self.due
    }

    fn run_cli(&mut self, _cx: &mut CliCx<'_, '_>, args: &str) -> Option<String> {
        Some(format!("timed got {args}"))
    }
}

type Set = (Echo, Timed);
type Filter = WithAddons<Set, NoFilter>;

fn post(text: &str) -> Command {
    Command::SendGroupText {
        channel_idx: 0,
        text: text.as_bytes().to_vec(),
        timestamp: None,
        token: None,
    }
}

/// An engine on the public channel, with its wall clock set to `unix`
fn node<F: PacketFilter>(seed: u8, role: Role, unix: u32) -> (Engine<F>, State) {
    let identity = Identity::from_seed(&[seed; 32], role, vec![b'n', b'0' + seed], 2).unwrap();
    let config = Config {
        channels: vec![GroupChannel::public()],
        ..Config::default()
    };
    let (mut engine, state) = Engine::<F>::new(identity, config);
    engine.set_wall_clock(unix);
    (engine, state)
}

/// Step `cmd` and return the frames sent
fn command<F: PacketFilter>(engine: &mut Engine<F>, state: &mut State, cmd: Command) -> Vec<Vec<u8>> {
    let mut out: Vec<Output<Proto<F>>> = Vec::new();
    engine.handle(state, Input::AppCmd { cmd, now: 0 }, &mut out);
    split(out).0
}

/// Step a received `frame` and return the frames sent and the events delivered
fn receive<F: PacketFilter>(
    engine: &mut Engine<F>,
    state: &mut State,
    frame: &[u8],
    now: u64,
) -> (Vec<Vec<u8>>, Vec<Event>) {
    let mut out: Vec<Output<Proto<F>>> = Vec::new();
    engine.handle(state, Input::RawRx { frame, meta: None, now }, &mut out);
    split(out)
}

/// The frames and the events of one step's outputs
fn split<F: PacketFilter>(out: Vec<Output<Proto<F>>>) -> (Vec<Vec<u8>>, Vec<Event>) {
    let (mut frames, mut events) = (Vec::new(), Vec::new());
    for o in out {
        match o {
            Output::Tx { frame, .. } => frames.push(frame.bytes),
            Output::Deliver(ev) => events.push(ev),
            _ => {}
        }
    }
    (frames, events)
}

/// The reply to an admin line and whether it was served
fn cli(engine: &mut Engine<Filter>, state: &mut State, line: &str) -> (bool, String) {
    let mut out: Vec<Output<Proto<Filter>>> = Vec::new();
    let cmd = Command::RunCli {
        line: line.as_bytes().to_vec(),
        token: None,
    };
    engine.handle(state, Input::AppCmd { cmd, now: 0 }, &mut out);
    split(out)
        .1
        .into_iter()
        .find_map(|ev| match ev {
            Event::CliReply { handled, text, .. } => Some((handled, String::from_utf8(text).unwrap())),
            _ => None,
        })
        .expect("a reply")
}

/// Each admin line dispatches to the matching add-on and an unknown command dispatches to neither.
/// A record saved by a line is passed to `restore` on the next boot.
#[test]
fn admin_lines_and_record() {
    let _guard = crate::engine::tests::store_guard();
    set_mount_state(MountState::Mounted);
    while try_next_write().is_some() {}
    let (mut engine, mut state) = node::<Filter>(2, Role::Repeater, 1_000);

    let timed = cli(&mut engine, &mut state, "timed  a b ");
    assert_eq!(timed, (true, String::from("timed got a b")));
    assert!(!cli(&mut engine, &mut state, "echoes a").0);
    assert_eq!(
        cli(&mut engine, &mut state, "echo kept"),
        (true, String::from("saved"))
    );

    let Some(StorageWrite::Key(write)) = try_next_write() else {
        panic!("no record write");
    };
    let record = write.value.expect("a stored record");
    let mut saved = SavedRecords::<Set>::default();
    assert!(!saved.collect(&addon_key("other"), b"foreign"));
    assert!(saved.collect(&write.key, record.as_slice()));

    let (mut engine, mut state) = node::<Filter>(2, Role::Repeater, 1_000);
    engine.protocol_mut().filter().restore(saved);
    assert_eq!(
        cli(&mut engine, &mut state, "echo"),
        (true, String::from("echo has kept"))
    );
}

/// On the running loop, a command sent from `on_event` leaves as a frame, and `next_due` wakes the idle loop on time
#[test]
fn loop_sends_and_wakes() {
    static INGRESS: crate::IngressChannel = crate::IngressChannel::new();
    static EGRESS: crate::EgressChannel = crate::EgressChannel::new();
    static TX_DONE: crate::TxDoneChannel = crate::TxDoneChannel::new();

    let _guard = crate::engine::tests::store_guard();
    // Without a store the loop requests no contact from flash
    set_mount_state(MountState::NeedsFormat(ChipContents::Blank));
    let cfg = BoardConfig::eu_narrow("node", Role::Repeater);
    let (mut peer, mut peer_state) = node::<NoFilter>(1, Role::Chat, cfg.build_epoch);
    let advert = command(&mut peer, &mut peer_state, Command::Advertise).remove(0);

    let created = Instant::now();
    let (mut engine, state) = node::<Filter>(2, Role::Repeater, cfg.build_epoch);
    let hooks = AddonHooks::new(engine.protocol_mut().filter(), NoHooks);
    let state: &'static RefCell<State> = Box::leak(Box::new(RefCell::new(state)));
    let node_loop = engine_loop_with(
        engine,
        state,
        INGRESS.receiver(),
        EGRESS.sender(),
        TX_DONE.receiver(),
        cfg,
        None,
        None,
        None::<NoPanel>,
        hooks,
    );

    // Next channel post received by the peer, with the time it was sent
    let mut posted = async || {
        loop {
            let (_, _, frame) = EGRESS.receive().await;
            let at = Instant::now();
            let (_, events) = receive(&mut peer, &mut peer_state, &frame, at.as_millis());
            let text = events.into_iter().find_map(|ev| match ev {
                Event::GroupText { text, .. } => Some(text),
                _ => None,
            });
            if let Some(text) = text {
                return (text, at);
            }
        }
    };
    let peer_side = async {
        let meta = RxMeta {
            rssi_dbm: -80,
            snr_db: 5.0,
            freq_err_hz: 0,
        };
        let frame = crate::RxFrame::from_slice(&advert).unwrap();
        INGRESS.send((frame, meta)).await;
        assert_eq!(posted().await.0, b"advert");
        let (text, at) = posted().await;
        assert_eq!(text, b"tick");
        let waited = at - created;
        assert!(
            waited >= DELAY && waited < DELAY + Duration::from_millis(200),
            "ticked after {} ms",
            waited.as_millis()
        );
    };
    let run = select(select(peer_side, Timer::after_secs(5)), node_loop);
    assert!(
        matches!(embassy_futures::block_on(run), Either::First(Either::First(()))),
        "a post is missing"
    );
}

/// Change made after the first send of an alert
#[derive(Copy, Clone, PartialEq, Debug)]
enum Then {
    Nothing,
    Acknowledge,
    Clear,
    /// The recipient's ACL entry gets this permission byte, where 0 removes it
    SetPerm(u8),
}

/// Delivery attempts sent to each recipient when the first one acknowledges, does not, is removed, loses its alert
/// bit, or when the alert is cleared.
#[test]
fn alert_delivery() {
    const ALERTS: u8 = PERM_ADMIN | PERM_ALERTS_HIGH | PERM_ALERTS_LOW;
    // Priority, change after the first send, then the (recipient, attempt, second) of every send
    type Sends = &'static [(u8, u8, u64)];
    let cases: [(Priority, Then, Sends); 6] = [
        (
            Priority::High,
            Then::Nothing,
            &[
                (1, 0, 0),
                (1, 1, 8),
                (1, 2, 16),
                (1, 3, 24),
                (3, 0, 32),
                (3, 1, 40),
                (3, 2, 48),
                (3, 3, 56),
            ],
        ),
        (Priority::Low, Then::Nothing, &[(1, 3, 0), (3, 3, 8)]),
        (
            Priority::High,
            Then::Acknowledge,
            &[(1, 0, 0), (3, 0, 1), (3, 1, 9), (3, 2, 17), (3, 3, 25)],
        ),
        (Priority::High, Then::Clear, &[(1, 0, 0)]),
        (
            Priority::High,
            Then::SetPerm(0),
            &[(1, 0, 0), (3, 0, 8), (3, 1, 16), (3, 2, 24), (3, 3, 32)],
        ),
        (
            Priority::High,
            Then::SetPerm(PERM_ADMIN | PERM_ALERTS_LOW),
            &[(1, 0, 0), (3, 0, 8), (3, 1, 16), (3, 2, 24), (3, 3, 32)],
        ),
    ];
    for (priority, then, want) in cases {
        let (mut sender, mut state) = node::<NoFilter>(2, Role::Repeater, 1_000);
        // No loop runs here to answer a contact fault from flash
        sender.set_cold_contacts(false);
        let (mut peer, mut peer_state) = node::<NoFilter>(1, Role::Chat, 1_000);
        for advert in command(&mut sender, &mut state, Command::Advertise) {
            receive(&mut peer, &mut peer_state, &advert, 0);
        }
        for advert in command(&mut peer, &mut peer_state, Command::Advertise) {
            receive(&mut sender, &mut state, &advert, 0);
        }
        let key = |seed: u8| {
            Identity::from_seed(&[seed; 32], Role::Chat, Vec::new(), 2)
                .unwrap()
                .public_key()
        };
        state.set_acl(key(1), ALERTS);
        state.set_acl(key(4), PERM_ADMIN);
        state.set_acl(key(3), ALERTS);

        let mut alerts = Alerts::default();
        alerts.raise(0, 7, priority, "low cell").unwrap();
        let mut sends = Vec::new();
        for second in 0..80 {
            let now = Instant::from_secs(second);
            // Raising an active alert does nothing, also after its last send
            alerts.raise(0, 7, priority, "low cell").unwrap();
            let Some(cmd) = alerts.poll(now, &state) else {
                continue;
            };
            let Command::SendTextOnce {
                to, attempt, timestamp, ..
            } = &cmd
            else {
                panic!("{cmd:?}");
            };
            let seed = [1, 3, 4].into_iter().find(|&seed| key(seed) == *to).unwrap();
            assert_eq!(
                timestamp.is_some(),
                priority == Priority::High && *attempt > 0,
                "retries repeat the first timestamp"
            );
            sends.push((seed, *attempt, second));

            let mut out: Vec<Output<Proto>> = Vec::new();
            let now = now.as_millis();
            sender.handle(&mut state, Input::AppCmd { cmd, now }, &mut out);
            let (frames, mut events) = split(out);
            if sends.len() == 1 {
                match then {
                    Then::Nothing => {}
                    Then::Acknowledge => {
                        for frame in frames {
                            for reply in receive(&mut peer, &mut peer_state, &frame, now).0 {
                                events.extend(receive(&mut sender, &mut state, &reply, now).1);
                            }
                        }
                    }
                    Then::Clear => alerts.clear(0, 7),
                    Then::SetPerm(perms) => state.set_acl(key(1), perms),
                }
            }
            for ev in &events {
                alerts.on_event(&state, ev);
            }
            if then == Then::Clear {
                break;
            }
        }
        assert_eq!(alerts.poll(Instant::from_secs(90), &state), None, "{then:?}");
        assert_eq!(sends, want, "{priority:?} {then:?}");
    }
}
