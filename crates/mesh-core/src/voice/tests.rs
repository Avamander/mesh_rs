//! Calls between two state machines over a simulated mesh and voice channel, with sealed voice packets

use super::session::{
    IDLE_LIMIT_MS, INVITE_REPEAT_MS, INVITE_TIMEOUT_MS, JOIN_TIMEOUT_MS, PEER_TIMEOUT_MS, TALK_LIMIT_MS,
};
use super::*;
use crate::proto::meshcore::companion::CONTACT_FLAG_FAVOURITE;
use crate::types::Instant;

const SECRET: [u8; 32] = [7; 32];
/// Public keys of node 0 and node 1, of which node 0 has the lower key
const KEYS: [[u8; 32]; 2] = [[1; 32], [2; 32]];
const STEP_MS: u64 = 20;
const UNIX_START: u32 = 1_800_000_000;

/// Voice channel state of a node between `JoinVoice` and `LeaveVoice`
struct Link {
    tx: VoiceTx,
    rx: VoiceRx,
    config: VoiceConfig,
    role: Role,
}

struct Node {
    call: Call,
    link: Option<Link>,
    /// Whether the radio is on the voice channel
    joined: bool,
    capturing: bool,
    playing: bool,
    next_audio: Instant,
    /// Flags byte stored by this node for the other node
    flags: u8,
    notices: Vec<Notice>,
    audio_heard: usize,
    seed: u32,
}

impl Node {
    fn new(index: usize) -> Node {
        Node {
            call: Call::new(KEYS[index], band_for(869_618_000)),
            link: None,
            joined: false,
            capturing: false,
            playing: false,
            next_audio: 0,
            flags: 0,
            notices: Vec::new(),
            audio_heard: 0,
            seed: index as u32 + 1,
        }
    }
}

#[derive(Clone, Copy)]
struct MeshFrame {
    to: usize,
    timestamp: u32,
    msg: CallMessage,
}

struct Sim {
    nodes: [Node; 2],
    now: Instant,
    /// DM timestamp of the last message
    stamp: u32,
    mesh: Vec<MeshFrame>,
    air: Vec<(usize, Vec<u8>)>,
    /// Every call message sent, including the lost messages
    sent: Vec<MeshFrame>,
    /// Every voice packet sent, with the index of the node it was sent to
    aired: Vec<(usize, Vec<u8>)>,
    /// Whether the call messages sent from now on arrive
    mesh_up: bool,
    voice_up: bool,
    /// Result of a channel check, `None` to leave the check outstanding
    channel: Option<ChannelState>,
    /// Whether `JoinVoice` is performed without `Joined`, which [`Sim::join`] then feeds
    defer_joined: bool,
    /// Whether `Tick` is fed only at the time of `next_deadline` instead of on every step
    ticks_at_deadline: bool,
}

/// Next number of the random source of a node
fn draw(seed: &mut u32) -> u32 {
    *seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    *seed
}

impl Sim {
    fn new() -> Sim {
        Sim {
            nodes: [Node::new(0), Node::new(1)],
            now: 0,
            stamp: 0,
            mesh: Vec::new(),
            air: Vec::new(),
            sent: Vec::new(),
            aired: Vec::new(),
            mesh_up: true,
            voice_up: true,
            channel: Some(ChannelState::Clear),
            defer_joined: false,
            ticks_at_deadline: false,
        }
    }

    fn unix(&self) -> u32 {
        UNIX_START + (self.now / 1000) as u32
    }

    fn states(&self) -> [CallState; 2] {
        [self.nodes[0].call.state(), self.nodes[1].call.state()]
    }

    fn ended(&self, i: usize) -> Vec<EndReason> {
        self.nodes[i]
            .notices
            .iter()
            .filter_map(|n| match n {
                Notice::Ended(reason) => Some(*reason),
                _ => None,
            })
            .collect()
    }

    fn feed(&mut self, i: usize, input: Input) {
        let mut out = Vec::new();
        let mut seed = self.nodes[i].seed;
        let mut random = || draw(&mut seed);
        self.nodes[i].call.handle(self.now, input, &mut random, &mut out);
        self.nodes[i].seed = seed;
        self.perform(i, out);
    }

    fn dial(&mut self, i: usize) {
        let mut out = Vec::new();
        let mut seed = self.nodes[i].seed;
        let mut random = || draw(&mut seed);
        self.nodes[i]
            .call
            .dial(self.now, KEYS[1 - i], PRESET_STANDARD, &mut random, &mut out)
            .expect("an idle node dials");
        self.nodes[i].seed = seed;
        self.perform(i, out);
    }

    fn perform(&mut self, i: usize, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::SendMessage { to, msg } => {
                    assert_eq!(to, KEYS[1 - i]);
                    self.stamp = self.unix().max(self.stamp + 1);
                    let frame = MeshFrame {
                        to: 1 - i,
                        timestamp: self.stamp,
                        msg,
                    };
                    self.sent.push(frame);
                    if self.mesh_up {
                        self.mesh.push(frame);
                    }
                }
                Action::JoinVoice {
                    peer,
                    link,
                    config,
                    role,
                } => {
                    assert_eq!(peer, KEYS[1 - i]);
                    self.nodes[i].link = Some(Link {
                        tx: VoiceTx::new(&SECRET, link, role, config.codec),
                        rx: VoiceRx::new(&SECRET, link, role, config.codec),
                        config,
                        role,
                    });
                    if !self.defer_joined {
                        self.join(i);
                    }
                }
                Action::ChangeConfig(config) => {
                    let link = self.nodes[i]
                        .link
                        .as_mut()
                        .expect("configuration change on the voice channel");
                    link.tx.set_codec(config.codec);
                    link.rx.set_codec(config.codec);
                    link.config = config;
                    if !self.defer_joined {
                        self.join(i);
                    }
                }
                Action::SendPacket(signal) => self.transmit(i, signal.kind(), signal.body(&mut [0; SIGNAL_BODY_MAX])),
                Action::CheckChannel(check) => {
                    if let Some(state) = self.channel {
                        let input = Input::Channel {
                            check,
                            state,
                            airtime_left_ms: 240_000,
                        };
                        self.feed(i, input);
                    }
                }
                Action::StartCapture => {
                    assert!(!self.nodes[i].capturing);
                    self.nodes[i].capturing = true;
                    self.nodes[i].next_audio = self.now;
                }
                Action::StopCapture => {
                    assert!(self.nodes[i].capturing);
                    self.nodes[i].capturing = false;
                }
                Action::StartPlayback => {
                    assert!(!self.nodes[i].playing);
                    self.nodes[i].playing = true;
                }
                Action::StopPlayback => {
                    assert!(self.nodes[i].playing);
                    self.nodes[i].playing = false;
                }
                Action::LeaveVoice => {
                    assert!(self.nodes[i].link.is_some());
                    self.nodes[i].link = None;
                    self.nodes[i].joined = false;
                }
                Action::Notify(notice) => self.nodes[i].notices.push(notice),
            }
        }
    }

    /// Change the radio of node `i` to the voice channel
    fn join(&mut self, i: usize) {
        self.nodes[i].joined = true;
        self.feed(i, Input::Joined);
    }

    fn transmit(&mut self, i: usize, kind: PacketKind, body: &[u8]) {
        assert!(self.nodes[i].joined);
        let link = self.nodes[i]
            .link
            .as_mut()
            .expect("a voice packet is sent on the voice channel");
        let mut packet = [0u8; MAX_PACKET];
        let len = link.tx.seal(kind, body, &mut packet).expect("the packet is sealed");
        self.aired.push((1 - i, packet[..len].to_vec()));
        if self.voice_up {
            self.air.push((1 - i, packet[..len].to_vec()));
        }
    }

    fn send_audio(&mut self, i: usize) {
        let node = &self.nodes[i];
        let Some(config) = node.link.as_ref().map(|l| l.config) else {
            return;
        };
        if !node.capturing || self.now < node.next_audio {
            return;
        }
        self.nodes[i].next_audio = self.now + u64::from(config.audio_ms);
        let body = [0x5A; MAX_BODY];
        self.transmit(i, PacketKind::Audio, &body[..config.body_len()]);
    }

    fn receive(&mut self, frame: MeshFrame) {
        let input = Input::Message {
            from: KEYS[1 - frame.to],
            timestamp: frame.timestamp,
            contact_flags: self.nodes[frame.to].flags,
            auto_accept: true,
            msg: frame.msg,
        };
        self.feed(frame.to, input);
    }

    fn deliver(&mut self) {
        for frame in core::mem::take(&mut self.mesh) {
            // A node on the voice channel does not receive mesh messages
            if !self.nodes[frame.to].joined {
                self.receive(frame);
            }
        }
        for (to, mut packet) in core::mem::take(&mut self.air) {
            // A node on the mesh or transmitting audio does not receive voice packets
            if !self.nodes[to].joined || self.nodes[to].capturing {
                continue;
            }
            let Some(link) = self.nodes[to].link.as_mut() else {
                continue;
            };
            let Ok(opened) = link.rx.open(&mut packet) else {
                continue;
            };
            let heard = Heard::of(&opened);
            if heard == Heard::Audio {
                self.nodes[to].audio_heard += 1;
            }
            self.feed(to, Input::Packet(heard));
        }
    }

    fn run(&mut self, ms: u64) {
        for _ in 0..ms / STEP_MS {
            self.now += STEP_MS;
            for i in 0..2 {
                self.send_audio(i);
                self.tick(i);
            }
            self.deliver();
        }
    }

    fn tick(&mut self, i: usize) {
        if !self.ticks_at_deadline {
            return self.feed(i, Input::Tick);
        }
        if self.deadline_passed(i) {
            self.feed(i, Input::Tick);
            assert!(!self.deadline_passed(i), "the tick leaves a deadline that has passed");
        }
    }

    fn deadline_passed(&self, i: usize) -> bool {
        self.nodes[i].call.next_deadline().is_some_and(|at| at <= self.now)
    }

    /// Number of voice packets of `kind` that were sent
    fn count_aired(&self, kind: PacketKind) -> usize {
        self.aired.iter().filter(|(_, packet)| packet[0] == kind as u8).count()
    }

    /// Node 0 calls node 1, whose user answers
    fn connect(&mut self) {
        self.dial(0);
        self.run(100);
        assert_eq!(self.states(), [CallState::Inviting, CallState::Ringing]);
        self.feed(1, Input::Answer);
        self.run(200);
        assert_eq!(self.states(), [CallState::Listening, CallState::Listening]);
    }

    /// Hold the talk key of node `i` for `ms` and return the number of audio packets accepted by the other node
    fn talk(&mut self, i: usize, ms: u64) -> usize {
        let before = self.nodes[1 - i].audio_heard;
        self.feed(i, Input::KeyDown);
        self.run(ms);
        self.feed(i, Input::KeyUp);
        self.run(100);
        self.nodes[1 - i].audio_heard - before
    }
}

fn open(rx: &mut VoiceRx, packet: &[u8]) -> Result<(u16, Vec<u8>), VoiceError> {
    let mut copy = packet.to_vec();
    rx.open(&mut copy).map(|p| (p.sequence, p.body.to_vec()))
}

// Both nodes join the session of the lower key's invite, and audio passes in both directions under its keys
#[test]
fn crossed_invites() {
    let mut sim = Sim::new();
    sim.dial(0);
    sim.dial(1);
    sim.run(200);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
    let roles: Vec<Role> = sim
        .nodes
        .iter()
        .filter_map(|n| n.link.as_ref().map(|l| l.role))
        .collect();
    assert_eq!(roles, [Role::Caller, Role::Callee]);
    assert!(
        sim.sent
            .iter()
            .all(|f| matches!(f.msg, CallMessage::Invite { .. } | CallMessage::Accept { .. }))
    );
    assert!(sim.talk(0, 1000) > 0);
    assert!(sim.talk(1, 1000) > 0);
}

// The callee leaves the voice channel after its lost `Accept` and joins again on the repeated invite
#[test]
fn lost_accept() {
    let mut sim = Sim::new();
    sim.dial(0);
    sim.run(100);
    sim.mesh_up = false;
    sim.feed(1, Input::Answer);
    assert_eq!(sim.states(), [CallState::Inviting, CallState::Joining]);
    sim.run(JOIN_TIMEOUT_MS + 100);
    assert_eq!(sim.states(), [CallState::Inviting, CallState::Idle]);
    assert_eq!(sim.ended(1), [EndReason::NotJoined]);
    assert!(sim.nodes[1].link.is_none());

    sim.mesh_up = true;
    sim.run(INVITE_REPEAT_MS);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
    let rings = sim.nodes[1]
        .notices
        .iter()
        .filter(|n| matches!(n, Notice::Ringing { .. }))
        .count();
    assert_eq!(rings, 1);
    assert!(sim.talk(1, 1000) > 0);
}

// Another contact's invite with the session ID of an accepted call that was not joined rings, and the caller's
// repetition with another preset does nothing.
#[test]
fn accept_applies_to_its_caller_and_preset() {
    let mut call = Call::new(KEYS[1], band_for(869_618_000));
    let mut now = 0;
    let mut feed = |input| {
        let mut out = Vec::new();
        call.handle(now, input, &mut || 1, &mut out);
        now += JOIN_TIMEOUT_MS;
        call.state()
    };
    let invite = |from, timestamp, preset| Input::Message {
        from,
        timestamp,
        contact_flags: 0,
        auto_accept: true,
        msg: CallMessage::Invite {
            version: CALL_VERSION,
            session: SessionId(1),
            preset,
        },
    };
    assert_eq!(feed(invite(KEYS[0], UNIX_START, PRESET_STANDARD)), CallState::Ringing);
    assert_eq!(feed(Input::Answer), CallState::Joining);
    assert_eq!(feed(Input::Tick), CallState::Idle);
    assert_eq!(
        feed(invite(KEYS[0], UNIX_START + 1, PRESET_STANDARD + 1)),
        CallState::Idle
    );
    assert_eq!(
        feed(invite([3; 32], UNIX_START + 2, PRESET_STANDARD)),
        CallState::Ringing
    );
    assert_eq!(feed(Input::HangUp), CallState::Idle);
    assert_eq!(
        feed(invite(KEYS[0], UNIX_START + 3, PRESET_STANDARD)),
        CallState::Joining
    );
}

// An invite repeated before the callee joins the voice channel gets the same nonce so both nodes decode packets
#[test]
fn repeated_invite_before_the_channel_change() {
    let mut sim = Sim::new();
    sim.defer_joined = true;
    sim.dial(0);
    sim.run(100);
    sim.mesh_up = false;
    sim.feed(1, Input::Answer);
    sim.mesh_up = true;
    sim.run(INVITE_REPEAT_MS);
    assert_eq!(sim.states(), [CallState::Joining, CallState::Joining]);
    let accepts: Vec<CallMessage> = sim
        .sent
        .iter()
        .map(|f| f.msg)
        .filter(|msg| matches!(msg, CallMessage::Accept { .. }))
        .collect();
    assert_eq!(accepts.len(), 2);
    assert_eq!(accepts[0], accepts[1]);

    sim.join(1);
    sim.join(0);
    sim.run(100);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
}

// The caller repeats the invite every 10 s and cancels it after 30 s.
// The callee stops ringing on the cancel, or after 30 s if the cancel is lost, and has one missed call.
#[test]
fn unanswered_invite() {
    for cancel_arrives in [true, false] {
        let mut sim = Sim::new();
        sim.ticks_at_deadline = true;
        sim.dial(0);
        // The callee rings one step after the call starts, so its limit is one step after the cancel
        sim.run(STEP_MS);
        sim.mesh_up = cancel_arrives;
        sim.run(INVITE_TIMEOUT_MS - 2 * STEP_MS);
        assert_eq!(sim.states(), [CallState::Inviting, CallState::Ringing]);
        sim.run(STEP_MS);
        assert_eq!(sim.states()[0], CallState::Idle);
        assert_eq!(sim.states()[1] == CallState::Idle, cancel_arrives);
        sim.run(STEP_MS);
        assert_eq!(sim.states(), [CallState::Idle, CallState::Idle]);

        // Time in seconds of each message, and whether it is a cancel
        let sent: Vec<(u32, bool)> = sim
            .sent
            .iter()
            .map(|f| (f.timestamp - UNIX_START, matches!(f.msg, CallMessage::Cancel { .. })))
            .collect();
        assert_eq!(sent, [(0, false), (10, false), (20, false), (30, true)]);
        assert_eq!(sim.ended(0), [EndReason::NoAnswer]);
        let missed = Notice::MissedCall {
            peer: KEYS[0],
            timestamp: UNIX_START,
        };
        assert_eq!(sim.nodes[1].notices, [Notice::Ringing { peer: KEYS[0] }, missed]);
    }
}

// Actions for an invite that does not start a call and for its repetition with a later timestamp
#[test]
fn invites_that_do_not_ring() {
    let third = [3; 32];
    let session = SessionId(2);
    let decline = |reason| Action::SendMessage {
        to: third,
        msg: CallMessage::Decline { session, reason },
    };
    let busy = decline(DeclineReason::Busy);
    let unsupported = decline(DeclineReason::UnsupportedPreset);
    let missed = Action::Notify(Notice::MissedCall {
        peer: third,
        timestamp: UNIX_START,
    });
    // Label, whether a call exists, version, preset, and the expected actions for the invite and its repetition
    let cases = [
        (
            "other contact",
            true,
            CALL_VERSION,
            PRESET_STANDARD,
            [vec![busy, missed], vec![busy]],
        ),
        (
            "version",
            false,
            CALL_VERSION + 1,
            PRESET_STANDARD,
            [vec![unsupported], vec![unsupported]],
        ),
        (
            "preset",
            false,
            CALL_VERSION,
            0xFF,
            [vec![unsupported], vec![unsupported]],
        ),
    ];
    for (label, in_call, version, preset, invites) in cases {
        // Every contact is a favourite, so an invite that is not rejected starts a call
        let message = |from, timestamp, msg| Input::Message {
            from,
            timestamp,
            contact_flags: CONTACT_FLAG_FAVOURITE,
            auto_accept: true,
            msg,
        };
        let mut call = Call::new(KEYS[1], band_for(869_618_000));
        if in_call {
            let invite = CallMessage::Invite {
                version: CALL_VERSION,
                session: SessionId(1),
                preset: PRESET_STANDARD,
            };
            for input in [
                message(KEYS[0], UNIX_START, invite),
                Input::Joined,
                Input::Packet(Heard::Ready { answered: true }),
            ] {
                call.handle(0, input, &mut || 1, &mut Vec::new());
            }
        }
        let expected = if in_call {
            (CallState::Listening, Some(KEYS[0]))
        } else {
            (CallState::Idle, None)
        };
        for (timestamp, actions) in [UNIX_START, UNIX_START + 10].into_iter().zip(invites) {
            let invite = CallMessage::Invite {
                version,
                session,
                preset,
            };
            let mut out = Vec::new();
            call.handle(0, message(third, timestamp, invite), &mut || 1, &mut out);
            assert_eq!(out, actions, "{label}");
            assert_eq!((call.state(), call.peer()), expected, "{label}");
        }
    }
}

// A favourite's invite starts a call once: a replay sends nothing and shows nothing.
// After a restart the replay is accepted, and the recorded packets of the call fail the tag check.
#[test]
fn replayed_invite_from_favourite() {
    let mut sim = Sim::new();
    sim.nodes[1].flags = CONTACT_FLAG_FAVOURITE;
    sim.dial(0);
    sim.run(200);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
    assert!(sim.nodes[1].notices.contains(&Notice::AutoAccepted { peer: KEYS[0] }));
    assert!(sim.talk(0, 1000) > 0);
    sim.feed(0, Input::HangUp);
    sim.run(100);
    assert_eq!(sim.states(), [CallState::Idle, CallState::Idle]);

    let invite = sim.sent[0];
    let recorded: Vec<Vec<u8>> = sim
        .aired
        .iter()
        .filter(|(to, _)| *to == 1)
        .map(|(_, packet)| packet.clone())
        .collect();
    let sent = sim.sent.len();
    let notices = sim.nodes[1].notices.clone();
    sim.run(20_000);
    sim.receive(invite);
    sim.run(600_000);
    sim.receive(invite);
    sim.run(100);
    assert_eq!(sim.states(), [CallState::Idle, CallState::Idle]);
    assert_eq!(sim.sent.len(), sent);
    assert_eq!(sim.nodes[1].notices, notices);

    // A new invite of the favourite is accepted
    sim.dial(0);
    sim.run(200);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
    sim.feed(0, Input::HangUp);
    sim.run(100);

    // Node 1 restarts with an empty list of used session IDs and another random state
    sim.nodes[1] = Node::new(1);
    sim.nodes[1].flags = CONTACT_FLAG_FAVOURITE;
    sim.nodes[1].seed = 77;
    sim.receive(invite);
    assert_eq!(sim.states()[1], CallState::Joining);
    assert!(recorded.len() > 3);
    let rx = &mut sim.nodes[1].link.as_mut().expect("node 1 is on the voice channel").rx;
    for packet in &recorded {
        assert_eq!(open(rx, packet), Err(VoiceError::BadTag));
    }
}

#[test]
fn replayed_and_reordered_packets() {
    let codec = CodecMode::Codec2_1200;
    let link = LinkId {
        session: SessionId(0x1234_5678),
        nonce: 0x9ABC_DEF0,
    };
    let mut tx = VoiceTx::new(&SECRET, link, Role::Caller, codec);
    let mut rx = VoiceRx::new(&SECRET, link, Role::Callee, codec);
    let bodies: [&[u8]; 4] = [b"first frames", b"second frames", b"third frames", b"fourth frames"];
    let packets: Vec<Vec<u8>> = bodies
        .iter()
        .map(|body| {
            let mut packet = [0u8; MAX_PACKET];
            let len = tx
                .seal(PacketKind::Audio, body, &mut packet)
                .expect("the packet is sealed");
            packet[..len].to_vec()
        })
        .collect();
    assert_ne!(&packets[0][HEADER_LEN..HEADER_LEN + bodies[0].len()], bodies[0]);

    assert_eq!(open(&mut rx, &packets[0]), Ok((0, bodies[0].to_vec())));
    assert_eq!(open(&mut rx, &packets[2]), Ok((2, bodies[2].to_vec())));
    // Packet 1 arrives after packet 2, and packet 2 arrives twice
    assert_eq!(open(&mut rx, &packets[1]), Err(VoiceError::Replayed));
    assert_eq!(open(&mut rx, &packets[2]), Err(VoiceError::Replayed));

    // A changed kind, sequence number, body or tag fails the tag check
    for index in [0, 6, HEADER_LEN, packets[3].len() - 1] {
        let mut changed = packets[3].clone();
        changed[index] ^= 1;
        assert_eq!(open(&mut rx, &changed), Err(VoiceError::BadTag), "byte {index}");
    }
    assert_eq!(open(&mut rx, &packets[3]), Ok((3, bodies[3].to_vec())));

    // The sender's own receiver and the receivers of another nonce and another session reject the packet
    let mut sender_rx = VoiceRx::new(&SECRET, link, Role::Caller, codec);
    assert_eq!(open(&mut sender_rx, &packets[0]), Err(VoiceError::BadTag));
    let mut nonce_rx = VoiceRx::new(&SECRET, LinkId { nonce: 1, ..link }, Role::Callee, codec);
    assert_eq!(open(&mut nonce_rx, &packets[0]), Err(VoiceError::BadTag));
    let other = LinkId {
        session: SessionId(1),
        ..link
    };
    let mut other_rx = VoiceRx::new(&SECRET, other, Role::Callee, codec);
    assert_eq!(open(&mut other_rx, &packets[0]), Err(VoiceError::WrongSession));
}

// A channel-check result starts transmission only while the key is held and the peer is silent.
// Stale check results are ignored, and a busy result requires a new key press to transmit.
#[test]
fn channel_check_outstanding() {
    let mut sim = Sim::new();
    sim.connect();
    sim.channel = None;
    let result = |check, state| Input::Channel {
        check,
        state,
        airtime_left_ms: 240_000,
    };
    let clear = |check| result(check, ChannelState::Clear);
    for input in [Input::KeyDown, Input::KeyUp, clear(1)] {
        sim.feed(0, input);
    }
    assert_eq!(sim.states()[0], CallState::Listening);
    assert!(!sim.nodes[0].capturing);

    let notices = sim.nodes[0].notices.len();
    for input in [
        Input::KeyDown,
        Input::KeyUp,
        Input::KeyDown,
        result(2, ChannelState::Busy),
    ] {
        sim.feed(0, input);
    }
    assert_eq!(sim.nodes[0].notices.len(), notices);
    sim.feed(0, clear(3));
    assert_eq!(sim.states()[0], CallState::Talking);
    sim.feed(0, Input::KeyUp);

    for input in [Input::KeyDown, Input::Packet(Heard::Audio), clear(4)] {
        sim.feed(0, input);
    }
    assert_eq!(sim.states()[0], CallState::Receiving);
    assert!(sim.nodes[0].playing && !sim.nodes[0].capturing);
    sim.feed(0, Input::Packet(Heard::TalkEnd));
    sim.feed(0, Input::KeyUp);

    sim.channel = Some(ChannelState::Busy);
    sim.feed(0, Input::KeyDown);
    assert_eq!(sim.nodes[0].notices.last(), Some(&Notice::ChannelBusy));
    sim.channel = Some(ChannelState::Clear);
    sim.run(1000);
    assert_eq!(sim.states()[0], CallState::Listening);
    assert!(!sim.nodes[0].capturing);
    sim.feed(0, Input::KeyUp);
    sim.feed(0, Input::KeyDown);
    assert_eq!(sim.states()[0], CallState::Talking);
    assert!(sim.nodes[0].capturing);
}

// A transmission without airtime ends without `TalkEnd`, and the peer stops 960 ms after the last audio packet
#[test]
fn airtime_exhausted() {
    let mut sim = Sim::new();
    sim.connect();
    sim.feed(0, Input::KeyDown);
    sim.run(1000);
    sim.feed(0, Input::AirtimeExhausted);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Receiving]);
    assert_eq!(
        sim.nodes[0].notices.last(),
        Some(&Notice::TalkStopped(TalkStop::AirtimeExhausted))
    );
    assert!(!sim.nodes[0].capturing);
    sim.feed(0, Input::KeyUp);

    let last_audio = sim.nodes[0].next_audio - 320;
    sim.run(last_audio + 3 * 320 - STEP_MS - sim.now);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Receiving]);
    assert!(sim.nodes[1].playing);
    sim.run(STEP_MS);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
    assert!(!sim.nodes[1].playing);
    assert_eq!(sim.count_aired(PacketKind::TalkEnd), 0);
}

// A held talk key transmits for 60 s, and the next transmission requires a new press
#[test]
fn talk_limit() {
    for ticks_at_deadline in [false, true] {
        let mut sim = Sim::new();
        sim.ticks_at_deadline = ticks_at_deadline;
        sim.connect();
        sim.feed(0, Input::KeyDown);
        sim.run(TALK_LIMIT_MS - 1000);
        assert_eq!(sim.states(), [CallState::Talking, CallState::Receiving]);
        sim.run(2000);
        assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
        assert!(sim.nodes[0].notices.contains(&Notice::TalkStopped(TalkStop::Limit)));
        assert!(!sim.nodes[0].capturing && !sim.nodes[1].playing);

        sim.run(5000);
        assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
        sim.feed(0, Input::KeyUp);
        assert!(sim.talk(0, 1000) > 0);
    }
}

// Keep-alives keep an idle call open, and both nodes return to the mesh 30 s after the last packet
#[test]
fn peer_leaves_range() {
    for ticks_at_deadline in [false, true] {
        let mut sim = Sim::new();
        sim.ticks_at_deadline = ticks_at_deadline;
        sim.connect();
        sim.run(PEER_TIMEOUT_MS + 5000);
        assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);

        sim.voice_up = false;
        sim.run(PEER_TIMEOUT_MS + 1000);
        assert_eq!(sim.states(), [CallState::Idle, CallState::Idle]);
        for i in 0..2 {
            assert_eq!(sim.ended(i), [EndReason::PeerLost]);
            assert!(sim.nodes[i].link.is_none());
        }
        sim.dial(1);
        sim.run(100);
        assert_eq!(sim.states(), [CallState::Ringing, CallState::Inviting]);
    }
}

// Keep-alives do not extend an idle call without transmissions, and one `HangUp` ends it after 120 s
#[test]
fn idle_limit() {
    let mut sim = Sim::new();
    sim.ticks_at_deadline = true;
    sim.connect();
    sim.feed(0, Input::KeyDown);
    sim.run(1000);
    // Node 1 receives `TalkEnd` one step later, so node 0 hits the idle limit first
    sim.feed(0, Input::KeyUp);
    // Feed an unanswered `Ready` to node 0 so its next keep-alives fall 5 s before and 5 s after the limit
    sim.run(5000);
    sim.feed(0, Input::Packet(Heard::Ready { answered: false }));
    sim.run(IDLE_LIMIT_MS - 5000 - STEP_MS);
    assert_eq!(sim.states(), [CallState::Listening, CallState::Listening]);
    sim.run(STEP_MS);
    assert_eq!(sim.states(), [CallState::Idle, CallState::Idle]);
    assert_eq!(sim.ended(0), [EndReason::Idle]);
    assert_eq!(sim.ended(1), [EndReason::PeerHungUp]);
    assert_eq!(sim.count_aired(PacketKind::HangUp), 1);
}

// The node that hangs up is idle at once, and the other node is idle within the time limit of its state
#[test]
fn hang_up_in_every_state() {
    for (state, node) in [
        (CallState::Inviting, 0),
        (CallState::Ringing, 1),
        (CallState::Joining, 0),
        (CallState::Joining, 1),
        (CallState::Listening, 0),
        (CallState::Talking, 0),
        (CallState::Receiving, 1),
    ] {
        let mut sim = Sim::new();
        sim.dial(0);
        sim.run(100);
        if !matches!(state, CallState::Inviting | CallState::Ringing) {
            sim.voice_up = state != CallState::Joining;
            sim.feed(1, Input::Answer);
            sim.run(200);
        }
        if matches!(state, CallState::Talking | CallState::Receiving) {
            sim.feed(0, Input::KeyDown);
            sim.run(1000);
        }
        assert_eq!(sim.states()[node], state);

        sim.feed(node, Input::HangUp);
        assert_eq!(sim.states()[node], CallState::Idle, "{state:?}");
        assert_eq!(sim.ended(node), [EndReason::HungUp], "{state:?}");

        sim.voice_up = true;
        sim.feed(0, Input::KeyUp);
        sim.run(PEER_TIMEOUT_MS + 1000);
        assert_eq!(sim.states(), [CallState::Idle, CallState::Idle], "{state:?}");
        for n in &sim.nodes {
            assert!(n.link.is_none() && !n.capturing && !n.playing, "{state:?}");
        }
    }
}
