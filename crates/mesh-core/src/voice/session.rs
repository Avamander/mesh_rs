//! Call state machine without I/O.
//!
//! The driver passes user actions, received call messages, received voice packets and clock ticks to
//! [`Call::handle`], and performs the returned [`Action`] values in order.
//!
//! Rules beyond the states and timeouts:
//! - A node that is `Joining` sends `Ready` with the body byte 0 until it receives a packet from the peer.
//!   The caller sends it on arrival and the callee after its repeat interval, so the first packets do not collide.
//!   A node replies to such a `Ready` with a `Ready` whose body byte is 1.
//! - The keep-alive of an idle call is a `Ready` with the body byte 0 from the caller, and the callee replies with 1.
//!   Keep-alives from both nodes at the same interval could collide every time.
//! - The caller repeats `Ready` and a configuration request every 400 ms and the callee every 600 ms, so two packets
//!   that collide are followed by packets that do not.
//! - All voice-channel timeouts scale up with control-packet airtime on slow configurations.
//! - Of two crossing invites, the invite from the lower public key wins, and the other node accepts it at once.
//! - A repeated invite has a later DM timestamp than the invite before it and gets the same reply as that invite.
//!   An invite with a used session ID and no later timestamp is dropped.
//! - The callee draws a nonce for every `Accept` that moves it to the voice channel.
//!   A repeated invite that arrives before the callee is on the voice channel gets a reply with the same nonce.
//!   A repeated invite after a call that was not joined is accepted with a new nonce, and after any other call it
//!   is dropped.
//! - Either node can request another configuration while idle, and switches to it once the peer accepts.
//!   Of two crossing requests, the caller's request takes precedence.
//! - After the change a node sends `Ready` with 0 until it receives any other packet, so each node has transmitted and
//!   received on the new configuration.
//!   A node that receives a `Ready` with 1 before replying to the peer confirms with one more `Ready` with 1.
//!   A node without such a packet returns to the previous configuration.
//!   A request is repeated for longer than that so a peer that switched after a lost `ConfigStep::Accepted`
//!   receives it.
//! - On a configuration too slow for live speech the node is `Sending` from the end of the recording until the radio
//!   has transmitted it.

use alloc::vec::Vec;

use super::packet::{ConfigStep, LinkId, PacketKind, Role, SIGNAL_BODY_MAX, VoicePacket};
use super::preset::{Preset, VoiceBand, VoiceConfig};
use crate::proto::meshcore::call::{CALL_VERSION, CallMessage, DeclineReason, SessionId};
use crate::proto::meshcore::companion::CONTACT_FLAG_FAVOURITE;
use crate::types::Instant;

/// Time in milliseconds after which an unanswered invite is cancelled
pub const INVITE_TIMEOUT_MS: u64 = 30_000;
/// Interval in milliseconds between the repetitions of an unanswered invite
pub const INVITE_REPEAT_MS: u64 = 10_000;
/// Time in milliseconds after which a call that rings becomes a missed call
pub const RING_TIMEOUT_MS: u64 = 30_000;
/// Time in milliseconds without a peer packet before a joining node leaves the voice channel.
/// Callee joins once `Accept` is sent, while caller joins after receiving `Accept` (possibly over multiple hops).
pub const JOIN_TIMEOUT_MS: u64 = 15_000;
/// Interval in milliseconds between the repeated `Ready` packets or configuration requests of the caller
pub const READY_REPEAT_CALLER_MS: u64 = 400;
/// Interval in milliseconds between the repeated `Ready` packets or configuration requests of the callee
pub const READY_REPEAT_CALLEE_MS: u64 = 600;
/// Time in milliseconds without a transmission after which the caller sends `Ready` during an idle call
pub const KEEPALIVE_MS: u64 = 10_000;
/// Time in milliseconds without a peer packet after which a listening node ends the call
pub const PEER_TIMEOUT_MS: u64 = 30_000;
/// Longest transmission duration in milliseconds
pub const TALK_LIMIT_MS: u64 = 60_000;
/// Time in milliseconds without a transmission in either direction after which the call ends
pub const IDLE_LIMIT_MS: u64 = 120_000;
/// Base time in milliseconds on a new configuration without a peer reply before returning to the previous one.
/// Slow configurations scale this and the request timeout up with control-packet airtime.
pub const CONFIG_TRIAL_MS: u64 = 5_000;
/// Longest time in milliseconds to transmit a recording, above the 240 s of voice airtime in an hour
const SENDING_LIMIT_MS: u64 = 300_000;
/// Longest airtime in milliseconds of a `HangUp` sent on a new configuration before the peer replied on it.
/// The peer leaves an unanswered configuration after [`CONFIG_TRIAL_MS`] or 12 signal packets, whichever is longer.
const UNANSWERED_HANGUP_MS: u64 = 2_000;
/// Number of packet durations without a packet after which a peer transmission is treated as ended
const RECEIVE_GAP_PACKETS: u64 = 3;
/// Number of session IDs stored against reuse
const USED_SESSIONS: usize = 16;
/// Number of random draws for a session ID that is not stored as used
const SESSION_DRAWS: usize = 8;

/// State of the call as shown to the user
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallState {
    Idle,
    /// The invite is sent and not answered
    Inviting,
    /// Incoming invite ringing until the user answers
    Ringing,
    /// On the voice channel before the first packet of the peer
    Joining,
    Listening,
    /// The peer is transmitting audio
    Receiving,
    /// The local node transmits audio
    Talking,
    /// The local node transmits the rest of its recording
    Sending,
    /// Waiting for the peer to reply to a configuration change request
    RequestingConfig,
    /// The radio changes to a configuration and waits for a packet of the peer on it
    ChangingConfig,
}

/// Voice packet without audio, sent by the state machine
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// True when the sender has received a packet from the peer in this session
    Ready {
        answered: bool,
    },
    TalkEnd,
    HangUp,
    /// Change to the configuration with the settings of `code`
    Config {
        code: u16,
        step: ConfigStep,
    },
}

impl Signal {
    /// Kind byte of the packet
    #[must_use]
    pub const fn kind(self) -> PacketKind {
        match self {
            Signal::Ready { .. } => PacketKind::Ready,
            Signal::TalkEnd => PacketKind::TalkEnd,
            Signal::HangUp => PacketKind::HangUp,
            Signal::Config { .. } => PacketKind::Config,
        }
    }

    /// Write the body of the packet before encryption to `out` and return its used part
    #[must_use]
    pub fn body(self, out: &mut [u8; SIGNAL_BODY_MAX]) -> &[u8] {
        match self {
            Signal::Ready { answered } => {
                out[0] = u8::from(answered);
                &out[..1]
            }
            Signal::Config { code, step } => {
                let [low, high] = code.to_le_bytes();
                *out = [low, high, step as u8];
                out
            }
            Signal::TalkEnd | Signal::HangUp => &[],
        }
    }
}

/// Parsed payload of an accepted voice packet from the peer
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    Ready { answered: bool },
    Audio,
    TalkEnd,
    HangUp,
    Config { code: u16, step: ConfigStep },
}

impl Heard {
    /// Decode `packet` into a [`Heard`] event, treating `Ready` without a body byte as `answered: false`.
    /// A `Config` with a short body or unknown step maps to `Heard::Ready { answered: true }`.
    #[must_use]
    pub fn of(packet: &VoicePacket<'_>) -> Heard {
        match packet.kind {
            PacketKind::Ready => Heard::Ready {
                answered: packet.body.first().is_some_and(|&b| b != 0),
            },
            PacketKind::Audio => Heard::Audio,
            PacketKind::TalkEnd => Heard::TalkEnd,
            PacketKind::HangUp => Heard::HangUp,
            PacketKind::Config => match *packet.body {
                [low, high, step, ..] => ConfigStep::from_wire(step).map(|step| Heard::Config {
                    code: u16::from_le_bytes([low, high]),
                    step,
                }),
                _ => None,
            }
            .unwrap_or(Heard::Ready { answered: true }),
        }
    }
}

/// Result of the channel activity detection requested by [`Action::CheckChannel`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelState {
    Clear,
    Busy,
}

/// Input of [`Call::handle`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// The user answers the ringing call
    Answer,
    /// The user cancels the invite, declines the ringing call, or ends the call
    HangUp,
    /// The talk key is pressed
    KeyDown,
    /// The talk key is released
    KeyUp,
    /// The user selects the configuration for the rest of the call.
    /// Ignored while either node is transmitting or during another configuration change.
    ChangeConfig(VoiceConfig),
    /// Call signalling message received from a contact over the mesh
    Message {
        from: [u8; 32],
        /// DM timestamp of the message
        timestamp: u32,
        /// Flags byte of the contact
        contact_flags: u8,
        /// Whether an invite from a favourite is accepted without ringing, true while the setting is on and audio free
        auto_accept: bool,
        msg: CallMessage,
    },
    /// The radio is on the voice channel and the audio buffers are claimed, after [`Action::JoinVoice`] or
    /// [`Action::ChangeConfig`].
    Joined,
    /// A voice packet of the peer was accepted by [`VoiceRx::open`](super::packet::VoiceRx::open)
    Packet(Heard),
    /// Result of [`Action::CheckChannel`], with the airtime in milliseconds that is left for audio
    Channel {
        check: u8,
        state: ChannelState,
        airtime_left_ms: u32,
    },
    /// The radio has transmitted the last captured audio
    TalkSent,
    /// The hourly duty-cycle budget does not have enough airtime for another audio packet
    AirtimeExhausted,
    /// A part of the node failed, which ends the call
    Failed(Fault),
    /// Clock advance (see [`Call::next_deadline`] for the next tick with an effect)
    Tick,
}

/// Output of [`Call::handle`] and [`Call::dial`], performed by the driver in order
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send a call message to the contact over the mesh
    SendMessage {
        to: [u8; 32],
        msg: CallMessage,
    },
    /// Transmit the call message queued before this action, claim the audio buffers, switch the radio to the voice
    /// channel of `config`, and reply with [`Input::Joined`] or [`Input::Failed`].
    JoinVoice {
        peer: [u8; 32],
        /// Session ID and nonce for the voice keys
        link: LinkId,
        config: VoiceConfig,
        role: Role,
    },
    /// Send the voice packets queued before this action, switch the audio path and radio to the configuration, and
    /// reply with [`Input::Joined`] or [`Input::Failed`].
    ChangeConfig(VoiceConfig),
    /// Send a voice packet with the kind and body of the signal
    SendPacket(Signal),
    /// Run a channel activity detection and reply with [`Input::Channel`], which contains the same number
    CheckChannel(u8),
    /// Send the captured audio as `Audio` packets from now on
    StartCapture,
    /// Send the audio captured so far and stop
    StopCapture,
    /// Play the audio packets of the peer from now on
    StartPlayback,
    StopPlayback,
    /// Restore the radio mesh configuration and release the audio buffers.
    /// Always emitted after [`Action::JoinVoice`], even when joining failed.
    LeaveVoice,
    Notify(Notice),
}

/// Event for the user
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Incoming call from `peer` is ringing
    Ringing { peer: [u8; 32] },
    /// Incoming call from favourite `peer` was accepted without ringing
    AutoAccepted { peer: [u8; 32] },
    /// The first voice packet of the peer arrived
    Connected,
    /// Talk key was pressed while the voice channel was busy, or the peer transmitted during a configuration request
    ChannelBusy,
    /// Call reverted to or kept the prior configuration after a failed change
    ConfigFailed(ConfigFailure),
    /// Local transmission ended while the talk key was held
    TalkStopped(TalkStop),
    /// Invite from `peer` with DM timestamp `timestamp` did not connect
    MissedCall { peer: [u8; 32], timestamp: u32 },
    /// The call or the invite of the local node ended
    Ended(EndReason),
}

/// Reason a local transmission ended while the talk key was held
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TalkStop {
    /// Transmission hit the [`TALK_LIMIT_MS`] duration limit
    Limit,
    AirtimeExhausted,
}

/// Reason a configuration change failed
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigFailure {
    /// Peer did not reply to the request
    NoAnswer,
    /// The peer does not support the configuration
    Unsupported,
    /// No packet arrived on the new configuration
    NoSignal,
}

/// Reason a call ended
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The local user cancelled, declined or hung up
    HungUp,
    PeerHungUp,
    /// The callee declined the invite
    Declined(DeclineReason),
    /// The invite was not answered within [`INVITE_TIMEOUT_MS`]
    NoAnswer,
    /// No peer packet arrived before the join timeout after joining or reverting to the previous configuration
    NotJoined,
    /// No packet of the peer arrived within [`PEER_TIMEOUT_MS`]
    PeerLost,
    /// Neither node transmitted within [`IDLE_LIMIT_MS`]
    Idle,
    Failed(Fault),
}

/// Part of the node whose failure ended a call
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Radio,
    Audio,
    /// The voice channel or a new configuration of it could not be prepared
    Setup,
}

/// Reason [`Call::dial`] did not start a call
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialError {
    /// A call or an invite exists
    Busy,
    /// The band does not include the requested preset ID, or the mesh carrier is not in a voice band
    UnknownPreset,
    /// The random source returned only session IDs that are stored as used
    NoSessionId,
}

#[derive(Clone, Copy)]
struct Session {
    peer: [u8; 32],
    id: SessionId,
    preset: &'static Preset,
    /// Role of the local node
    role: Role,
}

impl Session {
    fn invite(&self) -> CallMessage {
        CallMessage::Invite {
            version: CALL_VERSION,
            session: self.id,
            preset: self.preset.id,
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Idle,
    Inviting {
        call: Session,
        started: Instant,
        /// Time the invite was last sent
        sent: Instant,
    },
    Ringing {
        call: Session,
        started: Instant,
        /// DM timestamp of the invite
        timestamp: u32,
    },
    Voice(Voice),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VoiceState {
    Joining,
    /// `cad_pending` is true while the talk key is held and an [`Action::CheckChannel`] result is pending
    Listening {
        cad_pending: bool,
    },
    Receiving,
    Talking,
    /// The recording has ended and the radio transmits the rest of it
    Sending,
    /// Configuration request sent and awaiting a reply
    Requesting {
        config: VoiceConfig,
    },
    /// Between an accepted request and the first peer packet on the new configuration (`previous` is `None` on revert).
    /// `replied` is true once a peer `Ready` has been replied to on the new configuration.
    Changing {
        previous: Option<VoiceConfig>,
        replied: bool,
    },
}

/// End of a voice-channel call (`farewell` requests sending `HangUp` first)
struct End {
    farewell: bool,
    reason: EndReason,
}

#[derive(Clone, Copy)]
struct Voice {
    call: Session,
    /// Configuration of the voice channel, initially copied from `call.preset`
    config: VoiceConfig,
    /// Nonce from `CallMessage::Accept`
    nonce: u32,
    state: VoiceState,
    /// Whether [`Input::Joined`] has arrived
    on_channel: bool,
    /// Number of the last [`Action::CheckChannel`], which wraps
    check: u8,
    /// Longest duration in milliseconds of the current transmission
    talk_limit_ms: u64,
    /// Expected end of `Sending`
    sending_until: Instant,
    /// Time `Joining`, `Talking`, `Sending`, `Requesting` or `Changing` started.
    /// `Changing` starts again when the radio is on the new configuration.
    entered: Instant,
    /// Time of the last packet from the peer, or when the local node last resumed receiving
    heard: Instant,
    /// Time of the last transmission
    sent: Instant,
    /// Time the last transmission in either direction ended, or when the call was joined
    talked: Instant,
}

impl Voice {
    fn send(&mut self, now: Instant, signal: Signal, out: &mut Vec<Action>) {
        out.push(Action::SendPacket(signal));
        self.sent = now;
    }

    /// Whether nobody is talking and no channel check or configuration change is in progress
    fn is_quiet(&self) -> bool {
        self.on_channel && self.state == (VoiceState::Listening { cad_pending: false })
    }

    /// End the local transmission, sending `TalkEnd` when `talk_end` is true.
    /// On a slow channel the radio is behind the recording and transmits the rest first.
    fn stop_talk(&mut self, now: Instant, talk_end: bool, out: &mut Vec<Action>) {
        out.push(Action::StopCapture);
        if talk_end {
            out.push(Action::SendPacket(Signal::TalkEnd));
            if !self.config.is_live() {
                // The radio transmits the first packet once its audio is captured
                let audio_ms = u64::from(self.config.audio_ms);
                let packets = now.saturating_sub(self.entered).div_ceil(audio_ms);
                self.sending_until = self.entered + audio_ms + packets * self.config.packet_interval_ms();
                self.state = VoiceState::Sending;
                self.entered = now;
                return;
            }
        }
        self.end_talk(now);
    }

    fn end_talk(&mut self, now: Instant) {
        self.state = VoiceState::Listening { cad_pending: false };
        // No peer packet is received while transmitting, so the peer timeout starts at transmission end
        self.heard = now;
        self.sent = now;
        self.talked = now;
    }

    fn stop_receive(&mut self, now: Instant, out: &mut Vec<Action>) {
        out.push(Action::StopPlayback);
        self.state = VoiceState::Listening { cad_pending: false };
        self.talked = now;
    }

    /// Switch to `config`, reverting to `previous` if the peer does not reply there
    fn change_config(
        &mut self,
        now: Instant,
        config: VoiceConfig,
        previous: Option<VoiceConfig>,
        out: &mut Vec<Action>,
    ) {
        self.config = config;
        self.state = VoiceState::Changing {
            previous,
            replied: false,
        };
        self.on_channel = false;
        self.entered = now;
        out.push(Action::ChangeConfig(config));
    }

    /// `base_ms`, or the duration of `packets` packets without audio if that is longer
    fn at_least(&self, base_ms: u64, packets: u64) -> u64 {
        base_ms.max(packets * self.config.signal_ms())
    }

    fn ready_repeat_ms(&self) -> u64 {
        match self.call.role {
            Role::Caller => self.at_least(READY_REPEAT_CALLER_MS, 3),
            Role::Callee => self.at_least(READY_REPEAT_CALLEE_MS, 5),
        }
    }

    fn keepalive_ms(&self) -> u64 {
        self.at_least(KEEPALIVE_MS, 20)
    }

    fn peer_timeout_ms(&self) -> u64 {
        self.at_least(PEER_TIMEOUT_MS, 60)
    }

    fn idle_limit_ms(&self) -> u64 {
        self.at_least(IDLE_LIMIT_MS, 80)
    }

    /// Time in milliseconds after which a request for `config` expires.
    /// Longer than the trial window so a peer that switched after a lost `ConfigStep::Accepted` has already reverted.
    fn request_limit_ms(&self, config: &VoiceConfig) -> u64 {
        trial_ms(config) + self.at_least(CONFIG_TRIAL_MS, 8)
    }

    /// Time without a packet after which a peer transmission is treated as ended
    fn receive_gap_ms(&self) -> u64 {
        RECEIVE_GAP_PACKETS * self.config.packet_interval_ms()
    }

    fn step(&mut self, now: Instant, input: Input, out: &mut Vec<Action>) -> Option<End> {
        match input {
            Input::Failed(fault) => {
                return Some(End {
                    farewell: false,
                    reason: EndReason::Failed(fault),
                });
            }
            Input::Joined if !self.on_channel => {
                self.on_channel = true;
                self.entered = now;
                self.heard = now;
                self.talked = now;
                self.sent = now;
                if self.call.role == Role::Caller {
                    self.send(now, Signal::Ready { answered: false }, out);
                }
            }
            Input::Packet(heard) if self.on_channel => return self.on_packet(now, heard, out),
            // Packets on the previous configuration, before the radio changes
            Input::Packet(heard) if matches!(self.state, VoiceState::Changing { .. }) => match heard {
                Heard::HangUp => {
                    return Some(End {
                        farewell: false,
                        reason: EndReason::PeerHungUp,
                    });
                }
                // The `ConfigStep::Accepted` packet was lost
                Heard::Config {
                    code,
                    step: ConfigStep::Request,
                } if code == self.config.code() => {
                    let step = ConfigStep::Accepted;
                    self.send(now, Signal::Config { code, step }, out);
                }
                _ => {}
            },
            Input::ChangeConfig(config) => {
                if self.is_quiet() && config != self.config {
                    self.state = VoiceState::Requesting { config };
                    self.entered = now;
                    self.request_config(now, &config, out);
                }
            }
            Input::KeyDown => {
                if self.is_quiet() {
                    self.state = VoiceState::Listening { cad_pending: true };
                    self.check = self.check.wrapping_add(1);
                    out.push(Action::CheckChannel(self.check));
                }
            }
            Input::KeyUp => match self.state {
                VoiceState::Listening { cad_pending: true } => {
                    self.state = VoiceState::Listening { cad_pending: false };
                }
                VoiceState::Talking => self.stop_talk(now, true, out),
                _ => {}
            },
            Input::Channel {
                check,
                state,
                airtime_left_ms,
            } => {
                // The result of a check for an earlier key press is dropped
                if check == self.check && self.state == (VoiceState::Listening { cad_pending: true }) {
                    match state {
                        ChannelState::Clear => {
                            // The radio reports exhausted airtime in time for live speech, but a recording is ahead
                            self.talk_limit_ms = if self.config.is_live() {
                                TALK_LIMIT_MS
                            } else {
                                self.config.speech_ms(airtime_left_ms).min(TALK_LIMIT_MS)
                            };
                            if self.talk_limit_ms == 0 {
                                self.state = VoiceState::Listening { cad_pending: false };
                                out.push(Action::Notify(Notice::TalkStopped(TalkStop::AirtimeExhausted)));
                                return None;
                            }
                            self.state = VoiceState::Talking;
                            self.entered = now;
                            out.push(Action::StartCapture);
                        }
                        ChannelState::Busy => {
                            self.state = VoiceState::Listening { cad_pending: false };
                            out.push(Action::Notify(Notice::ChannelBusy));
                        }
                    }
                }
            }
            Input::AirtimeExhausted => {
                match self.state {
                    // Skip `TalkEnd` without airtime, and the peer ends playback after missing packets
                    VoiceState::Talking => self.stop_talk(now, false, out),
                    VoiceState::Sending => self.end_talk(now),
                    _ => return None,
                }
                out.push(Action::Notify(Notice::TalkStopped(TalkStop::AirtimeExhausted)));
            }
            Input::TalkSent => {
                if self.state == VoiceState::Sending {
                    self.end_talk(now);
                }
            }
            Input::Tick => return self.tick(now, out),
            _ => {}
        }
        None
    }

    fn request_config(&mut self, now: Instant, config: &VoiceConfig, out: &mut Vec<Action>) {
        let request = Signal::Config {
            code: config.code(),
            step: ConfigStep::Request,
        };
        self.send(now, request, out);
    }

    fn on_packet(&mut self, now: Instant, heard: Heard, out: &mut Vec<Action>) -> Option<End> {
        self.heard = now;
        if heard == Heard::HangUp {
            return Some(End {
                farewell: false,
                reason: EndReason::PeerHungUp,
            });
        }
        if self.state == VoiceState::Joining {
            self.state = VoiceState::Listening { cad_pending: false };
            self.talked = now;
            out.push(Action::Notify(Notice::Connected));
        }
        // The peer sends every other packet only after it received one on this configuration
        if let VoiceState::Changing { previous, replied } = self.state {
            if heard == (Heard::Ready { answered: false }) {
                self.state = VoiceState::Changing {
                    previous,
                    replied: true,
                };
            } else {
                self.state = VoiceState::Listening { cad_pending: false };
                self.talked = now;
                if !replied && heard == (Heard::Ready { answered: true }) {
                    self.send(now, Signal::Ready { answered: true }, out);
                }
            }
        }
        match heard {
            Heard::Ready { answered } => {
                // A peer sending `Ready` is not transmitting
                if self.state == VoiceState::Receiving {
                    self.stop_receive(now, out);
                }
                if !answered && !matches!(self.state, VoiceState::Talking | VoiceState::Sending) {
                    self.send(now, Signal::Ready { answered: true }, out);
                }
            }
            Heard::Audio => {
                if matches!(self.state, VoiceState::Requesting { .. }) {
                    self.state = VoiceState::Listening { cad_pending: false };
                    out.push(Action::Notify(Notice::ChannelBusy));
                }
                // Drop a pending channel check if the peer starts transmitting
                if matches!(self.state, VoiceState::Listening { .. }) {
                    self.state = VoiceState::Receiving;
                    out.push(Action::StartPlayback);
                }
            }
            Heard::TalkEnd => {
                if self.state == VoiceState::Receiving {
                    self.stop_receive(now, out);
                }
            }
            Heard::Config { code, step } => self.on_config(now, code, step, out),
            Heard::HangUp => {}
        }
        None
    }

    fn on_config(&mut self, now: Instant, code: u16, step: ConfigStep, out: &mut Vec<Action>) {
        match step {
            ConfigStep::Request => {
                // A peer requesting a configuration is not transmitting audio
                if self.state == VoiceState::Receiving {
                    self.stop_receive(now, out);
                }
                match self.state {
                    VoiceState::Talking | VoiceState::Sending => return,
                    VoiceState::Requesting { config } if self.call.role == Role::Caller && config.code() != code => {
                        return;
                    }
                    _ => {}
                }
                let Some(config) = VoiceConfig::from_code(self.config.carrier_hz, code) else {
                    let step = ConfigStep::Refused;
                    self.send(now, Signal::Config { code, step }, out);
                    return;
                };
                let step = ConfigStep::Accepted;
                self.send(now, Signal::Config { code, step }, out);
                if config != self.config {
                    self.change_config(now, config, Some(self.config), out);
                }
            }
            ConfigStep::Accepted | ConfigStep::Refused => {
                let VoiceState::Requesting { config } = self.state else {
                    return;
                };
                if config.code() != code {
                    return;
                }
                if step == ConfigStep::Accepted {
                    self.change_config(now, config, Some(self.config), out);
                } else {
                    self.state = VoiceState::Listening { cad_pending: false };
                    out.push(Action::Notify(Notice::ConfigFailed(ConfigFailure::Unsupported)));
                }
            }
        }
    }

    fn tick(&mut self, now: Instant, out: &mut Vec<Action>) -> Option<End> {
        match self.state {
            VoiceState::Joining => {
                if now.saturating_sub(self.entered) >= join_timeout_ms(&self.config) {
                    return Some(End {
                        farewell: true,
                        reason: EndReason::NotJoined,
                    });
                }
                if self.on_channel && now.saturating_sub(self.sent) >= self.ready_repeat_ms() {
                    self.send(now, Signal::Ready { answered: false }, out);
                }
            }
            VoiceState::Listening { .. } => {
                if now.saturating_sub(self.talked) >= self.idle_limit_ms() {
                    return Some(End {
                        farewell: true,
                        reason: EndReason::Idle,
                    });
                }
                if now.saturating_sub(self.heard) >= self.peer_timeout_ms() {
                    return Some(End {
                        farewell: false,
                        reason: EndReason::PeerLost,
                    });
                }
                if self.call.role == Role::Caller && now.saturating_sub(self.sent) >= self.keepalive_ms() {
                    self.send(now, Signal::Ready { answered: false }, out);
                }
            }
            VoiceState::Receiving => {
                if now.saturating_sub(self.heard) >= self.receive_gap_ms() {
                    self.stop_receive(now, out);
                }
            }
            VoiceState::Talking => {
                if now.saturating_sub(self.entered) >= self.talk_limit_ms {
                    self.stop_talk(now, true, out);
                    let stop = if self.talk_limit_ms < TALK_LIMIT_MS {
                        TalkStop::AirtimeExhausted
                    } else {
                        TalkStop::Limit
                    };
                    out.push(Action::Notify(Notice::TalkStopped(stop)));
                }
            }
            VoiceState::Sending => {
                if now.saturating_sub(self.entered) >= SENDING_LIMIT_MS {
                    self.end_talk(now);
                }
            }
            VoiceState::Requesting { config } => {
                if now.saturating_sub(self.entered) >= self.request_limit_ms(&config) {
                    self.state = VoiceState::Listening { cad_pending: false };
                    out.push(Action::Notify(Notice::ConfigFailed(ConfigFailure::NoAnswer)));
                } else if now.saturating_sub(self.sent) >= self.ready_repeat_ms() {
                    self.request_config(now, &config, out);
                }
            }
            VoiceState::Changing { previous, .. } => {
                if now.saturating_sub(self.entered) >= self.change_limit_ms(previous) {
                    match previous {
                        Some(previous) if self.on_channel => {
                            self.change_config(now, previous, None, out);
                            out.push(Action::Notify(Notice::ConfigFailed(ConfigFailure::NoSignal)));
                        }
                        _ => {
                            return Some(End {
                                farewell: false,
                                reason: if self.on_channel {
                                    EndReason::NotJoined
                                } else {
                                    EndReason::Failed(Fault::Setup)
                                },
                            });
                        }
                    }
                } else if self.on_channel && now.saturating_sub(self.sent) >= self.ready_repeat_ms() {
                    self.send(now, Signal::Ready { answered: false }, out);
                }
            }
        }
        None
    }

    /// Longest time in milliseconds in `Changing`, from the start of the change or from arrival on the configuration
    fn change_limit_ms(&self, previous: Option<VoiceConfig>) -> u64 {
        if self.on_channel && previous.is_some() {
            trial_ms(&self.config)
        } else {
            join_timeout_ms(&self.config)
        }
    }

    fn next_deadline(&self) -> Instant {
        match self.state {
            VoiceState::Joining => {
                let timeout = self.entered + join_timeout_ms(&self.config);
                if self.on_channel {
                    timeout.min(self.sent + self.ready_repeat_ms())
                } else {
                    timeout
                }
            }
            VoiceState::Listening { .. } => {
                let timeout = (self.talked + self.idle_limit_ms()).min(self.heard + self.peer_timeout_ms());
                match self.call.role {
                    Role::Caller => timeout.min(self.sent + self.keepalive_ms()),
                    Role::Callee => timeout,
                }
            }
            VoiceState::Receiving => self.heard + self.receive_gap_ms(),
            VoiceState::Talking => self.entered + self.talk_limit_ms,
            VoiceState::Sending => self.entered + SENDING_LIMIT_MS,
            VoiceState::Requesting { config } => {
                (self.entered + self.request_limit_ms(&config)).min(self.sent + self.ready_repeat_ms())
            }
            VoiceState::Changing { previous, .. } => {
                let timeout = self.entered + self.change_limit_ms(previous);
                if self.on_channel {
                    timeout.min(self.sent + self.ready_repeat_ms())
                } else {
                    timeout
                }
            }
        }
    }
}

/// Time in milliseconds without a peer packet before a joining node leaves `config`
fn join_timeout_ms(config: &VoiceConfig) -> u64 {
    JOIN_TIMEOUT_MS.max(12 * config.signal_ms())
}

/// Time in milliseconds on the new configuration `config` without a peer reply before returning to the previous one
fn trial_ms(config: &VoiceConfig) -> u64 {
    CONFIG_TRIAL_MS.max(12 * config.signal_ms())
}

/// Reply sent for an invite, repeated when the invite is retransmitted
#[derive(Clone, Copy)]
enum Answer {
    Accept,
    Decline(DeclineReason),
}

#[derive(Clone, Copy)]
enum Used {
    /// Session ID of an invite of the local node
    Own,
    /// Session ID of an invite from `peer`, with the latest DM timestamp of its repetitions.
    /// `answer` is `None` for an invite that was not answered with a message.
    Invited {
        peer: [u8; 32],
        preset: u8,
        timestamp: u32,
        answer: Option<Answer>,
    },
}

#[derive(Clone, Copy)]
struct UsedSession {
    id: SessionId,
    used: Used,
}

/// The last [`USED_SESSIONS`] session IDs of sent and received invites
struct UsedSessions {
    entries: [Option<UsedSession>; USED_SESSIONS],
    /// Index of the entry that the next insertion overwrites
    next: usize,
}

impl UsedSessions {
    fn contains(&self, id: SessionId) -> bool {
        self.entries.iter().flatten().any(|e| e.id == id)
    }

    /// Entry of an invite with the session ID `id` that the local node or `peer` sent
    fn find(&mut self, id: SessionId, peer: &[u8; 32]) -> Option<&mut UsedSession> {
        self.entries.iter_mut().flatten().find(|e| {
            e.id == id
                && match &e.used {
                    Used::Own => true,
                    Used::Invited { peer: from, .. } => from == peer,
                }
        })
    }

    fn insert(&mut self, id: SessionId, used: Used) {
        if let Some(slot) = self.entries.get_mut(self.next) {
            *slot = Some(UsedSession { id, used });
        }
        self.next = (self.next + 1) % USED_SESSIONS;
    }

    fn set_answer(&mut self, id: SessionId, peer: &[u8; 32], new: Option<Answer>) {
        if let Some(UsedSession {
            used: Used::Invited { answer, .. },
            ..
        }) = self.find(id, peer)
        {
            *answer = new;
        }
    }
}

/// A received invite
#[derive(Clone, Copy)]
struct Offer {
    from: [u8; 32],
    timestamp: u32,
    /// Whether the invite is accepted without ringing while no call exists
    auto: bool,
    version: u8,
    session: SessionId,
    preset: u8,
}

/// Class of a received invite by its session ID, version and preset
enum Invite {
    /// A replay, or a repetition without an answer to repeat
    Drop,
    /// A repetition of an invite that was accepted for a call that was not joined
    Reaccept(&'static Preset),
    /// A repetition of an invite that was declined
    Redecline(DeclineReason),
    /// A first invite with a version or preset that the local node does not support
    Unsupported,
    /// A first invite that can become a call
    Fresh(&'static Preset),
}

/// Call state machine of one node
pub struct Call {
    own_key: [u8; 32],
    band: Option<&'static VoiceBand>,
    phase: Phase,
    used: UsedSessions,
}

impl Call {
    /// State machine for the node with the public key `own_key`.
    /// `band` is the voice band of the node's mesh carrier, `None` when calls are not offered there.
    #[must_use]
    pub fn new(own_key: [u8; 32], band: Option<&'static VoiceBand>) -> Call {
        Call {
            own_key,
            band,
            phase: Phase::Idle,
            used: UsedSessions {
                entries: [None; USED_SESSIONS],
                next: 0,
            },
        }
    }

    #[must_use]
    pub fn state(&self) -> CallState {
        match self.phase {
            Phase::Idle => CallState::Idle,
            Phase::Inviting { .. } => CallState::Inviting,
            Phase::Ringing { .. } => CallState::Ringing,
            Phase::Voice(v) => match v.state {
                VoiceState::Joining => CallState::Joining,
                VoiceState::Listening { .. } => CallState::Listening,
                VoiceState::Receiving => CallState::Receiving,
                VoiceState::Talking => CallState::Talking,
                VoiceState::Sending => CallState::Sending,
                VoiceState::Requesting { .. } => CallState::RequestingConfig,
                VoiceState::Changing { .. } => CallState::ChangingConfig,
            },
        }
    }

    /// Whether [`Input::ChangeConfig`] has an effect
    #[must_use]
    pub fn accepts_config(&self) -> bool {
        matches!(self.phase, Phase::Voice(voice) if voice.is_quiet())
    }

    /// Public key of the other node of the call or invite
    #[must_use]
    pub fn peer(&self) -> Option<[u8; 32]> {
        self.session().map(|s| s.peer)
    }

    /// Configuration of the voice channel, or the configuration that the local node requests from the peer
    #[must_use]
    pub fn config(&self) -> Option<VoiceConfig> {
        match self.phase {
            Phase::Idle => None,
            Phase::Inviting { call, .. } | Phase::Ringing { call, .. } => Some(call.preset.config),
            Phase::Voice(voice) => match voice.state {
                VoiceState::Requesting { config } => Some(config),
                _ => Some(voice.config),
            },
        }
    }

    /// Expected end of `Sending`, or the latest end of `Joining`, `RequestingConfig` and `ChangingConfig`.
    /// `None` in every other state.
    #[must_use]
    pub fn state_until(&self) -> Option<Instant> {
        let Phase::Voice(voice) = self.phase else {
            return None;
        };
        match voice.state {
            VoiceState::Sending => Some(voice.sending_until),
            VoiceState::Joining => Some(voice.entered + join_timeout_ms(&voice.config)),
            VoiceState::Requesting { config } => Some(voice.entered + voice.request_limit_ms(&config)),
            VoiceState::Changing { previous, .. } => Some(voice.entered + voice.change_limit_ms(previous)),
            VoiceState::Listening { .. } | VoiceState::Receiving | VoiceState::Talking => None,
        }
    }

    /// Voice band given to [`Call::new`] or [`Call::set_band`]
    #[must_use]
    pub fn band(&self) -> Option<&'static VoiceBand> {
        self.band
    }

    /// Set the voice band of the node's mesh carrier.
    /// Ignored during a call or an invite, which ends on the band it started on.
    pub fn set_band(&mut self, band: Option<&'static VoiceBand>) {
        if matches!(self.phase, Phase::Idle) {
            self.band = band;
        }
    }

    /// Time of the next [`Input::Tick`] that has an effect, `None` while idle
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        match self.phase {
            Phase::Idle => None,
            Phase::Inviting { started, sent, .. } => Some((started + INVITE_TIMEOUT_MS).min(sent + INVITE_REPEAT_MS)),
            Phase::Ringing { started, .. } => Some(started + RING_TIMEOUT_MS),
            Phase::Voice(v) => Some(v.next_deadline()),
        }
    }

    /// Invite contact `peer` to a call on preset `preset`, using `random` for the session ID.
    ///
    /// # Errors
    /// [`DialError`] when no invite was sent.
    pub fn dial(
        &mut self,
        now: Instant,
        peer: [u8; 32],
        preset: u8,
        random: &mut dyn FnMut() -> u32,
        out: &mut Vec<Action>,
    ) -> Result<(), DialError> {
        if !matches!(self.phase, Phase::Idle) {
            return Err(DialError::Busy);
        }
        let preset = self
            .band
            .and_then(|b| b.preset(preset))
            .ok_or(DialError::UnknownPreset)?;
        let mut id = None;
        for _ in 0..SESSION_DRAWS {
            let draw = SessionId(random());
            if !self.used.contains(draw) {
                id = Some(draw);
                break;
            }
        }
        let id = id.ok_or(DialError::NoSessionId)?;
        self.used.insert(id, Used::Own);
        let call = Session {
            peer,
            id,
            preset,
            role: Role::Caller,
        };
        out.push(Action::SendMessage {
            to: peer,
            msg: call.invite(),
        });
        self.phase = Phase::Inviting {
            call,
            started: now,
            sent: now,
        };
        Ok(())
    }

    /// Apply `input` at `now` and append actions to `out`, using `random` for `Accept` nonces
    pub fn handle(&mut self, now: Instant, input: Input, random: &mut dyn FnMut() -> u32, out: &mut Vec<Action>) {
        match input {
            Input::Message {
                from,
                timestamp,
                contact_flags,
                auto_accept,
                msg,
            } => match msg {
                CallMessage::Invite {
                    version,
                    session,
                    preset,
                } => self.on_invite(
                    now,
                    Offer {
                        from,
                        timestamp,
                        auto: auto_accept && contact_flags & CONTACT_FLAG_FAVOURITE != 0,
                        version,
                        session,
                        preset,
                    },
                    random,
                    out,
                ),
                CallMessage::Accept { session, nonce } => {
                    if let Phase::Inviting { call, .. } = self.phase
                        && call.peer == from
                        && call.id == session
                    {
                        self.join(now, call, nonce, out);
                    }
                }
                CallMessage::Decline { session, reason } => {
                    if let Phase::Inviting { call, .. } = self.phase
                        && call.peer == from
                        && call.id == session
                    {
                        self.phase = Phase::Idle;
                        out.push(Action::Notify(Notice::Ended(EndReason::Declined(reason))));
                    }
                }
                CallMessage::Cancel { session } => {
                    if let Phase::Ringing { call, timestamp, .. } = self.phase
                        && call.peer == from
                        && call.id == session
                    {
                        self.phase = Phase::Idle;
                        out.push(Action::Notify(Notice::MissedCall { peer: from, timestamp }));
                    }
                }
            },
            Input::Answer => {
                if let Phase::Ringing { call, .. } = self.phase {
                    self.accept(now, call, random, out);
                }
            }
            Input::HangUp => self.hang_up(out),
            other => match self.phase {
                Phase::Voice(mut voice) => match voice.step(now, other, out) {
                    Some(end) => self.end_voice(voice, end, out),
                    None => self.phase = Phase::Voice(voice),
                },
                Phase::Inviting { .. } | Phase::Ringing { .. } if other == Input::Tick => self.tick_mesh(now, out),
                _ => {}
            },
        }
    }

    fn session(&self) -> Option<Session> {
        match self.phase {
            Phase::Idle => None,
            Phase::Inviting { call, .. } | Phase::Ringing { call, .. } => Some(call),
            Phase::Voice(v) => Some(v.call),
        }
    }

    fn hang_up(&mut self, out: &mut Vec<Action>) {
        match self.phase {
            Phase::Idle => return,
            Phase::Inviting { call, .. } => out.push(Action::SendMessage {
                to: call.peer,
                msg: CallMessage::Cancel { session: call.id },
            }),
            Phase::Ringing { call, .. } => {
                self.used
                    .set_answer(call.id, &call.peer, Some(Answer::Decline(DeclineReason::Declined)));
                out.push(Action::SendMessage {
                    to: call.peer,
                    msg: CallMessage::Decline {
                        session: call.id,
                        reason: DeclineReason::Declined,
                    },
                });
            }
            Phase::Voice(voice) => {
                let end = End {
                    farewell: true,
                    reason: EndReason::HungUp,
                };
                return self.end_voice(voice, end, out);
            }
        }
        self.phase = Phase::Idle;
        out.push(Action::Notify(Notice::Ended(EndReason::HungUp)));
    }

    fn tick_mesh(&mut self, now: Instant, out: &mut Vec<Action>) {
        match self.phase {
            Phase::Inviting { call, started, sent } => {
                if now.saturating_sub(started) >= INVITE_TIMEOUT_MS {
                    // A callee that receives the invite late stops ringing
                    out.push(Action::SendMessage {
                        to: call.peer,
                        msg: CallMessage::Cancel { session: call.id },
                    });
                    self.phase = Phase::Idle;
                    out.push(Action::Notify(Notice::Ended(EndReason::NoAnswer)));
                } else if now.saturating_sub(sent) >= INVITE_REPEAT_MS {
                    out.push(Action::SendMessage {
                        to: call.peer,
                        msg: call.invite(),
                    });
                    self.phase = Phase::Inviting {
                        call,
                        started,
                        sent: now,
                    };
                }
            }
            Phase::Ringing {
                call,
                started,
                timestamp,
            } => {
                if now.saturating_sub(started) >= RING_TIMEOUT_MS {
                    self.phase = Phase::Idle;
                    out.push(Action::Notify(Notice::MissedCall {
                        peer: call.peer,
                        timestamp,
                    }));
                }
            }
            Phase::Idle | Phase::Voice(_) => {}
        }
    }

    /// Switch to the voice channel for `call` using `nonce` from `CallMessage::Accept`
    fn join(&mut self, now: Instant, call: Session, nonce: u32, out: &mut Vec<Action>) {
        out.push(Action::JoinVoice {
            peer: call.peer,
            link: LinkId {
                session: call.id,
                nonce,
            },
            config: call.preset.config,
            role: call.role,
        });
        self.phase = Phase::Voice(Voice {
            call,
            config: call.preset.config,
            nonce,
            state: VoiceState::Joining,
            on_channel: false,
            check: 0,
            talk_limit_ms: TALK_LIMIT_MS,
            sending_until: now,
            entered: now,
            heard: now,
            sent: now,
            talked: now,
        });
    }

    fn end_voice(&mut self, voice: Voice, end: End, out: &mut Vec<Action>) {
        match voice.state {
            VoiceState::Talking => out.push(Action::StopCapture),
            VoiceState::Receiving => out.push(Action::StopPlayback),
            VoiceState::Joining
            | VoiceState::Listening { .. }
            | VoiceState::Sending
            | VoiceState::Requesting { .. }
            | VoiceState::Changing { .. } => {}
        }
        // The radio is on one of the two configurations during a change.
        // On a slow configuration without a reply, `HangUp` would delay the return to the mesh.
        let reachable = match voice.state {
            VoiceState::Changing { replied, .. } => replied || voice.config.signal_ms() <= UNANSWERED_HANGUP_MS,
            _ => voice.on_channel,
        };
        if end.farewell && reachable {
            out.push(Action::SendPacket(Signal::HangUp));
        }
        out.push(Action::LeaveVoice);
        // A repeated invite is accepted again only after a call that was not joined
        if end.reason != EndReason::NotJoined {
            self.used.set_answer(voice.call.id, &voice.call.peer, None);
        }
        self.phase = Phase::Idle;
        out.push(Action::Notify(Notice::Ended(end.reason)));
    }

    /// Classify the invite `offer` and store its session ID as used
    fn classify(&mut self, offer: &Offer) -> Invite {
        let preset = if offer.version == CALL_VERSION {
            self.band.and_then(|b| b.preset(offer.preset))
        } else {
            None
        };
        let Some(entry) = self.used.find(offer.session, &offer.from) else {
            self.used.insert(
                offer.session,
                Used::Invited {
                    peer: offer.from,
                    preset: offer.preset,
                    timestamp: offer.timestamp,
                    answer: None,
                },
            );
            return match preset {
                Some(preset) => Invite::Fresh(preset),
                None => Invite::Unsupported,
            };
        };
        match &mut entry.used {
            Used::Own => Invite::Drop,
            Used::Invited {
                preset: first_preset,
                timestamp,
                answer,
                ..
            } => {
                // A replay has the timestamp of an invite that was received before
                if offer.timestamp <= *timestamp {
                    return Invite::Drop;
                }
                *timestamp = offer.timestamp;
                match (*answer, preset) {
                    // The user accepted the preset of the first invite
                    (Some(Answer::Accept), Some(preset)) if preset.id == *first_preset => Invite::Reaccept(preset),
                    (Some(Answer::Decline(reason)), _) => Invite::Redecline(reason),
                    _ => Invite::Drop,
                }
            }
        }
    }

    fn on_invite(&mut self, now: Instant, offer: Offer, random: &mut dyn FnMut() -> u32, out: &mut Vec<Action>) {
        match self.phase {
            Phase::Idle => match self.classify(&offer) {
                Invite::Drop => {}
                Invite::Unsupported => self.decline(&offer, DeclineReason::UnsupportedPreset, out),
                Invite::Redecline(reason) => out.push(decline_message(&offer, reason)),
                Invite::Reaccept(preset) => self.accept(now, callee_session(&offer, preset), random, out),
                Invite::Fresh(preset) if offer.auto => {
                    self.accept(now, callee_session(&offer, preset), random, out);
                    out.push(Action::Notify(Notice::AutoAccepted { peer: offer.from }));
                }
                Invite::Fresh(preset) => self.ring(now, &offer, preset, out),
            },
            // Crossed invites: the invite from the lower public key wins, and the other node accepts it
            Phase::Inviting { call, .. } if call.peer == offer.from => {
                if self.own_key <= offer.from {
                    return;
                }
                match self.classify(&offer) {
                    Invite::Fresh(preset) | Invite::Reaccept(preset) => {
                        self.accept(now, callee_session(&offer, preset), random, out);
                    }
                    Invite::Unsupported => self.decline(&offer, DeclineReason::UnsupportedPreset, out),
                    Invite::Redecline(reason) => out.push(decline_message(&offer, reason)),
                    Invite::Drop => {}
                }
            }
            // A new invite of the caller replaces its invite that rings
            Phase::Ringing { call, .. } if call.peer == offer.from => match self.classify(&offer) {
                Invite::Fresh(preset) => {
                    self.phase = Phase::Ringing {
                        call: callee_session(&offer, preset),
                        started: now,
                        timestamp: offer.timestamp,
                    };
                }
                Invite::Unsupported => self.decline(&offer, DeclineReason::UnsupportedPreset, out),
                Invite::Redecline(reason) => out.push(decline_message(&offer, reason)),
                Invite::Reaccept(_) | Invite::Drop => {}
            },
            Phase::Voice(voice) if voice.call.peer == offer.from => {
                // Reuse `voice.nonce` for a repeated invite before joining because voice keys are already derived.
                // Drop a new-call invite without recording its session ID so a retry after this call ends can connect.
                if voice.call.role == Role::Callee
                    && voice.call.id == offer.session
                    && !voice.on_channel
                    && matches!(self.classify(&offer), Invite::Reaccept(_))
                {
                    out.push(Action::SendMessage {
                        to: offer.from,
                        msg: CallMessage::Accept {
                            session: offer.session,
                            nonce: voice.nonce,
                        },
                    });
                }
            }
            // An invite of another contact during a call or an invite
            _ => match self.classify(&offer) {
                Invite::Fresh(_) => {
                    self.decline(&offer, DeclineReason::Busy, out);
                    out.push(missed(&offer));
                }
                Invite::Unsupported => self.decline(&offer, DeclineReason::UnsupportedPreset, out),
                Invite::Redecline(reason) => out.push(decline_message(&offer, reason)),
                Invite::Reaccept(_) | Invite::Drop => {}
            },
        }
    }

    /// Reply to `call` with `CallMessage::Accept` using a new nonce and switch to the voice channel as callee
    fn accept(&mut self, now: Instant, call: Session, random: &mut dyn FnMut() -> u32, out: &mut Vec<Action>) {
        let nonce = random();
        self.used.set_answer(call.id, &call.peer, Some(Answer::Accept));
        out.push(Action::SendMessage {
            to: call.peer,
            msg: CallMessage::Accept {
                session: call.id,
                nonce,
            },
        });
        self.join(now, call, nonce, out);
    }

    fn ring(&mut self, now: Instant, offer: &Offer, preset: &'static Preset, out: &mut Vec<Action>) {
        self.phase = Phase::Ringing {
            call: callee_session(offer, preset),
            started: now,
            timestamp: offer.timestamp,
        };
        out.push(Action::Notify(Notice::Ringing { peer: offer.from }));
    }

    fn decline(&mut self, offer: &Offer, reason: DeclineReason, out: &mut Vec<Action>) {
        self.used
            .set_answer(offer.session, &offer.from, Some(Answer::Decline(reason)));
        out.push(decline_message(offer, reason));
    }
}

fn callee_session(offer: &Offer, preset: &'static Preset) -> Session {
    Session {
        peer: offer.from,
        id: offer.session,
        preset,
        role: Role::Callee,
    }
}

fn decline_message(offer: &Offer, reason: DeclineReason) -> Action {
    Action::SendMessage {
        to: offer.from,
        msg: CallMessage::Decline {
            session: offer.session,
            reason,
        },
    }
}

fn missed(offer: &Offer) -> Action {
    Action::Notify(Notice::MissedCall {
        peer: offer.from,
        timestamp: offer.timestamp,
    })
}
