//! Fan-out of one item to several consumers: delivered events to the companion transports (BLE, serial and TCP) and the
//! on-device UI task, and outbound frames to every radio bound to the interface.
//! A leaf module with no embedded-runtime dependency, so the host can run it.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::Sender;
use mesh_core::proto::meshcore::Event;

use crate::transport::TRANSPORTS;

/// A sender of raw engine events to one companion transport, which projects them to the app itself
pub type EventSender<const N: usize> = Sender<'static, CriticalSectionRawMutex, Event, N>;

/// A companion transport, the index of its slot in [`CompanionSinks`] and of its progress count
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CompanionTransport {
    /// The phone app over BLE
    Ble = 0,
    /// The app over the wired serial interface
    Serial = 1,
    /// The app over a TCP connection on the WiFi station
    #[cfg(feature = "tcp-companion")]
    Tcp = 2,
}

/// The transport's lowercase name for log lines
impl defmt::Format for CompanionTransport {
    fn format(&self, f: defmt::Formatter) {
        match self {
            CompanionTransport::Ble => defmt::write!(f, "ble"),
            CompanionTransport::Serial => defmt::write!(f, "serial"),
            #[cfg(feature = "tcp-companion")]
            CompanionTransport::Tcp => defmt::write!(f, "tcp"),
        }
    }
}

/// Reply frames each companion transport has queued to its link.
/// One event is many frames, so a queue slot frees only after a whole event goes out, and a count that moves shows a
/// slow link still sending.
/// Each transport counts its own, so one link sending never covers another's stall.
static COMPANION_PROGRESS: [portable_atomic::AtomicU32; COMPANION_TRANSPORTS] =
    [const { portable_atomic::AtomicU32::new(0) }; COMPANION_TRANSPORTS];

/// Companion queues found stalled, which the engine stops waiting on until they have room again
static COMPANION_STALLED: [portable_atomic::AtomicBool; COMPANION_TRANSPORTS] =
    [const { portable_atomic::AtomicBool::new(false) }; COMPANION_TRANSPORTS];

/// Count one reply frame `transport` queued to its link
pub fn note_companion_progress(transport: CompanionTransport) {
    COMPANION_PROGRESS[transport as usize].fetch_add(1, portable_atomic::Ordering::Relaxed);
}

/// Each transport's reply frames queued so far, in slot order
#[must_use]
pub fn companion_progress() -> [u32; COMPANION_TRANSPORTS] {
    core::array::from_fn(|slot| COMPANION_PROGRESS[slot].load(portable_atomic::Ordering::Relaxed))
}

/// Companion transports a node runs at once, one per [`CompanionTransport`]
pub const COMPANION_TRANSPORTS: usize = if cfg!(feature = "tcp-companion") { 3 } else { 2 };

/// The engine's fan of delivered events to the companion transports.
/// Each transport serves the app in its own session, so a delivered event reaches every attached slot, each on its own
/// queue.
/// Every slot is optional.
#[derive(Clone, Copy, Default)]
pub struct CompanionSinks<const N: usize> {
    slots: [Option<EventSender<N>>; COMPANION_TRANSPORTS],
}

impl<const N: usize> CompanionSinks<N> {
    /// Sinks with no transport attached
    #[must_use]
    pub const fn new() -> CompanionSinks<N> {
        CompanionSinks {
            slots: [None; COMPANION_TRANSPORTS],
        }
    }

    /// These sinks with `sink` attached in the slot of `transport`
    #[must_use]
    pub const fn with(mut self, transport: CompanionTransport, sink: EventSender<N>) -> CompanionSinks<N> {
        self.slots[transport as usize] = Some(sink);
        self
    }

    /// The attached companion queues the engine still waits on, in slot order.
    /// A stalled queue that has room again rejoins here.
    fn waited(&self) -> [Option<EventSender<N>>; COMPANION_TRANSPORTS] {
        let mut slots = self.slots;
        for (slot, sink) in slots.iter_mut().enumerate() {
            let stalled = &COMPANION_STALLED[slot];
            if let Some(s) = sink
                && stalled.load(portable_atomic::Ordering::Relaxed)
            {
                if s.free_capacity() > 0 {
                    stalled.store(false, portable_atomic::Ordering::Relaxed);
                } else {
                    *sink = None;
                }
            }
        }
        slots
    }

    /// Events every waited companion queue can still take, `usize::MAX` with none waited on
    #[must_use]
    pub fn room(&self) -> usize {
        self.waited()
            .iter()
            .flatten()
            .map(Sender::free_capacity)
            .min()
            .unwrap_or(usize::MAX)
    }

    /// Resolves once every waited companion queue has room for one more event
    pub async fn ready(&self) {
        let slots = self.waited();
        core::future::poll_fn(|cx| {
            // Every queue is polled so each registers the waker
            let mut ready = true;
            for s in slots.iter().flatten() {
                ready &= s.poll_ready_to_send(cx).is_ready();
            }
            if ready {
                core::task::Poll::Ready(())
            } else {
                core::task::Poll::Pending
            }
        })
        .await;
    }

    /// Stop waiting on each full queue whose own transport queued nothing to its link between
    /// the `before` and `after` progress counts, returning whether any was found stalled.
    pub fn latch_stalled(&self, before: [u32; COMPANION_TRANSPORTS], after: [u32; COMPANION_TRANSPORTS]) -> bool {
        let mut any = false;
        for (slot, sink) in self.waited().iter().enumerate() {
            if sink.is_some_and(|s| s.free_capacity() == 0) && before[slot] == after[slot] {
                COMPANION_STALLED[slot].store(true, portable_atomic::Ordering::Relaxed);
                any = true;
            }
        }
        any
    }
}

/// A panel's event sender, generic over the panel's event type that wraps engine events, so this
/// crate does not reference a panel type and runs on the host.
pub type UiSender<UE, const N: usize> = Sender<'static, CriticalSectionRawMutex, UE, N>;

/// Consumers that dropped the event because their queue was full, for the caller to log.
/// A full queue on any companion transport is one companion drop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DroppedBy {
    pub companion: bool,
    pub ui: bool,
}

impl DroppedBy {
    #[must_use]
    pub fn any(&self) -> bool {
        self.companion || self.ui
    }
}

/// The full queues' names, each with a leading space
impl defmt::Format for DroppedBy {
    fn format(&self, f: defmt::Formatter) {
        if self.companion {
            defmt::write!(f, " companion");
        }
        if self.ui {
            defmt::write!(f, " ui");
        }
    }
}

/// An event's variant for a drop warning, with a contact-list chunk's offset and length.
/// Taken before the fan-out moves the event, and the names are defmt-interned so they take no flash.
#[derive(Clone, Copy)]
pub struct EventTag {
    name: defmt::Str,
    chunk: Option<(usize, usize)>,
}

impl EventTag {
    #[must_use]
    pub fn of(ev: &Event) -> EventTag {
        let name = match ev {
            Event::Advert { .. } => defmt::intern!("Advert"),
            Event::ContactsFull => defmt::intern!("ContactsFull"),
            Event::ContactEvicted { .. } => defmt::intern!("ContactEvicted"),
            Event::ContactsDeleted { .. } => defmt::intern!("ContactsDeleted"),
            Event::ContactDemoted { .. } => defmt::intern!("ContactDemoted"),
            Event::ContactStored { .. } => defmt::intern!("ContactStored"),
            Event::RegionsChanged(_) => defmt::intern!("RegionsChanged"),
            Event::AdvertisedChannelsChanged(_) => defmt::intern!("AdvertisedChannelsChanged"),
            Event::ChannelScopeChanged { .. } => defmt::intern!("ChannelScopeChanged"),
            Event::OriginScopeChanged(_) => defmt::intern!("OriginScopeChanged"),
            Event::HomeRegionChanged(_) => defmt::intern!("HomeRegionChanged"),
            Event::ClockSet(_) => defmt::intern!("ClockSet"),
            Event::ClockReset => defmt::intern!("ClockReset"),
            Event::PowerOff => defmt::intern!("PowerOff"),
            #[cfg(feature = "rtc-wake")]
            Event::PowerOffFor(_) => defmt::intern!("PowerOffFor"),
            Event::Reboot => defmt::intern!("Reboot"),
            Event::OtaDfu(_) => defmt::intern!("OtaDfu"),
            Event::FemRxGainChanged(_) => defmt::intern!("FemRxGainChanged"),
            Event::SettingChanged(_) => defmt::intern!("SettingChanged"),
            Event::LoginPasswordsChanged { .. } => defmt::intern!("LoginPasswordsChanged"),
            Event::Extension(_) => defmt::intern!("Extension"),
            Event::LbtChanged { .. } => defmt::intern!("LbtChanged"),
            Event::CadTune(_) => defmt::intern!("CadTune"),
            #[cfg(feature = "repeater")]
            Event::QosRadioChanged(_) => defmt::intern!("QosRadioChanged"),
            Event::UnknownScopeRx { .. } => defmt::intern!("UnknownScopeRx"),
            Event::UnknownChannelRx { .. } => defmt::intern!("UnknownChannelRx"),
            Event::Text { .. } => defmt::intern!("Text"),
            #[cfg(feature = "voice-call")]
            Event::Call { .. } => defmt::intern!("Call"),
            Event::CommandData { .. } => defmt::intern!("CommandData"),
            Event::CliCommand { .. } => defmt::intern!("CliCommand"),
            Event::SignedText { .. } => defmt::intern!("SignedText"),
            Event::Sent { .. } => defmt::intern!("Sent"),
            Event::Ack { .. } => defmt::intern!("Ack"),
            Event::AckRepeated { .. } => defmt::intern!("AckRepeated"),
            Event::PathLearned { .. } => defmt::intern!("PathLearned"),
            Event::PathDiscoveryResponse { .. } => defmt::intern!("PathDiscoveryResponse"),
            Event::Telemetry { .. } => defmt::intern!("Telemetry"),
            Event::BinaryResponse { .. } => defmt::intern!("BinaryResponse"),
            Event::RegionsReply { .. } => defmt::intern!("RegionsReply"),
            Event::ChannelsReply { .. } => defmt::intern!("ChannelsReply"),
            Event::TimeReply { .. } => defmt::intern!("TimeReply"),
            Event::Neighbours { .. } => defmt::intern!("Neighbours"),
            Event::AnonReq { .. } => defmt::intern!("AnonReq"),
            Event::Login { .. } => defmt::intern!("Login"),
            Event::LoginRejected { .. } => defmt::intern!("LoginRejected"),
            Event::LoginResult { .. } => defmt::intern!("LoginResult"),
            Event::StatusResponse { .. } => defmt::intern!("StatusResponse"),
            Event::GroupText { .. } => defmt::intern!("GroupText"),
            Event::GroupData { .. } => defmt::intern!("GroupData"),
            Event::Trace { .. } => defmt::intern!("Trace"),
            Event::Control { .. } => defmt::intern!("Control"),
            Event::RawCustom { .. } => defmt::intern!("RawCustom"),
            Event::RawRxLog { .. } => defmt::intern!("RawRxLog"),
            Event::PostRepeated { .. } => defmt::intern!("PostRepeated"),
            Event::Contacts { contacts, offset, .. } => {
                return EventTag {
                    name: defmt::intern!("Contacts"),
                    chunk: Some((*offset, contacts.len())),
                };
            }
            Event::SendFailed { .. } => defmt::intern!("SendFailed"),
            Event::Transmitted { .. } => defmt::intern!("Transmitted"),
            Event::ContactOp { .. } => defmt::intern!("ContactOp"),
            Event::Contact { .. } => defmt::intern!("Contact"),
            Event::AdvertPath { .. } => defmt::intern!("AdvertPath"),
            Event::ContactExported { .. } => defmt::intern!("ContactExported"),
            Event::SelfInfo { .. } => defmt::intern!("SelfInfo"),
            Event::CliReply { .. } => defmt::intern!("CliReply"),
            Event::AdvertBlobFault(_) => defmt::intern!("AdvertBlobFault"),
            Event::ContactFault(_) => defmt::intern!("ContactFault"),
            Event::ContactKeyFault(_) => defmt::intern!("ContactKeyFault"),
            Event::ContactsFault(_) => defmt::intern!("ContactsFault"),
            Event::AdvertKeyFault(_) => defmt::intern!("AdvertKeyFault"),
        };
        EventTag { name, chunk: None }
    }
}

impl defmt::Format for EventTag {
    fn format(&self, f: defmt::Formatter) {
        match self.chunk {
            Some((offset, len)) => defmt::write!(f, "{=istr} {}+{}", self.name, offset, len),
            None => defmt::write!(f, "{=istr}", self.name),
        }
    }
}

/// Forwards an event to attached consumers, moving the event itself to the last so only the copies
/// ahead of it allocate. Non-blocking: drops events on full queues to prevent engine stalls.
pub fn forward_event<UE: From<Event>, const N: usize, const U: usize>(
    companion: Option<CompanionSinks<N>>,
    ui: Option<UiSender<UE, U>>,
    ev: Event,
) -> DroppedBy {
    let mut dropped = DroppedBy::default();
    let mut slots = companion.map_or([None; COMPANION_TRANSPORTS], |c| c.slots);
    // The UI takes the event itself, or with no UI attached the last attached companion transport does.
    // Every other companion transport takes a copy, and a full queue sets that consumer's drop flag.
    let last = if ui.is_none() {
        slots.iter_mut().rev().find_map(Option::take)
    } else {
        None
    };
    for s in slots.iter().flatten() {
        dropped.companion |= s.try_send(ev.duplicate()).is_err();
    }
    match (ui, last) {
        (Some(u), _) => dropped.ui = u.try_send(UE::from(ev)).is_err(),
        (None, Some(s)) => dropped.companion |= s.try_send(ev).is_err(),
        (None, None) => {}
    }
    dropped
}

/// A radio's transmit queue: the egress channel its loop drains
pub type TxSender<T, const N: usize> = Sender<'static, CriticalSectionRawMutex, T, N>;

/// Radios that dropped the frame because their transmit queue was full, indexed by transport
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DroppedTx(pub [bool; TRANSPORTS]);

/// Offers an outbound frame to every radio bound to the interface, so a frame received on one band is repeated on both.
/// Non-blocking: a full queue drops that radio's copy alone.
/// The last radio takes the frame itself, so only the copies ahead of it allocate.
pub fn tee_frame<T: Clone, const N: usize>(radios: &[TxSender<T, N>; TRANSPORTS], frame: T) -> DroppedTx {
    let [first, last] = radios;
    DroppedTx([first.try_send(frame.clone()).is_err(), last.try_send(frame).is_err()])
}
