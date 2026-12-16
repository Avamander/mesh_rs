//! Add-ons: behaviour a build attaches to the engine loop, as a type implementing [`Addon`].
//!
//! A set is `()` or a tuple of up to four add-ons, such as `(PingBot,)`.
//! [`WithAddons`] adds the set's admin lines to a packet filter, and [`AddonHooks`] adds its events and times to the
//! engine hooks.
//! Both run in the engine task and share the add-ons through one allocation, and with `()` they are zero-sized.

use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use embassy_time::{Duration, Instant};
use mesh_core::budget::ADDON_COMMANDS;
use mesh_core::proto::meshcore::packet_filter::{
    FilterAction, FilterHost, NodeTables, Opaque, PacketView, RxContent,
};
use mesh_core::proto::meshcore::response::{Reading, SelfTelemetry};
use mesh_core::proto::meshcore::state::State;
use mesh_core::proto::meshcore::{Command, Event, GroupChannel, PacketFilter, cli};

use crate::engine::{Engine, EngineHooks, engine_loop_with};
use crate::fanout::UiSender;
use crate::flash_store::{ExtBytes, KeyWrite, StorageWrite, addon_key, is_addon_key};
use crate::power::PowerSource;
use crate::readings::{self, Readings};
use crate::records::{ChannelRecord, RECORD_VERSION};
use crate::{BoardConfig, CompanionCmdReceiver, EgressSender, IngressReceiver, TxDoneReceiver};

mod alerts;
#[cfg(test)]
mod tests;

use alerts::Alerts;
pub use alerts::{AlertError, Priority};

/// Add-ons in the largest set
const MAX_ADDONS: usize = 4;
/// Maximum size of an add-on's stored record in bytes
pub const ADDON_RECORD_BYTES: usize = 256;
/// Period in which a set sends at most [`COMMANDS_PER_PERIOD`] commands, and the shortest time between two ticks that
/// follow a change or a `next_due` left in the past.
const PERIOD: Duration = Duration::from_secs(1);
/// Commands a set sends per [`PERIOD`], further ones wait for the next
const COMMANDS_PER_PERIOD: u8 = 8;

/// Behaviour attached to the engine loop.
/// Every method runs in the engine task and must return without blocking.
/// Work that waits for hardware belongs in a separate task that publishes [`readings`].
/// An add-on that transmits in reply to received messages needs its own rate limit, since two such nodes can trigger
/// each other.
pub trait Addon: 'static {
    /// First word of the admin lines the add-on serves, and the name its record is stored under.
    /// It is not empty and has no whitespace, and no two add-ons of a set have the same.
    /// An admin command of the node with the same first word takes precedence.
    const NAME: &'static str;

    /// Called once at boot
    fn new() -> Self;

    /// Receives the record last passed to `save`, before the engine's first step.
    /// Not called when none is stored.
    fn restore(&mut self, _record: &[u8]) {}

    /// Receives every event the engine delivers, the add-on's own sends included
    fn on_event(&mut self, _cx: &mut Cx<'_>, _ev: &Event) {}

    /// Runs once the time returned by [`next_due`](Self::next_due) has passed, and after a reading or the power source
    /// changed.
    /// Ticks that follow a change are at least one second apart, and one tick covers every change since the last.
    /// When `next_due` still returns a time in the past after a tick, the next tick runs one second later.
    fn tick(&mut self, _cx: &mut Cx<'_>) {}

    /// Time of the next [`tick`](Self::tick), read after every engine step, `None` for no scheduled tick
    fn next_due(&self) -> Option<Instant> {
        None
    }

    /// Run an admin line and return its reply.
    /// `args` is the line after [`NAME`](Self::NAME), without surrounding whitespace.
    /// `None` replies that the command is unknown.
    fn run_cli(&mut self, _cx: &mut CliCx<'_, '_>, _args: &str) -> Option<String> {
        None
    }

    /// Append the admin lines that restore the add-on's settings where they differ from default
    fn config_lines(&self, _lines: &mut Vec<String>) {}
}

/// The set has [`ADDON_COMMANDS`] commands waiting, so the command was dropped
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct QueueFull;

/// Reason a record is not saved
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum SaveError {
    /// The record is longer than [`ADDON_RECORD_BYTES`]
    TooLong,
    /// The node has no mounted store
    NoStore,
}

/// Node access passed to [`Addon::on_event`] and [`Addon::tick`]
pub struct Cx<'a> {
    now: Instant,
    state: &'a State,
    /// Position of the add-on in its set
    owner: u8,
    name: &'static str,
    shared: &'a mut Shared,
}

impl<'a> Cx<'a> {
    /// Monotonic time since boot
    #[must_use]
    pub fn now(&self) -> Instant {
        self.now
    }

    /// Unix time in seconds, `None` until the clock is set
    #[must_use]
    pub fn wall_clock(&self) -> Option<u32> {
        crate::wall_clock::seeded_wall_clock_unix()
    }

    /// Contacts, channels, neighbours and counters of the node
    #[must_use]
    pub fn state(&self) -> &'a State {
        self.state
    }

    /// Copy of all published readings
    #[must_use]
    pub fn readings(&self) -> Readings {
        readings::snapshot()
    }

    /// The published value of `type_id` on `channel`, `None` when there is none
    #[must_use]
    pub fn reading(&self, channel: u8, type_id: u8) -> Option<Reading> {
        readings::get(channel, type_id)
    }

    /// The sensed power source, `Unknown` on a board that senses none
    #[must_use]
    pub fn power_source(&self) -> PowerSource {
        crate::power::power_source()
    }

    /// Queue a command for the engine, which runs it after the current step.
    /// The set's queue holds [`ADDON_COMMANDS`] and sends up to eight commands per second.
    ///
    /// # Errors
    /// [`QueueFull`] when the command is dropped.
    pub fn send(&mut self, cmd: Command) -> Result<(), QueueFull> {
        self.shared.commands.push_back(cmd).map_err(|_| QueueFull)
    }

    /// Raise alert `id`, which sends `text` to every ACL entry with the permission bit of `priority`.
    /// `id` is an add-on-defined alert identifier, separate from those of other add-ons.
    /// The alert is active until [`clear`](Self::clear), and raising an active alert does nothing.
    /// Alerts are delivered in the order raised, to one recipient after another.
    ///
    /// # Errors
    /// [`AlertError`] when the alert is not raised.
    pub fn alert(&mut self, id: u8, priority: Priority, text: &str) -> Result<(), AlertError> {
        self.shared.alerts.raise(self.owner, id, priority, text)
    }

    /// End alert `id` and its remaining sends, so it can be raised again
    pub fn clear(&mut self, id: u8) {
        self.shared.alerts.clear(self.owner, id);
    }

    /// Store the add-on's record, replacing the earlier one.
    /// An empty record removes it.
    ///
    /// # Errors
    /// [`SaveError`] when the record is not stored.
    pub fn save(&mut self, record: &[u8]) -> Result<(), SaveError> {
        save_record(self.name, record)
    }
}

/// Node access passed to [`Addon::run_cli`]
pub struct CliCx<'a, 't> {
    now: Instant,
    name: &'static str,
    tables: &'a mut NodeTables<'t>,
}

impl CliCx<'_, '_> {
    /// Monotonic time since boot
    #[must_use]
    pub fn now(&self) -> Instant {
        self.now
    }

    /// Unix time in seconds, `None` until the clock is set
    #[must_use]
    pub fn wall_clock(&self) -> Option<u32> {
        crate::wall_clock::seeded_wall_clock_unix()
    }

    /// Store the add-on's record, replacing the earlier one.
    /// An empty record removes it.
    ///
    /// # Errors
    /// [`SaveError`] when the record is not stored.
    pub fn save(&mut self, record: &[u8]) -> Result<(), SaveError> {
        save_record(self.name, record)
    }

    /// Add a channel to the node's channel table and store it under `name`, and return its slot.
    /// A key already in the table keeps its slot and its stored name.
    ///
    /// # Errors
    /// The reason as reply text, for a key of the wrong length or a full table.
    pub fn install_channel(&mut self, name: &str, psk: &[u8]) -> Result<u8, &'static str> {
        let before = self.tables.installed.len();
        let slot = self.tables.install_channel(psk)?;
        if let Some((_, channel)) = self.tables.installed.get(before) {
            crate::flash_store::persist(StorageWrite::Channel(channel_record(slot, name, channel)));
        }
        Ok(slot)
    }

    /// Clear a slot of the node's channel table and remove the stored channel
    pub fn remove_channel(&mut self, slot: u8) {
        self.tables.remove_channel(slot);
        // Clearing a slot whose key this line found in the table leaves that key in place
        if self.tables.channel_hash(slot).is_none() {
            crate::flash_store::persist(StorageWrite::ChannelRemove(slot));
        }
    }
}

fn channel_record(slot: u8, name: &str, channel: &GroupChannel) -> ChannelRecord {
    let mut record = ChannelRecord {
        version: RECORD_VERSION,
        index: slot,
        name: name.as_bytes().to_vec(),
        secret: channel.secret,
        key_len: channel.key_len as u8,
        scope_kind: None,
        scope_key: None,
    };
    record.set_scope(channel.scope);
    record
}

fn save_record(name: &str, record: &[u8]) -> Result<(), SaveError> {
    if record.len() > ADDON_RECORD_BYTES {
        return Err(SaveError::TooLong);
    }
    if !crate::flash_store::store_mounted() {
        return Err(SaveError::NoStore);
    }
    crate::flash_store::persist_key(KeyWrite {
        key: addon_key(name),
        value: (!record.is_empty()).then(|| ExtBytes::from_slice(record)),
    });
    Ok(())
}

/// A set of add-ons: `()`, or a tuple of one to four
pub trait AddonSet: Sized + 'static {
    #[doc(hidden)]
    type Handle: SetHandle;

    /// Pass `engine` to the method of `spawner` for this set
    #[doc(hidden)]
    fn spawn_engine<F: PacketFilter, S: EngineSpawner<F>>(engine: Engine<WithAddons<Self, F>>, spawner: S);
}

/// Spawns a board's engine task.
/// An Embassy task cannot be generic, so only the empty set's engine, whose type is fixed, can use a static task.
pub trait EngineSpawner<F: PacketFilter> {
    /// Spawn the static task of an engine without add-ons
    fn spawn_empty(self, engine: Engine<WithAddons<(), F>>);

    /// Spawn the engine of a set with at least one add-on
    fn spawn_set<A: AddonSet>(self, engine: Engine<WithAddons<A, F>>);
}

/// Access to the add-ons of a set, cloned by the filter and the hooks.
/// The defaults are those of the empty set.
#[doc(hidden)]
pub trait SetHandle: Clone + 'static {
    /// Stored records loaded at boot for the add-ons in this `AddonSet`
    type Saved: Default + 'static;

    fn create() -> Self;

    /// Whether the first word of `line` matches an add-on in this `AddonSet`
    fn serves(_line: &str) -> bool {
        false
    }

    /// Copy `record` when it belongs to an add-on in this `AddonSet`, returning whether it matched
    fn collect(_saved: &mut Self::Saved, _key: &[u8; 9], _record: &[u8]) -> bool {
        false
    }

    fn restore(&self, _saved: Self::Saved) {}

    fn run_cli(&self, _line: &str, _tables: &mut NodeTables<'_>) -> Option<String> {
        None
    }

    fn config_lines(&self, _lines: &mut Vec<String>) {}

    fn on_event(&self, _state: &State, _ev: &Event) {}

    fn on_step(&self, _state: &State) {}

    fn next_due(&self) -> Option<Instant> {
        None
    }

    fn next_command(&self, _state: &State) -> Option<Command> {
        None
    }
}

impl AddonSet for () {
    type Handle = ();

    fn spawn_engine<F: PacketFilter, S: EngineSpawner<F>>(engine: Engine<WithAddons<(), F>>, spawner: S) {
        spawner.spawn_empty(engine);
    }
}

impl SetHandle for () {
    type Saved = ();

    fn create() {}
}

/// [`Addon`] without its associated items, so a set runs its add-ons through one function table
#[doc(hidden)]
pub trait Member {
    fn name(&self) -> &'static str;
    fn restore(&mut self, record: &[u8]);
    fn on_event(&mut self, cx: &mut Cx<'_>, ev: &Event);
    fn tick(&mut self, cx: &mut Cx<'_>);
    fn next_due(&self) -> Option<Instant>;
    fn run_cli(&mut self, cx: &mut CliCx<'_, '_>, args: &str) -> Option<String>;
    fn config_lines(&self, lines: &mut Vec<String>);
}

impl<A: Addon> Member for A {
    fn name(&self) -> &'static str {
        A::NAME
    }

    fn restore(&mut self, record: &[u8]) {
        Addon::restore(self, record);
    }

    fn on_event(&mut self, cx: &mut Cx<'_>, ev: &Event) {
        Addon::on_event(self, cx, ev);
    }

    fn tick(&mut self, cx: &mut Cx<'_>) {
        Addon::tick(self, cx);
    }

    fn next_due(&self) -> Option<Instant> {
        Addon::next_due(self)
    }

    fn run_cli(&mut self, cx: &mut CliCx<'_, '_>, args: &str) -> Option<String> {
        Addon::run_cli(self, cx, args)
    }

    fn config_lines(&self, lines: &mut Vec<String>) {
        Addon::config_lines(self, lines);
    }
}

/// The add-ons of a non-empty set
#[doc(hidden)]
pub trait Members: 'static {
    const NAMES: &'static [&'static str];

    fn create() -> Self;

    /// Call `f` with each add-on and its index in this `AddonSet`
    fn each(&mut self, f: &mut dyn FnMut(usize, &mut dyn Member));
}

macro_rules! addon_set {
    ($($addon:ident $index:tt),+) => {
        impl<$($addon: Addon),+> AddonSet for ($($addon,)+) {
            type Handle = Rc<RefCell<Runtime<Self>>>;

            fn spawn_engine<F: PacketFilter, S: EngineSpawner<F>>(engine: Engine<WithAddons<Self, F>>, spawner: S) {
                spawner.spawn_set(engine);
            }
        }

        impl<$($addon: Addon),+> Members for ($($addon,)+) {
            const NAMES: &'static [&'static str] = &[$(<$addon as Addon>::NAME),+];

            fn create() -> Self {
                ($(<$addon as Addon>::new(),)+)
            }

            fn each(&mut self, f: &mut dyn FnMut(usize, &mut dyn Member)) {
                $(f($index, &mut self.$index);)+
            }
        }
    };
}

addon_set!(A 0);
addon_set!(A 0, B 1);
addon_set!(A 0, B 1, C 2);
addon_set!(A 0, B 1, C 2, D 3);

/// Whether every name is one word and no two are equal
const fn names_valid(names: &[&str]) -> bool {
    let mut i = 0;
    while i < names.len() {
        let name = names[i].as_bytes();
        if name.is_empty() {
            return false;
        }
        let mut at = 0;
        while at < name.len() {
            if name[at] <= b' ' {
                return false;
            }
            at += 1;
        }
        let mut other = i + 1;
        while other < names.len() {
            if same_bytes(name, names[other].as_bytes()) {
                return false;
            }
            other += 1;
        }
        i += 1;
    }
    true
}

const fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The add-ons of a set with the queue and times they share
#[doc(hidden)]
pub struct Runtime<A> {
    addons: A,
    shared: Shared,
}

struct Shared {
    /// Commands the engine has not run yet
    commands: heapless::Deque<Command, ADDON_COMMANDS>,
    alerts: Alerts,
    /// Start of the current command period
    period_start: Instant,
    /// Commands sent since `period_start`
    period_sent: u8,
    /// Table version of the readings and power source at the last tick that followed a change
    seen: (u32, PowerSource),
    /// Earliest time of the next tick that follows a change
    change_from: Instant,
    /// Earliest time of each add-on's next scheduled tick
    tick_from: [Instant; MAX_ADDONS],
}

impl Shared {
    /// Time from which the period allows a further command
    fn send_from(&self) -> Instant {
        if self.period_sent < COMMANDS_PER_PERIOD {
            Instant::MIN
        } else {
            self.period_start + PERIOD
        }
    }

    /// Count a command sent at `now`
    fn note_sent(&mut self, now: Instant) {
        if now >= self.period_start + PERIOD {
            self.period_start = now;
            self.period_sent = 0;
        }
        self.period_sent += 1;
    }

    fn tick_from(&self, index: usize) -> Instant {
        self.tick_from.get(index).copied().unwrap_or(Instant::MIN)
    }
}

/// Current table version of the readings, and the power source
fn inputs() -> (u32, PowerSource) {
    (readings::version(), crate::power::power_source())
}

impl<A: Members> Runtime<A> {
    /// Call `f` with each add-on and its node access
    fn visit(&mut self, now: Instant, state: &State, f: &mut dyn FnMut(usize, &mut dyn Member, &mut Cx<'_>)) {
        let shared = &mut self.shared;
        self.addons.each(&mut |index, addon| {
            let mut cx = Cx {
                now,
                state,
                owner: index as u8,
                name: addon.name(),
                shared: &mut *shared,
            };
            f(index, addon, &mut cx);
        });
    }
}

impl<A: Members> SetHandle for Rc<RefCell<Runtime<A>>> {
    type Saved = heapless::Vec<([u8; 9], Vec<u8>), MAX_ADDONS>;

    fn create() -> Self {
        const {
            assert!(
                names_valid(A::NAMES),
                "each add-on of a set needs a name of its own, without whitespace"
            );
        }
        Rc::new(RefCell::new(Runtime {
            addons: A::create(),
            shared: Shared {
                commands: heapless::Deque::new(),
                alerts: Alerts::default(),
                period_start: Instant::MIN,
                period_sent: 0,
                seen: (0, PowerSource::Unknown),
                change_from: Instant::MIN,
                tick_from: [Instant::MIN; MAX_ADDONS],
            },
        }))
    }

    fn serves(line: &str) -> bool {
        A::NAMES.contains(&split_name(line).0)
    }

    fn collect(saved: &mut Self::Saved, key: &[u8; 9], record: &[u8]) -> bool {
        if !is_addon_key(key) || !A::NAMES.iter().any(|name| addon_key(name) == *key) {
            return false;
        }
        if record.len() > ADDON_RECORD_BYTES {
            defmt::warn!("storage: add-on record of {} bytes ignored", record.len());
            return true;
        }
        // The active version of a rewritten record is passed last
        if let Some(entry) = saved.iter_mut().find(|(held, _)| held == key) {
            entry.1 = record.to_vec();
        } else {
            let _ = saved.push((*key, record.to_vec()));
        }
        true
    }

    fn restore(&self, saved: Self::Saved) {
        self.borrow_mut().addons.each(&mut |_, addon| {
            let key = addon_key(addon.name());
            if let Some((_, record)) = saved.iter().find(|(held, _)| *held == key) {
                addon.restore(record);
            }
        });
    }

    fn run_cli(&self, line: &str, tables: &mut NodeTables<'_>) -> Option<String> {
        let (name, args) = split_name(line);
        let now = Instant::now();
        let mut reply = None;
        self.borrow_mut().addons.each(&mut |_, addon| {
            if addon.name() == name {
                let mut cx = CliCx {
                    now,
                    name: addon.name(),
                    tables: &mut *tables,
                };
                reply = addon.run_cli(&mut cx, args);
            }
        });
        reply
    }

    fn config_lines(&self, lines: &mut Vec<String>) {
        self.borrow_mut()
            .addons
            .each(&mut |_, addon| addon.config_lines(lines));
    }

    fn on_event(&self, state: &State, ev: &Event) {
        let mut runtime = self.borrow_mut();
        runtime.shared.alerts.on_event(state, ev);
        runtime.visit(Instant::now(), state, &mut |_, addon, cx| addon.on_event(cx, ev));
    }

    fn on_step(&self, state: &State) {
        let mut runtime = self.borrow_mut();
        let now = Instant::now();
        let inputs = inputs();
        let changed = inputs != runtime.shared.seen && now >= runtime.shared.change_from;
        if changed {
            runtime.shared.seen = inputs;
            runtime.shared.change_from = now + PERIOD;
        }
        runtime.visit(now, state, &mut |index, addon, cx| {
            let due = |addon: &dyn Member| addon.next_due().is_some_and(|at| at <= now);
            if !changed && !(due(addon) && now >= cx.shared.tick_from(index)) {
                return;
            }
            addon.tick(cx);
            // A `next_due` the tick left in the past would otherwise run it again on every wake
            let from = if due(addon) { now + PERIOD } else { now };
            if let Some(entry) = cx.shared.tick_from.get_mut(index) {
                *entry = from;
            }
        });
    }

    fn next_due(&self) -> Option<Instant> {
        let mut runtime = self.borrow_mut();
        let Runtime { addons, shared } = &mut *runtime;
        let mut next: Option<Instant> = None;
        let mut wake_at = |at: Instant| next = Some(next.map_or(at, |n| n.min(at)));
        addons.each(&mut |index, addon| {
            if let Some(at) = addon.next_due() {
                wake_at(at.max(shared.tick_from(index)));
            }
        });
        if inputs() != shared.seen {
            wake_at(shared.change_from);
        }
        let send_at = if shared.commands.is_empty() {
            shared.alerts.next_due()
        } else {
            Some(Instant::MIN)
        };
        if let Some(at) = send_at {
            wake_at(at.max(shared.send_from()));
        }
        next
    }

    fn next_command(&self, state: &State) -> Option<Command> {
        let mut runtime = self.borrow_mut();
        let shared = &mut runtime.shared;
        let now = Instant::now();
        if now < shared.send_from() {
            return None;
        }
        let cmd = shared
            .alerts
            .poll(now, state)
            .or_else(|| shared.commands.pop_front())?;
        shared.note_sent(now);
        Some(cmd)
    }
}

/// The first word of `line` and the rest, without surrounding whitespace
fn split_name(line: &str) -> (&str, &str) {
    let line = line.trim_ascii();
    match line.split_once(|c: char| c.is_ascii_whitespace()) {
        Some((name, args)) => (name, args.trim_ascii()),
        None => (line, ""),
    }
}

/// Packet filter `F` extended with the admin CLI commands of add-on set `A`.
/// The filter's own admin lines take precedence.
pub struct WithAddons<A: AddonSet, F> {
    set: A::Handle,
    inner: F,
}

impl<A: AddonSet, F> WithAddons<A, F> {
    pub fn inner(&self) -> &F {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut F {
        &mut self.inner
    }

    /// Pass each add-on its stored record, before the engine's first step
    pub fn restore(&self, records: SavedRecords<A>) {
        self.set.restore(records.0);
    }
}

impl<A: AddonSet, F: PacketFilter> PacketFilter for WithAddons<A, F> {
    fn new() -> WithAddons<A, F> {
        WithAddons {
            set: A::Handle::create(),
            inner: F::new(),
        }
    }

    fn enabled(&self) -> bool {
        self.inner.enabled()
    }

    fn reads_content(&self) -> bool {
        self.inner.reads_content()
    }

    fn hold_content(&mut self, content: RxContent) {
        self.inner.hold_content(content);
    }

    fn take_content(&mut self) -> Option<RxContent> {
        self.inner.take_content()
    }

    fn check(
        &mut self,
        view: &PacketView<'_>,
        content: Option<&RxContent>,
        now: mesh_core::types::Instant,
    ) -> FilterAction {
        self.inner.check(view, content, now)
    }

    fn on_admitted(&mut self, origin: &[u8; 32], now: mesh_core::types::Instant) {
        self.inner.on_admitted(origin, now);
    }

    fn serves_cli(&self, line: &str) -> bool {
        self.inner.serves_cli(line) || A::Handle::serves(line)
    }

    fn run_cli(&mut self, line: &str, tables: &mut NodeTables<'_>, changes: &mut Vec<Opaque>) -> String {
        if self.inner.serves_cli(line) {
            return self.inner.run_cli(line, tables, changes);
        }
        self.set
            .run_cli(line, tables)
            .unwrap_or_else(|| String::from(cli::UNKNOWN_COMMAND))
    }

    fn apply_setting(&mut self, key: u8, value: u32) {
        self.inner.apply_setting(key, value);
    }

    fn config_lines(&self, lines: &mut Vec<String>) {
        self.inner.config_lines(lines);
        self.set.config_lines(lines);
    }
}

/// Engine hooks `H` extended with the events, timers, and commands of add-on set `A`
pub struct AddonHooks<A: AddonSet, H> {
    set: A::Handle,
    inner: H,
}

impl<A: AddonSet, H> AddonHooks<A, H> {
    /// Construct hooks for the add-on set `A` matching `filter`
    pub fn new<F>(filter: &WithAddons<A, F>, inner: H) -> AddonHooks<A, H> {
        AddonHooks {
            set: filter.set.clone(),
            inner,
        }
    }
}

impl<A: AddonSet, H: EngineHooks> EngineHooks for AddonHooks<A, H> {
    type PanelEvent = H::PanelEvent;

    fn channel_configured<const U: usize>(
        &mut self,
        panel: Option<UiSender<Self::PanelEvent, U>>,
        slot: u8,
        name: &[u8],
        channel: &GroupChannel,
    ) {
        self.inner.channel_configured(panel, slot, name, channel);
    }

    fn on_command(&mut self, state: &State, cmd: &Command) {
        self.inner.on_command(state, cmd);
    }

    fn on_event(&mut self, state: &State, ev: &Event) {
        self.inner.on_event(state, ev);
        self.set.on_event(state, ev);
    }

    fn on_step(&mut self, state: &State) {
        self.inner.on_step(state);
        self.set.on_step(state);
    }

    fn next_due(&mut self) -> Option<Instant> {
        match (self.inner.next_due(), self.set.next_due()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn next_command(&mut self, state: &State) -> Option<Command> {
        self.inner.next_command(state).or_else(|| self.set.next_command(state))
    }

    fn telemetry_moved(&mut self) -> bool {
        self.inner.telemetry_moved()
    }

    fn extend_telemetry(&mut self, telemetry: SelfTelemetry) -> SelfTelemetry {
        self.inner.extend_telemetry(telemetry)
    }
}

/// The engine loop of a node without a companion or a panel sink, with the add-ons of `engine` beside `hooks`.
/// Returns the engine loop future directly without an extra wrapper.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is a distinct engine channel"
)]
pub fn engine_loop<A: AddonSet, F: PacketFilter + 'static, H: EngineHooks + 'static>(
    mut engine: Engine<WithAddons<A, F>>,
    state: &'static RefCell<State>,
    ingress: IngressReceiver,
    egress: EgressSender,
    tx_done: TxDoneReceiver,
    cfg: BoardConfig,
    cmd_rx: Option<CompanionCmdReceiver>,
    hooks: H,
) -> impl Future<Output = ()> + 'static {
    let hooks = AddonHooks::new(engine.protocol_mut().filter(), hooks);
    engine_loop_with::<_, _, 1>(engine, state, ingress, egress, tx_done, cfg, cmd_rx, None, None, hooks)
}

/// The stored records of a set, gathered while the store is read at boot
pub struct SavedRecords<A: AddonSet>(<A::Handle as SetHandle>::Saved);

impl<A: AddonSet> Default for SavedRecords<A> {
    fn default() -> Self {
        SavedRecords(Default::default())
    }
}

impl<A: AddonSet> SavedRecords<A> {
    /// Copy a contacts-map record when it belongs to an add-on in `A`, returning whether it matched.
    /// Records for add-ons outside `A` remain in the store.
    pub fn collect(&mut self, key: &[u8; 9], record: &[u8]) -> bool {
        <A::Handle as SetHandle>::collect(&mut self.0, key, record)
    }
}
