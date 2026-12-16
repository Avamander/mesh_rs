//! Public-channel scan and add actions forwarded from companion frames to the engine loop
//!
//! A scan probes for repeaters, queries each in bounded waves and streams every discovered name back as a push frame.
//! An add derives a channel's key from its name and installs it.
//! Both need the command dispatch and the neighbour table the engine loop owns, so the vendor handler only signals the
//! request here and the loop runs it.
//! Scan progress is stored in the loop, so only the request crosses tasks.

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;

/// Longest `#hashtag` name an add-by-name accepts, the channel-name field's own width
pub const NAME_MAX: usize = mesh_core::proto::meshcore::companion::CHANNEL_NAME_SIZE;

/// Public-channel action requested by a companion frame
pub enum Action {
    /// Start a public-channel scan
    Scan,
    /// Add a public channel by name, the node deriving its key
    Add(heapless::Vec<u8, NAME_MAX>),
}

/// The next requested action, latched until the loop takes it.
/// One slot, since the app waits for each result before sending the next request.
static ACTION: Signal<CriticalSectionRawMutex, Action> = Signal::new();

/// Request a scan from the engine loop
pub fn start() {
    ACTION.signal(Action::Scan);
}

/// Request that the engine loop add a channel by name.
/// A name past the field's width is rejected rather than truncated, since a truncated name derives a different channel
/// key.
pub fn add(name: &[u8]) -> bool {
    match heapless::Vec::from_slice(name) {
        Ok(name) => {
            ACTION.signal(Action::Add(name));
            true
        }
        Err(_) => false,
    }
}

/// Wait for the next requested action
pub fn wait_action() -> impl Future<Output = Action> {
    ACTION.wait()
}
