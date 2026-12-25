//! Inter-task channels with the frame and event types they transfer

use alloc::vec::Vec;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::channel::{Channel, Receiver, Sender};
#[cfg(feature = "repeater")]
use mesh_core::OutQos;
use mesh_core::proto::meshcore::{Command, Event};
use mesh_core::{RxMeta, TxPacing, TxPriority, TxTag};

use crate::fanout::CompanionSinks;

/// Largest on-air frame size and radio RX buffer size
pub const MAX_FRAME: usize = 255;

/// Inline inbound frame buffer to prevent heap churn
pub type RxFrame = heapless::Vec<u8, MAX_FRAME>;

/// Radio to engine channel (received frames)
pub type IngressChannel = Channel<CriticalSectionRawMutex, (RxFrame, RxMeta), 8>;
pub type IngressSender = Sender<'static, CriticalSectionRawMutex, (RxFrame, RxMeta), 8>;
pub type IngressReceiver = Receiver<'static, CriticalSectionRawMutex, (RxFrame, RxMeta), 8>;

/// One outbound frame with its queue band, QoS metadata, and pre-transmit wait
#[cfg(feature = "repeater")]
pub type EgressFrame = (TxPriority, TxPacing, OutQos, Vec<u8>);

/// One outbound frame with its queue band and pre-transmit wait
#[cfg(not(feature = "repeater"))]
pub type EgressFrame = (TxPriority, TxPacing, Vec<u8>);

/// Engine to radio channel (outbound frames)
pub type EgressChannel = Channel<CriticalSectionRawMutex, EgressFrame, 16>;
pub type EgressSender = Sender<'static, CriticalSectionRawMutex, EgressFrame, 16>;
pub type EgressReceiver = Receiver<'static, CriticalSectionRawMutex, EgressFrame, 16>;

/// A frame's real transmit has finished.
/// The engine sets that frame's retransmit deadline from `at` (when the last bit left the air),
/// adds `airtime_us` to its airtime window, and counts the frame toward the sent totals.
/// `tx_tag` correlates the bytes to a pending DM, and a frame matching none (an advert, ACK, forward)
/// only records airtime.
#[derive(Copy, Clone, Debug)]
pub struct TxComplete {
    /// Transmitted airtime of the frame (µs), advisory
    pub airtime_us: u32,
    /// Monotonic milliseconds at transmit completion, when the recipient can first answer
    pub at: u64,
    /// Content tag of the keyed-up bytes
    pub tx_tag: TxTag,
    /// True when the frame was flood-routed, which the sent totals count by
    pub is_flood: bool,
    /// True when the frame was originated locally rather than relayed
    pub is_local: bool,
}

/// Radio to engine channel (real key-up completions).
/// Shallow and `try_send`: dropped on full so a busy engine never blocks the radio loop.
/// A dropped completion only delays retransmission.
pub type TxDoneChannel = Channel<CriticalSectionRawMutex, TxComplete, 4>;
pub type TxDoneSender = Sender<'static, CriticalSectionRawMutex, TxComplete, 4>;
pub type TxDoneReceiver = Receiver<'static, CriticalSectionRawMutex, TxComplete, 4>;

/// Radio reconfiguration message
#[derive(Copy, Clone, Debug)]
pub enum RadioControl {
    /// Retune carrier and modulation
    SetParams {
        freq_hz: u32,
        bandwidth_khz: u32,
        spreading_factor: u8,
        coding_rate: u8,
        /// Require confirmation of retune success
        confirm: bool,
    },
    /// Apply TX power on next key-up
    SetTxPower(i32),
    /// Set Listen-Before-Talk mode and threshold
    SetLbt(mesh_core::proto::meshcore::LbtMode, i16),
    /// Steer the ambient CAD calibration
    CadTune(CadTune),
    /// Update radio-side QoS scheduling and pacing parameters
    #[cfg(feature = "repeater")]
    SetQos(mesh_core::mesh_qos::QosRadioConfig),
    /// Cold-sleep the chip and stop serving the loop, for a node powering off.
    /// The chip wakes only by reset, as the node does.
    Sleep,
}

/// An operator's instruction to the ambient CAD calibration
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CadTune {
    /// Hold the detPeak offset at this value until `Auto`
    Pin(u8),
    /// Release the pinned offset, so the calibration sets it again
    Auto,
    /// Stop the idle probe
    ProbeOff,
    /// Idle CAD probe interval in seconds
    ProbeEvery(u32),
    /// Run the idle probe at the cadence derived from the modulation
    ProbeAuto,
    /// Restart the calibration window
    Reset,
}

/// Companion to radio channel (live reconfiguration)
pub type RadioCtrlChannel = Channel<CriticalSectionRawMutex, RadioControl, 4>;
pub type RadioCtrlSender = Sender<'static, CriticalSectionRawMutex, RadioControl, 4>;
pub type RadioCtrlReceiver = Receiver<'static, CriticalSectionRawMutex, RadioControl, 4>;

/// Companion to engine channel (app commands)
pub type CompanionCmdChannel = Channel<CriticalSectionRawMutex, Command, 4>;
pub type CompanionCmdSender = Sender<'static, CriticalSectionRawMutex, Command, 4>;
pub type CompanionCmdReceiver = Receiver<'static, CriticalSectionRawMutex, Command, 4>;

/// One companion transport's channel of delivered events, drained by its companion loop
pub type CompanionEventChannel = Channel<CriticalSectionRawMutex, Event, 8>;
pub type CompanionEventReceiver = Receiver<'static, CriticalSectionRawMutex, Event, 8>;
/// The engine's fan of delivered events to the companion transports a board fits
pub type CompanionEventSender = CompanionSinks<8>;
