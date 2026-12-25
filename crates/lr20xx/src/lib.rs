#![no_std]
//! LR2021 sub-GHz LoRa backend for the MeshCore radio scheduler

mod device;
mod radio;

pub use device::Lr20xx;
pub use lr2021::cmd::cmd_common::{PaLfMode, RxBoost, TimestampIndex, TimestampSource};
pub use lr2021::cmd::cmd_system::{DioNum, StandbyMode, TcxoVoltage};
pub use radio::{
    Config, FskPacket, FskRx, FskRxStats, Lr20xxRadio, PaSetting, PulseShape, RegMode, Reset, RfSwitch, RxBw, Tcxo,
    TimestampEvents, timestamp_events,
};
