#![no_std]
//! LR2021 sub-GHz LoRa backend for the MeshCore radio scheduler

mod device;
mod radio;

pub use device::Lr20xx;
pub use lr2021::cmd::cmd_common::{PaLfMode, RxBoost};
pub use lr2021::cmd::cmd_system::{DioNum, TcxoVoltage};
pub use radio::{Config, Lr20xxRadio, PaSetting, Reset, RfSwitch, Tcxo};
