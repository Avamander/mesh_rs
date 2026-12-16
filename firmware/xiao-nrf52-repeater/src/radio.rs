//! Wio-SX1262 module parameters, with the bring-up in `nrf52_common::sx1262`

use nrf52_common::sx1262::{Module, TcxoCtrlVoltage};

/// A 1.8 V TCXO on DIO3 and the regulator inductor fitted. DIO2 switches the antenna, and `RF_SW1` is driven as RXEN.
/// The boosted receive path and the 140 mA over-current ceiling are upstream's `SX126X_RX_BOOSTED_GAIN` and
/// `SX126X_CURRENT_LIMIT`.
pub const MODULE: Module = Module {
    tcxo_ctrl: Some(TcxoCtrlVoltage::Ctrl1V8),
    use_dcdc: true,
    rx_boost: true,
    ocp_ma: Some(140),
    rx_patch: false,
    pa_gain_db: 0,
};
