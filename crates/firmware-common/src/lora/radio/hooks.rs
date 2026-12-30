//! Interface through which a panel or feed attaches to the radio loop

use embedded_hal_async::delay::DelayNs;
use lora_phy::LoRa;
use lora_phy::mod_traits::RadioKind;
#[cfg(feature = "voice-call")]
use mesh_core::schedule::DutyCycleBudget;

use crate::freqcal::FreqErrorSource;
use crate::noise::RssiSource;
#[cfg(feature = "voice-call")]
use crate::radio::TxPath;

/// Optional services a board attaches to the radio loop.
/// Every item defaults to nothing, so a loop run with [`NoHooks`] compiles none of them.
/// The radio task owns its hooks concretely, so an unnameable, non-`Send` future is fine here.
#[allow(async_fn_in_trait)]
pub trait RadioHooks {
    /// Whether anything reads the gauges in [`crate::telemetry`], which the radio of record
    /// publishes only when this is set.
    const GAUGES: bool = false;

    /// Called with the chip, its frequency error source, duty-cycle budget, transmit path, and TX power (dBm) before
    /// [`sweep`](Self::sweep).
    /// Returns `true` when the hook used the chip so the radio loop skips mesh traffic for this iteration.
    #[cfg(feature = "voice-call")]
    async fn voice<RK, DLY, FE>(
        &mut self,
        _lora: &mut LoRa<RK, DLY>,
        _freq_error: &mut FE,
        _budget: &mut DutyCycleBudget,
        _tx_path: TxPath,
        _tx_power_dbm: i32,
    ) -> bool
    where
        RK: RadioKind,
        DLY: DelayNs,
        FE: FreqErrorSource,
    {
        false
    }

    /// Wait until [`voice`](Self::voice) has a request to serve, waking the radio loop from sleep-listen
    #[cfg(feature = "voice-call")]
    async fn voice_ready(&self) {
        core::future::pending().await
    }

    /// Called with the chip and its RSSI and frequency error sources at the start of each radio loop iteration.
    /// Returns `true` when the hook used the chip so the radio loop skips mesh traffic for this iteration.
    async fn sweep<RK, DLY, RS, FE>(&mut self, _lora: &mut LoRa<RK, DLY>, _rssi: &mut RS, _freq_error: &mut FE) -> bool
    where
        RK: RadioKind,
        DLY: DelayNs,
        RS: RssiSource,
        FE: FreqErrorSource,
    {
        false
    }

    /// A frame this radio finished keying up
    fn transmitted(&mut self, _frame: &[u8]) {}
}

/// A radio loop with nothing attached
pub struct NoHooks;

impl RadioHooks for NoHooks {}
