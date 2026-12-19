//! Interface through which a panel or feed attaches to the radio loop

use embedded_hal_async::delay::DelayNs;
use lora_phy::LoRa;
use lora_phy::mod_traits::RadioKind;

use crate::freqcal::FreqErrorSource;
use crate::noise::RssiSource;

/// Optional services a board attaches to the radio loop.
/// Every item defaults to nothing, so a loop run with [`NoHooks`] compiles none of them.
/// The radio task owns its hooks concretely, so an unnameable, non-`Send` future is fine here.
#[allow(async_fn_in_trait)]
pub trait RadioHooks {
    /// Whether anything reads the gauges in [`crate::telemetry`], which the radio of record
    /// publishes only when this is set.
    const GAUGES: bool = false;

    /// Called with the chip and its RSSI and frequency error sources at the start of each pass on the radio of record,
    /// where the RSSI source can read.
    /// Returns whether it used the chip, and the loop then serves no mesh traffic on that pass.
    async fn sweep<RK, DLY, RS, FE>(
        &mut self,
        _lora: &mut LoRa<RK, DLY>,
        _rssi: &mut RS,
        _freq_error: &mut FE,
    ) -> bool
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
