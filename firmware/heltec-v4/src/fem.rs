//! The front-end module between the SX1262 and the antenna.
//!
//! One firmware binary supports both parts, powered by the VFEM LDO (GPIO7) and enabled via CSD
//! (GPIO2): the GC1109 on the V4.2 and the KCT8103L on the V4.3 and the V4-R8.
//! CSD's default pull level before it is driven identifies the fitted part (low for the GC1109,
//! high for the KCT8103L).
//!
//! The transmit switch is the part's mode line: CPS (GPIO46) selects the GC1109's PA against its bypass, and CTX
//! (GPIO5) the KCT8103L's transmit path against its receive LNA.
//! At rest the receive path is selected, and `set radio.fem.rxgain off` holds CTX high instead, bypassing the LNA.

use core::convert::Infallible;

use embassy_time::Timer;
use esp_hal::gpio::{Flex, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{GPIO2, GPIO46, GPIO5, GPIO7};

/// The front-end part fitted to this board
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum FemKind {
    /// V4.2: a PA against a fixed bypass, nothing switchable on receive
    Gc1109,
    /// V4.3 and V4-R8: a transmit path against a receive LNA that the mode line can bypass
    Kct8103l,
}

impl FemKind {
    /// The model of the R2 board fitted with this part, for the boot log and the build's uplinks
    #[must_use]
    pub fn model(self) -> &'static str {
        match self {
            FemKind::Gc1109 => "Heltec-V4.2",
            FemKind::Kct8103l => "Heltec-V4.3",
        }
    }

    /// Whether `radio.fem.rxgain` has anything to switch, seeding the engine's capability
    #[must_use]
    pub fn rx_gain_switchable(self) -> bool {
        self == FemKind::Kct8103l
    }
}

/// The powered front end: the LDO rail, the chip enable, and which part they feed
pub struct Fem {
    pub kind: FemKind,
    // Held to keep the VFEM LDO and chip enable driven for the node's life, never read back
    #[allow(dead_code)]
    vfem: Output<'static>,
    #[allow(dead_code)]
    csd: Flex<'static>,
}

/// A radio control line as the driver drives it.
/// One type drives reset and the transmit switch, and only the switch has FEM semantics.
pub enum ControlPin {
    Plain(Output<'static>),
    /// The KCT8103L's CTX, whose resting level follows the RX-gain state
    Mode(Output<'static>),
}

impl embedded_hal::digital::ErrorType for ControlPin {
    type Error = Infallible;
}

impl embedded_hal::digital::OutputPin for ControlPin {
    /// Rest level selects the receive path, which on a gain-switched line uses the LNA only while
    /// the gain is on.
    fn set_low(&mut self) -> Result<(), Infallible> {
        match self {
            ControlPin::Plain(pin) => pin.set_low(),
            ControlPin::Mode(pin) => {
                if firmware_common::sx1262::fem_rx_gain() {
                    pin.set_low();
                } else {
                    pin.set_high();
                }
            }
        }
        Ok(())
    }

    fn set_high(&mut self) -> Result<(), Infallible> {
        match self {
            ControlPin::Plain(pin) | ControlPin::Mode(pin) => pin.set_high(),
        }
        Ok(())
    }
}

/// Power the FEM, identify the fitted part, and return the transmit switch for the radio.
/// Restore any persisted `radio.fem.rxgain` before this, since it sets the mode line's rest level.
/// `cps` is `None` on the R8 board, which has a KCT8103L and uses GPIO46 for the TX LED.
pub async fn init(
    vfem: GPIO7<'static>,
    csd: GPIO2<'static>,
    cps: Option<GPIO46<'static>>,
    ctx: GPIO5<'static>,
) -> (Fem, ControlPin) {
    // Building the driver releases any pad hold left on the pin, then drives the LDO high
    let vfem = Output::new(vfem, Level::High, OutputConfig::default());
    // FEM start-up once the LDO rises
    Timer::after_millis(1).await;

    // CSD's own pull level identifies the fitted part once the driver releases the pad hold
    let mut csd = Flex::new(csd);
    csd.apply_input_config(&InputConfig::default().with_pull(Pull::None));
    csd.set_input_enable(true);
    Timer::after_millis(1).await;
    let gc1109_cps = cps.filter(|_| csd.is_low());
    // Chip enable is held high for the node's life, and the other part's mode pin is left at reset
    csd.set_high();
    csd.apply_output_config(&OutputConfig::default());
    csd.set_output_enable(true);

    let (kind, mode) = match gc1109_cps {
        Some(cps) => (
            FemKind::Gc1109,
            ControlPin::Plain(Output::new(cps, Level::Low, OutputConfig::default())),
        ),
        None => {
            let rest = if firmware_common::sx1262::fem_rx_gain() {
                Level::Low
            } else {
                Level::High
            };
            (
                FemKind::Kct8103l,
                ControlPin::Mode(Output::new(ctx, rest, OutputConfig::default())),
            )
        }
    };
    (Fem { kind, vfem, csd }, mode)
}
