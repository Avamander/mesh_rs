//! Pin assignments for the Heltec Mesh Node T114.
//!
//! Per Heltec's schematic, which assigns every MCU pin the same way on the V1, V2.0 and V2.1 boards.
//! The SX1262 is on the 3.3 V supply that is always on, and P1.06 is the GNSS connector's `RESET`.

use embassy_nrf::gpio::{Input, Level, Output, OutputDrive, Pull};
use embassy_nrf::interrupt::typelevel::{Binding, SAADC, SPI2};
use embassy_nrf::saadc::{self, Saadc};
use embassy_nrf::spim::{self, Spim};
use embassy_nrf::{Peri, pac, peripherals};
use embassy_time::Delay;
use embedded_hal_bus::spi::ExclusiveDevice;
use nrf52_common::battery::{Battery, Gate};
use nrf52_common::gpio_early::{ActiveLevel, EarlyPin, Pressed};
use nrf52_common::sx1262::{Pins, SpiDev};
use static_cell::StaticCell;

use crate::battery::{SENSE, SETTLE};

/// The level that lights the green LED, which the pin sinks through 330 Ω
pub const LED_ACTIVE: ActiveLevel = ActiveLevel::Low;

/// The USER button, pressed low against its 10 kΩ pull-up: held through reset it enters DFU, and a press ends the
/// low-battery hold and wakes the node from a power-off.
pub const USER: EarlyPin = EarlyPin::new(pac::P1, 10);
pub const USER_PRESSED: Pressed = Pressed::Low;

/// `Vext_Ctrl`, for the power-off to drive low whichever level [`Spare::vext`] last had
pub const VEXT: EarlyPin = EarlyPin::new(pac::P0, 21);

/// The accessory lines, driven for the life of the program because a dropped `Output` disconnects its pin
static ACCESSORY_LINES: StaticCell<[Output<'static>; 6]> = StaticCell::new();

/// SX1262 lines. DIO2 switches the antenna and DIO3 powers the 1.8 V TCXO, so neither is wired to the MCU
pub struct Radio {
    pub spim: Peri<'static, peripherals::SPI2>,
    pub sck: Peri<'static, peripherals::P0_19>,
    pub miso: Peri<'static, peripherals::P0_23>,
    pub mosi: Peri<'static, peripherals::P0_22>,
    pub nss: Peri<'static, peripherals::P0_24>,
    pub reset: Peri<'static, peripherals::P0_25>,
    pub busy: Peri<'static, peripherals::P0_17>,
    pub dio1: Peri<'static, peripherals::P0_20>,
}

impl Radio {
    /// The SPI device at 8 MHz, the ceiling of SPIM2, and the control lines
    pub fn sx1262(self, irqs: impl Binding<SPI2, spim::InterruptHandler<peripherals::SPI2>> + 'static) -> (SpiDev, Pins) {
        let mut config = spim::Config::default();
        config.frequency = spim::Frequency::M8;
        let spim = Spim::new(self.spim, irqs, self.sck, self.miso, self.mosi, config);
        let nss = Output::new(self.nss, Level::High, OutputDrive::Standard);
        let pins = Pins {
            reset: Output::new(self.reset, Level::High, OutputDrive::Standard),
            busy: Input::new(self.busy, Pull::None),
            dio1: Input::new(self.dio1, Pull::Down),
            power: None,
            rxen: None,
        };
        (ExclusiveDevice::new(spim, nss, Delay).expect("spi device"), pins)
    }
}

/// The switched cell divider
pub struct Power {
    pub saadc: Peri<'static, peripherals::SAADC>,
    /// AIN2
    pub battery: Peri<'static, peripherals::P0_04>,
    /// `ADC_Ctrl`, high to connect the divider across the cell
    pub adc_ctrl: Peri<'static, peripherals::P0_06>,
}

impl Power {
    /// The cell reader, with the divider switched out until the first sample
    pub fn cell(self, irqs: impl Binding<SAADC, saadc::InterruptHandler> + 'static) -> Battery {
        Battery {
            saadc: Saadc::new(self.saadc, irqs, saadc::Config::default(), [SENSE.channel(self.battery)]),
            gate: Some(Gate {
                pin: Output::new(self.adc_ctrl, Level::Low, OutputDrive::Standard),
                settle: SETTLE,
            }),
            sense: SENSE,
        }
    }
}

/// Header pins and bus peripherals that no image of this board uses.
/// P0.09 and P0.10 are excluded because they are NFC pins, and using them as GPIO writes `UICR`.
pub struct Spare {
    /// Header P2, upstream's sensor I2C pin pair with `p0_08`
    pub p0_07: Peri<'static, peripherals::P0_07>,
    pub p0_08: Peri<'static, peripherals::P0_08>,
    /// Header P2, also wired to the empty QSPI footprint, as are `p1_12` to `p1_15`
    pub p0_05: Peri<'static, peripherals::P0_05>,
    pub p1_12: Peri<'static, peripherals::P1_12>,
    pub p1_13: Peri<'static, peripherals::P1_13>,
    pub p1_14: Peri<'static, peripherals::P1_14>,
    pub p1_15: Peri<'static, peripherals::P1_15>,
    /// Header P2, AIN4. The battery task uses `SAADC`, so the analogue pins are GPIO only
    pub p0_28: Peri<'static, peripherals::P0_28>,
    /// Header P2, AIN5
    pub p0_29: Peri<'static, peripherals::P0_29>,
    /// Header P2, AIN6
    pub p0_30: Peri<'static, peripherals::P0_30>,
    /// Header P2, AIN7
    pub p0_31: Peri<'static, peripherals::P0_31>,
    /// Header P1
    pub p0_13: Peri<'static, peripherals::P0_13>,
    /// Header P1
    pub p0_16: Peri<'static, peripherals::P0_16>,
    /// Header P1
    pub p1_01: Peri<'static, peripherals::P1_01>,
    /// `Vext_Ctrl`, high to power the 3.3 V `Ve` pin on header P2, the GNSS connector and the RGB pixels.
    /// Release any bus to a sensor on `Ve` before driving it low, so no pin drives into an unpowered part.
    /// The power-off drives it low.
    pub vext: &'static mut Output<'static>,
    /// I2C or SPI
    pub twispi0: Peri<'static, peripherals::TWISPI0>,
    /// I2C or SPI
    pub twispi1: Peri<'static, peripherals::TWISPI1>,
    pub spi3: Peri<'static, peripherals::SPI3>,
    pub uarte0: Peri<'static, peripherals::UARTE0>,
    pub uarte1: Peri<'static, peripherals::UARTE1>,
}

/// Named board peripherals grouped by subsystem
pub struct Board {
    pub radio: Radio,
    pub power: Power,
    /// The green LED, lit at [`LED_ACTIVE`]
    pub led: Peri<'static, peripherals::P1_03>,
    /// The pin of [`USER`]
    pub user: Peri<'static, peripherals::P1_10>,
    pub usbd: Peri<'static, peripherals::USBD>,
    pub rng: Peri<'static, peripherals::RNG>,
    pub wdt: Peri<'static, peripherals::WDT>,
    pub nvmc: Peri<'static, peripherals::NVMC>,
    pub spare: Spare,
}

/// Split the board peripherals into subsystem structs.
/// Every accessory line is driven to the level that switches its accessory off.
/// Panics if called twice.
#[must_use]
pub fn split(p: embassy_nrf::Peripherals) -> Board {
    // The display's supply and backlight gates are P-FETs, off at high.
    // The pixels and the GNSS module are unpowered, so their inputs are low.
    let [vext, ..] = ACCESSORY_LINES.init([
        Output::new(p.P0_21, Level::Low, OutputDrive::Standard),  // Vext_Ctrl
        Output::new(p.P0_03, Level::High, OutputDrive::Standard), // TFT_EN
        Output::new(p.P0_15, Level::High, OutputDrive::Standard), // TFT_LED_EN
        Output::new(p.P0_14, Level::Low, OutputDrive::Standard),  // Pixel DIN
        Output::new(p.P1_06, Level::Low, OutputDrive::Standard),  // GNSS RESET
        Output::new(p.P1_02, Level::Low, OutputDrive::Standard),  // GNSS WAKE_UP
    ]);
    Board {
        radio: Radio {
            spim: p.SPI2,
            sck: p.P0_19,
            miso: p.P0_23,
            mosi: p.P0_22,
            nss: p.P0_24,
            reset: p.P0_25,
            busy: p.P0_17,
            dio1: p.P0_20,
        },
        power: Power {
            saadc: p.SAADC,
            battery: p.P0_04,
            adc_ctrl: p.P0_06,
        },
        led: p.P1_03,
        user: p.P1_10,
        usbd: p.USBD,
        rng: p.RNG,
        wdt: p.WDT,
        nvmc: p.NVMC,
        spare: Spare {
            p0_07: p.P0_07,
            p0_08: p.P0_08,
            p0_05: p.P0_05,
            p1_12: p.P1_12,
            p1_13: p.P1_13,
            p1_14: p.P1_14,
            p1_15: p.P1_15,
            p0_28: p.P0_28,
            p0_29: p.P0_29,
            p0_30: p.P0_30,
            p0_31: p.P0_31,
            p0_13: p.P0_13,
            p0_16: p.P0_16,
            p1_01: p.P1_01,
            vext,
            twispi0: p.TWISPI0,
            twispi1: p.TWISPI1,
            spi3: p.SPI3,
            uarte0: p.UARTE0,
            uarte1: p.UARTE1,
        },
    }
}
