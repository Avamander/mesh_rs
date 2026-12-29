//! Pin assignments for the XIAO nRF52840 with a Wio-SX1262 on its two 1x7 side headers.
//!
//! Per Seeed's Wio-SX1262 for XIAO schematic, the module maps DIO1/RST/BUSY/NSS/RF_SW1 to pads D1..D5 and MOSI/MISO/SCK
//! to D10/D9/D8, and Seeed's XIAO nRF52840 pinout sheet maps those pads to port pins.
//! LED_RED is D11, which is not on a pad but the red channel of the XIAO's RGB LED.

use embassy_nrf::gpio::{Input, Level, Output, OutputDrive, Pull};
use embassy_nrf::interrupt::typelevel::{Binding, SAADC, SPIM3};
use embassy_nrf::saadc::{self, Saadc};
use embassy_nrf::spim::{self, Spim};
use embassy_nrf::{Peri, peripherals};
use embassy_time::Delay;
use embedded_hal_bus::spi::ExclusiveDevice;
use nrf52_common::battery::{Battery, Sense};
use nrf52_common::boot_lock::{BootLock, LI_ION_WAKE_MV};
use nrf52_common::gpio_early::ActiveLevel;
use nrf52_common::qspi_nor::{Flash, P25Q16H};
use nrf52_common::sx1262::{Pins, SpiDev};

/// The level that lights LED_RED, upstream's `LED_STATE_ON`
pub const LED_ACTIVE: ActiveLevel = ActiveLevel::Low;

/// The XIAO nRF52840 and Sense v1.1 cell divider, 1 MΩ over 510 kΩ into AIN7
const CELL: Sense = nrf52_common::xiao_cell::sense(nrf52_common::xiao_cell::V1_1_DIVIDER_MILLI);

/// Low-battery hold limits: a 3.3 V floor and a 3.6 V wake voltage.
/// `READ_BAT` is driven low during the hold as while running, which keeps AIN7 within its rated voltage.
pub const BOOT_LOCK: BootLock = BootLock {
    floor_mv: 3300,
    wake_mv: LI_ION_WAKE_MV,
    low_pins: &[],
};

/// SX1262 lines on the Wio-SX1262's side headers. DIO2 switches the antenna and DIO3 powers the 1.8 V TCXO
pub struct Radio {
    pub spim: Peri<'static, peripherals::SPI3>,
    /// D8
    pub sck: Peri<'static, peripherals::P1_13>,
    /// D9
    pub miso: Peri<'static, peripherals::P1_14>,
    /// D10
    pub mosi: Peri<'static, peripherals::P1_15>,
    /// D4
    pub nss: Peri<'static, peripherals::P0_04>,
    /// D2
    pub reset: Peri<'static, peripherals::P0_28>,
    /// D3
    pub busy: Peri<'static, peripherals::P0_29>,
    /// D1
    pub dio1: Peri<'static, peripherals::P0_03>,
    /// D5, the module's `RF_SW1`, driven as RXEN as upstream MeshCore drives it
    pub rf_sw1: Peri<'static, peripherals::P0_05>,
}

impl Radio {
    /// The SPI device at 8 MHz and the control lines, with RXEN claimed low
    pub fn sx1262(self, irqs: impl Binding<SPIM3, spim::InterruptHandler<peripherals::SPI3>> + 'static) -> (SpiDev, Pins) {
        let mut config = spim::Config::default();
        config.frequency = spim::Frequency::M8;
        let spim = Spim::new(self.spim, irqs, self.sck, self.miso, self.mosi, config);
        let nss = Output::new(self.nss, Level::High, OutputDrive::Standard);
        let pins = Pins {
            reset: Output::new(self.reset, Level::High, OutputDrive::Standard),
            busy: Input::new(self.busy, Pull::None),
            dio1: Input::new(self.dio1, Pull::Down),
            power: None,
            rxen: Some(Output::new(self.rf_sw1, Level::Low, OutputDrive::Standard)),
        };
        (ExclusiveDevice::new(spim, nss, Delay).expect("spi device"), pins)
    }
}

/// The XIAO's own 2 MB P25Q16H QSPI NOR
pub struct Nor {
    pub qspi: Peri<'static, peripherals::QSPI>,
    pub sck: Peri<'static, peripherals::P0_21>,
    pub csn: Peri<'static, peripherals::P0_25>,
    pub io0: Peri<'static, peripherals::P0_20>,
    pub io1: Peri<'static, peripherals::P0_24>,
    pub io2: Peri<'static, peripherals::P0_22>,
    pub io3: Peri<'static, peripherals::P0_23>,
}

impl Nor {
    /// The part, reachable only through `Flash::session`
    #[must_use]
    pub fn flash(self) -> Flash {
        Flash::new(P25Q16H, self.qspi, self.sck, self.csn, self.io0, self.io1, self.io2, self.io3)
    }
}

/// The cell divider on the XIAO's `BAT` pads
pub struct Power {
    pub saadc: Peri<'static, peripherals::SAADC>,
    /// AIN7
    pub battery: Peri<'static, peripherals::P0_31>,
    /// `READ_BAT`, the divider's low side
    pub divider_low: Peri<'static, peripherals::P0_14>,
}

impl Power {
    /// Hold the divider's low side down for the life of the program and return the cell reader
    pub fn cell(self, irqs: impl Binding<SAADC, saadc::InterruptHandler> + 'static) -> Battery {
        nrf52_common::xiao_cell::hold_divider_low(self.divider_low);
        Battery {
            saadc: Saadc::new(self.saadc, irqs, saadc::Config::default(), [CELL.channel(self.battery)]),
            gate: None,
            sense: CELL,
        }
    }
}

/// Pads and bus peripherals that no image of this board uses
pub struct Spare {
    pub d6: Peri<'static, peripherals::P1_11>,
    pub d7: Peri<'static, peripherals::P1_12>,
    /// I2C or SPI
    pub twispi0: Peri<'static, peripherals::TWISPI0>,
    /// I2C or SPI
    pub twispi1: Peri<'static, peripherals::TWISPI1>,
    pub uarte0: Peri<'static, peripherals::UARTE0>,
    pub uarte1: Peri<'static, peripherals::UARTE1>,
}

/// Named board peripherals grouped by subsystem
pub struct Board {
    pub radio: Radio,
    pub nor: Nor,
    pub power: Power,
    /// D11, LED_RED, lit at [`LED_ACTIVE`]
    pub led: Peri<'static, peripherals::P0_26>,
    pub usbd: Peri<'static, peripherals::USBD>,
    pub rng: Peri<'static, peripherals::RNG>,
    pub wdt: Peri<'static, peripherals::WDT>,
    pub nvmc: Peri<'static, peripherals::NVMC>,
    pub spare: Spare,
}

#[must_use]
pub fn split(p: embassy_nrf::Peripherals) -> Board {
    Board {
        radio: Radio {
            spim: p.SPI3,
            sck: p.P1_13,
            miso: p.P1_14,
            mosi: p.P1_15,
            nss: p.P0_04,
            reset: p.P0_28,
            busy: p.P0_29,
            dio1: p.P0_03,
            rf_sw1: p.P0_05,
        },
        nor: Nor {
            qspi: p.QSPI,
            sck: p.P0_21,
            csn: p.P0_25,
            io0: p.P0_20,
            io1: p.P0_24,
            io2: p.P0_22,
            io3: p.P0_23,
        },
        power: Power {
            saadc: p.SAADC,
            battery: p.P0_31,
            divider_low: p.P0_14,
        },
        led: p.P0_26,
        usbd: p.USBD,
        rng: p.RNG,
        wdt: p.WDT,
        nvmc: p.NVMC,
        spare: Spare {
            d6: p.P1_11,
            d7: p.P1_12,
            twispi0: p.TWISPI0,
            twispi1: p.TWISPI1,
            uarte0: p.UARTE0,
            uarte1: p.UARTE1,
        },
    }
}
