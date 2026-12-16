//! The board's one WS2812, driven over RMT, reporting which band is on air.
//!
//! A WS2812 takes 24 bits as pulse widths rather than levels, so the colour is re-encoded into one
//! `PulseCode` per bit and clocked out by the peripheral.
//! The part latches after 50 us of idle
//! line, which needs no extra wait here because the task blocks between colours with the line low.
//!
//! One pixel serves two radios, so the colour is the combination rather than one radio's state.

use core::sync::atomic::{AtomicU8, Ordering};

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use esp_hal::gpio::Level;
use esp_hal::peripherals::{GPIO5, RMT};
use esp_hal::rmt::{Channel, PulseCode, Rmt, Tx, TxChannelConfig, TxChannelCreator};
use esp_hal::time::Rate;
use esp_hal::Async;

/// RMT source clock in MHz, giving the 12.5 ns tick the bit timings below are counted in
const RMT_MHZ: u32 = 80;
/// 0 bit: 0.35 us high, 0.80 us low, 1.15 us in all.
/// The part decodes a bit from its high time,
/// so the two bit periods need not match.
const T0H: u16 = 28;
const T0L: u16 = 64;
/// 1 bit: 0.70 us high, 0.60 us low, 1.30 us in all
const T1H: u16 = 56;
const T1L: u16 = 48;

/// 24 colour bits and the end marker the peripheral stops on
const CODES: usize = 25;

/// The colour for each combination of on-air radios, indexed by the transport bitmask.
/// Warm for
/// the sub-GHz band and cool for 2.4 GHz, so the longer wavelength is the warmer colour, and both
/// bands at once is white. The levels are low because the pixel is an indicator, not a light.
const COLOURS: [[u8; 3]; 4] = [[0, 0, 0], [16, 5, 0], [0, 0, 16], [10, 10, 10]];

/// Transports that are keying up, one bit each
static ON_AIR: AtomicU8 = AtomicU8::new(0);
/// Raised whenever a radio starts or stops transmitting
static CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// One radio's transmit-activity line, in place of the plain pin a single-radio board passes to
/// its loop.
/// The loop drives it around every key-up, so the pixel shows which band is on air
/// rather than only that a radio is transmitting.
pub struct TxLed(u8);

impl TxLed {
    /// The activity line for one transport
    #[must_use]
    pub fn new(transport: usize) -> TxLed {
        TxLed(1 << transport)
    }
}

impl embedded_hal::digital::ErrorType for TxLed {
    type Error = core::convert::Infallible;
}

impl embedded_hal::digital::OutputPin for TxLed {
    fn set_low(&mut self) -> Result<(), Self::Error> {
        ON_AIR.fetch_and(!self.0, Ordering::Relaxed);
        CHANGED.signal(());
        Ok(())
    }

    fn set_high(&mut self) -> Result<(), Self::Error> {
        ON_AIR.fetch_or(self.0, Ordering::Relaxed);
        CHANGED.signal(());
        Ok(())
    }
}

/// Encode one pixel, most significant bit first, in the WS2812's green-red-blue order
fn encode(rgb: [u8; 3], out: &mut [PulseCode; CODES]) {
    let mut i = 0;
    for byte in [rgb[1], rgb[0], rgb[2]] {
        for bit in (0..8).rev() {
            out[i] = if byte & (1 << bit) == 0 {
                PulseCode::new(Level::High, T0H, Level::Low, T0L)
            } else {
                PulseCode::new(Level::High, T1H, Level::Low, T1L)
            };
            i += 1;
        }
    }
    out[i] = PulseCode::end_marker();
}

/// Writes the pixel at boot and again whenever a radio starts or stops transmitting
#[embassy_executor::task]
pub async fn led_task(rmt: RMT<'static>, pin: GPIO5<'static>) {
    let Ok(rmt) = Rmt::new(rmt, Rate::from_mhz(RMT_MHZ)) else {
        defmt::warn!("led: rmt rejected {} MHz", RMT_MHZ);
        return;
    };
    // One tick per source clock, so the bit timings above are the timings on the line
    let config = TxChannelConfig::default().with_clk_divider(1);
    let mut channel: Channel<'static, Async, Tx> = match rmt.into_async().channel0.configure_tx(&config) {
        Ok(channel) => channel.with_pin(pin),
        Err(err) => {
            defmt::warn!("led: rmt channel rejected ({})", err);
            return;
        }
    };

    let mut codes = [PulseCode::end_marker(); CODES];
    loop {
        // Written before the first wait, so after a reset the pixel is off rather than in its
        // power-up state.
        let on_air = usize::from(ON_AIR.load(Ordering::Relaxed));
        encode(COLOURS.get(on_air).copied().unwrap_or(COLOURS[0]), &mut codes);
        if let Err(err) = channel.transmit(&codes).await {
            defmt::warn!("led: pixel write failed: {}", err);
        }
        CHANGED.wait().await;
    }
}
