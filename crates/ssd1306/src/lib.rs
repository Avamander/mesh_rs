//! Async driver for the SSD1306 and SH1106 128x64 monochrome OLEDs over I2C.
//!
//! The two share this geometry and the page-addressed flush, and differ only at power-up.
//! The SH1106 drives an external DC-DC and maps the visible columns to RAM columns 2..129, a two-column offset the
//! SSD1306 does not have.
//!
//! The panel is a 128x64 grid of on/off pixels the controller stores as eight 8-pixel-tall pages.
//! This driver owns the packed 1 KiB image of that grid and implements [`DrawTarget`], so a caller draws into it with
//! embedded-graphics and calls [`flush`](Ssd1306::flush) to stream the image out over the bus.
//!
//! The panel's supply is often gated by the board, so [`sleep`](Ssd1306::sleep) blanks it before
//! the rail drops and [`wake`](Ssd1306::wake) brings the controller back from a cold start, since a
//! cut rail loses both its configuration and its image.

#![cfg_attr(not(test), no_std)]

pub mod pattern;

use core::convert::Infallible;

use embedded_graphics::Pixel;
use embedded_graphics::draw_target::DrawTarget;
use embedded_graphics::geometry::{OriginDimensions, Point, Size};
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_hal::digital::OutputPin;
use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::i2c::I2c;

/// Visible columns
const WIDTH: usize = 128;
/// Visible rows
const HEIGHT: usize = 64;
/// 8-pixel-tall pages the height splits into
const PAGES: usize = HEIGHT / 8;
/// Packed image size: one bit per pixel
const BUF_LEN: usize = WIDTH * HEIGHT / 8;

/// The I2C address of a 128x64 module with its select pin low
pub const DEFAULT_ADDRESS: u8 = 0x3C;

/// First I2C byte of a command frame: the rest of the frame is control bytes
const CONTROL_CMD: u8 = 0x00;
/// First I2C byte of a data frame: the rest of the frame is image bytes
const CONTROL_DATA: u8 = 0x40;

const SET_CONTRAST: u8 = 0x81;
/// The contrast (drive current) `init` configures, for a caller restoring it after a dim
pub const DEFAULT_CONTRAST: u8 = 0xCF;
const DISPLAY_ON: u8 = 0xAF;
const DISPLAY_OFF: u8 = 0xAE;
/// The SSD1306's charge pump setting, followed by its argument
const CHARGE_PUMP: u8 = 0x8D;
const CHARGE_PUMP_ON: u8 = 0x14;
const CHARGE_PUMP_OFF: u8 = 0x10;
/// Address the next data write to a page, OR'd with the page index
const SET_PAGE: u8 = 0xB0;
/// Reset the column pointer, OR'd with the visible column offset (2 on the SH1106's 132-column RAM)
const SET_COL_LOW: u8 = 0x00;
const SET_COL_HIGH: u8 = 0x10;

/// The power-on configuration common to both controllers up to the power stage, display left off so
/// the first image loads before anything lights.
const INIT_HEAD: &[u8] = &[
    CONTROL_CMD,
    DISPLAY_OFF,
    0xD5,
    0x80, // display clock divide ratio and oscillator frequency
    0xA8,
    0x3F, // multiplex ratio, 64 rows
    0xD3,
    0x00, // display offset, none
    0x40, // display start line 0
];

/// The configuration common to both controllers after the power stage
const INIT_TAIL: &[u8] = &[
    CONTROL_CMD,
    0xA1, // map column 127 to SEG0
    0xC8, // scan COM rows from top to bottom
    0xDA,
    0x12, // alternating COM pin layout for 64 rows
    SET_CONTRAST,
    DEFAULT_CONTRAST,
    0xD9,
    0xF1, // pre-charge period
    0xDB,
    0x40, // VCOMH deselect level
    0xA4, // output follows RAM, not all-on
    0xA6, // non-inverted
    0x2E, // scrolling off
];

/// An error communicating with the panel
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PanelError {
    /// An I2C transaction failed
    I2c,
    /// The reset pin could not be driven
    Pin,
}

/// Display controller variant.
/// They share the 128x64 geometry and the page-addressed flush, and differ only at power-up.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Controller {
    /// Internal charge pump, visible column 0 at RAM column 0
    Ssd1306,
    /// External DC-DC, visible column 0 at RAM column 2
    Sh1106,
}

impl Controller {
    /// The visible image's first column in controller RAM
    const fn col_offset(self) -> u8 {
        match self {
            Controller::Ssd1306 => 0,
            Controller::Sh1106 => 2,
        }
    }

    /// The power and addressing commands that differ between the two controllers
    const fn power_init(self) -> &'static [u8] {
        match self {
            // Internal charge pump on, then page addressing mode
            Controller::Ssd1306 => &[CONTROL_CMD, CHARGE_PUMP, CHARGE_PUMP_ON, 0x20, 0x02],
            // External DC-DC on. The SH1106 has no addressing-mode command and is always paged
            Controller::Sh1106 => &[CONTROL_CMD, 0xAD, 0x8B],
        }
    }
}

/// One panel: its bus, its optional reset line, and the packed image it streams out.
///
/// The reset line is active low and absent on some modules.
/// `RST` and `DELAY` are needed only to bring the controller up, and drawing touches only the owned image, so it cannot
/// fail.
pub struct Ssd1306<I2C, RST, DELAY> {
    i2c: I2C,
    rst: Option<RST>,
    delay: DELAY,
    addr: u8,
    controller: Controller,
    buf: [u8; BUF_LEN],
}

impl<I2C, RST, DELAY> Ssd1306<I2C, RST, DELAY>
where
    I2C: I2c,
    RST: OutputPin,
    DELAY: DelayNs,
{
    /// Wrap the bus and reset line for an SSD1306.
    /// Nothing reaches the panel until [`init`](Ssd1306::init).
    pub fn new(i2c: I2C, rst: RST, delay: DELAY, addr: u8) -> Self {
        Self::new_controller(Controller::Ssd1306, i2c, Some(rst), delay, addr)
    }

    /// Wrap the bus for a chosen controller, the reset line optional for a module that has none.
    /// Nothing reaches the panel until [`init`](Ssd1306::init).
    pub fn new_controller(controller: Controller, i2c: I2C, rst: Option<RST>, delay: DELAY, addr: u8) -> Self {
        Ssd1306 {
            i2c,
            rst,
            delay,
            addr,
            controller,
            buf: [0; BUF_LEN],
        }
    }

    /// Pulse reset, load the configuration, stream the current image, then light the panel.
    /// This is also the wake path, since a cut rail loses both.
    pub async fn init(&mut self) -> Result<(), PanelError> {
        if let Some(rst) = &mut self.rst {
            rst.set_high().map_err(|_| PanelError::Pin)?;
            self.delay.delay_ms(1).await;
            rst.set_low().map_err(|_| PanelError::Pin)?;
            self.delay.delay_ms(10).await;
            rst.set_high().map_err(|_| PanelError::Pin)?;
            self.delay.delay_ms(10).await;
        }

        let power = self.controller.power_init();
        self.write(INIT_HEAD).await?;
        self.write(power).await?;
        self.write(INIT_TAIL).await?;
        self.flush().await?;
        self.write(&[CONTROL_CMD, DISPLAY_ON]).await
    }

    /// Stream the owned image to the panel, page by page
    pub async fn flush(&mut self) -> Result<(), PanelError> {
        let off = self.controller.col_offset();
        for page in 0..PAGES {
            self.write(&[
                CONTROL_CMD,
                SET_PAGE | page as u8,
                SET_COL_LOW | (off & 0x0F),
                SET_COL_HIGH | (off >> 4),
            ])
            .await?;
            let mut frame = [CONTROL_DATA; 1 + WIDTH];
            frame[1..].copy_from_slice(&self.buf[page * WIDTH..][..WIDTH]);
            self.write(&frame).await?;
        }
        Ok(())
    }

    /// Transpose an externally packed image into the page buffer, then stream it.
    ///
    /// `packed` is row-major with the leftmost pixel in the most significant bit and `stride` bytes per row, the usual
    /// layout of a 1-bit framebuffer.
    /// The controller stores vertical eight-pixel columns, so every pixel moves to a different byte and bit.
    /// `packed` must hold at least `64 * stride` bytes with `stride` at least 16.
    pub async fn flush_packed(&mut self, packed: &[u8], stride: usize) -> Result<(), PanelError> {
        transpose(packed, stride, &mut self.buf);
        self.flush().await
    }

    /// Set the panel contrast (drive current), 0x00 dim to 0xFF bright
    pub async fn set_contrast(&mut self, value: u8) -> Result<(), PanelError> {
        self.write(&[CONTROL_CMD, SET_CONTRAST, value]).await
    }

    /// Blank the panel without touching the image, so a board can drop the panel's supply.
    /// The SSD1306's charge pump stops with it, the app note's power-down for an unswitched supply.
    pub async fn sleep(&mut self) -> Result<(), PanelError> {
        match self.controller {
            Controller::Ssd1306 => {
                self.write(&[CONTROL_CMD, DISPLAY_OFF, CHARGE_PUMP, CHARGE_PUMP_OFF])
                    .await
            }
            Controller::Sh1106 => self.write(&[CONTROL_CMD, DISPLAY_OFF]).await,
        }
    }

    /// Bring the controller back from a cold start and restore the image
    pub async fn wake(&mut self) -> Result<(), PanelError> {
        self.init().await
    }

    async fn write(&mut self, frame: &[u8]) -> Result<(), PanelError> {
        self.i2c.write(self.addr, frame).await.map_err(|_| PanelError::I2c)
    }
}

/// Transpose a row-major, MSB-first image into the controller's page buffer: source pixel `(x, y)`
/// at byte `y*stride + x/8`, bit `7 - x%8`, maps to page byte `(y/8)*WIDTH + x`, bit `y%8`.
fn transpose(packed: &[u8], stride: usize, buf: &mut [u8; BUF_LEN]) {
    buf.fill(0);
    for y in 0..HEIGHT {
        let row = &packed[y * stride..];
        for x in 0..WIDTH {
            if row[x / 8] & (0x80 >> (x % 8)) != 0 {
                buf[(y / 8) * WIDTH + x] |= 1u8 << (y % 8);
            }
        }
    }
}

impl<I2C, RST, DELAY> OriginDimensions for Ssd1306<I2C, RST, DELAY> {
    fn size(&self) -> Size {
        Size::new(WIDTH as u32, HEIGHT as u32)
    }
}

impl<I2C, RST, DELAY> DrawTarget for Ssd1306<I2C, RST, DELAY> {
    type Color = BinaryColor;
    // Drawing only touches the owned image, so it never fails
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<Self::Color>>,
    {
        for Pixel(Point { x, y }, color) in pixels {
            if (0..WIDTH as i32).contains(&x) && (0..HEIGHT as i32).contains(&y) {
                let (x, y) = (x as usize, y as usize);
                let bit = 1u8 << (y % 8);
                let cell = &mut self.buf[(y / 8) * WIDTH + x];
                match color {
                    BinaryColor::On => *cell |= bit,
                    BinaryColor::Off => *cell &= !bit,
                }
            }
        }
        Ok(())
    }

    fn clear(&mut self, color: BinaryColor) -> Result<(), Self::Error> {
        self.buf.fill(if color.is_on() { 0xFF } else { 0x00 });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use core::cell::RefCell;
    use core::convert::Infallible;
    use std::rc::Rc;
    use std::vec::Vec;

    use embedded_hal::digital::{ErrorType as PinErrorType, OutputPin};
    use embedded_hal::i2c::{ErrorType as I2cErrorType, Operation};
    use embedded_hal_async::delay::DelayNs;
    use embedded_hal_async::i2c::I2c;

    use super::*;

    // Captured display frames written by the driver for post-flush inspection
    type Writes = Rc<RefCell<Vec<Vec<u8>>>>;

    struct MockI2c {
        writes: Writes,
    }

    impl I2cErrorType for MockI2c {
        type Error = Infallible;
    }

    impl I2c for MockI2c {
        async fn transaction(&mut self, _addr: u8, operations: &mut [Operation<'_>]) -> Result<(), Self::Error> {
            for op in operations {
                if let Operation::Write(bytes) = op {
                    self.writes.borrow_mut().push(bytes.to_vec());
                }
            }
            Ok(())
        }
    }

    struct NoRst;
    impl PinErrorType for NoRst {
        type Error = Infallible;
    }
    impl OutputPin for NoRst {
        fn set_low(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn set_high(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    struct NoDelay;
    impl DelayNs for NoDelay {
        async fn delay_ns(&mut self, _ns: u32) {}
    }

    // A packed image sets a different byte and bit for each axis, so one flush checks the whole
    // mapping: the horizontal axis selects the page byte, the vertical axis selects the bit and
    // the page, and the SH1106's two-column offset appears in every page command.
    #[test]
    fn flush_packed_sh1106() {
        const STRIDE: usize = WIDTH / 8;
        let mut packed = [0u8; HEIGHT * STRIDE];
        let mut set = |x: usize, y: usize| packed[y * STRIDE + x / 8] |= 0x80 >> (x % 8);
        set(0, 0); // page 0, bit 0, first column
        set(1, 0); // page 0, bit 0, next column
        set(0, 1); // page 0, bit 1, first column
        set(WIDTH - 1, 0); // page 0, bit 0, last column
        set(0, 8); // page 1, bit 0, first column

        let writes: Writes = Rc::new(RefCell::new(Vec::new()));
        let mut panel: Ssd1306<MockI2c, NoRst, NoDelay> = Ssd1306::new_controller(
            Controller::Sh1106,
            MockI2c { writes: writes.clone() },
            None,
            NoDelay,
            0x3D,
        );
        embassy_futures::block_on(panel.flush_packed(&packed, STRIDE)).unwrap();

        let writes = writes.borrow();
        // Eight pages, each a command frame then a data frame
        assert_eq!(writes.len(), 2 * PAGES);
        // Page 0 command applies the offset: column-low nibble 2, column-high nibble unchanged
        assert_eq!(writes[0], [CONTROL_CMD, SET_PAGE, 0x02, SET_COL_HIGH]);
        // Page 1 command selects page 1 with the same offset
        assert_eq!(writes[2], [CONTROL_CMD, SET_PAGE | 1, 0x02, SET_COL_HIGH]);

        // A data frame leads with the data control byte, then one byte per column
        let page0 = &writes[1];
        assert_eq!(page0[0], CONTROL_DATA);
        assert_eq!(page0[1], 0x03); // first column: y=0 and y=1
        assert_eq!(page0[2], 0x01); // next column: y=0
        assert_eq!(page0[WIDTH], 0x01); // last column: y=0
        let page1 = &writes[3];
        assert_eq!(page1[1], 0x01); // y=8 falls in page 1, bit 0
    }
}
