//! A bring-up frame for reading a panel's orientation and column offset: an arrow pointing up from
//! the centre, a filled square in each corner sized by which corner it is (top left 2 px, top right
//! 4, bottom left 6, bottom right 8), and a label.

use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::mono_font::ascii::FONT_6X10;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::Text;

/// `D` turned half a revolution, which is the segment and COM remaps both flipped
pub struct Turned<'a, D>(pub &'a mut D);

impl<D: OriginDimensions> OriginDimensions for Turned<'_, D> {
    fn size(&self) -> Size {
        self.0.size()
    }
}

impl<D: DrawTarget<Color = BinaryColor> + OriginDimensions> DrawTarget for Turned<'_, D> {
    type Color = BinaryColor;
    type Error = D::Error;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<BinaryColor>>,
    {
        let size = self.0.size();
        let (w, h) = (size.width as i32, size.height as i32);
        self.0.draw_iter(
            pixels
                .into_iter()
                .map(|Pixel(p, c)| Pixel(Point::new(w - 1 - p.x, h - 1 - p.y), c)),
        )
    }
}

/// Clear `d` and draw the frame on a 128x64 panel
pub fn draw<D: DrawTarget<Color = BinaryColor>>(d: &mut D, label: &str) {
    let _ = d.clear(BinaryColor::Off);
    let ink = PrimitiveStyle::with_fill(BinaryColor::On);
    let stroke = PrimitiveStyle::with_stroke(BinaryColor::On, 1);
    for (x, y, side) in [(0, 0, 2), (124, 0, 4), (0, 58, 6), (120, 56, 8)] {
        let _ = Rectangle::new(Point::new(x, y), Size::new(side, side))
            .into_styled(ink)
            .draw(d);
    }
    for (from, to) in [((64, 50), (64, 14)), ((64, 14), (58, 22)), ((64, 14), (70, 22))] {
        let _ = Line::new(Point::from(from), Point::from(to))
            .into_styled(stroke)
            .draw(d);
    }
    let _ = Text::new(
        label,
        Point::new(8, 40),
        MonoTextStyle::new(&FONT_6X10, BinaryColor::On),
    )
    .draw(d);
}
