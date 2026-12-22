//! Status pages for nodes with a small display and no full screen UI.
//!
//! Each page has a title and monospaced rows.
//! Call [`gather`] before rendering to read current values from the same accessors as the console.
//!
//! [`draw`] supports monochrome and colour targets, including OLEDs, e-ink and RGB565 framebuffers.
//! Each board selects fonts, layout and colours through [`Style`] and supplies its page order.
//! Markers along the title row, or down the right edge, show the current page's position in that
//! list.
//!
//! [`Fit`] controls text that exceeds the available width: scroll on displays that refresh quickly,
//! or wrap onto additional lines on e-ink. Wrapped text shifts subsequent rows down.
//!
//! Each row has a [`Tone`], drawn in the matching [`Style`] ink, so a colour display shows good, warning and fault
//! conditions in green, amber and red, and a monochrome display draws every tone in its one ink.
//! When [`Style::columns`] is set and two short rows each fit half the band, they share one row as two columns.
//!
//! A store that is not saving puts [`Page::Storage`] at the head of the ring, naming the condition
//! and how a format resolves it, and every other page displays a warning band along its bottom edge
//! until the store saves again.
//!
//! [`Page::Clock`] is listed once a source set this boot holds the clock, which a connected phone, a time server, a
//! clock tower or a GNSS fix provides.
//! Untitled, it centres the time of day with seconds over the date, in local time where a timezone offset is set.

use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::convert::Infallible;
use core::fmt::Write as _;

use embassy_sync::blocking_mutex::Mutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embedded_graphics::mono_font::{MonoFont, MonoTextStyle};
use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use embedded_graphics::text::Text;
use mesh_core::airtime::BandwidthKhz;
use mesh_core::proto::meshcore::advert::Role;
use mesh_core::proto::meshcore::state::ContactName;
use mesh_core::proto::meshcore::{Command, FIRMWARE_VERSION_NUMBER, RxRoute};

use crate::battery;
use crate::engine;
use crate::identity::IdentityFault;
#[cfg(feature = "net")]
use crate::netcfg;
use crate::power::{self, PowerMode, PowerSource};
use crate::radio::{self, PRIMARY};

/// Text buffer sized for a 250 px display with a 6 px body font.
/// Rows that exceed the available width scroll or wrap according to [`Fit`].
pub type Line = heapless::String<48>;

/// Adverts the Recent page keeps, the newest first
const RECENT_ADVERT_CAP: usize = 12;

/// Gap between the last marker and the right edge of the display
const MARKER_MARGIN: i32 = 2;
/// Fill height in pixels above and below the text of the warning region
const REGION_PAD: i32 = 1;

/// Pause duration at each end of a scrolling row
const MARQUEE_REST_MS: u64 = 1_500;
/// Scroll speed: a 182 px overflow takes 9.1 s to traverse, plus two 1.5 s pauses,
/// for a 12.1 s cycle within the 15 s display timeout.
const MARQUEE_PX_PER_S: u64 = 20;

/// Maximum scrolling regions per page: the title and eight body rows
const MOVING_REGIONS: usize = 9;

/// Display method for text that exceeds the available width
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Fit {
    /// Scroll left and return to the start, for displays that refresh quickly
    Scroll,
    /// Wrap onto additional lines to avoid repeated e-ink refreshes
    Wrap,
}

/// Placement of the page markers
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Markers {
    /// Along the title row, ending at the right edge: a filled square for the current page and a dot for every other
    Row,
    /// Down the right edge from the title row, beside the body rows, which stop short of it: a filled square for the
    /// current page and an outlined square for each other page.
    Column,
}

impl Markers {
    /// Width and height in pixels of the current page's marker.
    /// The title row shares its width with the markers, so they are smaller there.
    const fn size(self) -> u32 {
        match self {
            Markers::Row => 3,
            Markers::Column => 5,
        }
    }

    /// Distance in pixels between the same edge of two adjacent markers
    const fn pitch(self) -> i32 {
        match self {
            Markers::Row => 5,
            Markers::Column => 8,
        }
    }
}

/// Status a row reports, which selects its ink
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Normal,
    /// A condition working as intended, such as a connected phone or a 3D fix
    Good,
    /// A condition that limits the node, such as no position or an unknown supply
    Warning,
    /// A failure, such as a receiver that does not respond or a store that is not saving
    Fault,
}

/// Fonts, margins, line spacing and ink for a display.
/// A 128x64 OLED can use a 6 px body font, while a 250x122 display at 130 dpi benefits from a font at least 8 px wide.
#[derive(Clone, Copy)]
pub struct Style<C: PixelColor> {
    pub title: &'static MonoFont<'static>,
    pub body: &'static MonoFont<'static>,
    /// Font for the clock's time, the pairing passkey and a message frame's title
    pub big: &'static MonoFont<'static>,
    /// Left margin for all text
    pub left: i32,
    /// Baseline position of the title
    pub title_baseline: i32,
    /// Baseline position of the first body row
    pub first_row: i32,
    /// Distance between body row baselines
    pub row_pitch: i32,
    /// Ink for rows in [`Tone::Normal`]
    pub fg: C,
    /// Colour for the title, the page markers and rows in [`Tone::Good`], `fg` on monochrome displays
    pub accent: C,
    /// Ink for rows in [`Tone::Warning`], `fg` on monochrome displays
    pub warning: C,
    /// Ink for rows in [`Tone::Fault`] and the warning band's fill, `fg` on monochrome displays
    pub fault: C,
    /// Background colour for the page and foreground ink for warning-band text
    pub bg: C,
    /// Handling of a row that does not fit
    pub fit: Fit,
    /// Placement of the page markers
    pub markers: Markers,
    /// Whether two short rows that each fit half the band share one row as two columns
    pub columns: bool,
}

impl<C: PixelColor> Style<C> {
    /// Text style for the title
    #[must_use]
    pub fn title_style(&self) -> MonoTextStyle<'static, C> {
        MonoTextStyle::new(self.title, self.accent)
    }

    /// Text style for the clock's time, the pairing passkey and a message frame's title
    #[must_use]
    pub fn big_style(&self) -> MonoTextStyle<'static, C> {
        MonoTextStyle::new(self.big, self.accent)
    }

    /// Text style for body rows
    #[must_use]
    pub fn body_style(&self) -> MonoTextStyle<'static, C> {
        MonoTextStyle::new(self.body, self.fg)
    }

    /// Text style for body rows in `tone`
    #[must_use]
    pub fn tone_style(&self, tone: Tone) -> MonoTextStyle<'static, C> {
        let ink = match tone {
            Tone::Normal => self.fg,
            Tone::Good => self.accent,
            Tone::Warning => self.warning,
            Tone::Fault => self.fault,
        };
        MonoTextStyle::new(self.body, ink)
    }
}

impl Style<Rgb565> {
    /// Slots 0 to 2 of a [`Plane2`] drawn in this style: background, body text, and the title, markers and good rows.
    /// The warning and fault inks are drawn in slot 3.
    #[must_use]
    pub const fn palette(&self) -> [Rgb565; 3] {
        [self.bg, self.fg, self.accent]
    }
}

/// A `W` x `H` colour target with 2 bits per pixel indexing a 4-colour palette, expanded to RGB565
/// during blitting. Rows are `W / 4` bytes rounded up, with the leftmost pixel in the top two bits.
/// Slots 0 to 2 have one colour for the whole plane, and slot 3 has one colour per pixel row, set by the last pixel
/// drawn on that row in a colour outside slots 0 to 2.
/// Status pages draw at most one warning or fault ink on a pixel row, so the plane holds them without loss.
pub struct Plane2<const W: usize, const H: usize> {
    bits: Vec<u8>,
    palette: [Rgb565; 3],
    /// RGB565 colour of slot 3 on each pixel row
    slot3: Vec<u16>,
}

impl<const W: usize, const H: usize> Plane2<W, H> {
    /// Bytes in one row
    pub const STRIDE: usize = W.div_ceil(4);
    /// Bytes in the whole plane
    pub const LEN: usize = Self::STRIDE * H;

    /// Allocate the plane and its slot 3 colours on the heap, cleared to slot 0, or return `None` if allocation fails
    #[must_use]
    pub fn claim(palette: [Rgb565; 3]) -> Option<Plane2<W, H>> {
        let mut bits = Vec::new();
        bits.try_reserve_exact(Self::LEN).ok()?;
        bits.resize(Self::LEN, 0);
        let mut slot3 = Vec::new();
        slot3.try_reserve_exact(H).ok()?;
        slot3.resize(H, 0);
        Some(Plane2 { bits, palette, slot3 })
    }

    /// The packed slots, row by row
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.bits
    }

    /// Colours of slots 0 to 2 as 16-bit RGB565 words
    #[must_use]
    pub fn palette_raw(&self) -> [u16; 3] {
        self.palette.map(IntoStorage::into_storage)
    }

    /// Colour of slot 3 on each pixel row as 16-bit RGB565 words
    #[must_use]
    pub fn slot3(&self) -> &[u16] {
        &self.slot3
    }

    /// Palette index for `color` among slots 0 to 2
    fn slot(&self, color: Rgb565) -> Option<u8> {
        self.palette.iter().position(|&c| c == color).map(|at| at as u8)
    }
}

impl<const W: usize, const H: usize> OriginDimensions for Plane2<W, H> {
    fn size(&self) -> Size {
        Size::new(W as u32, H as u32)
    }
}

impl<const W: usize, const H: usize> DrawTarget for Plane2<W, H> {
    type Color = Rgb565;
    // Drawing only touches the owned plane, so it never fails
    type Error = Infallible;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Infallible>
    where
        I: IntoIterator<Item = Pixel<Rgb565>>,
    {
        for Pixel(Point { x, y }, color) in pixels {
            let (Ok(x), Ok(y)) = (usize::try_from(x), usize::try_from(y)) else {
                continue;
            };
            if x >= W || y >= H {
                continue;
            }
            let slot = self.slot(color).unwrap_or_else(|| {
                self.slot3[y] = color.into_storage();
                3
            });
            let shift = 6 - 2 * (x % 4);
            let cell = &mut self.bits[y * Self::STRIDE + x / 4];
            *cell = (*cell & !(0b11 << shift)) | (slot << shift);
        }
        Ok(())
    }

    fn clear(&mut self, color: Rgb565) -> Result<(), Infallible> {
        let slot = self.slot(color).unwrap_or_else(|| {
            self.slot3.fill(color.into_storage());
            3
        });
        self.bits.fill(slot * 0b0101_0101);
        Ok(())
    }
}

/// Page position and elapsed time for text scrolling
#[derive(Clone, Copy)]
pub struct Placement {
    /// Offset applied to all positions, which OLEDs vary to even out pixel wear
    pub offset: Point,
    /// Milliseconds since the display turned on or changed page
    pub now_ms: u64,
}

/// Vertical extent of a rendered text region
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Top pixel row, including the page offset
    pub y: i16,
    pub height: u16,
}

/// Result of drawing a page.
/// Displays using scrolling can redraw only [`Drawn::moving`] between full-page updates.
/// Wrapped text creates no scrolling regions.
#[derive(Default)]
pub struct Drawn {
    /// Number of text lines used, including wrapped lines
    pub lines_used: u16,
    moving: heapless::Vec<Span, MOVING_REGIONS>,
}

impl Drawn {
    /// Text regions that need periodic redraws for scrolling
    #[must_use]
    pub fn moving(&self) -> &[Span] {
        &self.moving
    }

    /// Whether any text region needs scrolling redraws
    #[must_use]
    pub fn in_motion(&self) -> bool {
        !self.moving.is_empty()
    }
}

/// Next row position, available width and accumulated drawing results
struct Cursor {
    place: Placement,
    /// Baseline of the next body row
    y: i32,
    /// Width every body row is measured against
    band: u32,
    /// Pixel row no glyph reaches: the bottom edge of the display, or the top of the warning region
    bottom: i32,
    drawn: Drawn,
}

impl Cursor {
    /// Record the scrolling region using the font height and baseline, once for both columns of a row
    fn moved(&mut self, font: &MonoFont<'_>, baseline: i32) {
        let span = Span {
            y: (baseline - font.baseline as i32) as i16,
            height: font.character_size.height as u16,
        };
        if self.drawn.moving.last() != Some(&span) {
            let _ = self.drawn.moving.push(span);
        }
    }

    /// Body rows that fit between the cursor and the bottom of the page
    fn rows_left<C: PixelColor>(&self, style: &Style<C>) -> i32 {
        let font = style.body;
        let last = self.bottom - font.character_size.height as i32 + font.baseline as i32;
        if last < self.y {
            0
        } else {
            (last - self.y) / style.row_pitch + 1
        }
    }
}

/// Width, line spacing, scroll time and bottom limit of a row
#[derive(Clone, Copy)]
struct RowBounds {
    /// Pixels available from the row's left edge
    width: u32,
    /// Baseline spacing for wrapped lines
    step: i32,
    /// Elapsed milliseconds used to calculate the scroll position
    now_ms: u64,
    /// Pixel row no glyph reaches, so a line that would cross it is left undrawn
    bottom: i32,
}

impl RowBounds {
    /// Whether a line on baseline `y` has all its glyphs above `bottom`
    fn fits(&self, font: &MonoFont<'_>, y: i32) -> bool {
        y - font.baseline as i32 + font.character_size.height as i32 <= self.bottom
    }
}

/// Line count and scrolling state after drawing a row
struct Fitted {
    /// Number of lines used, greater than one for wrapped text
    lines: u16,
    /// Whether the row overflows and needs periodic scrolling redraws
    moving: bool,
}

/// Leftward scroll offset for text that exceeds its width by `overflow_px`.
/// Pause at the start, scroll until the end is visible, pause again, then snap back to the start.
fn marquee_offset(elapsed_ms: u64, overflow_px: u32) -> i32 {
    if overflow_px == 0 {
        return 0;
    }
    let travel_ms = u64::from(overflow_px) * 1000 / MARQUEE_PX_PER_S;
    let at = elapsed_ms % (2 * MARQUEE_REST_MS + travel_ms);
    let walked = at.saturating_sub(MARQUEE_REST_MS) * MARQUEE_PX_PER_S / 1000;
    walked.min(u64::from(overflow_px)) as i32
}

/// Width of `s` in a monospaced font, including spacing between glyphs
fn text_width(font: &MonoFont<'_>, s: &str) -> u32 {
    let glyphs = s.chars().count() as u32;
    (glyphs * (font.character_size.width + font.character_spacing)).saturating_sub(font.character_spacing)
}

/// Return byte indices for the end of this line and the start of the next.
/// Break at the last fitting space, or between glyphs if a word is too wide.
/// Consume at least one glyph from nonempty input so wrapping always advances.
fn break_at(font: &MonoFont<'_>, s: &str, width: u32) -> (usize, usize) {
    let mut used = 0;
    let mut cut = 0;
    let mut space = None;
    for (at, c) in s.char_indices() {
        if used + font.character_size.width > width {
            break;
        }
        used += font.character_size.width + font.character_spacing;
        cut = at + c.len_utf8();
        if c == ' ' {
            space = Some(at);
        }
    }
    match space.filter(|&at| at > 0) {
        Some(at) => (at, at + 1),
        None if cut == 0 => {
            let first = s.chars().next().map_or(0, char::len_utf8);
            (first, first)
        }
        None => (cut, cut),
    }
}

/// Draw a row at baseline `p` within `band`.
/// Text that fits uses one line, while overflowing text scrolls within a clipped region or wraps onto additional lines
/// according to [`Fit`].
/// A line that would cross the band's bottom is not drawn, and the row's count stops at the lines that were.
fn text_fit<D, C>(
    d: &mut D,
    p: Point,
    style: MonoTextStyle<'static, C>,
    s: &str,
    band: RowBounds,
    fit: Fit,
) -> Result<Fitted, D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let font = style.font;
    if !band.fits(font, p.y) {
        return Ok(Fitted {
            lines: 0,
            moving: false,
        });
    }
    let width = text_width(font, s);
    if width <= band.width {
        text(d, p, style, s)?;
        return Ok(Fitted {
            lines: 1,
            moving: false,
        });
    }
    match fit {
        Fit::Scroll => {
            let area = Rectangle::new(
                Point::new(p.x, p.y - font.baseline as i32),
                Size::new(band.width, font.character_size.height),
            );
            let walked = marquee_offset(band.now_ms, width - band.width);
            let at = Point::new(p.x - walked, p.y);
            text(&mut d.clipped(&area), at, style, s)?;
            Ok(Fitted { lines: 1, moving: true })
        }
        Fit::Wrap => {
            let mut rest = s;
            let mut at = p;
            let mut lines = 0;
            loop {
                if !band.fits(font, at.y) {
                    return Ok(Fitted { lines, moving: false });
                }
                lines += 1;
                if text_width(font, rest) <= band.width {
                    text(d, at, style, rest)?;
                    return Ok(Fitted { lines, moving: false });
                }
                let (end, next) = break_at(font, rest, band.width);
                text(d, at, style, rest.get(..end).unwrap_or(rest))?;
                rest = rest.get(next..).unwrap_or("");
                at.y += band.step;
            }
        }
    }
}

/// Draw a body row in `tone` across the cursor's band and advance the cursor past all its lines
fn row<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, s: &str, tone: Tone) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    row_in(d, style, cur, s, tone, cur.band)
}

/// Draw a body row in `tone` inside `width` and advance the cursor past all its lines
fn row_in<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, s: &str, tone: Tone, width: u32) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let lines = cell(d, style, cur, s, tone, 0, width)?;
    cur.drawn.lines_used += lines;
    cur.y += i32::from(lines) * style.row_pitch;
    Ok(())
}

/// Draw `s` in `tone` on the cursor's row, `x` px right of the left margin and inside `width`, and return the lines
/// used without advancing the cursor.
fn cell<D, C>(
    d: &mut D,
    style: &Style<C>,
    cur: &mut Cursor,
    s: &str,
    tone: Tone,
    x: i32,
    width: u32,
) -> Result<u16, D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let at = cur.place.offset + Point::new(style.left + x, cur.y);
    let band = RowBounds {
        width,
        step: style.row_pitch,
        now_ms: cur.place.now_ms,
        bottom: cur.place.offset.y + cur.bottom,
    };
    let fitted = text_fit(d, at, style.tone_style(tone), s, band, style.fit)?;
    if fitted.moving {
        cur.moved(style.body, at.y);
    }
    Ok(fitted.lines)
}

/// Whether `left` fits the left half of the band with a gap before the right column and `right` fits the right half,
/// so both share one row as two columns.
fn pairs<C: PixelColor>(style: &Style<C>, cur: &Cursor, left: &str, right: &str) -> bool {
    let half = cur.band / 2;
    style.columns && text_width(style.body, left) < half && text_width(style.body, right) <= cur.band - half
}

/// Draw `left` and `right` as two columns of one row, the right column starting at half the band, and advance the
/// cursor past the row.
fn columns<D, C>(
    d: &mut D,
    style: &Style<C>,
    cur: &mut Cursor,
    left: (&str, Tone),
    right: (&str, Tone),
) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let half = cur.band / 2;
    cell(d, style, cur, right.0, right.1, half as i32, cur.band - half)?;
    row_in(d, style, cur, left.0, left.1, half)
}

/// Draw `left` and `right` as two columns of one row where `widest.0` and `widest.1` fit their halves of the band,
/// otherwise as two rows.
fn pair<D, C>(
    d: &mut D,
    style: &Style<C>,
    cur: &mut Cursor,
    left: (&str, Tone),
    right: (&str, Tone),
    widest: (&str, &str),
) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    if pairs(style, cur, widest.0, widest.1) {
        return columns(d, style, cur, left, right);
    }
    row(d, style, cur, left.0, left.1)?;
    row(d, style, cur, right.0, right.1)
}

/// Available status pages. Each board chooses which pages to include and their button order.
/// Pages that need optional functionality are gated by the corresponding feature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// Storage error details and format instructions.
    /// Listed first by every board, and included in the ring only while the store rejects writes.
    Storage,
    /// Node name, address, radio settings and firmware version
    Identity,
    /// The time of day with seconds and the date, in the ring only once a source has set the clock this boot
    Clock,
    /// The newest adverts received, each with how long ago
    Recent,
    Traffic,
    /// Radio settings, followed by the traffic counters where the board's list has no Traffic page
    Radio,
    #[cfg(feature = "net")]
    Network,
    Power,
    #[cfg(feature = "login")]
    Access,
    /// A page the installed [`PageProvider`] serves in this slot
    Ext(PageSlot),
}

/// A slot for a page a build adds, which the installed [`PageProvider`] names and serves
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PageSlot {
    S0,
    S1,
    S2,
    S3,
}

/// The rows a [`PageProvider`] adds to its page
pub trait Rows {
    /// Add a row in `tone`
    fn row(&mut self, s: &str, tone: Tone);

    /// Add `left` and `right` as two columns of one row where the widest texts `widest.0` and `widest.1` fit their
    /// halves of the band, otherwise as two rows.
    fn pair(&mut self, left: (&str, Tone), right: (&str, Tone), widest: (&str, &str));

    /// Whether the board's list has `page`
    fn lists(&self, page: Page) -> bool;
}

/// Pages a build adds to the page ring.
/// Installed once at boot with [`install`], and a slot it does not serve is never in the ring.
pub trait PageProvider: Sync {
    /// The page's title
    fn title(&self, _slot: PageSlot) -> &'static str {
        ""
    }

    /// Whether the page is in the ring right now
    fn listed(&self, _slot: PageSlot) -> bool {
        false
    }

    /// Add the page's rows in order to `rows`
    fn rows(&self, _slot: PageSlot, _rows: &mut dyn Rows) {}

    /// Act on a long press on the page. True where it acted and the page is redrawn for the change
    fn long_press(&self, _slot: PageSlot) -> bool {
        false
    }

    /// App messages waiting for a phone that has not collected them, shown beside a chat node's address
    fn waiting_for_app(&self) -> u32 {
        0
    }
}

type UplinkRow = fn(&mut dyn core::fmt::Write);

/// Writes the network page's uplink row, where a build runs an uplink
static UPLINK_ROW: Mutex<CriticalSectionRawMutex, Cell<Option<UplinkRow>>> = Mutex::new(Cell::new(None));

/// Install the writer of the network page's uplink row, once at boot before a panel draws
pub fn set_uplink_row(row: UplinkRow) {
    UPLINK_ROW.lock(|slot| slot.set(Some(row)));
}

/// Adds no pages
impl PageProvider for () {}

const NO_PAGES: &dyn PageProvider = &();

static PROVIDER: Mutex<CriticalSectionRawMutex, Cell<&'static dyn PageProvider>> = Mutex::new(Cell::new(NO_PAGES));

/// Install the build's pages, once at boot before a panel draws
pub fn install(provider: &'static dyn PageProvider) {
    PROVIDER.lock(|slot| slot.set(provider));
}

/// The provider in force, copied out so no lock is held while it runs
fn provider() -> &'static dyn PageProvider {
    PROVIDER.lock(Cell::get)
}

impl Page {
    /// Initial page shown by a panel: the storage page while the store is not saving, otherwise the
    /// first remaining page listed by the board.
    #[must_use]
    pub fn first(pages: &[Page]) -> Page {
        shown(pages).first().copied().unwrap_or(Page::Identity)
    }

    /// Return the next page in the board's list, wrapping to the first page
    #[must_use]
    pub fn next(self, pages: &[Page]) -> Page {
        let pages = shown(pages);
        match index_of(&pages, self) {
            Some(at) => pages[(at + 1) % pages.len()],
            None => self,
        }
    }

    /// Return the previous page in the board's list, wrapping to the last page
    #[must_use]
    pub fn previous(self, pages: &[Page]) -> Page {
        let pages = shown(pages);
        match index_of(&pages, self) {
            Some(at) => pages[(at + pages.len() - 1) % pages.len()],
            None => self,
        }
    }

    /// Whether the page is in the ring right now.
    /// The storage page is listed only while the store is not mounted, the clock page only once a source has set the
    /// clock this boot, and an added page only while its provider lists it.
    /// All other pages are always listed.
    fn listed(self) -> bool {
        match self {
            Page::Storage => !store_saving(),
            Page::Clock => clock_set(),
            Page::Ext(slot) => provider().listed(slot),
            _ => true,
        }
    }
}

/// One slot per page variant and added slot, so a board that lists each page once always fits
const PAGE_CAP: usize = 13;

/// The pages in the ring right now, in the board's order
type Ring = heapless::Vec<Page, PAGE_CAP>;

/// The board's list as the ring runs it: without the pages whose condition does not hold
fn shown(pages: &[Page]) -> Ring {
    let mut ring = Ring::new();
    for &page in pages {
        if page.listed() {
            let _ = ring.push(page);
        }
    }
    ring
}

/// Whether a source set this boot holds the clock, which lists the clock page.
/// A time kept across a restart from a checkpoint is behind by the restart itself, so the page waits for a source of
/// this boot.
fn clock_set() -> bool {
    engine::clock_source().is_fresh()
}

/// Whether the store accepts writes.
/// While it does, the storage page is removed from the ring and the warning band is removed from every other page.
fn store_saving() -> bool {
    matches!(
        crate::flash_store::mount_state_current(),
        Some(crate::flash_store::MountState::Mounted)
    )
}

/// Whether a long press on the storage page can request a format.
/// An unrecognised or unresponsive flash chip cannot be formatted.
fn store_offers_format() -> bool {
    use crate::flash_store::{MountState, Quarantine};
    match crate::flash_store::mount_state_current() {
        Some(MountState::NeedsFormat(_)) => true,
        Some(MountState::Quarantined(Quarantine::UnknownChip { .. })) | None => false,
        Some(MountState::Quarantined(_)) => true,
        Some(MountState::Mounted) => false,
    }
}

/// Return the page index, defaulting to zero if the page is absent.
/// Return `None` for an empty list.
fn index_of(pages: &[Page], page: Page) -> Option<usize> {
    if pages.is_empty() {
        return None;
    }
    Some(pages.iter().position(|&p| p == page).unwrap_or(0))
}

/// Node information supplied at startup and reused for each frame
#[derive(Clone, Copy)]
pub struct Info {
    pub node_name: &'static str,
    pub role: Role,
    pub freq_hz: u32,
    pub sf: u8,
    pub bw_hz: u32,
    /// Coding-rate denominator: 5 to 8 for rates 4/5 to 4/8
    pub cr_denom: u8,
    pub tx_power_dbm: i32,
    /// Node public key, of which the identity page shows the first three bytes, or the reason there is none
    pub address: Result<[u8; 32], IdentityFault>,
}

/// First three bytes of the node's public key in hex, or the reason there is none
pub fn address_text(address: &Result<[u8; 32], IdentityFault>) -> heapless::String<24> {
    let mut text = heapless::String::new();
    let _ = match address {
        Ok(key) => write!(text, "{}", mesh_core::hex::encode(&key[..3])),
        Err(fault) => text.write_str(fault.title()),
    };
    text
}

/// Snapshot of live readings
pub struct Live {
    pub counts: radio::PacketCounts,
    /// Signal of the last received packet: (RSSI in dBm, SNR in quarter-dB units).
    /// `None` before the first packet is received.
    pub last_rx: Option<(i8, i8)>,
    pub tx_queue: u8,
    pub noise_floor: Option<i16>,
    /// Total TX airtime since boot, in microseconds, counted when each transmission starts.
    /// Queued packets are excluded.
    pub tx_airtime_us: u64,
    #[cfg(feature = "net")]
    pub link: netcfg::Link,
    /// Battery voltage in millivolts
    pub batt_mv: Option<u16>,
    /// Battery percentage from the configured gauge curve or a fuel gauge, or `None` until an estimate is available
    pub batt_percent: Option<u8>,
    pub supply: PowerSource,
    pub power_mode: PowerMode,
    pub uptime_secs: u64,
    /// App messages archived while no phone was connected, counted from boot and decremented as the app drains them
    pub recv_waiting: u32,
    /// The newest adverts received, most recent first
    pub recent: heapless::Vec<RecentAdvert, RECENT_ADVERT_CAP>,
}

/// One advert received, for the Recent page
#[derive(Clone)]
pub struct RecentAdvert {
    /// The sender's key prefix, so a contact advertising again moves up rather than repeating
    key: [u8; 8],
    /// Advertised node name
    pub name: ContactName,
    /// Seconds of uptime when it arrived
    pub at_secs: u32,
    /// Route the advert frame took to the local node
    pub route: RxRoute,
    /// Receive SNR in quarter-dB
    pub snr: i8,
}

impl RecentAdvert {
    /// The sender's key prefix
    #[must_use]
    pub fn key(&self) -> &[u8; 8] {
        &self.key
    }
}

/// The newest adverts received, most recent first, written by the engine loop as each arrives
static RECENT: Mutex<CriticalSectionRawMutex, RefCell<heapless::Vec<RecentAdvert, RECENT_ADVERT_CAP>>> =
    Mutex::new(RefCell::new(heapless::Vec::new()));

/// Note a received advert for the Recent page.
/// A contact advertising again moves to the top, and the oldest entry is dropped once the list is full.
pub fn note_advert(public_key: &[u8; 32], name: &ContactName, at_secs: u32, route: RxRoute, snr: i8) {
    let key = engine::key_prefix(public_key);
    RECENT.lock(|recent| {
        let mut recent = recent.borrow_mut();
        if let Some(at) = recent.iter().position(|h| h.key == key) {
            recent.remove(at);
        } else if recent.is_full() {
            recent.pop();
        }
        let _ = recent.insert(
            0,
            RecentAdvert {
                key,
                name: name.clone(),
                at_secs,
                route,
                snr,
            },
        );
    });
}

/// Collect current readings
#[must_use]
pub fn gather(uptime_secs: u64) -> Live {
    Live {
        counts: radio::packet_counts_on(PRIMARY),
        last_rx: radio::last_rx_signal_on(PRIMARY),
        tx_queue: radio::tx_queue_len_on(PRIMARY),
        noise_floor: radio::noise_floor_dbm_on(PRIMARY),
        tx_airtime_us: engine::tx_airtime_us(),
        #[cfg(feature = "net")]
        link: netcfg::link(),
        batt_mv: battery::latest_mv(),
        // A fuel gauge records no curve estimate, so its percentage comes from the Battery Service level
        batt_percent: battery::snapshot().map(|s| s.percent()).or_else(battery::level),
        supply: power::effective_source(),
        power_mode: power::mode(),
        uptime_secs,
        recv_waiting: provider().waiting_for_app(),
        recent: RECENT.lock(|recent| recent.borrow().clone()),
    }
}

/// Display label for a node role on the identity page
fn role_word(role: Role) -> &'static str {
    match role {
        Role::None => "None",
        Role::Chat => "Chat",
        Role::Repeater => "Repeater",
        Role::Room => "Room",
        Role::Sensor => "Sensor",
        Role::Unknown(_) => "Unknown",
    }
}

/// Baseline position of the title
fn title_at<C: PixelColor>(style: &Style<C>, offset: Point) -> Point {
    offset + Point::new(style.left, style.title_baseline)
}

/// Baseline position of body row `i`, counted from zero
fn row_at<C: PixelColor>(style: &Style<C>, offset: Point, i: i32) -> Point {
    offset + Point::new(style.left, style.first_row + i * style.row_pitch)
}

/// Draw `page` into `d` using `style` and `place`. The markers show its position in `pages`.
/// The target may be a display driver, framebuffer or colour converter.
/// Return the text regions that need periodic redraws for scrolling.
///
/// A page missing from the ring, such as the storage page once the store mounts, draws as the first active page.
/// While the store is not mounted, every page except the storage page displays the warning band along the bottom edge,
/// and its rows stop above it.
///
/// # Errors
/// Returns any drawing error from the target.
pub fn draw<D, C>(
    page: Page,
    pages: &[Page],
    d: &mut D,
    style: &Style<C>,
    place: Placement,
    info: &Info,
    live: &Live,
) -> Result<Drawn, D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let listed = pages;
    let pages = shown(pages);
    let page = if pages.contains(&page) {
        page
    } else {
        Page::first(&pages)
    };
    let markers = markers_at(d, style, &pages);
    let size = d.bounding_box().size;
    let width = size.width as i32;
    let height = size.height as i32;
    // Leave room on the right when markers are arranged in a column
    let body_edge = match (style.markers, markers) {
        (Markers::Column, Some(left)) => left - MARKER_MARGIN,
        _ => width,
    };
    let state = crate::flash_store::mount_state_current();
    let words = crate::store_words::panel_words(state);
    // Omit the warning region on the storage page itself
    let banner = (page != Page::Storage && !words.banner.is_empty()).then_some(words.banner);
    let bottom = match banner {
        Some(_) => region_top(style, height),
        None => height,
    };
    let mut cur = Cursor {
        place,
        y: style.first_row,
        band: (body_edge - style.left).max(0) as u32,
        bottom,
        drawn: Drawn::default(),
    };
    // Use the current node name for the Identity page title so renames appear on the next draw
    let live_name = crate::node_name::get();
    let title = match page {
        Page::Identity if !live_name.is_empty() => Some(live_name.as_str()),
        _ => title_of(page, info),
    };
    if let Some(title) = title {
        draw_title(d, style, &mut cur, title, markers)?;
    }
    match page {
        Page::Storage => draw_storage(d, style, &mut cur, state, words.rows)?,
        Page::Identity => draw_identity(d, style, &mut cur, info, live)?,
        Page::Clock => draw_clock(d, style, &mut cur, body_edge)?,
        Page::Recent => draw_recent(d, style, &mut cur, live)?,
        Page::Traffic => traffic_rows(d, style, &mut cur, live)?,
        Page::Radio => {
            draw_radio(d, style, &mut cur, info, live)?;
            if !listed.contains(&Page::Traffic) {
                traffic_rows(d, style, &mut cur, live)?;
            }
        }
        #[cfg(feature = "net")]
        Page::Network => draw_network(d, style, &mut cur, live)?,
        Page::Power => draw_power(d, style, &mut cur, live)?,
        #[cfg(feature = "login")]
        Page::Access => draw_access(d, style, &mut cur)?,
        Page::Ext(slot) => {
            let mut rows = PageRows {
                d: &mut *d,
                style,
                cur: &mut cur,
                listed,
                drawn: Ok(()),
            };
            provider().rows(slot, &mut rows);
            rows.drawn?;
        }
    }
    if let Some(left) = markers {
        draw_marker(d, style, place.offset, &pages, page, left)?;
    }
    if let Some(line) = banner {
        draw_region(d, style, place.offset, bottom, line)?;
    }
    Ok(cur.drawn)
}

/// A provider's page being drawn, which stops drawing at the first error
struct PageRows<'a, D: DrawTarget<Color = C>, C: PixelColor> {
    d: &'a mut D,
    style: &'a Style<C>,
    cur: &'a mut Cursor,
    /// The board's list of pages
    listed: &'a [Page],
    drawn: Result<(), D::Error>,
}

impl<D: DrawTarget<Color = C>, C: PixelColor> Rows for PageRows<'_, D, C> {
    fn row(&mut self, s: &str, tone: Tone) {
        if self.drawn.is_ok() {
            self.drawn = row(self.d, self.style, self.cur, s, tone);
        }
    }

    fn pair(&mut self, left: (&str, Tone), right: (&str, Tone), widest: (&str, &str)) {
        if self.drawn.is_ok() {
            self.drawn = pair(self.d, self.style, self.cur, left, right, widest);
        }
    }

    fn lists(&self, page: Page) -> bool {
        self.listed.contains(&page)
    }
}

/// Return the top of the warning region, aligned to the body row pitch so that one body line plus
/// `REGION_PAD` above and below fits between it and `height`.
fn region_top<C: PixelColor>(style: &Style<C>, height: i32) -> i32 {
    let font = style.body;
    let rows_top = style.first_row - font.baseline as i32;
    let region = font.character_size.height as i32 + 2 * REGION_PAD;
    let rows = (height - rows_top - region).max(0) / style.row_pitch;
    rows_top + rows * style.row_pitch
}

/// Fill the display from `top` down in the fault ink and draw `line` across it in the page colour
fn draw_region<D, C>(d: &mut D, style: &Style<C>, offset: Point, top: i32, line: &str) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let size = d.bounding_box().size;
    let height = (size.height as i32 - top).max(0);
    Rectangle::new(offset + Point::new(0, top), Size::new(size.width, height as u32))
        .into_styled(PrimitiveStyle::with_fill(style.fault))
        .draw(d)?;
    let font = style.body;
    let baseline = top + (height - font.character_size.height as i32) / 2 + font.baseline as i32;
    text(
        d,
        offset + Point::new(style.left, baseline),
        MonoTextStyle::new(font, style.bg),
        line,
    )
}

/// The storage page: why the store is not saving, with the chip named where the part is the
/// problem, and how a format is confirmed where one resolves it.
/// A scrolling display with fewer rows than the page draws the two format rows as one row.
fn draw_storage<D, C>(
    d: &mut D,
    style: &Style<C>,
    cur: &mut Cursor,
    state: Option<crate::flash_store::MountState>,
    rows: &[&str],
) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    use crate::flash_store::{MountState, Quarantine};
    use crate::store_words::{FORMAT_LINE, FORMAT_ROWS};
    let chip = match state {
        Some(MountState::Quarantined(Quarantine::UnknownChip { jedec })) => Some(jedec),
        _ => None,
    };
    let needed = rows.len() + usize::from(chip.is_some());
    let join = style.fit == Fit::Scroll && needed as i32 > cur.rows_left(style) && rows.ends_with(&FORMAT_ROWS);
    for (i, line) in rows.iter().enumerate() {
        if join && i + FORMAT_ROWS.len() == rows.len() {
            row(d, style, cur, FORMAT_LINE, Tone::Fault)?;
            break;
        }
        row(d, style, cur, line, Tone::Fault)?;
    }
    if let Some(jedec) = chip {
        let mut l: Line = Line::new();
        let _ = write!(
            l,
            "Chip ID {:02X} {:02X} {:02X}",
            u32::from(jedec[0]),
            u32::from(jedec[1]),
            u32::from(jedec[2])
        );
        row(d, style, cur, &l, Tone::Fault)?;
    }
    Ok(())
}

/// Page title.
/// The Identity page uses the boot name when the live name is not seeded, and the Clock
/// page has no title.
fn title_of(page: Page, info: &Info) -> Option<&'static str> {
    Some(match page {
        Page::Storage => "Storage",
        Page::Identity => info.node_name,
        Page::Clock => return None,
        Page::Recent => "Recent",
        Page::Traffic => "Traffic",
        Page::Radio => "Radio",
        #[cfg(feature = "net")]
        Page::Network => "Network",
        Page::Power => "Power",
        #[cfg(feature = "login")]
        Page::Access => "Access",
        Page::Ext(slot) => provider().title(slot),
    })
}

/// Left edge of the page markers, or `None` when fewer than two pages are available
fn markers_at<D: Dimensions, C: PixelColor>(d: &D, style: &Style<C>, pages: &[Page]) -> Option<i32> {
    let count = pages.len() as i32;
    if count < 2 {
        return None;
    }
    let width = d.bounding_box().size.width as i32;
    Some(match style.markers {
        Markers::Row => width - MARKER_MARGIN - count * style.markers.pitch(),
        Markers::Column => width - MARKER_MARGIN - style.markers.size() as i32,
    })
}

/// Draw the title to the left of the page markers, scrolling or wrapping if necessary.
/// Additional title lines shift the body rows down.
fn draw_title<D, C>(
    d: &mut D,
    style: &Style<C>,
    cur: &mut Cursor,
    title: &str,
    markers: Option<i32>,
) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let at = title_at(style, cur.place.offset);
    let edge = match markers {
        Some(left) => left - MARKER_MARGIN,
        None => d.bounding_box().size.width as i32,
    };
    let band = RowBounds {
        width: (edge - style.left).max(0) as u32,
        step: style.title.character_size.height as i32,
        now_ms: cur.place.now_ms,
        bottom: cur.place.offset.y + cur.bottom,
    };
    let fitted = text_fit(d, at, style.title_style(), title, band, style.fit)?;
    if fitted.moving {
        cur.moved(style.title, at.y);
    }
    cur.drawn.lines_used += fitted.lines;
    cur.y += (i32::from(fitted.lines) - 1) * band.step;
    Ok(())
}

/// Draw one line of text with its baseline at `p`.
///
/// # Errors
/// Returns any drawing error from the target.
pub fn text<D, C>(d: &mut D, p: Point, style: MonoTextStyle<'static, C>, s: &str) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    Text::new(s, p, style).draw(d)?;
    Ok(())
}

/// Draw one marker per page from the title row, along it or down the right edge.
/// The first marker is centred half a title height above the title baseline.
fn draw_marker<D, C>(
    d: &mut D,
    style: &Style<C>,
    offset: Point,
    pages: &[Page],
    page: Page,
    left: i32,
) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let count = pages.len() as i32;
    let shown = index_of(pages, page).unwrap_or(0) as i32;
    let half_title = style.title.character_size.height as i32 / 2;
    let size = style.markers.size();
    let top = style.title_baseline - half_title - size as i32 / 2;
    let step = match style.markers {
        Markers::Row => Point::new(style.markers.pitch(), 0),
        Markers::Column => Point::new(0, style.markers.pitch()),
    };
    for i in 0..count {
        let square = Rectangle::new(offset + Point::new(left, top) + step * i, Size::new(size, size));
        match style.markers {
            _ if i == shown => d.fill_solid(&square, style.accent)?,
            // The centre pixel of the 3 px square
            Markers::Row => d.fill_solid(&square.offset(-1), style.accent)?,
            Markers::Column => square
                .into_styled(PrimitiveStyle::with_stroke(style.accent, 1))
                .draw(d)?,
        }
    }
    Ok(())
}

/// Draw the address, role, radio settings and firmware version below the node name, with the
/// messages waiting for the phone in a second column beside a chat node's address.
fn draw_identity<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, info: &Info, live: &Live) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let mut l: Line = Line::new();
    let first = cur.y;
    // Omit the role label for chat nodes and show only the address
    if info.role == Role::Chat {
        let _ = l.push_str(&address_text(&info.address));
    } else {
        let _ = write!(l, "{}  {}", role_word(info.role), address_text(&info.address));
    }
    let tone = if info.address.is_ok() { Tone::Normal } else { Tone::Fault };
    row(d, style, cur, &l, tone)?;
    // Only a chat node with an identity serves a phone, and only its address row leaves the column room
    if info.role == Role::Chat && info.address.is_ok() {
        l.clear();
        let _ = write!(l, "recv: {}", live.recv_waiting);
        let tone = if live.recv_waiting > 0 { Tone::Warning } else { Tone::Normal };
        let at = cur.place.offset + Point::new(style.left + cur.band as i32 / 2, first);
        text(d, at, style.tone_style(tone), &l)?;
    }
    l.clear();
    let _ = write!(
        l,
        "{}.{:03} MHz",
        info.freq_hz / 1_000_000,
        (info.freq_hz % 1_000_000) / 1000
    );
    row(d, style, cur, &l, Tone::Normal)?;
    l.clear();
    let _ = write!(l, "SF{} BW{}", u32::from(info.sf), BandwidthKhz(info.bw_hz));
    row(d, style, cur, &l, Tone::Normal)?;
    l.clear();
    let _ = write!(l, "fw {}", FIRMWARE_VERSION_NUMBER);
    row(d, style, cur, &l, Tone::Normal)
}

/// Height difference in pixels between the big font cell and the title font cell, used to shift lower lines down
fn big_drop<C: PixelColor>(style: &Style<C>) -> i32 {
    (style.big.character_size.height as i32 - style.title.character_size.height as i32).max(0)
}

/// Draw the time in the big font over the weekday and date, centred in the area left of the
/// markers and above the warning band, in local time when a timezone offset is set.
fn draw_clock<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, right: i32) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let (big, body) = (style.big, style.body);
    let centred = |font: &MonoFont<'_>, s: &str| (right - text_width(font, s) as i32).max(0) / 2;
    // Listed only once a source holds the clock
    let Some(unix) = engine::seeded_wall_clock_unix() else {
        return Ok(());
    };
    let local = i64::from(unix) + i64::from(crate::tz::offset_at(unix).secs);
    let (year, month, day, hour, minute, second) = mesh_core::civil::utc_fields_from_unix(local);
    // Baseline to baseline, as from the title to the first body row, plus the big font's extra height
    let step = style.first_row - style.title_baseline + big_drop(style);
    let height = big.baseline as i32 + step - body.baseline as i32 + body.character_size.height as i32;
    let time_y = (cur.bottom - height).max(0) / 2 + big.baseline as i32;
    let mut l: Line = Line::new();
    let _ = write!(l, "{hour:02}:{minute:02}:{second:02}");
    let at = Point::new(centred(big, &l), time_y);
    text(d, cur.place.offset + at, style.big_style(), &l)?;
    l.clear();
    let weekday = mesh_core::civil::weekday_abbr(local.div_euclid(86_400));
    let _ = write!(l, "{weekday} {year:04}-{month:02}-{day:02}");
    let at = Point::new(centred(body, &l), time_y + step);
    cur.drawn.lines_used += 2;
    text(d, cur.place.offset + at, style.body_style(), &l)
}

/// List the newest adverts received, each name with its SNR, hop count and age at the row's end, as many rows as the
/// display fits.
fn draw_recent<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, live: &Live) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    if live.recent.is_empty() {
        return row(d, style, cur, "No adverts heard", Tone::Normal);
    }
    let mut end: Line = Line::new();
    for advert in &live.recent {
        if !fits(d, style, cur) {
            break;
        }
        end.clear();
        let _ = write!(end, "{:+}dB ", i32::from(advert.snr) / 4);
        let _ = match advert.route {
            RxRoute::Flood { hops, .. } => write!(end, "{hops}hop "),
            RxRoute::Direct => write!(end, "dir "),
        };
        fmt_age(&mut end, live.uptime_secs.saturating_sub(u64::from(advert.at_secs)));
        let tail = text_width(style.body, &end);
        let at = cur.place.offset + Point::new(style.left + cur.band as i32 - tail as i32, cur.y);
        text(d, at, style.body_style(), &end)?;
        // The name has the row up to a glyph's gap before its age
        let name_band = cur.band.saturating_sub(tail + style.body.character_size.width);
        let name = core::str::from_utf8(&advert.name).unwrap_or("?");
        row_in(d, style, cur, name, Tone::Normal, name_band)?;
    }
    Ok(())
}

/// Whether one more body row fits within the display height, including descenders
fn fits<D: Dimensions, C: PixelColor>(d: &D, style: &Style<C>, cur: &Cursor) -> bool {
    let descent = (style.body.character_size.height - style.body.baseline) as i32;
    cur.place.offset.y + cur.y + descent <= d.bounding_box().size.height as i32
}

/// Format how long ago in one unit: seconds under a minute, then minutes, hours and days
fn fmt_age(l: &mut Line, secs: u64) {
    let _ = if secs < 60 {
        write!(l, "{secs}s")
    } else if secs < 3600 {
        write!(l, "{}m", secs / 60)
    } else if secs < 86_400 {
        write!(l, "{}h", secs / 3600)
    } else {
        write!(l, "{}d", secs / 86_400)
    };
}

/// Draw radio settings, TX power and airtime
fn draw_radio<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, info: &Info, live: &Live) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let mut l: Line = Line::new();
    let _ = write!(
        l,
        "{}.{:03} SF{} BW{} CR{}",
        info.freq_hz / 1_000_000,
        (info.freq_hz % 1_000_000) / 1000,
        u32::from(info.sf),
        BandwidthKhz(info.bw_hz),
        u32::from(info.cr_denom)
    );
    row(d, style, cur, &l, Tone::Normal)?;
    l.clear();
    let air_ms = live.tx_airtime_us / 1000;
    let _ = write!(
        l,
        "TX {} dBm  Air {}.{} s",
        info.tx_power_dbm,
        air_ms / 1000,
        (air_ms % 1000) / 100
    );
    row(d, style, cur, &l, Tone::Normal)
}

/// Draw the traffic rows shared by the Traffic and Radio pages.
/// The signal and the queue figures each share one row with their second figure as a column where both fit, and
/// otherwise run on as one row.
fn traffic_rows<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, live: &Live) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let c = &live.counts;
    let mut l: Line = Line::new();
    let mut r: Line = Line::new();
    // Show RX before TX, with flood before direct counts, matching the status block
    let _ = write!(l, "RX {} fl {} dir", c.rx_flood, c.rx_direct);
    row(d, style, cur, &l, Tone::Normal)?;
    l.clear();
    let _ = write!(l, "TX {} fl {} dir", c.tx_flood, c.tx_direct);
    row(d, style, cur, &l, Tone::Normal)?;
    l.clear();
    match live.last_rx {
        // Convert SNR from quarter-dB units to whole dB, truncating toward zero
        Some((rssi, snr_q4)) => {
            let _ = write!(l, "RSSI {}", i32::from(rssi));
            let _ = write!(r, "SNR {}", i32::from(snr_q4) / 4);
            split_or_join(d, style, cur, &mut l, &r, ("RSSI -120", "SNR -20"))?;
        }
        None => row(d, style, cur, "No packets received", Tone::Normal)?,
    }
    l.clear();
    r.clear();
    let _ = write!(l, "Q{}", u32::from(live.tx_queue));
    let mut widest = "Q12";
    if let Some(nf) = live.noise_floor {
        let _ = write!(l, " NF {}", i32::from(nf));
        widest = "Q12 NF -115";
    }
    let _ = write!(r, "err {}", c.rx_errors);
    split_or_join(d, style, cur, &mut l, &r, (widest, "err 99"))
}

/// Draw `left` and `right` as two columns of one row where `widest.0` and `widest.1` fit their halves of the band,
/// otherwise as one row with `right` appended to `left`.
fn split_or_join<D, C>(
    d: &mut D,
    style: &Style<C>,
    cur: &mut Cursor,
    left: &mut Line,
    right: &str,
    widest: (&str, &str),
) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    if pairs(style, cur, widest.0, widest.1) {
        return columns(d, style, cur, (left.as_str(), Tone::Normal), (right, Tone::Normal));
    }
    let _ = write!(left, " {right}");
    row(d, style, cur, left, Tone::Normal)
}

#[cfg(feature = "net")]
fn draw_network<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, live: &Live) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    use netcfg::LinkState;
    let tone = match live.link.state {
        LinkState::Off => Tone::Normal,
        LinkState::Connecting | LinkState::Joined => Tone::Warning,
        LinkState::Up => Tone::Good,
        LinkState::Failed => Tone::Fault,
    };
    row(d, style, cur, live.link.state.word(), tone)?;
    let mut l: Line = Line::new();
    match live.link.address {
        Some(a) => {
            let _ = write!(
                l,
                "{}.{}.{}.{}",
                u32::from(a[0]),
                u32::from(a[1]),
                u32::from(a[2]),
                u32::from(a[3])
            );
        }
        None => {
            let _ = write!(l, "No IP address");
        }
    }
    row(d, style, cur, &l, Tone::Normal)?;
    let Some(uplink) = UPLINK_ROW.lock(Cell::get) else {
        return Ok(());
    };
    l.clear();
    uplink(&mut l);
    row(d, style, cur, &l, Tone::Normal)
}

fn draw_power<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor, live: &Live) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let mut l: Line = Line::new();
    // Use the gauge's percentage estimate based on the battery curve.
    // Show only millivolts until the estimate is available.
    let tone = match (live.batt_mv, live.batt_percent) {
        (None, _) => {
            let _ = write!(l, "Battery unavailable");
            Tone::Fault
        }
        (Some(mv), Some(percent)) => {
            let _ = write!(l, "Batt {} mV {}%", u32::from(mv), u32::from(percent));
            Tone::Normal
        }
        (Some(mv), None) => {
            let _ = write!(l, "Batt {} mV", u32::from(mv));
            Tone::Normal
        }
    };
    row(d, style, cur, &l, tone)?;
    // Show USB power when the board cannot distinguish charging from a full battery
    let (supply, tone) = match live.supply {
        PowerSource::Battery => ("Supply: battery", Tone::Normal),
        PowerSource::Charging => ("Supply: charging", Tone::Good),
        PowerSource::Plugged => ("Supply: USB", Tone::Normal),
        PowerSource::Unknown => ("Supply: unknown", Tone::Warning),
    };
    row(d, style, cur, supply, tone)?;
    let mode = match live.power_mode {
        PowerMode::Full => "Mode: full",
        PowerMode::Battery => "Mode: battery",
        PowerMode::SleepListen => "Mode: sleep-listen",
    };
    row(d, style, cur, mode, Tone::Normal)?;
    l.clear();
    fmt_uptime(&mut l, live.uptime_secs);
    row(d, style, cur, &l, Tone::Normal)
}

/// Display the current admin, guest and read-only passwords, or "not set" when absent
#[cfg(feature = "login")]
fn draw_access<D, C>(d: &mut D, style: &Style<C>, cur: &mut Cursor) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    // Read current passwords so console changes appear on the next redraw
    let current = crate::login::current();
    let mut l: Line = Line::new();
    let _ = write!(l, "Admin: {}", crate::login::label(&current.admin));
    row(d, style, cur, &l, Tone::Normal)?;
    l.clear();
    let _ = write!(l, "Guest: {}", crate::login::label(&current.guest));
    row(d, style, cur, &l, Tone::Normal)?;
    l.clear();
    let _ = write!(l, "Read-only: {}", crate::login::label(&current.ro));
    row(d, style, cur, &l, Tone::Normal)
}

/// Format uptime as days and hours, hours and minutes, or minutes only
pub fn fmt_uptime(l: &mut Line, secs: u64) {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3600, (secs % 3600) / 60);
    let _ = if d > 0 {
        write!(l, "Up {d}d {h}h")
    } else if h > 0 {
        write!(l, "Up {h}h {m}m")
    } else {
        write!(l, "Up {m}m")
    };
}

/// Show a full-screen pairing passkey for the phone to enter, drawn while pairing runs and
/// outranking the status page.
/// Formatted as six zero-padded digits to match the phone prompt.
/// The heading and the passkey are set in the big font, with the heading's top at the title's top.
///
/// # Errors
/// Returns any drawing error from the target.
pub fn draw_passkey_prompt<D, C>(d: &mut D, style: &Style<C>, offset: Point, passkey: u32) -> Result<(), D::Error>
where
    C: PixelColor,
    D: DrawTarget<Color = C>,
{
    let (big, title, body) = (style.big, style.title, style.body);
    let heading = title_at(style, offset) + Point::new(0, big.baseline as i32 - title.baseline as i32);
    text(d, heading, style.big_style(), "Pairing")?;
    let prompt = row_at(style, offset, 0) + Point::new(0, big_drop(style));
    text(d, prompt, style.body_style(), "Enter on your phone:")?;
    let mut code: Line = Line::new();
    let _ = write!(code, "{passkey:06}");
    // Position the passkey below the prompt using the title-to-body spacing
    let below = style.first_row - style.title_baseline + big.baseline as i32 - body.baseline as i32;
    text(d, prompt + Point::new(0, below), style.big_style(), &code)
}

/// Result of a status-page long press, with the action run here and rendering left to the board
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LongPress {
    /// The storage page confirmed a format.
    /// The board draws its formatting page first and then runs `flash_store::erase_stores`, so the erase and
    /// subsequent reset do not interrupt a display refresh, and holds that page on success until the reset completes.
    Format,
    /// A zero-hop advert was requested from the Identity page
    Advert,
    /// An added page acted, so redraw it for the new state
    Ext,
    /// The power-off request was accepted, so the board should display its shutdown screen
    PoweringOff,
    /// Power-off was requested but is unavailable in this build
    PowerUnavailable,
    /// The page has no long-press action
    None,
}

/// Handle a long press and return the action for the board to display.
/// The storage page confirms the format it names, which the board runs once its formatting page is
/// drawn.
/// Identity requests a zero-hop advert if a command sender is available, an added page acts
/// through its provider, and Power requests shutdown.
pub fn long_press(page: Page, cmds: Option<&crate::CompanionCmdSender>) -> LongPress {
    match page {
        Page::Storage => {
            if store_offers_format() {
                LongPress::Format
            } else {
                LongPress::None
            }
        }
        Page::Identity => match cmds {
            Some(cmds) => {
                let _ = cmds.try_send(Command::AdvertiseLocal);
                LongPress::Advert
            }
            None => LongPress::None,
        },
        Page::Ext(slot) => {
            if provider().long_press(slot) {
                LongPress::Ext
            } else {
                LongPress::None
            }
        }
        Page::Power => {
            if power::request_power_off() {
                LongPress::PoweringOff
            } else {
                LongPress::PowerUnavailable
            }
        }
        _ => LongPress::None,
    }
}
