//! Lit-panel policy run by every status-page board: one loop over a [`LitPanel`], the board's [`Buttons`] and a
//! [`Policy`] of its timings.
//!
//! The panel opens lit on the first page in the ring, and the button press that started the boot is ignored until
//! released.
//! Presses are debounced and act on release: a short press advances to the next page, and a long press on an eligible
//! page triggers that page's action.
//! Pressing a button while the display is off wakes it on the last shown page.
//! Readings update once per second, and rows wider than their band scroll at 20 Hz while redrawing only the changed
//! bands.
//! The display turns off once idle, dimming halfway first when the policy defines contrast levels, and wakes on a
//! pairing passkey, a link edge or a focus request where the board's [`PanelHooks`] report them.
//! A lit panel allocates its framebuffers on wake and releases them when turning off.
//!
//! Power off turns the display off through [`request_dark`] and waits for it with [`wait_dark`], since System OFF
//! latches the rail and the backlight as driven.

use alloc::vec::Vec;

use embassy_futures::select::{Either, Either3, Either4, select, select3, select4};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Instant, Timer};
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_hal::digital::{InputPin, OutputPin};
use embedded_hal_async::delay::DelayNs;
use embedded_hal_async::digital::Wait;
use embedded_hal_async::i2c::I2c;
use ssd1306::Ssd1306;

use crate::CompanionCmdSender;
use crate::power::SleepGate;
use crate::status_pages::{self, Drawn, Info, Live, LongPress, Page, Placement, Style, gather};

/// Redraw interval (20 Hz) for scrolling text bands
const MARQUEE_TICK: Duration = Duration::from_millis(50);
/// Time the power-off frame is visible before the display turns off for sleep
pub const POWER_OFF_HOLD: Duration = Duration::from_millis(800);

/// Interval between image shifts to reduce OLED burn-in
const BURN_IN_STEP_MS: u64 = 3 * 60 * 1000;

/// Four image offsets, applied in order to reduce burn-in
const BURN_IN_OFFSETS: [Point; 4] = [Point::new(0, 0), Point::new(2, 0), Point::new(2, 2), Point::new(0, 2)];

/// Image offset for `now_ms`, cycling through the burn-in positions
#[must_use]
pub fn burn_in_offset(now_ms: u64) -> Point {
    let step = (now_ms / BURN_IN_STEP_MS) % BURN_IN_OFFSETS.len() as u64;
    BURN_IN_OFFSETS[step as usize]
}

/// Display brightness states during inactivity: full, dim, then blank
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Light {
    Lit,
    Dim,
    Blank,
}

/// Choose brightness from the idle duration: dim halfway to the screen-off timeout and blank at the timeout.
/// A zero timeout keeps the display fully lit.
#[must_use]
pub fn light_for(idle_ms: u64, screen_off_ms: u64) -> Light {
    if screen_off_ms == 0 {
        Light::Lit
    } else if idle_ms >= screen_off_ms {
        Light::Blank
    } else if idle_ms >= screen_off_ms / 2 {
        Light::Dim
    } else {
        Light::Lit
    }
}

/// Contrast levels for a display that dims before turning off
#[derive(Clone, Copy)]
pub struct Contrast {
    pub lit: u8,
    pub dim: u8,
}

/// Effect of a pairing passkey on the panel
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pairing {
    /// Nothing, for a build with no phone to pair
    Off,
    /// A passkey appearing or clearing lights the panel and restarts its idle clock, and the passkey outranks the page
    /// while it shows.
    Wake,
    /// As `Wake`, and the panel is also lit for as long as the passkey shows
    Hold,
}

/// One board's panel: its look, its page ring and its timings
pub struct Policy<C: PixelColor + 'static> {
    pub style: &'static Style<C>,
    /// Status pages in button order
    pub pages: &'static [Page],
    /// Debounce before a press is read again
    pub settle: Duration,
    /// Whether a press already released when `settle` ends still counts as a short press, where otherwise it is dropped
    /// as a bounce.
    pub tap_within_settle: bool,
    /// Time a button that arms a hold stays pressed before the page acts
    pub long_press: Duration,
    /// Inactivity timeout before the display turns off
    pub dark_after: Duration,
    /// Contrast levels for dimming halfway to screen-off, or `None` for full brightness until turning off
    pub contrast: Option<Contrast>,
    /// Shift the image through [`burn_in_offset`]
    pub burn_in: bool,
    /// Scroll rows that exceed the available width
    pub marquee: bool,
    /// Keep the panel lit while the storage page leads the ring
    pub storage_holds_lit: bool,
    /// Step the pages this often while lit and no button is armed
    pub auto_advance: Option<Duration>,
    pub pairing: Pairing,
    /// Restart the node's idle clock on each press, for a board whose power mode follows its input
    pub note_activity: bool,
    /// The action a hold takes on a page, returning the frame the panel shows for it
    pub hold: fn(Page, &CompanionCmdSender) -> LongPress,
    /// Baselines of a message frame's title and of the line below it
    pub message: (Point, Point),
}

/// Additions a build makes to the lit panel: a phone pairing over its link and the link edges that light the panel.
/// Every method defaults to a build with no phone to pair.
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait PanelHooks {
    /// The passkey a pairing phone must enter, while one shows
    fn passkey(&self) -> Option<u32> {
        None
    }

    /// Resolve when a passkey appears or clears
    fn pairing_changed(&self) -> impl Future<Output = ()> {
        core::future::pending::<()>()
    }

    /// Resolve on a link edge, which lights the panel
    fn link_edge(&self) -> impl Future<Output = ()> {
        core::future::pending::<()>()
    }

    /// Resolve with a page to light the panel on
    fn focus(&self) -> impl Future<Output = Page> {
        core::future::pending()
    }

    /// Default page opened by a long press when the current page defines no hold action
    fn hold_opens(&self) -> Option<Page> {
        None
    }
}

/// A panel with no phone to pair
pub struct NoHooks;

impl PanelHooks for NoHooks {}

/// Display driver controlled by the status-panel loop
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait LitPanel {
    type Color: PixelColor + 'static;
    type Canvas: DrawTarget<Color = Self::Color>;

    /// Allocate framebuffers and initialize the controller before turning on the display.
    /// Return `false` if allocation fails.
    async fn light(&mut self) -> bool;

    /// Target canvas for the next frame while the display is lit
    fn canvas(&mut self) -> Option<&mut Self::Canvas>;

    /// Flush the full canvas and turn on the display
    async fn show(&mut self);

    /// Flush `height` rows of the canvas starting at row `y`
    async fn show_region(&mut self, y: u16, height: u16);

    /// Set the panel's drive level, on a panel that has one
    async fn set_contrast(&mut self, _contrast: u8) {}

    /// Blank the display, switch off its rail and release the buffers
    async fn dark(&mut self);
}

/// Direction in which a press steps the pages
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Next,
    Previous,
}

/// The panel's input. Every button reads low while pressed
#[allow(async_fn_in_trait, reason = "one implementor per board, never boxed")]
pub trait Buttons {
    /// Resolve once a button reads pressed, naming the way it steps
    async fn pressed(&mut self) -> Step;

    /// Whether the button behind `step` still reads pressed
    fn held(&mut self, step: Step) -> bool;

    /// Resolve once the button behind `step` reads released
    async fn released(&mut self, step: Step);

    /// Whether a hold on the button behind `step` acts on the page
    fn arms_hold(&self, step: Step) -> bool;

    /// Resolve once every button reads released
    async fn all_released(&mut self);

    /// Whether a button is wired and taking presses, which ends the policy's auto-advance
    fn armed(&self) -> bool;
}

/// A panel with no button, which only the policy's auto-advance and wake edges move
pub struct NoButtons;

impl Buttons for NoButtons {
    fn pressed(&mut self) -> impl Future<Output = Step> {
        core::future::pending()
    }

    fn held(&mut self, _step: Step) -> bool {
        false
    }

    async fn released(&mut self, _step: Step) {}

    fn arms_hold(&self, _step: Step) -> bool {
        false
    }

    async fn all_released(&mut self) {}

    fn armed(&self) -> bool {
        false
    }
}

/// One button: a short press steps to the next page, and a hold acts on the page
pub struct OneButton<P> {
    pin: P,
    /// While the MCU may sleep, an edge cannot wake it, so the press is armed on the level
    gate: Option<SleepGate>,
}

impl<P: Wait + InputPin> OneButton<P> {
    /// A button armed on its level
    #[must_use]
    pub fn new(pin: P) -> OneButton<P> {
        OneButton { pin, gate: None }
    }

    /// A button armed on its falling edge while the MCU is awake, and on its level with wake enabled while it may
    /// sleep.
    #[must_use]
    pub fn with_sleep_gate(pin: P, gate: SleepGate) -> OneButton<P> {
        OneButton { pin, gate: Some(gate) }
    }
}

impl<P: Wait + InputPin> Buttons for OneButton<P> {
    async fn pressed(&mut self) -> Step {
        match &mut self.gate {
            None => {
                let _ = self.pin.wait_for_low().await;
            }
            Some(gate) => {
                if let Either::Second(()) = select(self.pin.wait_for_falling_edge(), gate.wait_may_sleep()).await {
                    let _ = self.pin.wait_for_low().await;
                }
            }
        }
        Step::Next
    }

    fn held(&mut self, _step: Step) -> bool {
        self.pin.is_low().unwrap_or(false)
    }

    async fn released(&mut self, _step: Step) {
        let _ = self.pin.wait_for_high().await;
    }

    fn arms_hold(&self, _step: Step) -> bool {
        true
    }

    async fn all_released(&mut self) {
        let _ = self.pin.wait_for_high().await;
    }

    fn armed(&self) -> bool {
        true
    }
}

/// A previous and a next button. Only the previous one arms a hold
pub struct TwoButtons<P> {
    previous: P,
    next: P,
}

impl<P: Wait + InputPin> TwoButtons<P> {
    #[must_use]
    pub fn new(previous: P, next: P) -> TwoButtons<P> {
        TwoButtons { previous, next }
    }

    fn pin(&mut self, step: Step) -> &mut P {
        match step {
            Step::Next => &mut self.next,
            Step::Previous => &mut self.previous,
        }
    }
}

impl<P: Wait + InputPin> Buttons for TwoButtons<P> {
    async fn pressed(&mut self) -> Step {
        // Wait on the pin level rather than an edge, so presses during display flushes register
        match select(self.previous.wait_for_low(), self.next.wait_for_low()).await {
            Either::First(_) => Step::Previous,
            Either::Second(_) => Step::Next,
        }
    }

    fn held(&mut self, step: Step) -> bool {
        self.pin(step).is_low().unwrap_or(false)
    }

    async fn released(&mut self, step: Step) {
        let _ = self.pin(step).wait_for_high().await;
    }

    fn arms_hold(&self, step: Step) -> bool {
        step == Step::Previous
    }

    async fn all_released(&mut self) {
        let _ = self.previous.wait_for_high().await;
        let _ = self.next.wait_for_high().await;
    }

    fn armed(&self) -> bool {
        true
    }
}

/// The supply a panel is lit from, for a board that switches one
pub trait Rail {
    fn up(&self);
    fn down(&self);
}

/// A panel on a supply nothing switches
impl Rail for () {
    fn up(&self) {}
    fn down(&self) {}
}

/// An SSD1306 lit from `rail`, drawn in its own page image.
/// Going dark sends `DISPLAYOFF` and drops the rail, so lighting runs the whole init again, since a cut rail loses the
/// registers.
pub struct Oled<I2C, RST, DELAY, R> {
    panel: Ssd1306<I2C, RST, DELAY>,
    rail: R,
}

impl<I2C, RST, DELAY, R> Oled<I2C, RST, DELAY, R> {
    #[must_use]
    pub fn new(panel: Ssd1306<I2C, RST, DELAY>, rail: R) -> Oled<I2C, RST, DELAY, R> {
        Oled { panel, rail }
    }
}

impl<I2C: I2c, RST: OutputPin, DELAY: DelayNs, R: Rail> LitPanel for Oled<I2C, RST, DELAY, R> {
    type Color = BinaryColor;
    type Canvas = Ssd1306<I2C, RST, DELAY>;

    async fn light(&mut self) -> bool {
        self.rail.up();
        let _ = self.panel.init().await;
        true
    }

    fn canvas(&mut self) -> Option<&mut Self::Canvas> {
        Some(&mut self.panel)
    }

    async fn show(&mut self) {
        let _ = self.panel.flush().await;
    }

    async fn show_region(&mut self, _y: u16, _height: u16) {
        let _ = self.panel.flush().await;
    }

    async fn set_contrast(&mut self, contrast: u8) {
        let _ = self.panel.set_contrast(contrast).await;
    }

    async fn dark(&mut self) {
        let _ = self.panel.sleep().await;
        self.rail.down();
    }
}

/// Allocate a buffer of `len` bytes, or return `None` if allocation fails
#[must_use]
pub fn claim_chunk(len: usize) -> Option<Vec<u8>> {
    let mut chunk = Vec::new();
    chunk.try_reserve_exact(len).ok()?;
    chunk.resize(len, 0);
    Some(chunk)
}

/// The power-off task's request to blank the panel, since System OFF latches the rail and the backlight as driven
static POWER_OFF: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Raised once the panel is dark for the sleep
static DARK: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Signal the panel to show the power-off frame and then turn off for good
pub fn request_dark() {
    POWER_OFF.signal(());
}

/// Resolves once the panel is dark after [`request_dark`]
pub fn wait_dark() -> impl Future<Output = ()> {
    DARK.wait()
}

/// Resolves on [`request_dark`], for a panel loop other than [`run`].
/// The loop shows [`power_off_rows`] for [`POWER_OFF_HOLD`], turns the panel off, calls [`note_dark`], and draws no
/// further frame.
pub fn dark_requested() -> impl Future<Output = ()> {
    POWER_OFF.wait()
}

/// Resolve [`wait_dark`]
pub fn note_dark() {
    DARK.signal(());
}

/// Source of a frame: the page, the readings behind it, and when its bands started moving
struct Shown {
    page: Page,
    /// Refreshed on the redraw cadence, so a marquee tick redraws from readings already taken
    live: Live,
    /// Restarted when the panel lights and when the page changes
    band_start: Instant,
    /// When the page last changed, which the auto-advance counts from
    paged_at: Instant,
}

/// Run the panel until the node powers off.
/// The board's task wraps this with its own panel and buttons, and `hooks` shows a pairing passkey and lights the panel
/// on each link edge.
pub async fn run<P: LitPanel, B: Buttons, H: PanelHooks>(
    mut panel: P,
    mut buttons: B,
    p: &Policy<P::Color>,
    info: Info,
    cmds: CompanionCmdSender,
    hooks: H,
) -> ! {
    let hooks = &hooks;
    let now = Instant::now();
    let mut shown = Shown {
        page: Page::first(p.pages),
        live: gather(now.as_secs()),
        band_start: now,
        paged_at: now,
    };
    let mut last_active = now;
    let mut gathered = now;
    let mut lit = false;
    let mut drawn = present(&mut panel, p, hooks, &info, &shown, &mut lit, Light::Lit, true)
        .await
        .unwrap_or_default();
    // The wake or DFU press that started this boot may still be held, so wait it out before a press counts
    or_power_off(buttons.all_released(), &mut panel, p, lit).await;

    loop {
        let due = lit.then(|| next_frame(p, &drawn, Instant::now()));
        let mut woke = false;
        let press = match select4(buttons.pressed(), at(due), POWER_OFF.wait(), wake_edge(p, hooks)).await {
            Either4::First(step) => Some(step),
            Either4::Second(()) => None,
            Either4::Third(()) => dark_for_power_off(&mut panel, p, lit).await,
            Either4::Fourth(focus) => {
                woke = true;
                if let Some(page) = focus {
                    shown.page = page;
                    shown.band_start = Instant::now();
                    shown.paged_at = shown.band_start;
                }
                None
            }
        };

        let mut paged = false;
        // A passkey, a link edge or a focus request: light the panel, redraw it whole, and restart its idle clock
        if woke {
            activity(p);
            last_active = Instant::now();
            paged = true;
        }
        if let Some(step) = press {
            Timer::after(p.settle).await;
            let bounced = !buttons.held(step);
            if bounced && !p.tap_within_settle {
                continue;
            }
            activity(p);
            let mut held = false;
            let opens = if buttons.arms_hold(step) {
                None
            } else {
                hooks.hold_opens()
            };
            if !lit {
                // A press on a dark panel only lights it, and a hold there is still only a light
                if !bounced {
                    or_power_off(buttons.released(step), &mut panel, p, lit).await;
                }
            } else {
                // Acting on release means the button reads released before the loop re-arms, so a quick second tap is
                // caught rather than swallowed.
                held = if bounced {
                    false
                } else if buttons.arms_hold(step) || opens.is_some() {
                    let release = select(buttons.released(step), Timer::after(p.long_press));
                    matches!(or_power_off(release, &mut panel, p, lit).await, Either::Second(()))
                } else {
                    or_power_off(buttons.released(step), &mut panel, p, lit).await;
                    false
                };
                if !held {
                    shown.page = match step {
                        Step::Next => shown.page.next(p.pages),
                        Step::Previous => shown.page.previous(p.pages),
                    };
                    shown.band_start = Instant::now();
                    shown.paged_at = shown.band_start;
                    paged = true;
                }
            }
            if held && let Some(page) = opens {
                // A long enough hold opens its page on release, in place of the step a short press takes
                or_power_off(buttons.released(step), &mut panel, p, lit).await;
                shown.page = page;
                shown.band_start = Instant::now();
                shown.paged_at = shown.band_start;
                paged = true;
            } else if held {
                // The hold acts as soon as it is long enough, and the release it then waits for does not also step the
                // page.
                let acted = act_on_hold(&mut panel, p, hooks, &mut lit, &info, &shown, &cmds).await;
                let any = acted.is_some();
                match acted {
                    Some(Acted::Page(after)) => {
                        drawn = follow_until_released(
                            &mut panel,
                            &mut buttons,
                            step,
                            p,
                            hooks,
                            &info,
                            &mut shown,
                            &mut lit,
                        )
                        .await
                        .unwrap_or(after);
                    }
                    Some(Acted::Message(after)) => {
                        or_power_off(buttons.released(step), &mut panel, p, lit).await;
                        drawn = after;
                    }
                    None => or_power_off(buttons.released(step), &mut panel, p, lit).await,
                }
                last_active = Instant::now();
                if any {
                    continue;
                }
            }
            // The idle clock runs from the release
            last_active = Instant::now();
        }

        let now = Instant::now();
        if lit
            && !paged
            && !buttons.armed()
            && let Some(every) = p.auto_advance
            && now.duration_since(shown.paged_at) >= every
        {
            shown.page = shown.page.next(p.pages);
            shown.band_start = now;
            shown.paged_at = now;
            paged = true;
        }
        let level = level(p, hooks, now.duration_since(last_active));
        if level == Light::Blank {
            if lit {
                panel.dark().await;
                lit = false;
            }
            continue;
        }
        // Reset the scroll timer when turning on the display so scrolling starts from the beginning
        if !lit {
            shown.band_start = now;
            shown.paged_at = now;
        }
        // Refresh live readings and redraw the full frame once per second, updating only scrolling bands on
        // intermediate ticks.
        let whole = !lit || paged || !p.marquee || now.as_secs() != gathered.as_secs();
        if whole {
            gathered = now;
            shown.live = gather(now.as_secs());
        }
        if let Some(next) = present(&mut panel, p, hooks, &info, &shown, &mut lit, level, whole).await {
            drawn = next;
        }
    }
}

/// Target display brightness after `idle` without a button press
fn level<C: PixelColor + 'static, H: PanelHooks>(p: &Policy<C>, hooks: &H, idle: Duration) -> Light {
    if p.storage_holds_lit && Page::first(p.pages) == Page::Storage {
        return Light::Lit;
    }
    if p.pairing == Pairing::Hold && hooks.passkey().is_some() {
        return Light::Lit;
    }
    match light_for(idle.as_millis(), p.dark_after.as_millis()) {
        Light::Dim if p.contrast.is_none() => Light::Lit,
        light => light,
    }
}

/// Next frame deadline: the next marquee tick while text is scrolling, otherwise the next uptime second.
/// A wall clock set this boot steps with uptime seconds, so drawing at each second boundary updates the clock page on
/// the second.
fn next_frame<C: PixelColor + 'static>(p: &Policy<C>, drawn: &Drawn, now: Instant) -> Instant {
    if p.marquee && drawn.in_motion() {
        now + MARQUEE_TICK
    } else {
        Instant::from_secs(now.as_secs() + 1)
    }
}

/// Resolve at `due`, or never for a dark panel, which waits only for a press
async fn at(due: Option<Instant>) {
    match due {
        Some(due) => Timer::at(due).await,
        None => core::future::pending().await,
    }
}

fn activity<C: PixelColor + 'static>(p: &Policy<C>) {
    if p.note_activity {
        crate::power::note_activity();
    }
}

/// Resolve when a passkey appears or clears where the policy watches for one or on a link edge, or with the page a
/// focus request names.
async fn wake_edge<C: PixelColor + 'static, H: PanelHooks>(p: &Policy<C>, hooks: &H) -> Option<Page> {
    let pairing = async {
        if p.pairing == Pairing::Off {
            core::future::pending::<()>().await;
        }
        hooks.pairing_changed().await;
    };
    match select3(pairing, hooks.link_edge(), hooks.focus()).await {
        Either3::Third(page) => Some(page),
        Either3::First(()) | Either3::Second(()) => None,
    }
}

/// Turn on the panel if dark, logging a warning if it stays dark
async fn wake<P: LitPanel>(panel: &mut P) -> bool {
    let up = panel.light().await;
    if !up {
        defmt::warn!("panel: could not light, retrying on the next redraw");
    }
    up
}

/// Draw the current page and send it, lighting a dark panel first, and return the scrolling bands.
/// Return `None` if a dark panel could not light.
#[allow(clippy::too_many_arguments, reason = "the loop's own state, borrowed apart")]
async fn present<P: LitPanel, H: PanelHooks>(
    panel: &mut P,
    p: &Policy<P::Color>,
    hooks: &H,
    info: &Info,
    shown: &Shown,
    lit: &mut bool,
    level: Light,
    whole: bool,
) -> Option<Drawn> {
    if !*lit && !wake(panel).await {
        return None;
    }
    if let Some(contrast) = p.contrast {
        let drive = if level == Light::Dim {
            contrast.dim
        } else {
            contrast.lit
        };
        panel.set_contrast(drive).await;
    }
    let drawn = render(panel.canvas()?, p, hooks, info, shown);
    if whole || !*lit {
        panel.show().await;
    } else {
        for band in drawn.moving() {
            panel.show_region(band.y.max(0) as u16, band.height).await;
        }
    }
    *lit = true;
    Some(drawn)
}

/// Clear the canvas and draw the current page from its cached readings, returning the scrolling bands
fn render<D, C, H>(d: &mut D, p: &Policy<C>, hooks: &H, info: &Info, shown: &Shown) -> Drawn
where
    C: PixelColor + 'static,
    D: DrawTarget<Color = C>,
    H: PanelHooks,
{
    let _ = d.clear(p.style.bg);
    let now = Instant::now();
    let offset = if p.burn_in {
        burn_in_offset(now.as_millis())
    } else {
        Point::zero()
    };
    // A phone is pairing right now, so the code it must enter outranks the page
    if p.pairing != Pairing::Off
        && let Some(passkey) = hooks.passkey()
    {
        let _ = status_pages::draw_passkey_prompt(d, p.style, offset, passkey);
        return Drawn::default();
    }
    let now_ms = if p.marquee {
        now.duration_since(shown.band_start).as_millis()
    } else {
        0
    };
    let place = Placement { offset, now_ms };
    status_pages::draw(shown.page, p.pages, d, p.style, place, info, &shown.live).unwrap_or_default()
}

/// Show a full-screen message in place of the page, lighting a dark panel first
async fn show_message<P: LitPanel>(panel: &mut P, p: &Policy<P::Color>, lit: &mut bool, title: &str, detail: &str) {
    if !*lit && !wake(panel).await {
        return;
    }
    if let Some(canvas) = panel.canvas() {
        let _ = canvas.clear(p.style.bg);
        let _ = status_pages::text(canvas, p.message.0, p.style.big_style(), title);
        let _ = status_pages::text(canvas, p.message.1, p.style.body_style(), detail);
    }
    panel.show().await;
    *lit = true;
}

/// Display state after a hold
enum Acted {
    /// The page, whose state the action changes, so it is redrawn while the button is held
    Page(Drawn),
    /// A static message frame, held until the next one-second refresh
    Message(Drawn),
}

/// Redraw interval of a page an action changed while the button that acted is still down, so the change shows as the
/// task applying it takes effect.
const FOLLOW_TICK: Duration = Duration::from_millis(100);

/// Minimum display time of the failed format message
pub const FAILURE_SHOWN: Duration = Duration::from_secs(4);

/// Act on a hold for the current page, returning what was drawn.
/// Return `None` if the page has no action.
async fn act_on_hold<P: LitPanel, H: PanelHooks>(
    panel: &mut P,
    p: &Policy<P::Color>,
    hooks: &H,
    lit: &mut bool,
    info: &Info,
    shown: &Shown,
    cmds: &CompanionCmdSender,
) -> Option<Acted> {
    // Without an identity no engine runs to send the advert
    if shown.page == Page::Identity && info.address.is_err() {
        return None;
    }
    match (p.hold)(shown.page, cmds) {
        LongPress::Format => {
            use crate::flash_store::{Erase, EraseStatus, erase_stores};
            use crate::store_words::{FORMAT_FAILED, FORMATTING};
            // The frame has to be on the display before the erase starts
            show_message(panel, p, lit, FORMATTING[0], FORMATTING[1]).await;
            if erase_stores(Erase::Format).await == EraseStatus::Done {
                core::future::pending::<()>().await;
            }
            show_message(panel, p, lit, FORMAT_FAILED[0], FORMAT_FAILED[1]).await;
            Timer::after(FAILURE_SHOWN).await;
            Some(Acted::Message(Drawn::default()))
        }
        LongPress::Advert => {
            show_message(panel, p, lit, "Advert", "Zero-hop advert sent").await;
            Some(Acted::Message(Drawn::default()))
        }
        LongPress::Ext => present(panel, p, hooks, info, shown, lit, Light::Lit, true)
            .await
            .map(Acted::Page),
        // The power task takes over from here and requests the panel dark
        LongPress::PoweringOff => {
            show_message(panel, p, lit, "Powering off", "").await;
            Some(Acted::Message(Drawn::default()))
        }
        LongPress::PowerUnavailable => {
            show_message(panel, p, lit, "Power off", "Unavailable in firmware").await;
            Some(Acted::Message(Drawn::default()))
        }
        LongPress::None => None,
    }
}

/// Redraw the page from fresh readings every [`FOLLOW_TICK`] until the button behind `step` is released, returning the
/// last frame drawn or `None` if none was drawn.
#[allow(clippy::too_many_arguments, reason = "the loop's own state, borrowed apart")]
async fn follow_until_released<P: LitPanel, B: Buttons, H: PanelHooks>(
    panel: &mut P,
    buttons: &mut B,
    step: Step,
    p: &Policy<P::Color>,
    hooks: &H,
    info: &Info,
    shown: &mut Shown,
    lit: &mut bool,
) -> Option<Drawn> {
    let mut drawn = None;
    loop {
        let release = select(buttons.released(step), Timer::after(FOLLOW_TICK));
        if let Either::First(()) = or_power_off(release, panel, p, *lit).await {
            return drawn;
        }
        shown.live = gather(Instant::now().as_secs());
        if let Some(next) = present(panel, p, hooks, info, shown, lit, Light::Lit, true).await {
            drawn = Some(next);
        }
    }
}

/// Title and detail of the power-off frame
#[must_use]
pub fn power_off_rows() -> (&'static str, &'static str) {
    #[cfg(feature = "battery-floor")]
    if crate::power::battery_empty() {
        // Split after the colon, because the text is wider than a 128-pixel panel
        const ROWS: (&str, &str) = crate::power::BATTERY_EMPTY_TEXT.split_at(15);
        return ROWS;
    }
    ("Powering off", "")
}

/// Return the result of the button wait `wait`, or show the power-off frame and never return if the node powers off
/// first.
/// The power-off request drops `wait`, because the power-off task then reads the wake button.
async fn or_power_off<T, P: LitPanel>(
    wait: impl Future<Output = T>,
    panel: &mut P,
    p: &Policy<P::Color>,
    lit: bool,
) -> T {
    match select(wait, POWER_OFF.wait()).await {
        Either::First(done) => done,
        Either::Second(()) => dark_for_power_off(panel, p, lit).await,
    }
}

/// Show the power-off frame long enough to read, put the panel out, signal the power-off task, and never draw again,
/// since the core stops next and a redraw would relight what System OFF latches.
async fn dark_for_power_off<P: LitPanel>(panel: &mut P, p: &Policy<P::Color>, lit: bool) -> ! {
    let mut lit = lit;
    let (title, detail) = power_off_rows();
    show_message(panel, p, &mut lit, title, detail).await;
    Timer::after(POWER_OFF_HOLD).await;
    panel.dark().await;
    note_dark();
    core::future::pending().await
}
