//! SSD1306 status display task, including button input and idle power management.
//!
//! Pages from [`firmware_common::status_pages`] use bold 7x13 titles and 6x10 body text on a 128x64
//! display.
//! The image shifts between four positions to reduce burn-in.
//! After inactivity, the panel dims, then blanks and releases its power rail.
//!
//! Repeater and room builds draw these text pages directly.
//! Each render gathers readings from the same accessors used by console commands.
//! Room builds also show a post log, copied from the engine during a brief borrow.
//!
//! Each board supplies an SSD1306 instance, button, and shared power rail.

#[cfg(feature = "status-panel-room")]
use core::fmt::Write as _;

#[cfg(feature = "status-panel-room")]
use embassy_futures::select::{Either, select};
use embassy_time::{Delay, Duration};
#[cfg(feature = "status-panel-room")]
use embassy_time::{Instant, Timer};
use embedded_graphics::mono_font::ascii::{FONT_6X10, FONT_7X13_BOLD};
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use esp_hal::Async;
#[cfg(feature = "status-panel-room")]
use esp_hal::gpio::Event;
use esp_hal::gpio::{Input, Output};
use esp_hal::i2c::master::I2c;
use ssd1306::Ssd1306;

use crate::rail::SharedVext;
use firmware_common::CompanionCmdSender;
use firmware_common::power::SleepGate;
use firmware_common::status_pages::{Fit, LongPress, Markers, Style, long_press};
#[cfg(feature = "status-panel-room")]
use firmware_common::status_pages::{Placement, draw, gather, text};
use firmware_common::status_panel::{self, Contrast, Oled, OneButton, Pairing, Policy, Rail};
#[cfg(feature = "status-panel-room")]
use firmware_common::status_panel::{Light, burn_in_offset, light_for};
#[cfg(feature = "status-panel-room")]
use mesh_core::proto::meshcore::Command;
#[cfg(feature = "status-panel-room")]
use mesh_core::proto::meshcore::state::{RoomPost, State};

/// Re-export [`Info`] and [`Page`] so boards can supply startup information and choose their pages
pub use firmware_common::status_pages::{Info, Page};

/// Display layout with bold titles and body rows spaced 11 px apart.
/// Rows wider than the display scroll horizontally.
const STYLE: Style<BinaryColor> = Style {
    title: &FONT_7X13_BOLD,
    body: &FONT_6X10,
    big: &FONT_7X13_BOLD,
    left: 2,
    title_baseline: 12,
    first_row: 26,
    row_pitch: 11,
    fg: BinaryColor::On,
    accent: BinaryColor::On,
    warning: BinaryColor::On,
    fault: BinaryColor::On,
    bg: BinaryColor::Off,
    fit: Fit::Scroll,
    markers: Markers::Row,
    columns: true,
};

/// Shared pages in short-press order.
/// Access requires the `login` feature.
/// Room builds add a post log before these pages.
/// Storage leads the ring only while the store is not saving, and Clock is in it only once a source set this boot holds
/// the clock.
pub const PAGES: &[Page] = &[
    Page::Storage,
    Page::Identity,
    Page::Clock,
    Page::Traffic,
    Page::Network,
    Page::Power,
    #[cfg(feature = "login")]
    Page::Access,
];

/// Whether the store is not saving, which puts the storage page at the head of the ring
#[cfg(feature = "status-panel-room")]
fn storage_pending() -> bool {
    Page::first(PAGES) == Page::Storage
}

fn hold(page: Page, cmds: &CompanionCmdSender) -> LongPress {
    long_press(page, Some(cmds))
}

/// Reduced contrast for the idle display
pub const DIM_CONTRAST: u8 = 0x10;
/// Maximum contrast for the active display
pub const LIT_CONTRAST: u8 = 0xFF;

/// Buffer for a post log line on the 128 px display with a 6 px font.
/// Text extending beyond the display is clipped.
#[cfg(feature = "status-panel-room")]
type Line = heapless::String<24>;

/// Room pages in button order: the post log, then shared status pages, then back to the log
#[cfg(feature = "status-panel-room")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RoomPage {
    Log,
    Shared(Page),
}

#[cfg(feature = "status-panel-room")]
impl RoomPage {
    /// The page shown first: the storage page while the store is not saving, otherwise the log
    #[must_use]
    pub fn home() -> RoomPage {
        if storage_pending() {
            RoomPage::Shared(Page::Storage)
        } else {
            RoomPage::Log
        }
    }

    /// Advance to the next shared page, returning to the log after the last page
    #[must_use]
    pub fn next(self) -> RoomPage {
        match self {
            RoomPage::Log => RoomPage::Shared(Page::first(PAGES)),
            RoomPage::Shared(p) => match p.next(PAGES) {
                n if n == Page::first(PAGES) => RoomPage::Log,
                n => RoomPage::Shared(n),
            },
        }
    }
}

/// Number of posts displayed below the log summary
#[cfg(feature = "status-panel-room")]
pub const POST_LOG_ROWS: usize = 5;

/// Post log snapshot copied during a brief engine-state borrow.
/// Rendering does not hold the borrow across an await.
#[cfg(feature = "status-panel-room")]
pub struct RoomLog {
    pub posts: usize,
    /// Logged-in clients
    pub clients: usize,
    /// Pending post deliveries, counting each post once per client waiting for it
    pub backlog: usize,
    /// Recent posts formatted as display lines, with the newest at the bottom
    pub lines: heapless::Vec<Line, POST_LOG_ROWS>,
}

/// Timestamp of the latest post, or zero if there are no posts.
/// The panel polls this value to detect new posts.
#[cfg(feature = "status-panel-room")]
#[must_use]
pub fn newest_post_ts(state: &core::cell::RefCell<State>) -> u32 {
    state.borrow().posts.last().map_or(0, |p| p.timestamp)
}

/// Read summary counts and recent posts from the engine state
#[cfg(feature = "status-panel-room")]
#[must_use]
pub fn gather_room(state: &core::cell::RefCell<State>) -> RoomLog {
    let st = state.borrow();
    let backlog = st
        .sessions
        .iter()
        .map(|s| {
            st.posts
                .iter()
                .filter(|p| p.timestamp > s.sync_since && p.author != s.client)
                .count()
        })
        .sum();
    let mut lines = heapless::Vec::new();
    let start = st.posts.len().saturating_sub(POST_LOG_ROWS);
    for post in &st.posts[start..] {
        let _ = lines.push(post_line(&st, post));
    }
    RoomLog {
        posts: st.posts.len(),
        clients: st.sessions.len(),
        backlog,
        lines,
    }
}

/// Format the author and post text, truncated to the line capacity.
/// Use the advertised name when available, otherwise the public key prefix.
#[cfg(feature = "status-panel-room")]
fn post_line(st: &State, post: &RoomPost) -> Line {
    let mut l = Line::new();
    match st.contact(&post.author).filter(|c| !c.name.is_empty()) {
        Some(c) => {
            for &b in c.name.iter().take(8) {
                let _ = l.push(if b.is_ascii_graphic() { b as char } else { '?' });
            }
        }
        None => {
            let _ = write!(l, "{}", mesh_core::hex::encode(&post.author[..2]));
        }
    }
    let _ = l.push(' ');
    for &b in &post.text {
        let shown = if b.is_ascii_graphic() || b == b' ' {
            b as char
        } else {
            '?'
        };
        if l.push(shown).is_err() {
            break;
        }
    }
    l
}

/// Draw a summary followed by recent posts, with the newest at the bottom
///
/// # Errors
///
/// Returns any drawing error from the target
#[cfg(feature = "status-panel-room")]
pub fn draw_post_log<D>(d: &mut D, offset: Point, log: &RoomLog) -> Result<(), D::Error>
where
    D: DrawTarget<Color = BinaryColor>,
{
    let body = STYLE.body_style();
    let mut l: Line = Line::new();
    let _ = write!(l, "Posts {} Users {} Q{}", log.posts, log.clients, log.backlog);
    text(d, offset + Point::new(2, 8), body, &l)?;
    for (i, line) in log.lines.iter().enumerate() {
        text(d, offset + Point::new(2, 19 + i as i32 * 10), body, line)?;
    }
    Ok(())
}

/// SSD1306 connected over ESP32-S3 I2C, with a reset pin and asynchronous delay
pub type Panel = Ssd1306<I2c<'static, Async>, Output<'static>, Delay>;

/// Idle timeout, dimming halfway through and blanking when it expires
const PANEL_SLEEP: Duration = Duration::from_secs(60);
/// Button debounce delay
const DEBOUNCE: Duration = Duration::from_millis(30);
/// Hold duration required for a long press, upstream's `LONG_PRESS_MILLIS`
const LONG_PRESS: Duration = Duration::from_millis(1200);

/// Panel policy for the PRG button: a tap within the debounce window advances the page, a hold
/// acts on the current page, the storage page keeps the panel lit, and the image shifts to reduce
/// burn-in. Marquee scrolling is disabled because the panel flushes only once per second.
const POLICY: Policy<BinaryColor> = Policy {
    style: &STYLE,
    pages: PAGES,
    settle: DEBOUNCE,
    tap_within_settle: true,
    long_press: LONG_PRESS,
    dark_after: PANEL_SLEEP,
    contrast: Some(Contrast {
        lit: LIT_CONTRAST,
        dim: DIM_CONTRAST,
    }),
    burn_in: true,
    marquee: false,
    storage_holds_lit: true,
    auto_advance: None,
    pairing: Pairing::Off,
    note_activity: false,
    hold,
    message: (Point::new(2, 30), Point::new(2, 48)),
};

/// The board's shared Vext, claimed while the panel is lit
struct VextRail(&'static SharedVext);

impl Rail for VextRail {
    fn up(&self) {
        self.0.lock(|v| v.borrow_mut().claim());
    }

    fn down(&self) {
        self.0.lock(|v| v.borrow_mut().release());
    }
}

/// Button press classified by duration
#[cfg(feature = "status-panel-room")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Press {
    /// Short press: advance to the next page
    Short,
    /// Long press: confirm a storage format on the storage page, otherwise send a local advert
    Long,
}

/// The uptime second after `now`, the redraw deadline while the display is lit or dimmed.
/// A wall clock set this boot steps with uptime's seconds, so the clock page changes on the second.
#[cfg(feature = "status-panel-room")]
fn second_after(now: Instant) -> Instant {
    Instant::from_secs(now.as_secs() + 1)
}

/// Wait for a button press or the optional `redraw` deadline. Return `true` for a press.
/// Use a falling-edge interrupt while awake.
/// When light sleep is allowed, switch to a low-level interrupt with wake enabled, because edges cannot wake the MCU.
/// PRG has a pull-up and reads low when pressed.
/// The optional redraw timer runs in either case and does not prevent sleep.
#[cfg(feature = "status-panel-room")]
async fn wait_for_press(button: &mut Input<'static>, gate: &mut SleepGate, redraw: Option<Instant>) -> bool {
    let edge = async {
        match redraw {
            Some(due) => matches!(
                select(button.wait_for_falling_edge(), Timer::at(due)).await,
                Either::First(())
            ),
            None => {
                button.wait_for_falling_edge().await;
                true
            }
        }
    };
    match select(edge, gate.wait_may_sleep()).await {
        Either::First(pressed) => pressed,
        Either::Second(()) => {
            let level = button.wait_for(Event::LowLevel);
            match redraw {
                Some(due) => {
                    matches!(select(level, Timer::at(due)).await, Either::First(_))
                }
                None => {
                    level.await;
                    true
                }
            }
        }
    }
}

/// Classify a press after a falling edge on the active-low button.
/// Release before the threshold is a short press, and a press held until the threshold is a long press.
/// Wait for release before returning a long press so it triggers only one action.
#[cfg(feature = "status-panel-room")]
async fn classify_press(button: &mut Input<'static>) -> Press {
    Timer::after(DEBOUNCE).await;
    if button.is_high() {
        return Press::Short;
    }
    match select(button.wait_for_high(), Timer::after(LONG_PRESS)).await {
        Either::First(()) => Press::Short,
        Either::Second(()) => {
            button.wait_for_high().await;
            Press::Long
        }
    }
}

/// Manage page navigation and dim or blank the display after inactivity.
/// Blanking releases the Vext claim, and the rail turns off once GNSS also releases it.
/// Waking reinitializes the controller.
/// Display bus errors are ignored and retried on the next redraw.
#[embassy_executor::task]
pub async fn panel_task(
    panel: Panel,
    button: Input<'static>,
    vext: &'static SharedVext,
    info: Info,
    cmds: CompanionCmdSender,
) {
    let oled = Oled::new(panel, VextRail(vext));
    let button = OneButton::with_sleep_gate(button, SleepGate::light_sleep());
    status_panel::run(oled, button, &POLICY, info, cmds, status_panel::NoHooks).await
}

/// Polling interval for new posts while the room display is blank
#[cfg(feature = "status-panel-room")]
const POST_POLL: Duration = Duration::from_secs(2);

/// Manage the room display, starting on the post log and cycling through shared pages on short presses.
/// Return to the log when the display blanks.
/// A store that is not saving puts its storage page in the log's place.
/// Continue polling for posts while blank so a new post wakes the display.
/// Each render briefly borrows engine state to copy the data it needs.
/// A power-off shows its message, turns the display off, and ends the task.
#[cfg(feature = "status-panel-room")]
#[embassy_executor::task]
pub async fn room_panel_task(
    mut panel: Panel,
    mut button: Input<'static>,
    vext: &'static SharedVext,
    info: Info,
    cmds: CompanionCmdSender,
    state: &'static core::cell::RefCell<State>,
) {
    vext.lock(|v| v.borrow_mut().claim());
    let _ = panel.init().await;
    let mut page = RoomPage::home();
    let mut last_active = Instant::now();
    let mut shown = Light::Lit;
    let mut seen_ts = newest_post_ts(state);
    let mut gate = SleepGate::light_sleep();
    let _ = panel.set_contrast(LIT_CONTRAST).await;
    render_room(&mut panel, page, &info, state).await;

    loop {
        let due = if shown == Light::Blank {
            Instant::now() + POST_POLL
        } else {
            second_after(Instant::now())
        };
        // The power-off request also ends the wait for the release, because the power-off task then reads the button
        let input = async {
            if wait_for_press(&mut button, &mut gate, Some(due)).await {
                Some(classify_press(&mut button).await)
            } else {
                None
            }
        };
        let press = match select(input, status_panel::dark_requested()).await {
            Either::First(press) => press,
            Either::Second(()) => {
                if shown == Light::Blank {
                    vext.lock(|v| v.borrow_mut().claim());
                    let _ = panel.wake().await;
                }
                render_message(&mut panel, status_panel::power_off_rows().into()).await;
                Timer::after(status_panel::POWER_OFF_HOLD).await;
                let _ = panel.sleep().await;
                vext.lock(|v| v.borrow_mut().release());
                status_panel::note_dark();
                return;
            }
        };
        if let Some(press) = press {
            // A press on a blank display restores the log without changing pages
            if shown != Light::Blank {
                match press {
                    Press::Short => page = page.next(),
                    Press::Long => match page {
                        // Without an identity no engine runs to send the advert
                        RoomPage::Shared(Page::Identity) | RoomPage::Log if info.address.is_err() => {}
                        RoomPage::Shared(p) => {
                            if hold(p, &cmds) == LongPress::Format {
                                format_store(&mut panel).await;
                            }
                        }
                        RoomPage::Log => {
                            let _ = cmds.try_send(Command::AdvertiseLocal);
                        }
                    },
                }
            }
            last_active = Instant::now();
        }
        let newest = newest_post_ts(state);
        if newest != seen_ts {
            seen_ts = newest;
            last_active = Instant::now();
        }
        let idle = Instant::now().duration_since(last_active);
        // Keep the storage page lit until the store saves again
        let want = if storage_pending() {
            Light::Lit
        } else {
            light_for(idle.as_millis(), PANEL_SLEEP.as_millis())
        };
        match want {
            Light::Blank if shown != Light::Blank => {
                // Return home so the log, or the storage page, shows when the display next wakes
                page = RoomPage::home();
                let _ = panel.sleep().await;
                vext.lock(|v| v.borrow_mut().release());
            }
            Light::Blank => {}
            Light::Dim | Light::Lit => {
                if shown == Light::Blank {
                    vext.lock(|v| v.borrow_mut().claim());
                    // Reinitialize the controller after restoring display power
                    let _ = panel.wake().await;
                }
                let contrast = if want == Light::Lit { LIT_CONTRAST } else { DIM_CONTRAST };
                let _ = panel.set_contrast(contrast).await;
                render_room(&mut panel, page, &info, state).await;
            }
        }
        shown = want;
    }
}

/// Format the store with its progress on the display, returning only after a failure
#[cfg(feature = "status-panel-room")]
async fn format_store(panel: &mut Panel) {
    use firmware_common::flash_store::{Erase, EraseStatus, erase_stores};
    use firmware_common::store_words::{FORMAT_FAILED, FORMATTING};

    render_message(panel, FORMATTING).await;
    if erase_stores(Erase::Format).await == EraseStatus::Done {
        core::future::pending::<()>().await;
    }
    render_message(panel, FORMAT_FAILED).await;
    Timer::after(status_panel::FAILURE_SHOWN).await;
}

/// Draw a full-screen message in place of the room page
#[cfg(feature = "status-panel-room")]
async fn render_message(panel: &mut Panel, [title, detail]: [&str; 2]) {
    let _ = panel.clear(BinaryColor::Off);
    let _ = text(panel, POLICY.message.0, STYLE.big_style(), title);
    let _ = text(panel, POLICY.message.1, STYLE.body_style(), detail);
    let _ = panel.flush().await;
}

/// Draw the room page with its burn-in offset and flush it to the display.
/// The log uses an engine-state snapshot, and shared pages gather readings from the common accessors.
#[cfg(feature = "status-panel-room")]
async fn render_room(panel: &mut Panel, page: RoomPage, info: &Info, state: &core::cell::RefCell<State>) {
    let now = Instant::now();
    let _ = panel.clear(BinaryColor::Off);
    let offset = burn_in_offset(now.as_millis());
    match page {
        RoomPage::Log => {
            let log = gather_room(state);
            let _ = draw_post_log(panel, offset, &log);
        }
        RoomPage::Shared(p) => {
            let live = gather(now.as_secs());
            let place = Placement { offset, now_ms: 0 };
            let _ = draw(p, PAGES, panel, &STYLE, place, info, &live);
        }
    }
    let _ = panel.flush().await;
}
