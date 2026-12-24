//! The board's tasks: thin `#[embassy_executor::task]` wrappers over the shared loops, at this
//! board's concrete radio, link and channel types.
//! They are defined in the lib crate rather than the binary so the binary's `large_stack_frames` deny
//! does not flag the async state machines.
#![allow(clippy::too_many_arguments)]

use alloc::format;

use embassy_net::Stack;
use embassy_time::{Duration, Instant, Timer};
use esp_hal::gpio::Input;
use firmware_common::BoardConfig;
use firmware_common::radio::RadioHooks;

use crate::led::Led;
use crate::radio;

/// Own the LR1110, receiving in bounded windows and transmitting queued frames between them.
///
/// The chip reports no frequency error and there is no panel for radio diagnostics, so both
/// sources are the null implementations. The loop blinks the LoRa LED.
#[embassy_executor::task]
pub async fn radio_task(
    sched: radio::Sched,
    rssi: radio::Rssi,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    led: Led,
    radio_ctrl: firmware_common::RadioCtrlReceiver,
) {
    run_radio(
        sched,
        rssi,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        radio_ctrl,
        firmware_common::radio::NoHooks,
    )
    .await
}

/// Run [`radio_task`] with custom radio hooks `H` for builds that define a dedicated radio task.
/// Returns the `radio_loop_on` future directly without an extra async wrapper state machine.
pub fn run_radio<H: RadioHooks>(
    sched: radio::Sched,
    rssi: radio::Rssi,
    cfg: BoardConfig,
    ingress: firmware_common::IngressSender,
    egress: firmware_common::EgressReceiver,
    tx_done: firmware_common::TxDoneSender,
    led: Led,
    radio_ctrl: firmware_common::RadioCtrlReceiver,
    hooks: H,
) -> impl core::future::Future<Output = ()> {
    firmware_common::radio::radio_loop_on(
        firmware_common::radio::PRIMARY,
        sched,
        cfg,
        ingress,
        egress,
        tx_done,
        led,
        firmware_common::NoFreqError,
        rssi,
        firmware_common::radiodiag::NoDiag,
        Some(radio_ctrl),
        hooks,
    )
}

/// Blink the status LED in the pattern for the current link state
#[embassy_executor::task]
pub async fn status_led_task(led: Led, stack: Stack<'static>) -> ! {
    esp_common::net::link_led(led, Some(stack)).await
}

/// Report the node's state on the console at every press.
///
/// This is the button's only function.
/// A screenless repeater shows no activity on its own, so the
/// report shows whether it is working without a packet capture.
#[embassy_executor::task]
pub async fn button_task(mut button: Input<'static>, stack: Stack<'static>) -> ! {
    /// Time the contact must stay closed before an edge counts, longer than the "reload" button bounce
    const SETTLE_MS: u64 = 30;
    loop {
        button.wait_for_falling_edge().await;
        Timer::after(Duration::from_millis(SETTLE_MS)).await;
        if button.is_high() {
            continue;
        }
        let (used, total) = esp_common::census::heap_stats();
        let address = stack.config_v4().map(|cfg| cfg.address.address().octets());
        let line = format!(
            "up {} s, heap {} of {} B, radio {}, clock {}, link {}, address {}",
            Instant::now().as_secs(),
            used,
            total,
            if firmware_common::radio::radio_ready() {
                "up"
            } else {
                "down"
            },
            match firmware_common::engine::seeded_wall_clock_unix() {
                Some(unix) => format!("{unix}"),
                None => "unset".into(),
            },
            if firmware_common::power::wired_link() {
                "Ethernet"
            } else {
                "Wi-Fi"
            },
            match address {
                Some(octets) => format!("{}", firmware_common::addr_fmt::Ipv4(octets)),
                None => "none".into(),
            },
        );
        defmt::info!("{=str}", line.as_str());
        // A release counts once the contact stays open, so release bounce is not read as a press
        loop {
            button.wait_for_high().await;
            Timer::after(Duration::from_millis(SETTLE_MS)).await;
            if button.is_high() {
                break;
            }
        }
    }
}
