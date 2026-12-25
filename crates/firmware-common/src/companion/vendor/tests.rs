//! Vendor dispatch, the push queue and the frame CLI capture

extern crate std;

use super::*;
use core::num::NonZeroU32;
use mesh_core::proto::meshcore::vendor::encode_console_line;
use mesh_core::tz::{TzRule, TzSource};

/// Both dispatch cases log into the one push queue, so they take turns rather than racing
static PUSH_QUEUE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Every case shares one set of globals, so the cases share a test rather than racing
#[test]
fn dispatch_outcomes() {
    let _turn = PUSH_QUEUE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    // Not a vendor command
    assert_eq!(handle(&[0x01, 0x02]), Outcome::Unsupported);
    // A vendor command, but not a console line
    assert_eq!(handle(&[codec::CMD_VENDOR, 0x7F]), Outcome::Unsupported);
    // An unparsed line is consumed, not reported as unsupported, since the grammar ignores what it
    // does not recognise.
    assert_eq!(handle(&encode_console_line(b"nonsense")), Outcome::Done);

    assert_eq!(handle(&encode_console_line(b"dfu")), Outcome::Dfu);

    assert_eq!(handle(&encode_console_line(b"wipe-identity")), Outcome::Done);
    assert_eq!(handle(&encode_console_line(b"storage")), Outcome::Done);

    // A policy line takes the policy it names and reports either way
    assert_eq!(handle(&encode_console_line(b"power-policy battery")), Outcome::Done);
    assert_eq!(crate::power::power_policy(), crate::power::PowerPolicy::Battery);
    assert_eq!(handle(&encode_console_line(b"power-policy")), Outcome::Done);
    assert_eq!(
        crate::power::power_policy(),
        crate::power::PowerPolicy::Battery,
        "a bare line reports and changes nothing"
    );
    assert_eq!(handle(&encode_console_line(b"power-sleep-after 120")), Outcome::Done);
    assert_eq!(crate::power::sleep_listen_secs(), NonZeroU32::new(120));

    // `set tz.offset` replaces the unset state or a fixed offset, and is rejected over a daylight-saving rule or a
    // rule from the network.
    let tz_state = |rule: TzRule, source: TzSource, follow_network: bool| crate::tz::TzState {
        rule,
        source,
        follow_network,
    };
    let summer_time = TzRule::parse(b"EET-2EEST,M3.5.0/3,M10.5.0/4").unwrap();
    let written = tz_state(TzRule::fixed(7200), TzSource::Manual, false);
    // (stored state, whether the write is applied)
    let cases = [
        (crate::tz::TzState::DEFAULT, true),
        (tz_state(TzRule::fixed(3600), TzSource::Manual, false), true),
        (tz_state(summer_time, TzSource::Manual, false), false),
        (tz_state(TzRule::fixed(3600), TzSource::Network, true), false),
    ];
    for (stored, applied) in cases {
        crate::tz::seed(stored);
        assert_eq!(handle(&encode_console_line(b"set tz.offset 2")), Outcome::Done);
        assert_eq!(
            crate::tz::state(),
            if applied { written } else { stored },
            "over {stored:?}"
        );
    }
    crate::tz::seed(crate::tz::TzState::DEFAULT);
}

/// Everything that touches the one push queue shares this test rather than racing a sibling
#[test]
fn push_and_capture() {
    let _turn = PUSH_QUEUE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    attach();
    while drain().is_some() {}

    // A full queue drops rather than stalling the task that logged
    for _ in 0..VENDOR_PUSH_DEPTH {
        assert!(log("fills"));
    }
    assert!(!log("dropped"), "a full queue accepted one more");
    while drain().is_some() {}

    // The config report brackets its lines, so its header line shows it parsed and ran (an
    // unrecognised line emits nothing).
    assert_eq!(handle(&encode_console_line(b"config")), Outcome::Done);
    // The console part is collected for the engine loop, which sends the whole report
    assert!(drain().is_none());
    let collected = embassy_futures::block_on(super::wait_config_report());
    assert_eq!(collected.lines().next(), Some("config begin"));

    // The frame CLI collects the same console report into one reply instead of pushing it to the
    // link.
    let reply = run_captured(b"config").expect("config is a console command");
    assert!(reply.contains("config begin") && reply.contains("config end"));

    // `storage` replies from the published store state, so its report is captured into the one
    // reply like `config` rather than lost to a signal no frame-CLI caller can await.
    let reply = run_captured(b"storage").expect("storage is a console command");
    assert!(reply.contains("storage:"));

    // A line no console command matches yields nothing, and the caller replies Unknown command
    assert!(run_captured(b"nonsense").is_none());
}

/// A capture chunk plus its header is exactly one frame
#[test]
fn chunk_fills_frame() {
    use mesh_core::proto::meshcore::companion::MAX_FRAME_SIZE;
    assert_eq!(
        codec::encode_screenshot_chunk(0, &[0u8; PUSH_CHUNK]).len(),
        MAX_FRAME_SIZE
    );
    assert_eq!(codec::encode_log(&[b'x'; LOG_MAX]).len(), MAX_FRAME_SIZE);
}
