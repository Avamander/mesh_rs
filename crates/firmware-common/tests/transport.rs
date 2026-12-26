//! Per-radio loop state tests on the host: signal and noise latch packing, transmit-queue
//! depth floor, and a second radio's tallies kept separate from the primary radio tallies.
#[path = "../src/lora/transport.rs"]
#[allow(dead_code)] // the loop's own gates (ready, sleep, retune) need a radio task to move
mod transport;

use transport::{
    PRIMARY, enabled_lbt_counts, enabled_lbt_counts_on, last_rx_signal, last_rx_signal_on, lbt_counts, lbt_counts_on,
    mark_ready, noise_floor_dbm, noise_floor_dbm_on, note_lbt_busy, note_lbt_enabled, note_noise_floor, note_rx,
    note_rx_signal, note_tx_queued, note_tx_queued_on, note_tx_settled, packet_counts, packet_counts_on, tx_queue_len,
    tx_queue_len_on, write_report,
};

/// The second radio on a cross-band bridge
const SECOND: usize = 1;

/// Every radio's state shares this module's statics, so one test covers them in order
#[test]
fn per_radio_state_kept_separate() {
    assert_eq!(last_rx_signal(), None, "no signal recorded");
    note_rx_signal(PRIMARY, -131, -20.3);
    assert_eq!(
        last_rx_signal(),
        Some((-128, -81)),
        "clamped into the wire's single bytes"
    );
    note_rx_signal(PRIMARY, -95, 6.25);
    assert_eq!(last_rx_signal(), Some((-95, 25)), "quarter-dB SNR");
    assert_eq!(
        last_rx_signal_on(SECOND),
        None,
        "the second radio has received nothing yet"
    );
    note_rx_signal(SECOND, -70, 2.0);
    assert_eq!(last_rx_signal_on(SECOND), Some((-70, 8)));
    assert_eq!(
        last_rx_signal(),
        Some((-95, 25)),
        "the second radio does not overwrite the node radio's"
    );

    assert_eq!(noise_floor_dbm(), None);
    note_noise_floor(PRIMARY, -112);
    assert_eq!(noise_floor_dbm(), Some(-112));
    assert_eq!(noise_floor_dbm_on(SECOND), None, "an unsampled band has no floor");

    // A frame received on one band is not counted against the other
    note_rx(PRIMARY, true);
    note_rx(SECOND, false);
    assert_eq!(packet_counts().rx_flood, 1);
    assert_eq!(packet_counts().rx_direct, 0);
    assert_eq!(packet_counts_on(SECOND).rx_flood, 0);
    assert_eq!(packet_counts_on(SECOND).rx_direct, 1);

    // A single busy result can increment multiple counters for the specified radio only
    note_lbt_busy(PRIMARY, true, false, true);
    let held = lbt_counts();
    assert_eq!((held.rssi_busy, held.preamble_busy, held.cad_busy), (1, 0, 1));
    let other = lbt_counts_on(SECOND);
    assert_eq!((other.rssi_busy, other.preamble_busy, other.cad_busy), (0, 0, 0));

    // The counts are reported only while the radio senses the channel, and they survive switching LBT off and on
    assert_eq!(enabled_lbt_counts(), None, "no radio loop has published its mode");
    note_lbt_enabled(PRIMARY, true);
    assert_eq!(enabled_lbt_counts(), Some(held));
    assert_eq!(enabled_lbt_counts_on(SECOND), None);
    note_lbt_enabled(PRIMARY, false);
    assert_eq!(enabled_lbt_counts(), None);
    note_lbt_enabled(PRIMARY, true);
    assert_eq!(enabled_lbt_counts(), Some(held));

    assert_eq!(tx_queue_len(), 0);
    note_tx_queued();
    note_tx_queued();
    note_tx_queued_on(SECOND);
    assert_eq!(
        tx_queue_len(),
        2,
        "the engine's queued frame is booked against the node radio"
    );
    assert_eq!(tx_queue_len_on(SECOND), 1);
    note_tx_settled(PRIMARY);
    note_tx_settled(PRIMARY);
    note_tx_settled(PRIMARY);
    assert_eq!(tx_queue_len(), 0, "an unpaired settle cannot wrap the depth");
    assert_eq!(tx_queue_len_on(SECOND), 1, "the other radio's depth is unaffected");

    // The primary radio is always reported, and a secondary radio only after `mark_ready`
    let (mut traffic, mut channel) = (String::new(), String::new());
    assert!(write_report(PRIMARY, &mut traffic, &mut channel));
    assert!(traffic.starts_with("radio: rx 1 flood + 0 direct"), "{traffic}");
    assert!(
        channel.starts_with("radio: noise -112 dBm, last -95 dBm 6.25 dB"),
        "{channel}"
    );

    let (mut traffic, mut channel) = (String::new(), String::new());
    assert!(
        !write_report(SECOND, &mut traffic, &mut channel),
        "a radio that never came up is absent"
    );
    mark_ready(SECOND);
    assert!(write_report(SECOND, &mut traffic, &mut channel));
    assert_eq!(
        traffic,
        "radio 1: rx 0 flood + 1 direct, err 0, crc 0, tx 0 flood + 0 direct, queue 1"
    );
    assert_eq!(
        channel,
        "radio 1: noise --, last -70 dBm 2.00 dB, \
         lbt rssi 0 preamble 0 cad 0 recovered 0 forced 0, sniff rearms 0, reinits 0"
    );
}
