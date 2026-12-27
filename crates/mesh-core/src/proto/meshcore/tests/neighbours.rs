//! GET_NEIGHBOURS originator + parser: request layout, reply round-trip, and agreement with the
//! local `build_neighbours` responder.

use super::*;
use crate::proto::meshcore::neighbours::{self as nb, NeighbourEntry, NeighbourOrder};

// encode_request lays out version(0), count, offset(2 LE), order, prefix_len, nonce(4 LE)
#[test]
fn request_layout() {
    assert_eq!(
        nb::encode_request(3, 0, NeighbourOrder::NewestFirst, 6, 0),
        vec![0, 3, 0, 0, 0, 6, 0, 0, 0, 0]
    );
    assert_eq!(
        nb::encode_request(5, 2, NeighbourOrder::StrongestFirst, 8, 0xDEAD_BEEF),
        vec![0, 5, 2, 0, 2, 8, 0xEF, 0xBE, 0xAD, 0xDE]
    );
}

// parse_response reads total, page count and one entry per record.
// Padding is ignored, and an
// overrunning count errors rather than reading past the body.
#[test]
fn parse_reply_variants() {
    let mut padded = vec![2, 0, 1, 0]; // total = 2, page count = 1
    padded.extend_from_slice(&[1, 2, 3, 4]); // 4-byte pubkey prefix
    padded.extend_from_slice(&16u32.to_le_bytes()); // last advert 16 s ago
    padded.push(0xFF); // snr -1 quarter-dB
    padded.extend_from_slice(&[0, 0, 0]); // cipher zero-pad tail

    // (body, prefix_len, expected)
    let cases = [
        (
            padded,
            4,
            Ok(nb::NeighboursPage {
                total: 2,
                entries: vec![NeighbourEntry {
                    pubkey_prefix: vec![1, 2, 3, 4],
                    heard_secs_ago: 16,
                    snr_qdb: -1,
                }],
            }),
        ),
        // total 1, declares 5 entries, none follow
        (vec![1, 0, 5, 0], 6, Err(ProtoError::Truncated)),
    ];
    for (body, prefix_len, want) in cases {
        assert_eq!(nb::parse_response(&body, prefix_len), want, "{body:02X?}");
    }
}

// build_neighbours paginates and sorts the direct-neighbour table into the reply as reflected
// timestamp, total, page count, then per-entry pubkey prefix, seconds ago and SNR.
#[test]
fn reply_paginates_and_sorts() {
    let mut st = State::default();
    st.upsert_neighbour([0xA0; 32], 0, 100, Some(4));
    st.upsert_neighbour([0xB0; 32], 0, 200, Some(8));
    st.upsert_neighbour([0xC0; 32], 0, 300, Some(2));
    let now = 1000u32;

    // The engine prepends [tag(4)][req_type] to a SendBinaryReq's data
    let request = |count: u8, offset: u16, order, prefix: u8| {
        let mut raw = vec![0xDE, 0xAD, 0xBE, 0xEF, nb::REQ_TYPE_GET_NEIGHBOURS];
        raw.extend_from_slice(&nb::encode_request(count, offset, order, prefix, 0));
        raw
    };
    // Strip the reflected tag, as Event::BinaryResponse's data already does
    let page = |raw: &[u8], prefix: u8| nb::parse_response(&raw[4..], usize::from(prefix)).unwrap();
    let entry = |pk: u8, heard_secs_ago, snr_qdb| NeighbourEntry {
        pubkey_prefix: vec![pk; 6],
        heard_secs_ago,
        snr_qdb,
    };

    // Newest first is C(300), B(200), A(100), so a page of 2 from offset 0 holds C and B
    let reply = <MeshCoreProto>::build_neighbours(&request(2, 0, NeighbourOrder::NewestFirst, 6), &st, now);
    assert_eq!(&reply[0..4], &[0xDE, 0xAD, 0xBE, 0xEF], "reflected timestamp");
    assert_eq!(u16::from_le_bytes([reply[4], reply[5]]), 3, "total neighbours");
    assert_eq!(u16::from_le_bytes([reply[6], reply[7]]), 2, "page count");
    assert_eq!(&reply[8..14], &[0xC0; 6], "newest entry first");
    assert_eq!(
        u32::from_le_bytes([reply[14], reply[15], reply[16], reply[17]]),
        700,
        "seconds ago = now - heard_ts"
    );
    assert_eq!(reply[18] as i8, 2, "snr in quarter-dB");
    assert_eq!(&reply[19..25], &[0xB0; 6], "second entry");
    assert_eq!(
        page(&reply, 6),
        nb::NeighboursPage {
            total: 3,
            entries: vec![entry(0xC0, 700, 2), entry(0xB0, 800, 8)],
        },
        "the client parser decodes the responder's layout"
    );

    // A page wide enough holds the whole table, newest first
    let reply = <MeshCoreProto>::build_neighbours(&request(3, 0, NeighbourOrder::NewestFirst, 6), &st, now);
    assert_eq!(
        page(&reply, 6).entries,
        vec![entry(0xC0, 700, 2), entry(0xB0, 800, 8), entry(0xA0, 900, 4)]
    );

    // A page of 2 from offset 2 returns the tail (A)
    let reply = <MeshCoreProto>::build_neighbours(&request(2, 2, NeighbourOrder::NewestFirst, 6), &st, now);
    assert_eq!(page(&reply, 6).entries, vec![entry(0xA0, 900, 4)]);

    // Strongest first is B(8), A(4), C(2)
    let reply = <MeshCoreProto>::build_neighbours(&request(1, 0, NeighbourOrder::StrongestFirst, 6), &st, now);
    assert_eq!(page(&reply, 6).entries, vec![entry(0xB0, 800, 8)]);

    // An unknown request version reflects the timestamp alone
    let mut bad = request(2, 0, NeighbourOrder::NewestFirst, 6);
    bad[5] = 9;
    assert_eq!(
        <MeshCoreProto>::build_neighbours(&bad, &st, now),
        vec![0xDE, 0xAD, 0xBE, 0xEF]
    );
}
