//! The network credentials on the host: the caps, the generation, the off switch, the record's trip through flash and
//! the `wifi` console grammar.
//! Compiled directly since `[lib] test = false`, with `console` included because its parsed lines build this module's
//! types.

extern crate alloc;

#[path = "../src/store/records/mod.rs"]
#[allow(dead_code)]
mod records;

#[path = "../src/store/flash_store/mod.rs"]
#[allow(dead_code)]
mod flash_store;

#[path = "../src/net/netcfg.rs"]
#[allow(dead_code, unused_imports)]
mod netcfg;

// The scheduler woken by link state changes
#[cfg(feature = "wifi-time")]
pub use firmware_common::ambient;

// Credential names used by the `login` commands
#[cfg(feature = "login")]
pub use firmware_common::login;

// The command set is wider than any one board dispatches, so most variants are unused here
#[path = "../src/companion/console.rs"]
#[allow(dead_code)]
mod console;

use alloc::vec::Vec;

use minicbor::{Decode, Encode};
use records::{RECORD_VERSION, WifiEntry, WifiRecord, from_slice, to_slice};

/// A record from a build that predates the password field decodes with it absent rather than as a
/// failure.
/// Every field after the first is optional so newer fields are backward-compatible with
/// older records.
#[test]
fn record_decodes_older() {
    let mut buf = [0u8; 256];
    let record = WifiRecord {
        version: RECORD_VERSION,
        ssid: b"kodu".to_vec(),
        password: Some(b"correct horse".to_vec()),
        extra: Some(alloc::vec![WifiEntry {
            ssid: b"kohvik".to_vec(),
            password: Vec::new(),
        }]),
        enabled: None,
        tcp_companion: None,
        tcp_allow: None,
        wifi_time: None,
    };
    let n = to_slice(&record, &mut buf).expect("fits");
    let read: WifiRecord = from_slice(&buf[..n]).expect("reads back");
    assert_eq!(read, record);

    #[derive(Encode, Decode)]
    struct WifiMinus {
        #[n(0)]
        version: u8,
        #[cbor(n(1), with = "minicbor::bytes")]
        ssid: Vec<u8>,
        // 2 (password) does not exist yet on this build
    }

    let n = to_slice(
        &WifiMinus {
            version: RECORD_VERSION,
            ssid: b"kohvik".to_vec(),
        },
        &mut buf,
    )
    .expect("fits");
    let read: WifiRecord = from_slice(&buf[..n]).expect("the missing field is not a failure");
    assert_eq!(read.password, None, "absent, not garbage");
    assert_eq!(read.extra, None, "the list behind it is absent too");
    assert_eq!(read.ssid, b"kohvik");
}
