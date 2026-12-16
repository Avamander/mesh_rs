//! The network: one link, one stack, and the clock the stack fetches.
//!
//! The link is a build choice, `eth` driving the CH390D and `wifi` the ESP32-S3's own radio in
//! station mode, and code above this module is independent of the choice.
//! Both arms produce the
//! same [`embassy_net::Stack`], and both return it only once it holds an address.
//!
//! Only the CH390D driver is specific to this board.
//! The radio and everything above either link
//! are chip-level and shared, so they are re-exported here at the paths this board's code uses.

#[cfg(feature = "wifi")]
pub use esp_common::net::wifi;
pub use esp_common::net::{
    DEFAULT_NTP_HOST, SOCKETS,
    dhcp_config, offer_from_dhcp, resolve, sntp_query, sntp_task, wait_for_address,
};

#[cfg(feature = "eth")]
pub mod eth;

#[cfg(not(any(feature = "eth", feature = "wifi")))]
compile_error!("select a network link: feature `eth` (the CH390D) or `wifi`");
#[cfg(all(feature = "eth", feature = "wifi"))]
compile_error!("features `eth` and `wifi` are exclusive: an image has one link");
