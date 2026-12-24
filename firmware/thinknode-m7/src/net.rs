//! The network: Ethernet and Wi-Fi behind one stack, and the clock synchronized over it.
//!
//! [`start`] returns the [`Stack`] used by every task above this module, which is independent of the selected link.
//! Only the CH390D driver and the link selection are specific to this board.

pub use esp_common::net::{
    DEFAULT_NTP_HOST, Stack, dhcp_config, offer_from_dhcp, resolve, sntp_query, sntp_task, wait_for_address,
};

mod eth;
mod link;

pub use link::start;
