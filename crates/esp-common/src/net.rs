//! Shared network stack, DHCP, DNS, and SNTP support.
//!
//! Boards provide either Ethernet or Wi-Fi through the same [`Stack`] interface.
//!
//! Uplinks and SNTP share the stack, whose network time also stamps published messages.

#[cfg(feature = "wifi")]
pub mod wifi;
#[cfg(feature = "wifi-time")]
pub mod wifi_time;

use core::sync::atomic::{AtomicU32, Ordering};

use embassy_futures::select::{Either, select};
use embassy_net::raw::{IpProtocol, IpVersion, PacketMetadata as RawPacketMetadata, RawSocket};
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{Config, DhcpConfig, HardwareAddress, IpAddress, IpEndpoint};
use embassy_time::{Duration, Instant, Timer, WithTimeout, with_deadline};
use embedded_hal::digital::OutputPin;
use firmware_common::addr_fmt::Ipv4;
use firmware_common::sntp;
use firmware_common::wall_clock::{self, Phase};

/// Handle to the network stack.
/// Re-exported so a board can name it in its own task without depending on the stack crate.
pub use embassy_net::Stack;

/// Socket capacity: DHCP, DNS, SNTP, the DHCPINFORM raw socket, and one uplink
pub const SOCKETS: usize = 5;

/// NTP pool used when DHCP does not provide a server
pub const DEFAULT_NTP_HOST: &str = "pool.ntp.org";

/// Interval between successful synchronizations
pub const RESYNC_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Delay before retrying a failed synchronization
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// Timeout for a DHCPACK to the DHCPINFORM
const INFORM_WINDOW: Duration = Duration::from_millis(1500);

/// Maximum DHCP option 12 hostname length, matching the buffer size in `embassy-net`
const HOSTNAME_LEN: usize = 32;

/// Build a DHCPv4 configuration advertising `name` in option 12.
/// Non-alphanumeric characters are replaced with hyphens, consecutive or leading/trailing hyphens are stripped,
/// and option 12 is omitted if no valid characters remain.
#[must_use]
pub fn dhcp_config(name: &str) -> Config {
    let mut dhcp = DhcpConfig::default();
    let mut hostname = heapless::String::<HOSTNAME_LEN>::new();
    for ch in name.chars() {
        let ch = if ch.is_ascii_alphanumeric() { ch } else { '-' };
        if ch == '-' && (hostname.is_empty() || hostname.ends_with('-')) {
            continue;
        }
        if hostname.push(ch).is_err() {
            break;
        }
    }
    // Trim any trailing hyphen left after collapsing consecutive non-alphanumeric characters
    if hostname.ends_with('-') {
        hostname.pop();
    }
    dhcp.hostname = (!hostname.is_empty()).then_some(hostname);
    Config::dhcpv4(dhcp)
}

/// Wait until the network stack acquires an IPv4 lease and log the address, gateway, and DNS count
pub async fn wait_for_address(stack: Stack<'static>) {
    defmt::info!("net: waiting for a lease");
    stack.wait_config_up().await;
    if let Some(cfg) = stack.config_v4() {
        let address = Ipv4(cfg.address.address().octets());
        match cfg.gateway {
            Some(gateway) => defmt::info!(
                "net: {}/{=u8} gateway {} dns {}",
                address,
                cfg.address.prefix_len(),
                Ipv4(gateway.octets()),
                cfg.dns_servers.len(),
            ),
            None => defmt::info!(
                "net: {}/{=u8} without a gateway, dns {}",
                address,
                cfg.address.prefix_len(),
                cfg.dns_servers.len(),
            ),
        }
    }
}

/// Formats the first configured DNS server for lookup failure warnings, or `"none configured"`
/// if the DHCP lease did not provide one.
struct Resolver(Stack<'static>);

impl defmt::Format for Resolver {
    fn format(&self, f: defmt::Formatter<'_>) {
        match self.0.config_v4().and_then(|c| c.dns_servers.first().copied()) {
            Some(server) => defmt::write!(f, "{}", Ipv4(server.octets())),
            None => defmt::write!(f, "none configured"),
        }
    }
}

/// Resolve `host` to its first IPv4 address, returning literal IPv4 addresses without a DNS query
pub async fn resolve(stack: Stack<'static>, host: &str) -> Option<IpAddress> {
    match stack
        .dns_query(host, embassy_net::dns::DnsQueryType::A)
        .with_timeout(Duration::from_secs(10))
        .await
    {
        Ok(Ok(addrs)) => {
            if addrs.is_empty() {
                defmt::warn!("net: {=str} has no address", host);
            }
            addrs.first().copied()
        }
        Ok(Err(error)) => {
            defmt::warn!(
                "net: {=str} did not resolve ({}), resolver {}",
                host,
                error,
                Resolver(stack),
            );
            None
        }
        Err(_) => {
            defmt::warn!(
                "net: the lookup of {=str} timed out, resolver {}",
                host,
                Resolver(stack),
            );
            None
        }
    }
}

/// The station MAC a link reports after the stack is built, split across two words, zero until set.
/// embassy-net copies the hardware address when the stack is created and never refreshes it, so a
/// coprocessor that reports its address over its RPC leaves `Stack::hardware_address` at zero.
static STATION_MAC_HI: AtomicU32 = AtomicU32::new(0);
static STATION_MAC_LO: AtomicU32 = AtomicU32::new(0);

/// Record the station MAC once a link reports it, for the paths the stack's cached address does not
/// reach. Set once at association, long before it is read.
pub fn set_station_mac(mac: [u8; 6]) {
    STATION_MAC_HI.store(u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]), Ordering::Relaxed);
    STATION_MAC_LO.store(u32::from_be_bytes([mac[4], mac[5], 0, 0]), Ordering::Relaxed);
}

/// The MAC to identify this station with, the stack's own where it is set and the link-reported
/// address otherwise, or `None` before either is known.
fn station_mac(stack: Stack<'static>) -> Option<[u8; 6]> {
    let cached = match stack.hardware_address() {
        HardwareAddress::Ethernet(mac) => Some(mac.0),
        #[allow(
            unreachable_patterns,
            reason = "the other arms exist only with smoltcp's other mediums"
        )]
        _ => None,
    };
    if let Some(mac) = cached {
        if mac != [0; 6] {
            return Some(mac);
        }
    }
    let hi = STATION_MAC_HI.load(Ordering::Relaxed).to_be_bytes();
    let lo = STATION_MAC_LO.load(Ordering::Relaxed).to_be_bytes();
    let mac = [hi[0], hi[1], hi[2], hi[3], lo[0], lo[1]];
    (mac != [0; 6]).then_some(mac)
}

/// Request NTP servers (option 42) and timezone options (100, 101, and 2) via DHCPINFORM,
/// returning `None` if no DHCPACK is received.
/// `embassy-net`'s DHCP client does not request these options,
/// so this sends a separate DHCPINFORM on a raw socket bound to the DHCP client port.
pub async fn offer_from_dhcp(stack: Stack<'static>) -> Option<sntp::DhcpOffer> {
    let Some(mac) = station_mac(stack) else {
        defmt::warn!("dhcp: station MAC not known, cannot send DHCPINFORM");
        return None;
    };
    let Some(config) = stack.config_v4() else {
        defmt::warn!("dhcp: no lease held when sending DHCPINFORM");
        return None;
    };
    let client_ip = config.address.address().octets();
    // Use a transaction ID distinct from the stack's DHCP client
    let xid = (Instant::now().as_ticks() as u32) ^ u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);

    let mut rx_meta = [RawPacketMetadata::EMPTY; 4];
    // Allow the standard 576-byte DHCP response
    let mut rx_buf = [0u8; 640];
    let mut tx_meta = [RawPacketMetadata::EMPTY; 2];
    let mut tx_buf = [0u8; sntp::INFORM_LEN];
    let socket = RawSocket::new(
        stack,
        Some(IpVersion::Ipv4),
        Some(IpProtocol::Udp),
        &mut rx_meta,
        &mut rx_buf,
        &mut tx_meta,
        &mut tx_buf,
    );

    let mut query = [0u8; sntp::INFORM_LEN];
    sntp::inform(&mut query, mac, client_ip, xid);
    let mut datagram = [0u8; 640];

    // Retry once because both request and response are broadcast
    for _ in 0..2 {
        socket.send(&query).await;
        let window = Instant::now() + INFORM_WINDOW;
        while let Ok(received) = with_deadline(window, socket.recv(&mut datagram)).await {
            let Ok(len) = received else { continue };
            let Some(offer) = sntp::parse_ack(&datagram[..len], mac, xid) else {
                continue;
            };
            match offer.ntp.first() {
                Some(&first) => defmt::info!("dhcp: {=usize} ntp server(s), first {}", offer.ntp.len(), Ipv4(first)),
                None => defmt::warn!("dhcp: ack has no option-42 ntp server"),
            }
            return Some(offer);
        }
    }
    match config.gateway {
        Some(gw) => defmt::warn!("dhcp: no ack to DHCPINFORM, gateway {}", Ipv4(gw.octets())),
        None => defmt::warn!("dhcp: no ack to DHCPINFORM, no gateway"),
    }
    None
}

/// Timeout for a usable NTP reply
const NTP_WINDOW: Duration = Duration::from_secs(5);

/// Value returned by the server in its reply, from the uptime on a chip without a registered RNG
fn ntp_nonce() -> u64 {
    match (firmware_common::random::draw_u32(), firmware_common::random::draw_u32()) {
        (Some(high), Some(low)) => (u64::from(high) << 32) | u64::from(low),
        _ => Instant::now().as_ticks(),
    }
}

/// Query one NTP server and return the time at the reception of its reply.
/// Unusable replies are skipped until [`NTP_WINDOW`] elapses.
pub async fn sntp_query(stack: Stack<'static>, server: IpAddress) -> Option<Phase> {
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    // Allow extension and authentication fields after the base response
    let mut rx_buf = [0u8; 256];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_buf = [0u8; sntp::MESSAGE_LEN];
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx_buf, &mut tx_meta, &mut tx_buf);
    // Bind an ephemeral client port
    socket.bind(0).ok()?;
    let nonce = ntp_nonce();
    let request = sntp::request(nonce);
    let sent = Instant::now();
    socket
        .send_to(&request, IpEndpoint::new(server, sntp::SERVER_PORT))
        .await
        .ok()?;

    let deadline = sent + NTP_WINDOW;
    loop {
        // Parse directly from the socket buffer to allow extended responses
        let phase = with_deadline(
            deadline,
            socket.recv_from_with(|reply, _| {
                sntp::reply_phase(reply, nonce, sent.as_micros(), Instant::now().as_micros())
            }),
        )
        .await
        .ok()?;
        if let Some(phase) = phase {
            defmt::info!(
                "sntp: round trip {=u64} us, uncertainty {=u32} us",
                phase.uptime_us.saturating_sub(sent.as_micros()),
                phase.sigma_us
            );
            return Some(phase);
        }
        defmt::warn!("sntp: unusable reply skipped");
    }
}

/// Network time minus the wall clock in milliseconds, `None` while the clock is unset
fn clock_offset_ms(phase: &Phase) -> Option<i64> {
    let clock_ms = wall_clock::seeded_wall_clock_unix_ms()?;
    let elapsed_us = Instant::now().as_micros().saturating_sub(phase.uptime_us);
    let network_ms = phase.reference_unix_us.saturating_add(elapsed_us) / 1_000;
    Some(network_ms.cast_signed() - clock_ms.cast_signed())
}

/// Return the DHCP-leased default gateway as raw IPv4 octets, if present
fn gateway_address(stack: Stack<'static>) -> Option<[u8; 4]> {
    stack.config_v4()?.gateway.map(|gateway| gateway.octets())
}

/// Apply a DHCP timezone offer via [`firmware_common::tz`] and record the outcome for the UI
fn offer_timezone(offer: sntp::TzOffer) {
    use firmware_common::tz::{NetworkOffer, offer_from_network};
    let state = match offer {
        sntp::TzOffer::Rule(rule) => match offer_from_network(rule) {
            NetworkOffer::Applied => {
                defmt::info!("dhcp: timezone applied, {}", defmt::Display2Format(&rule));
                sntp::TzOfferState::Applied(rule)
            }
            NetworkOffer::Held => {
                defmt::info!(
                    "dhcp: timezone offer ignored, set manually, {}",
                    defmt::Display2Format(&rule)
                );
                sntp::TzOfferState::Held(rule)
            }
        },
        sntp::TzOffer::NameOnly => {
            defmt::warn!("dhcp: option 101 only, serve option 100");
            sntp::TzOfferState::NameOnly
        }
        sntp::TzOffer::Unreadable => {
            defmt::warn!("dhcp: option 100 unreadable");
            sntp::TzOfferState::Unreadable
        }
        sntp::TzOffer::None => {
            defmt::info!("dhcp: no timezone offered");
            sntp::TzOfferState::None
        }
    };
    sntp::tz_offered(state);
}

/// Synchronize once using DHCP-provided servers, the pool, or the gateway as a last resort,
/// returning `true` after a usable response even when source priority prevents a clock adjustment.
/// Every outcome updates the shared synchronization status.
pub async fn sync_once(stack: Stack<'static>, host: &'static str) -> bool {
    sntp::fetching(host);
    let offer = offer_from_dhcp(stack).await;
    if let Some(offer) = &offer {
        offer_timezone(offer.tz);
    }
    // Prefer DHCP-provided servers, including on networks without internet access
    let leased = offer.map(|offer| offer.ntp).unwrap_or_default();
    let mut answer = None;
    let mut queried = false;
    for address in &leased {
        queried = true;
        let [a, b, c, d] = *address;
        if let Some(phase) = sntp_query(stack, IpAddress::v4(a, b, c, d)).await {
            answer = Some((Some(*address), phase));
            break;
        }
        defmt::warn!("sntp: {} did not answer", Ipv4(*address));
    }
    // Fall back to the NTP pool hostname if no DHCP-provided server answered
    if answer.is_none() {
        if let Some(server) = resolve(stack, host).await {
            queried = true;
            answer = sntp_query(stack, server).await.map(|phase| (None, phase));
        }
    }
    // No upstream server answered and the pool did not resolve, so query the gateway.
    // A home router often serves time on a LAN with no route to the internet.
    // A lease without a gateway has no address to query.
    if answer.is_none()
        && let Some(gateway) = gateway_address(stack)
    {
        queried = true;
        let [a, b, c, d] = gateway;
        defmt::info!("sntp: using gateway fallback {}", Ipv4(gateway));
        answer = sntp_query(stack, IpAddress::v4(a, b, c, d))
            .await
            .map(|phase| (Some(gateway), phase));
        if answer.is_none() {
            defmt::warn!("sntp: gateway {} fallback did not answer", Ipv4(gateway));
        }
    }
    let Some((server, phase)) = answer else {
        if queried {
            defmt::warn!("sntp: no usable reply");
            sntp::fetched(sntp::SyncState::NoReply, leased.first().copied());
        } else {
            defmt::warn!("sntp: no server to query");
            sntp::fetched(sntp::SyncState::NoServer, None);
        }
        return false;
    };
    let offset_ms = clock_offset_ms(&phase);
    let correction = sntp::apply(phase);
    let unix = phase.reference_unix_us / 1_000_000;
    match correction {
        sntp::Correction::Seed => defmt::info!("sntp: clock set to {=u64} UNIX", unix),
        sntp::Correction::Step => defmt::info!("sntp: clock stepped to {=u64} UNIX", unix),
        sntp::Correction::Hold => defmt::info!("sntp: {=u64} UNIX, clock not stepped", unix),
    }
    if let Some(offset_ms) = offset_ms {
        defmt::info!("sntp: network time minus clock was {=i64} ms", offset_ms);
    }
    if let Some(rate) = wall_clock::rate_estimate() {
        defmt::info!("sntp: uptime rate {=i32} ppb, uncertainty {=u32} ppb", rate.rate_ppb, rate.sigma_ppb);
    }
    sntp::fetched(correction.into(), server);
    true
}

/// Run periodic SNTP synchronization
#[embassy_executor::task]
pub async fn sntp_task(stack: Stack<'static>, host: &'static str) -> ! {
    crate::psram::offloaded(move || sntp_loop(stack, host)).await
}

/// Drive a status LED reflecting network link state: fast blink when the driver has not started,
/// off while there is no physical link (no cable, or no access point joined), slow blink while
/// the link is up and waiting for a DHCP lease, and solid on once an IPv4 address is assigned.
pub async fn link_led(mut led: impl OutputPin, stack: Option<Stack<'static>>) -> ! {
    /// Half-period when the network driver has not started
    const NO_DRIVER_MS: u64 = 125;
    /// Half-period while waiting for a DHCP lease, and the poll period otherwise
    const NO_LEASE_MS: u64 = 500;

    loop {
        let blink = match stack {
            None => Some(NO_DRIVER_MS),
            Some(stack) if !stack.is_link_up() => {
                let _ = led.set_low();
                None
            }
            Some(stack) if !stack.is_config_up() => Some(NO_LEASE_MS),
            Some(_) => {
                let _ = led.set_high();
                None
            }
        };
        match blink {
            Some(half) => {
                let _ = led.set_high();
                Timer::after(Duration::from_millis(half)).await;
                let _ = led.set_low();
                Timer::after(Duration::from_millis(half)).await;
            }
            None => Timer::after(Duration::from_millis(NO_LEASE_MS)).await,
        }
    }
}

/// Synchronize periodically and handle manual requests
pub async fn sntp_loop(stack: Stack<'static>, host: &'static str) -> ! {
    loop {
        if !stack.is_config_up() {
            // Complete manual requests with NoLink while disconnected
            sntp::abandoned();
            let waited = select(stack.wait_config_up(), sntp::wait_sync_request()).await;
            if matches!(waited, Either::Second(())) {
                sntp::abandoned();
                continue;
            }
        }
        let answered = sync_once(stack, host).await;
        // Wait for the scheduled retry or a manual request
        let _ = select(
            Timer::after(if answered { RESYNC_INTERVAL } else { RETRY_INTERVAL }),
            sntp::wait_sync_request(),
        )
        .await;
    }
}
