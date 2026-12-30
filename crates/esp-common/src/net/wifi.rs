//! Wi-Fi station-mode network interface.
//!
//! Manages the radio controller, scans, saved-network selection, and connection status.
//!
//! The controller and clocks run only while Wi-Fi is needed.

use embassy_executor::Spawner;
use embassy_futures::select::{Either3, Either4, select, select3, select4};
use embassy_net::{Stack, StackResources};
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Duration, Timer};
use esp_hal::peripherals::WIFI;
use esp_hal::time::Duration as EspDuration;
use esp_radio::wifi::scan::{ScanConfig, ScanTypeConfig};
use esp_radio::wifi::sta::{ScanMethod, StationConfig};
use esp_radio::wifi::{
    AuthenticationMethod, AuthenticationMethodConfig, Config as WifiConfig, ConnectionError, ControllerConfig,
    DisconnectReason, PowerSaveMode, Protocol, Protocols, WifiController, WifiError,
};
use firmware_common::addr_fmt::Mac;
use firmware_common::ambient::{self, Method};
use firmware_common::netcfg::{self, Link, LinkState, SECRET_MAX, SSID_MAX, SavedNetwork, Ssid};
use firmware_common::power;
use firmware_common::wifiscan::{self, Ap, Aps, Reselect, ScanState, Security, WIFI_SCAN_CAP};
use firmware_common::wifisurvey;
use static_cell::StaticCell;

/// Station network device, which outlives each controller
pub use esp_radio::wifi::Interface;

use crate::net::{SOCKETS, dhcp_config};

static RESOURCES: StaticCell<StackResources<SOCKETS>> = StaticCell::new();

/// Poll interval for association state, IP address, and displayed signal strength
const POLL: Duration = Duration::from_secs(5);

/// Delay after a rejected association, preventing a continuous scan loop
const RETRY: Duration = Duration::from_secs(5);

/// Minimum active-scan dwell per channel.
///
/// The value exceeds the 102.4 ms beacon interval, allowing one complete beacon period and time
/// for probe responses.
const SCAN_DWELL_MIN: EspDuration = EspDuration::from_millis(120);

/// Maximum active-scan dwell per channel.
///
/// Thirteen empty channels produce the worst-case scan duration.
/// An active association is paused for the full scan.
const SCAN_DWELL_MAX: EspDuration = EspDuration::from_millis(200);

/// Minimum dwell for the scan used to select a saved network.
///
/// Join scans use a longer dwell than interactive scans to reduce missed networks.
const JOIN_DWELL_MIN: EspDuration = EspDuration::from_millis(300);

/// Maximum dwell for the scan used to select a saved network.
///
/// A complete scan of an empty band takes about six seconds before association begins.
const JOIN_DWELL_MAX: EspDuration = EspDuration::from_millis(450);

/// Maximum BSSIDs tried per association, ordered by signal strength.
///
/// Multiple access points may serve one SSID, and the strongest may reject the connection.
const JOIN_RETRIES: u8 = 4;

/// Minimum free internal heap required before scanning.
///
/// esp-radio allocates scan configuration and results internally.
/// Allocation failure can leave an unconfigured interface and trigger a driver panic, so low-memory scans are rejected
/// here.
/// The threshold includes headroom above the scan's normal allocation.
const SCAN_MIN_INTERNAL_FREE: usize = 8 * 1024;

/// BSSIDs that failed this round. Cleared once a connection succeeds or the saved list changes
type Failures = heapless::Vec<[u8; 6], WIFI_SCAN_CAP>;

/// Scan transmit power in esp-radio quarter-dBm units.
///
/// The 12 dBm setting gives probe requests more range than the 5 dBm driver default.
const TX_POWER_SCAN: i8 = 48;

/// Association transmit-power bounds in quarter-dBm units.
///
/// The upper bound is below the level at which esp-radio documents authentication failures,
/// and the lower bound is the driver default.
const TX_POWER_MAX: i8 = 64;
const TX_POWER_MIN: i8 = 20;

/// RSSI at which each bound is reached
const RSSI_NEAR_DBM: i8 = -45;
const RSSI_FAR_DBM: i8 = -75;

/// Transmit power for an access point received at `rssi`.
///
/// Near-symmetric path loss makes RSSI a useful estimate of the signal received by the access
/// point.
/// Transmit power is interpolated over the RSSI range where additional power can affect the
/// association result.
fn tx_power_for(rssi: i8) -> i8 {
    let rssi_dbm = i32::from(rssi.clamp(RSSI_FAR_DBM, RSSI_NEAR_DBM));
    let span = i32::from(RSSI_NEAR_DBM) - i32::from(RSSI_FAR_DBM);
    let below_near = i32::from(RSSI_NEAR_DBM) - rssi_dbm;
    let range = i32::from(TX_POWER_MAX) - i32::from(TX_POWER_MIN);
    (i32::from(TX_POWER_MIN) + range * below_near / span) as i8
}

/// Additions of a build to [`maintain_link`]: the channel occupancy survey, which disconnects the radio from
/// any association while it runs, and the buffer profile of the persistent link.
#[allow(async_fn_in_trait, reason = "one implementor per build, never boxed")]
pub trait LinkHooks {
    /// Whether the build serves [`wifisurvey`] requests, so the link task waits on them
    const SURVEY: bool = false;

    /// Resolve once a survey is requested
    async fn survey_requested() {
        core::future::pending().await
    }

    /// Serve a requested survey on a dedicated controller, with no association standing
    async fn serve_survey(_wifi: &mut WIFI<'static>) {}

    /// Buffer profile used by a persistent link
    fn link_profile() -> ControllerConfig {
        ControllerConfig::default()
    }
}

/// No survey, and the driver's default buffers for the link
pub struct NoHooks;

impl LinkHooks for NoHooks {}

#[embassy_executor::task]
async fn stack_task(mut runner: embassy_net::Runner<'static, Interface>) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn link_task(wifi: WIFI<'static>, stack: Stack<'static>) -> ! {
    maintain_link::<NoHooks>(wifi, stack).await
}

/// Start the station stack and connect to an available saved network.
///
/// Returns before association. Call [`crate::net::wait_for_address`] when an address is required.
pub fn start(spawner: Spawner, wifi: WIFI<'static>, name: &str, seed: u64) -> Stack<'static> {
    let stack = stack(spawner, name, seed);
    spawner.spawn(link_task(wifi, stack).expect("spawn the wifi link task"));
    stack
}

/// Start the station stack without starting the radio controller.
///
/// The driver exposes one interface that outlives each controller and reports the link down while
/// no controller exists.
pub fn stack(spawner: Spawner, name: &str, seed: u64) -> Stack<'static> {
    let resources = RESOURCES
        .try_init(StackResources::new())
        .expect("the network stack is made once and outlives every controller");
    stack_on(spawner, name, seed, resources)
}

/// [`stack`] over socket storage the caller sized, for a build that runs more uplinks than
/// [`SOCKETS`] counts.
pub fn stack_on<const N: usize>(
    spawner: Spawner,
    name: &str,
    seed: u64,
    resources: &'static mut StackResources<N>,
) -> Stack<'static> {
    let device = Interface::station();
    let (stack, runner) = embassy_net::new(device, dhcp_config(name), resources, seed);
    spawner.spawn(stack_task(runner).expect("spawn the network stack"));
    stack
}

/// Maintain a connection to an available saved network.
///
/// With no saved network, or while the power mode has dropped the link, waits with the controller
/// stopped but still handles scan requests.
pub async fn maintain_link<H: LinkHooks>(mut wifi: WIFI<'static>, stack: Stack<'static>) -> ! {
    // Set when a wait below started a beacon time turn
    let mut time_turn = false;
    #[cfg(feature = "cell-time")]
    crate::cell_capture::wifi_present();
    loop {
        netcfg::set_link(Link::none());
        while power::wifi_attempts_paused() {
            power::wait_network_change().await;
        }
        // Every controller below is created after this point, so a cell capture lease parks the link here
        #[cfg(feature = "cell-time")]
        crate::cell_capture::wifi_park().await;
        let sweep_turn = core::mem::take(&mut time_turn) || ambient::take_turn(Method::Wifi);
        // Surveys run on a fresh, unassociated controller and also feed beacon time.
        // If a survey ran during a beacon time turn without setting the clock, end the turn here.
        if H::SURVEY && wifisurvey::requested() {
            // A cell capture lease or a pause ends the survey, which resumes afterwards while it is still requested
            #[cfg(feature = "cell-time")]
            select3(H::serve_survey(&mut wifi), attempts_paused(), crate::cell_capture::wifi_wanted()).await;
            #[cfg(not(feature = "cell-time"))]
            select(H::serve_survey(&mut wifi), attempts_paused()).await;
            if sweep_turn {
                ambient::end_turn(Method::Wifi, false);
            }
            continue;
        }
        // Beacon time sweeps also run on a fresh, unassociated controller
        if sweep_turn {
            serve_time(&mut wifi).await;
            continue;
        }
        // Allow scans without saved credentials or while power saving dropped the link.
        // Reselection also runs a scan, and both requests clear together.
        if !configured_and_enabled() || !power::wifi_link_held() {
            if wifiscan::take_request() | wifiscan::take_reselect().is_some() {
                if netcfg::enabled() {
                    serve_scan(&mut wifi).await;
                } else {
                    wifiscan::abandoned(ScanState::Off);
                }
            } else {
                time_turn = wait_until_needed::<H>().await;
            }
            continue;
        }
        // Keep clocks running while the radio controller is active
        let awake = power::hold_awake_long();
        // Measure controller heap use before startup and after shutdown
        let before = crate::census::heap_stats().0;
        // Persistent links use the larger aggregation profile when memory permits
        match controller(wifi.reborrow(), H::link_profile()) {
            Ok(mut radio) => {
                defmt::info!(
                    "wifi: controller claim {=usize} B heap, phy calibration {}",
                    crate::census::heap_stats().0.saturating_sub(before),
                    esp_radio::last_calibration_result(),
                );
                let changed = Signal::new();
                // Drop the association attempt for a survey, a beacon time turn, power saving, or a pause.
                // The outer loop then waits or serves the survey or sweep on a new controller.
                let link = async {
                    #[cfg(feature = "cell-time")]
                    select(associate_on(&mut radio, stack, &changed), crate::cell_capture::wifi_wanted()).await;
                    #[cfg(not(feature = "cell-time"))]
                    associate_on(&mut radio, stack, &changed).await;
                };
                let power = power_changes(&changed, true);
                let time = ambient::wait_turn(Method::Wifi);
                time_turn = if H::SURVEY {
                    matches!(select4(link, H::survey_requested(), power, time).await, Either4::Fourth(()))
                } else {
                    matches!(select3(link, power, time).await, Either3::Third(()))
                };
                drop(radio);
                defmt::info!(
                    "wifi: stopped ({=usize} B retained)",
                    crate::census::heap_stats().0.saturating_sub(before)
                );
            }
            Err(err) => {
                defmt::error!("wifi: failed to start controller ({})", err);
                report_start_failure(err);
                Timer::after(RETRY).await;
            }
        }
        drop(awake);
    }
}

/// Wait with the controller stopped until a credential change, scan, survey, beacon time turn, or
/// power mode change needs the radio, returning whether a beacon time turn started.
async fn wait_until_needed<H: LinkHooks>() -> bool {
    let time = ambient::wait_turn(Method::Wifi);
    if H::SURVEY {
        let woke = select4(disturbed(), H::survey_requested(), power::wait_network_change(), time);
        matches!(woke.await, Either4::Fourth(()))
    } else {
        matches!(select3(disturbed(), power::wait_network_change(), time).await, Either3::Third(()))
    }
}

/// Run a beacon time sweep in a started turn, on the network window buffer profile
async fn serve_time(_wifi: &mut WIFI<'static>) {
    #[cfg(feature = "wifi-time")]
    super::wifi_time::serve(_wifi, window_profile()).await;
}

/// Raise `changed` after each [`power::wait_network_change`] wake, so [`associate_on`] re-reads
/// [`power::wifi_power_save`].
/// With `release` set, return once [`power::wifi_link_held`] clears or a pause begins without an association, so the
/// link task drops the controller.
/// This is the only [`power::wait_network_change`] waiter while an association runs.
async fn power_changes(changed: &Signal<CriticalSectionRawMutex, ()>, release: bool) {
    while !release || (power::wifi_link_held() && (associated() || !power::wifi_attempts_paused())) {
        power::wait_network_change().await;
        changed.signal(());
    }
}

/// Whether the published link status is that of an established association
fn associated() -> bool {
    matches!(netcfg::link().state, LinkState::Joined | LinkState::Up)
}

/// Wait until [`power::wifi_attempts_paused`] is set
async fn attempts_paused() {
    while !power::wifi_attempts_paused() {
        power::wait_network_change().await;
    }
}

/// Apply [`power::wifi_power_save`] to `controller` when it differs from `applied`, and return the decision.
/// A failed apply is logged once per decision, and the controller continues in its previous mode.
fn apply_power_save(controller: &mut WifiController<'_>, applied: bool) -> bool {
    let save = power::wifi_power_save();
    if save == applied {
        return applied;
    }
    let mode = if save { PowerSaveMode::Minimum } else { PowerSaveMode::None };
    match controller.set_power_saving(mode) {
        Ok(()) if save => defmt::info!("wifi: power save minimum"),
        Ok(()) => defmt::info!("wifi: power save off"),
        Err(err) => defmt::warn!("wifi: power save not applied ({})", err),
    }
    save
}

/// Start an unconfigured radio controller on the given buffer profile.
///
/// Dropping the controller stops the radio and releases its memory.
/// [`associate`] selects the network and responds to saved-network changes.
///
/// # Errors
/// The radio failed to start.
pub fn controller(wifi: WIFI<'_>, config: ControllerConfig) -> Result<WifiController<'_>, WifiError> {
    let mut controller = WifiController::new(wifi, config)?;
    // Construction starts and calibrates the PHY. Record the calibration for this boot
    crate::phycal::note_phy_up();
    // Override the transmit-power default set during construction
    controller.set_max_tx_power(TX_POWER_SCAN)?;
    Ok(controller)
}

/// Buffer profile for a network window running clock sync or one manifest request.
///
/// Boards with PSRAM retain the default throughput profile.
/// Boards sharing internal heap with the panel reduce buffer counts but retain aggregation.
/// Each static RX buffer consumes about 1.6 KB for the controller's lifetime, and reassembly uses those reserved
/// buffers.
pub fn window_profile() -> ControllerConfig {
    if cfg!(feature = "psram") {
        return ControllerConfig::default();
    }
    ControllerConfig::default()
        .with_static_rx_buf_num(4)
        .with_dynamic_rx_buf_num(8)
        .with_dynamic_tx_buf_num(6)
        // Enable block acknowledgements for the RX buffers already reserved above
        .with_ampdu_rx_enable(true)
        // Window jobs do not upload enough data to benefit from TX aggregation
        .with_ampdu_tx_enable(false)
        // Keep the block-ack window within both RX buffer counts
        .with_rx_ba_win(4)
}

/// Maintain an association until Wi-Fi is disabled or no networks remain.
///
/// Associations are retried after disconnects caused by access-point or radio conditions.
/// Returns when Wi-Fi is disabled, no saved networks remain, or connection attempts are paused without an association,
/// allowing the caller to drop the controller.
///
/// A scan selects the strongest available saved network, allowing automatic roaming between
/// locations.
///
/// Applies [`power::wifi_power_save`] while connected, and is the only [`power::wait_network_change`] waiter while it
/// runs.
pub async fn associate(controller: &mut WifiController<'_>, stack: Stack<'static>) {
    let changed = Signal::new();
    select(associate_on(controller, stack, &changed), power_changes(&changed, false)).await;
}

/// [`associate`], re-reading [`power::wifi_power_save`] whenever the caller raises `changed`
async fn associate_on(
    controller: &mut WifiController<'_>,
    stack: Stack<'static>,
    changed: &Signal<CriticalSectionRawMutex, ()>,
) {
    // The controller starts with `PowerSaveMode::None`
    let mut power_save = false;
    let mut joined_at = netcfg::generation();
    let mut pointed_at: Option<SavedNetwork> = None;
    let mut preferred: Option<Ssid> = None;
    // Access points that already failed this round
    let mut failed = Failures::new();
    // The access point used by the current attempt
    let mut pointed_bssid = [0u8; 6];
    // Select an access point before the first connection attempt
    let mut repick = true;
    loop {
        if !configured_and_enabled() {
            netcfg::set_link(Link::none());
            return;
        }
        // A pause keeps an established association and defers scans and changes of network until it ends
        let paused = power::wifi_attempts_paused();
        if paused && !controller.is_connected() {
            netcfg::set_link(Link::none());
            return;
        }
        // A changed list may name a different SSID, so earlier failures are cleared
        if !paused && netcfg::generation() != joined_at {
            joined_at = netcfg::generation();
            failed.clear();
            repick = true;
        }
        // A reselection request rescans and retries.
        // A pinned network the user chose is preferred for the next attempt, and any clears earlier failures so every
        // saved network is retried.
        match (!paused).then(wifiscan::take_reselect).flatten() {
            Some(Reselect::Pinned(pick)) => {
                preferred = Some(pick);
                repick = true;
            }
            Some(Reselect::Any) => {
                failed.clear();
                repick = true;
            }
            None => {}
        }
        // Run interactive scans only between connection attempts.
        // A pending repick performs its own longer scan and satisfies the same request.
        if !paused && wifiscan::take_request() && !repick {
            scan(controller).await;
        }
        if repick && !paused {
            repick = false;
            // Clear the status of the previous association first, so a pause ends the attempt
            searching(None);
            if pointed_at.take().is_some() {
                let _ = controller.disconnect_async().await;
            }
            // Scan before selecting among saved networks
            scan_to_join(controller).await;
            let Some((network, bssid, rssi)) = choose(preferred.take().as_ref(), &failed) else {
                // Distinguish unavailable saved networks from rejected access points
                if failed.is_empty() {
                    defmt::info!("wifi: none of the saved networks are in range");
                } else {
                    defmt::info!("wifi: failed to connect to every known access point in range");
                }
                let _ = select(Timer::after(RETRY), disturbed()).await;
                failed.clear();
                repick = true;
                continue;
            };
            if let Err(err) = configure(controller, &network, bssid, rssi) {
                defmt::warn!("wifi: could not configure the connection ({})", err);
                let _ = failed.push(bssid);
                repick = true;
                let _ = select(Timer::after(RETRY), disturbed()).await;
                continue;
            }
            pointed_at = Some(network);
            pointed_bssid = bssid;
        }
        if controller.is_connected() {
            // A successful connection clears the failures from this round
            failed.clear();
            publish(controller, stack, pointed_at.as_ref().map(|net| &net.ssid));
            power_save = apply_power_save(controller, power_save);
            // Refresh status periodically, or immediately on a configuration request, a network change, or a lease or
            // link change.
            let _ = select4(Timer::after(POLL), disturbed(), changed.wait(), lease_or_link_moved(stack)).await;
            continue;
        }
        // The association ended during a pause
        if power::wifi_attempts_paused() {
            continue;
        }
        searching(pointed_at.as_ref().map(|net| &net.ssid));
        match controller.connect_async().await {
            Ok(_) => defmt::info!("wifi: associated"),
            Err(err) => {
                report_failure(&err);
                // Try the next access point serving this SSID
                let _ = failed.push(pointed_bssid);
                repick = true;
                let _ = select(Timer::after(RETRY), disturbed()).await;
            }
        }
    }
}

/// Publish a connecting link, naming the network the attempt is for
fn searching(ssid: Option<&Ssid>) {
    netcfg::set_link(Link {
        state: LinkState::Connecting,
        ssid: ssid.cloned(),
        ..Link::none()
    });
}

/// Wait until the DHCP lease is gained or lost, or the station link goes up or down
async fn lease_or_link_moved(stack: Stack<'static>) {
    let lease_up = stack.is_config_up();
    let link_up = stack.is_link_up();
    let lease = async {
        if lease_up {
            stack.wait_config_down().await;
        } else {
            stack.wait_config_up().await;
        }
    };
    let link = async {
        if link_up {
            stack.wait_link_down().await;
        } else {
            stack.wait_link_up().await;
        }
    };
    let _ = select(lease, link).await;
}

/// Wait for a credential change, scan request, selected network, or cell capture lease
async fn disturbed() {
    #[cfg(feature = "cell-time")]
    let _ = select3(netcfg::wait_changed(), wifiscan::wait_request(), crate::cell_capture::wifi_wanted()).await;
    #[cfg(not(feature = "cell-time"))]
    let _ = select(netcfg::wait_changed(), wifiscan::wait_request()).await;
}

/// Select the next saved network and return it with its BSSID and RSSI.
///
/// A user-selected network takes priority while it is saved and available.
/// Otherwise, select the strongest scanned BSSID that has not failed during this round.
/// Unseen networks are skipped.
fn choose(preferred: Option<&Ssid>, failed: &Failures) -> Option<(SavedNetwork, [u8; 6], i8)> {
    netcfg::with(|saved| {
        if let Some(name) = preferred
            && let Some(net) = saved.iter().find(|net| net.ssid == *name)
            && let Some((rssi, bssid)) = strongest_bssid(&net.ssid, failed)
        {
            return Some((net.clone(), bssid, rssi));
        }
        // Read the small scan list once per saved network instead of copying it.
        // Networks with no remaining BSSID are excluded automatically.
        saved
            .iter()
            .filter_map(|net| strongest_bssid(&net.ssid, failed).map(|(rssi, bssid)| (rssi, net, bssid)))
            .max_by_key(|(rssi, ..)| *rssi)
            .map(|(rssi, net, bssid)| (net.clone(), bssid, rssi))
    })
}

/// The strongest BSSID for this SSID that has not failed this round, with its RSSI
fn strongest_bssid(ssid: &Ssid, failed: &Failures) -> Option<(i8, [u8; 6])> {
    wifiscan::with(|aps| {
        aps.iter()
            .filter(|ap| ap.ssid == *ssid)
            .filter(|ap| !failed.contains(&ap.bssid))
            .max_by_key(|ap| ap.rssi)
            .map(|ap| (ap.rssi, ap.bssid))
    })
}

/// Start the controller for one scan, then stop it.
///
/// This supports scan requests when no network is configured.
async fn serve_scan(wifi: &mut WIFI<'static>) {
    // Held for as long as the radio is, as a window or an association holds it
    let awake = power::hold_awake();
    match controller(wifi.reborrow(), <_>::default()) {
        Ok(mut radio) => scan(&mut radio).await,
        Err(err) => {
            defmt::error!("wifi: failed to start controller for scan ({})", err);
            wifiscan::abandoned(ScanState::Failed);
        }
    }
    drop(awake);
}

/// Scan for access points and publish the results.
///
/// Scanning pauses an active association while the radio visits other channels, so scans run only
/// on request.
///
/// This interactive scan uses shorter dwell times than [`scan_to_join`].
///
/// Active scanning probes each channel instead of waiting for beacons.
/// Explicit dwell times replace the 10/20 ms defaults, which are shorter than a beacon interval and miss many access
/// points.
pub async fn scan(controller: &mut WifiController<'_>) {
    scan_dwelling(controller, SCAN_DWELL_MIN, SCAN_DWELL_MAX).await;
}

/// Scan with longer dwell times for saved-network selection
async fn scan_to_join(controller: &mut WifiController<'_>) {
    scan_dwelling(controller, JOIN_DWELL_MIN, JOIN_DWELL_MAX).await;
}

/// Run one scan with the given per-channel dwell and publish its results
async fn scan_dwelling(controller: &mut WifiController<'_>, min: EspDuration, max: EspDuration) {
    // Reject low-memory scans before esp-radio allocates internally and can panic.
    // Callers already handle an abandoned scan as an empty result.
    let (used, total) = crate::census::heap_stats();
    let free = total.saturating_sub(used);
    if free < SCAN_MIN_INTERNAL_FREE {
        defmt::warn!("wifi: insufficient memory to scan ({=usize} B free)", free);
        wifiscan::abandoned(ScanState::Failed);
        return;
    }
    let config = ScanConfig::default()
        .with_max(WIFI_SCAN_CAP)
        .with_scan_type(ScanTypeConfig::Active { min, max });
    match controller.scan_async(&config).await {
        Ok(found) => {
            let mut aps = Aps::new();
            for info in &found {
                // Ignore hidden or invalid SSIDs because saved networks are matched by name
                let name = info.ssid.as_str().as_bytes();
                let Ok(ssid) = Ssid::from_slice(name) else {
                    continue;
                };
                if ssid.is_empty() {
                    continue;
                }
                // Log channel and security details used to diagnose association compatibility
                defmt::info!(
                    "wifi: found {=str} on channel {=u8} at {=i8} dBm, {}, bssid {}",
                    info.ssid.as_str(),
                    info.channel,
                    info.signal_strength,
                    Auth(info.auth_method),
                    Mac(info.bssid),
                );
                let _ = aps.push(Ap {
                    ssid,
                    rssi: info.signal_strength,
                    security: security(info.auth_method),
                    bssid: info.bssid,
                    // The driver reports a channel the scan omitted as 0
                    channel: Some(info.channel).filter(|&channel| channel != 0),
                });
            }
            defmt::info!("wifi: scan found {=usize} access points", aps.len());
            wifiscan::finished(&aps);
        }
        Err(err) => {
            defmt::warn!("wifi: scan failed ({})", err);
            wifiscan::abandoned(ScanState::Failed);
        }
    }
}

/// Formats an access point's authentication method without the `Option` wrapper
struct Auth(Option<AuthenticationMethod>);

impl defmt::Format for Auth {
    fn format(&self, f: defmt::Formatter) {
        match &self.0 {
            Some(method) => defmt::write!(f, "{}", method),
            None => defmt::write!(f, "unspecified security"),
        }
    }
}

/// Classify the connection requirements advertised by an access point.
///
/// WEP, WPA1, and enterprise methods are unsupported: the association floor rejects the first two,
/// and the panel cannot collect enterprise credentials.
fn security(method: Option<AuthenticationMethod>) -> Security {
    match method {
        Some(AuthenticationMethod::None) => Security::Open,
        // Treat an unspecified method as personal security.
        // An unnecessary password prompt is recoverable, whereas attempting a protected network without one is not.
        None
        | Some(
            AuthenticationMethod::Wpa2Personal
            | AuthenticationMethod::WpaWpa2Personal
            | AuthenticationMethod::Wpa3Personal
            | AuthenticationMethod::Wpa2Wpa3Personal,
        ) => Security::Personal,
        Some(_) => Security::Unsupported,
    }
}

/// Publish a radio startup failure for the panel and console
pub fn report_start_failure(err: WifiError) {
    netcfg::set_link(Link {
        state: LinkState::Failed,
        reason: Some(match err {
            WifiError::OutOfMemory => "Not enough free memory for the radio",
            _ => "Radio could not start",
        }),
        ..Link::none()
    });
}

/// Reports a failed connection attempt
fn report_failure(err: &ConnectionError) {
    let ConnectionError::Failed(info) = err else {
        defmt::warn!("wifi: association failed ({})", err);
        return;
    };
    // Name the exact access point and signal used by this attempt
    defmt::warn!(
        "wifi: connection to {=str} at {} failed ({}), received at {=i8} dBm",
        info.ssid.as_str(),
        Mac(info.bssid),
        info.reason,
        info.rssi,
    );
    netcfg::set_link(Link {
        state: LinkState::Failed,
        ssid: Ssid::from_slice(info.ssid.as_str().as_bytes()).ok(),
        rssi: Some(info.rssi),
        reason: Some(connection_failure_reason(info.reason)),
        ..Link::none()
    });
}

/// Maps an association failure to a concise user-facing reason
fn connection_failure_reason(reason: DisconnectReason) -> &'static str {
    use DisconnectReason as R;

    match reason {
        R::NoAccessPointFound => "Not in range",
        R::AuthenticationFailed | R::HandshakeTimeout | R::FourWayHandshakeTimeout => "Password was not accepted",
        R::MicFailure => "Network security check failed",
        R::AuthenticationExpired | R::AssociationNotAuthenticated => "Authentication failed",
        R::AssociationTooMany => "Network is full",
        R::NotAuthorizedThisLocation => "Network refused this device",
        R::BeaconTimeout | R::Timeout => "Network stopped answering",
        R::GroupCipherInvalid
        | R::PairwiseCipherInvalid
        | R::AkmpInvalid
        | R::CipherSuiteRejected
        | R::BadCipherOrAkm => "Unsupported network encryption",
        _ => "Connection failed",
    }
}

/// Return whether Wi-Fi is enabled and at least one network is configured
#[must_use]
pub fn configured_and_enabled() -> bool {
    netcfg::configured() && netcfg::enabled()
}

/// Point the controller at one saved network.
///
/// The caller owns a credential copy so driver configuration does not hold the saved-network lock.
fn configure(
    controller: &mut WifiController<'_>,
    network: &SavedNetwork,
    bssid: [u8; 6],
    rssi: i8,
) -> Result<(), WifiError> {
    let mut ssid = heapless::String::<SSID_MAX>::new();
    let mut password = heapless::String::<SECRET_MAX>::new();
    // Reject non-UTF-8 credentials rather than passing truncated text to the driver
    let _ = ssid.push_str(core::str::from_utf8(&network.ssid).unwrap_or_default());
    let _ = password.push_str(core::str::from_utf8(&network.secret).unwrap_or_default());
    // Set power per BSSID because access points sharing an SSID can differ greatly in RSSI
    let power = tx_power_for(rssi);
    controller.set_max_tx_power(power)?;
    defmt::info!(
        "wifi: connecting to {=str} at {}, received at {=i8} dBm, transmitting at {=i8} dBm",
        ssid.as_str(),
        Mac(bssid),
        rssi,
        power / 4,
    );
    controller.set_config(&WifiConfig::Station(
        StationConfig::default()
            .with_ssid(ssid.as_str().try_into()?)
            // Use the exact access point selected by the scan
            .with_bssid(bssid)
            .with_authentication(authentication(password.as_str())?)
            .with_protocols(station_protocols())
            // Scan all channels so retries can advance through BSSIDs ranked by signal strength
            .with_scan_method(ScanMethod::AllChannels)
            .with_failure_retry_cnt(JOIN_RETRIES),
    ))
}

/// Advertise 802.11g/n on 2.4 GHz.
///
/// 802.11b is disabled on much of the deployed hardware, and supported boards do not require
/// b-only access points.
fn station_protocols() -> Protocols {
    Protocols::default().with_2_4(Protocol::G | Protocol::N)
}

/// Return the authentication the association runs under, with the password it needs.
///
/// WPA2 also permits mixed WPA2/WPA3 access points, negotiating WPA2 because SAE is unavailable in the firmware blobs.
/// Open networks must be selected explicitly because they advertise below any protected authentication floor.
///
/// # Errors
/// The password is longer than the driver accepts.
fn authentication(password: &str) -> Result<AuthenticationMethodConfig, WifiError> {
    if password.is_empty() {
        Ok(AuthenticationMethodConfig::Open)
    } else {
        Ok(AuthenticationMethodConfig::Wpa2Personal(password.try_into()?))
    }
}

/// Publish connection status for the console and panel
fn publish(controller: &WifiController<'_>, stack: Stack<'static>, ssid: Option<&Ssid>) {
    let lease = stack.config_v4();
    let address = lease.as_ref().map(|cfg| cfg.address.address().octets());
    netcfg::set_link(Link {
        state: if address.is_some() {
            LinkState::Up
        } else {
            LinkState::Joined
        },
        ssid: ssid.cloned(),
        address,
        gateway: lease.as_ref().and_then(|cfg| cfg.gateway).map(|router| router.octets()),
        // Reported in dBm, which is always negative and never near the byte's edges
        rssi: controller.rssi().ok().and_then(|dbm| i8::try_from(dbm).ok()),
        // A live association supersedes any previous failure reason
        reason: None,
    });
}
