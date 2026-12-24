//! Ethernet and Wi-Fi behind one network stack.
//!
//! [`NodeDevice`] passes the frames of the selected link to the stack used by the node.
//! Ethernet is selected at boot and whenever it has an address, and Wi-Fi after Ethernet has had none for
//! [`NO_CABLE_LIMIT`] or [`NO_LEASE_LIMIT`].
//! While Wi-Fi is selected, [`ProbeDevice`] gives Ethernet to a second stack that only requests a DHCP lease.

use core::cell::{Cell, RefCell};
use core::task::Context;

use ch390::net::Device as EthDevice;
use embassy_executor::Spawner;
use embassy_net::{Stack, StackResources};
use embassy_net_driver::{Capabilities, Driver, HardwareAddress, LinkState, RxToken, TxToken};
use embassy_sync::waitqueue::WakerRegistration;
use embassy_time::{Duration, Instant, Timer};
use esp_common::net::wifi::{Interface, NoHooks, maintain_link};
use esp_hal::peripherals::WIFI;
use firmware_common::power;
use static_cell::StaticCell;

use crate::board::{self, SpiDev};
use crate::net::{dhcp_config, eth};

/// Socket capacity of the node stack: DHCP, DNS, SNTP or its DHCPINFORM, an update download and four uplinks
const NODE_SOCKETS: usize = 8;

/// Socket capacity of the probe stack: DHCP and the DNS socket created by every stack
const PROBE_SOCKETS: usize = 2;

/// Time without a link partner after which Wi-Fi is selected, longer than autonegotiation at boot
const NO_CABLE_LIMIT: Duration = Duration::from_secs(5);

/// Time without a DHCP lease on a connected cable after which Wi-Fi is selected.
/// A switch port may drop the first request before it forwards, and the next one follows 10 s later.
const NO_LEASE_LIMIT: Duration = Duration::from_secs(25);

/// Interval between checks of both leases.
/// The stack stores one waker for all of its state waits, so another waiting task would keep waking the others.
const CHECK_INTERVAL: Duration = Duration::from_millis(500);

/// Link used by the node stack
#[derive(Clone, Copy, PartialEq, Eq)]
enum Link {
    Ethernet,
    Wifi,
}

/// Selected link, and the Ethernet device while neither stack has it
struct Selection {
    link: Cell<Link>,
    eth: Cell<Option<EthDevice<'static>>>,
    node: RefCell<WakerRegistration>,
    probe: RefCell<WakerRegistration>,
}

impl Selection {
    /// Change the link used by the node stack and wake both stacks to pass on the Ethernet device
    fn select(&self, link: Link) {
        self.link.set(link);
        power::set_wired_link(link == Link::Ethernet);
        self.wake();
    }

    /// Take the Ethernet device into `eth` once the other stack has returned it, and read its link state
    fn eth_link_state(&self, eth: &mut Option<EthDevice<'static>>, cx: &mut Context<'_>) -> LinkState {
        if eth.is_none() {
            *eth = self.eth.take();
            if eth.is_some() {
                // A stack poll that found no transmit buffer sets no timer, so request another poll with the device
                cx.waker().wake_by_ref();
            }
        }
        eth.as_mut().map_or(LinkState::Down, |eth| eth.link_state(cx))
    }

    fn wake(&self) {
        self.node.borrow_mut().wake();
        self.probe.borrow_mut().wake();
    }
}

static SELECTION: StaticCell<Selection> = StaticCell::new();

/// Network device of the node stack
struct NodeDevice {
    selection: &'static Selection,
    /// Link whose frames this device passes, which follows the selection at the next poll
    link: Link,
    eth: Option<EthDevice<'static>>,
    wifi: Interface,
    caps: Capabilities,
}

impl Driver for NodeDevice {
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Rx<'_>, Tx<'_>)> {
        match self.link {
            Link::Ethernet => {
                let (rx, tx) = self.eth.as_mut()?.receive(cx)?;
                Some((Rx::Ethernet(rx), Tx::Ethernet(tx)))
            }
            Link::Wifi => {
                let (rx, tx) = Driver::receive(&mut self.wifi, cx)?;
                Some((Rx::Wifi(rx), Tx::Wifi(tx)))
            }
        }
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Tx<'_>> {
        match self.link {
            Link::Ethernet => self.eth.as_mut()?.transmit(cx).map(Tx::Ethernet),
            Link::Wifi => Driver::transmit(&mut self.wifi, cx).map(Tx::Wifi),
        }
    }

    /// State of the selected link, down for one poll after a change so the stack drops its address and restarts DHCP
    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        self.selection.node.borrow_mut().register(cx.waker());
        let selected = self.selection.link.get();
        if selected != self.link {
            self.link = selected;
            if selected == Link::Wifi {
                self.selection.eth.set(self.eth.take());
            }
            // Wakes the probe stack to take the Ethernet device or return it, and this stack for its next poll
            self.selection.wake();
            return LinkState::Down;
        }
        match self.link {
            Link::Ethernet => self.selection.eth_link_state(&mut self.eth, cx),
            Link::Wifi => Driver::link_state(&mut self.wifi, cx),
        }
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    /// Base MAC of the chip, which both links use
    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ethernet(board::mac())
    }
}

/// Network device of the probe stack, which has the Ethernet device while Wi-Fi is selected
struct ProbeDevice {
    selection: &'static Selection,
    eth: Option<EthDevice<'static>>,
    caps: Capabilities,
}

impl Driver for ProbeDevice {
    type RxToken<'a> = <EthDevice<'static> as Driver>::RxToken<'a>;
    type TxToken<'a> = <EthDevice<'static> as Driver>::TxToken<'a>;

    fn receive(&mut self, cx: &mut Context<'_>) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.eth.as_mut()?.receive(cx)
    }

    fn transmit(&mut self, cx: &mut Context<'_>) -> Option<Self::TxToken<'_>> {
        self.eth.as_mut()?.transmit(cx)
    }

    fn link_state(&mut self, cx: &mut Context<'_>) -> LinkState {
        self.selection.probe.borrow_mut().register(cx.waker());
        if self.selection.link.get() == Link::Ethernet {
            if let Some(eth) = self.eth.take() {
                self.selection.eth.set(Some(eth));
                self.selection.node.borrow_mut().wake();
            }
            return LinkState::Down;
        }
        self.selection.eth_link_state(&mut self.eth, cx)
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ethernet(board::mac())
    }
}

/// Received frame of either link
enum Rx<'a> {
    Ethernet(<EthDevice<'static> as Driver>::RxToken<'a>),
    Wifi(<Interface as Driver>::RxToken<'a>),
}

impl RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, f: F) -> R {
        match self {
            Rx::Ethernet(token) => token.consume(f),
            Rx::Wifi(token) => RxToken::consume(token, f),
        }
    }
}

/// Transmit buffer of either link
enum Tx<'a> {
    Ethernet(<EthDevice<'static> as Driver>::TxToken<'a>),
    Wifi(<Interface as Driver>::TxToken<'a>),
}

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        match self {
            Tx::Ethernet(token) => token.consume(len, f),
            Tx::Wifi(token) => TxToken::consume(token, len, f),
        }
    }
}

/// Limits that hold on both links, since the stack reads the frame size once when it is created
fn shared_capabilities(eth: &Capabilities, wifi: &Capabilities) -> Capabilities {
    let mut caps = wifi.clone();
    caps.max_transmission_unit = eth.max_transmission_unit.min(wifi.max_transmission_unit);
    caps.max_burst_size = match (eth.max_burst_size, wifi.max_burst_size) {
        (Some(eth), Some(wifi)) => Some(eth.min(wifi)),
        (eth, wifi) => eth.or(wifi),
    };
    caps
}

#[embassy_executor::task]
async fn node_stack_task(mut runner: embassy_net::Runner<'static, NodeDevice>) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn probe_stack_task(mut runner: embassy_net::Runner<'static, ProbeDevice>) -> ! {
    runner.run().await
}

#[embassy_executor::task]
async fn wifi_task(wifi: WIFI<'static>, stack: Stack<'static>) -> ! {
    maintain_link::<NoHooks>(wifi, stack).await
}

/// Select Ethernet while it has an address, and Wi-Fi otherwise
#[embassy_executor::task]
async fn select_task(selection: &'static Selection, node: Stack<'static>, probe: Stack<'static>) -> ! {
    // Latest time at which Ethernet was selected or had an address
    let mut served = Instant::now();
    loop {
        Timer::after(CHECK_INTERVAL).await;
        match selection.link.get() {
            Link::Ethernet => {
                if node.is_config_up() {
                    served = Instant::now();
                    continue;
                }
                let limit = if node.is_link_up() {
                    NO_LEASE_LIMIT
                } else {
                    NO_CABLE_LIMIT
                };
                if served.elapsed() >= limit {
                    defmt::info!("net: no address on Ethernet, using Wi-Fi");
                    selection.select(Link::Wifi);
                }
            }
            // A change drops every connection, so an update in progress finishes on Wi-Fi first
            Link::Wifi if probe.is_config_up() && !(node.is_config_up() && power::link_hold_taken()) => {
                defmt::info!("net: using Ethernet");
                selection.select(Link::Ethernet);
                served = Instant::now();
            }
            Link::Wifi => {}
        }
    }
}

/// Start both links and the stack that uses them, returning before the stack has an address.
///
/// `name` is the hostname sent in the DHCP request.
/// A CH390D that does not initialize is logged, and the stack then uses Wi-Fi only.
pub async fn start(spawner: Spawner, spi: SpiDev, wifi: WIFI<'static>, name: &str, seed: u64) -> Stack<'static> {
    let station = Interface::station();
    let wifi_caps = Driver::capabilities(&station);
    let eth = match eth::start(spawner, spi, board::mac()).await {
        Ok(device) => Some(device),
        Err(err) => {
            defmt::error!("eth: {:?}", defmt::Debug2Format(&err));
            None
        }
    };
    let link = if eth.is_some() { Link::Ethernet } else { Link::Wifi };
    let eth_caps = eth.as_ref().map(Driver::capabilities);
    let selection = &*SELECTION.init(Selection {
        link: Cell::new(link),
        eth: Cell::new(None),
        node: RefCell::new(WakerRegistration::new()),
        probe: RefCell::new(WakerRegistration::new()),
    });
    power::set_wired_link(link == Link::Ethernet);

    let device = NodeDevice {
        selection,
        link,
        eth,
        wifi: station,
        caps: eth_caps
            .as_ref()
            .map_or_else(|| wifi_caps.clone(), |eth| shared_capabilities(eth, &wifi_caps)),
    };
    let resources = eth::place(StackResources::<NODE_SOCKETS>::new);
    let (stack, runner) = embassy_net::new(device, dhcp_config(name), resources, seed);
    spawner.spawn(node_stack_task(runner).expect("spawn the network stack"));

    if let Some(caps) = eth_caps {
        let device = ProbeDevice {
            selection,
            eth: None,
            caps,
        };
        let resources = eth::place(StackResources::<PROBE_SOCKETS>::new);
        let (probe, runner) = embassy_net::new(device, dhcp_config(name), resources, !seed);
        spawner.spawn(probe_stack_task(runner).expect("spawn the Ethernet probe stack"));
        spawner.spawn(select_task(selection, stack, probe).expect("spawn the link selection"));
    }
    spawner.spawn(wifi_task(wifi, stack).expect("spawn the Wi-Fi link"));
    stack
}
