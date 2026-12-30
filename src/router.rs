// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The embeddable router: its settings, its status, and the threads that drive it.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Runtime counters, deadlines, port ranges and the IV prefix."
)]

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

use crate::core::{Action, Core};
use crate::crypto::{KeyPair, hkdf1};
use crate::data::{Address, Hash, Keys, Mapping, RouterInfo};
use crate::encoding::base64_encode;
use crate::error::{Error, Result};
use crate::handle::{Command, Handle};
use crate::i2np::{Message, seconds};
use crate::netdb::NetDb;
use crate::transport::link::{self, Door, LinkReader, LinkWriter};
use crate::transport::ntcp2::{Block, Peer};
use crate::transport::ssu2::endpoint::{Endpoint, Output};
use crate::transport::ssu2::peer_test::{Observations, Reachability, Verdict, tests_others};
use crate::transport::ssu2::relay::{Introducer, MAX_INTRODUCERS, introduces_others};
use crate::upnp::{self, Mappings, Protocol};

/// The protocol version we claim, because we behave like it.
pub(crate) const ROUTER_VERSION: &str = "0.9.71";
/// The share of bandwidth for others unless set, in KiB/s: bandwidth class M.
const DEFAULT_SHARE: u32 = 64;
/// The ports we choose from for links, as the Java router does.
const PORTS: (u16, u16) = (9111, 30777);
/// The file in the data directory that keeps the port we chose.
const PORT_FILE: &str = "router.port";
/// How long the gateway keeps a port open for us, in seconds; we ask again well before.
const MAPPING_LEASE: u32 = 3600;
/// How often we ask the gateway again.
const MAPPING_RENEW: Duration = Duration::from_mins(20);
/// How long the gateway may take to close the port when we stop.
const UNMAP_TIMEOUT: Duration = Duration::from_secs(2);
/// An address in a range that is never routed (TEST-NET-2). A UDP socket "connected" to it tells
/// which of our addresses faces the internet, and nothing is sent.
const ROUTE_PROBE: SocketAddr =
    SocketAddr::V4(std::net::SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 9));
/// The same in IPv6, a documentation address too.
const ROUTE_PROBE_V6: SocketAddr = SocketAddr::V6(std::net::SocketAddrV6::new(
    std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    9,
    0,
    0,
));
/// Dialers whose handshake may be under way at the same time, in all and from one address.
const MAX_GREETING: (usize, usize) = (64, 4);
/// How long two routers may have taken to dial each other at once.
const CROSSING: Duration = Duration::from_secs(20);
/// Below this many current routers we ask a reseed host for more.
const RESEED_BELOW: usize = 40;
/// How many routers one reseed should bring.
const RESEED_WANTED: usize = 100;
/// Hosts asked in one attempt.
const RESEED_TRIES: usize = 4;
/// How long to wait after an attempt before the next one.
const RESEED_PAUSE: Duration = Duration::from_mins(15);
/// How often the NetDB is saved.
const SAVE_EVERY: Duration = Duration::from_mins(10);
/// How old our own router info may get before we sign a new one, in milliseconds.
const RENEW_EVERY: u64 = 25 * 60_000;
/// How far ahead of our clock its date may be, in milliseconds: other routers refuse, and some
/// ban, a router whose date lies in the future.
const DATED_AHEAD: u64 = 10_000;
/// Messages that may wait for one link. More are dropped, as a full network queue would.
const LINK_QUEUE: usize = 1024;
/// Messages from all links that may wait for the core.
const EVENT_QUEUE: usize = 4096;
/// A link sends its clock after this much silence.
const KEEPALIVE: Duration = Duration::from_secs(100);
/// A link that brings nothing for this long is dead.
const LINK_DEAD: Duration = Duration::from_mins(15);
/// How long a router may take to accept one frame, and to accept what is left once we close the
/// link. One that never reads would otherwise hold the task and its queue for as long as it likes.
const LINK_PATIENCE: (Duration, Duration) = (Duration::from_secs(30), Duration::from_secs(5));
/// How long stopping may take before remaining tasks are cut off.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to prefer the other transport to a router after a dial failed.
const FAILED_FOR: Duration = Duration::from_mins(10);
/// Datagrams read in one go before the driver looks at anything else.
const DATAGRAMS_AT_ONCE: usize = 64;
/// How often the router asks others whether they reach its UDP port.
const RETEST: Duration = Duration::from_mins(20);
/// A clock that turns back by more than this starts SSU2 anew, in milliseconds.
const TURNED_BACK: u64 = 60_000;
/// How soon a peer test that told nothing is tried again.
const RETEST_UNKNOWN: Duration = Duration::from_mins(1);
/// How often a firewalled router looks for more introducers, when it has fewer than three.
const SEEK_INTRODUCERS: Duration = Duration::from_secs(30);

/// Settings of a [`Router`].
///
/// ```
/// let config = i2p::Config::new("/var/lib/example/i2p").sam("127.0.0.1:0".parse().unwrap());
/// assert_eq!(config.data_dir.to_str(), Some("/var/lib/example/i2p"));
/// ```
#[derive(Debug, Clone)]
#[expect(clippy::struct_excessive_bools, reason = "independent switches, each with its own builder")]
pub struct Config {
    /// Where keys, known routers and the address book live. Created if missing.
    pub data_dir: PathBuf,
    /// Where the SAM bridge listens; nowhere if `None`. Only loopback addresses are accepted: SAM
    /// has no passwords.
    pub sam: Option<SocketAddr>,
    /// Optional loopback UDP port for SAM datagrams. Requires a SAM TCP listener.
    pub sam_udp: Option<SocketAddr>,
    /// Optional HTTP proxy on loopback, for I2P destinations only.
    pub http_proxy: Option<SocketAddr>,
    /// Optional SOCKS5 proxy on loopback, for I2P destinations only.
    pub socks_proxy: Option<SocketAddr>,
    /// Optional loopback I2CP listener. Disabled by default.
    pub i2cp: Option<SocketAddr>,
    /// Whether to ask reseed hosts for routers when too few are known.
    pub reseed: bool,
    /// Where to accept links from other routers, and the public address that leads there, if you
    /// know them. `None` leaves it to [`Config::listen`], [`Config::port`] and [`Config::upnp`].
    pub incoming: Option<(SocketAddr, SocketAddr)>,
    /// Whether to accept links from other routers. On unless [`Config::listen`] turns it off.
    pub listen: bool,
    /// The port for those links. 0 picks one between 9111 and 30777 once, and keeps it in the data
    /// directory.
    pub port: u16,
    /// Whether to find out the public address on our own: on a network interface, or by asking the
    /// gateway to forward the port with UPnP.
    pub upnp: bool,
    /// KiB/s that tunnels of other routers may use through this one. Below 12 the router takes part
    /// in none.
    pub share: u32,
    /// Maximum simultaneous transit tunnels, subject to bandwidth and safety limits.
    pub transit_limit: usize,
    /// Whether to use IPv6 too, if this computer has a public IPv6 address: to dial routers that
    /// publish one, and, once peer tests find that others reach it, to be dialed there.
    pub ipv6: bool,
    /// Our public IPv6 address, for tests; found on a network interface otherwise.
    #[doc(hidden)]
    pub ipv6_address: Option<IpAddr>,
    /// The reseed hosts, for tests.
    #[doc(hidden)]
    pub reseed_hosts: &'static [&'static str],
    /// Where UPnP searches go; the SSDP multicast address unless a test says otherwise.
    #[doc(hidden)]
    pub ssdp: SocketAddr,
    /// How often to look for our public address and ask the gateway again.
    #[doc(hidden)]
    pub mapping_renew: Duration,
    /// Finds the IPv4 address of this computer that faces the internet.
    #[doc(hidden)]
    pub route_address: fn() -> Option<IpAddr>,
}

impl Config {
    /// Default settings: no SAM bridge, reseeding when needed, links from others accepted on a port
    /// of our choice that UPnP opens at the gateway, and 64 KiB/s for other routers' tunnels.
    ///
    /// ```
    /// let config = i2p::Config::new("i2p-data");
    /// assert!(config.reseed && config.listen && config.upnp);
    /// assert_eq!((config.port, config.share), (0, 64));
    /// ```
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            sam: None,
            sam_udp: None,
            http_proxy: None,
            socks_proxy: None,
            i2cp: None,
            reseed: true,
            incoming: None,
            listen: true,
            port: 0,
            upnp: true,
            share: DEFAULT_SHARE,
            transit_limit: 1000,
            ipv6: true,
            ipv6_address: None,
            reseed_hosts: crate::reseed::HOSTS,
            ssdp: upnp::SSDP,
            mapping_renew: MAPPING_RENEW,
            route_address,
        }
    }

    /// Turns on the SAM bridge at an address. Port 0 picks a free one; see [`Router::sam_address`].
    ///
    /// ```
    /// let config = i2p::Config::new("i2p-data").sam("127.0.0.1:7656".parse().unwrap());
    /// assert_eq!(config.sam.unwrap().port(), 7656);
    /// ```
    #[must_use]
    pub const fn sam(mut self, at: SocketAddr) -> Self {
        self.sam = Some(at);
        self
    }

    /// Accepts links from other routers at `listen`, and tells the network to dial `public`.
    ///
    /// Use it only if `public` really leads here: a public IPv4 address of this computer, or a port
    /// that the gateway forwards. A fixed address turns off IPv6 and skips address discovery and UPnP.
    ///
    /// Without a fixed address, the router listens by default and looks for its own public address.
    /// [`listen(false)`](Config::listen) overrides even a fixed address, so the router dials every
    /// link itself. [`Status::links_accepted`] tells whether somebody has come through.
    ///
    /// The address is published for anyone to read, with the router's identity.
    ///
    /// ```
    /// let (listen, public) = ("0.0.0.0:9111".parse().unwrap(), "11.22.33.44:9111".parse().unwrap());
    /// let config = i2p::Config::new("i2p-data").incoming(listen, public);
    /// assert_eq!(config.incoming, Some((listen, public)));
    /// ```
    #[must_use]
    pub const fn incoming(mut self, listen: SocketAddr, public: SocketAddr) -> Self {
        self.incoming = Some((listen, public));
        self
    }

    /// Turns accepting links from other routers on or off. Off, the router dials every link itself
    /// and tells the network that it cannot be dialed. This overrides an explicit incoming address.
    ///
    /// The router starts to listen once it has met other routers, on [`Config::port`], and with
    /// [`Config::upnp`] finds out the public address that leads there. Others can then reach it
    /// without waiting for it to call, which the network needs from routers that carry traffic.
    ///
    /// ```
    /// assert!(!i2p::Config::new("i2p-data").listen(false).listen);
    /// ```
    #[must_use]
    pub const fn listen(mut self, on: bool) -> Self {
        self.listen = on;
        self
    }

    /// Sets the port for links from other routers. Forward it at your firewall if UPnP cannot.
    ///
    /// ```
    /// assert_eq!(i2p::Config::new("i2p-data").port(9111).port, 9111);
    /// ```
    #[must_use]
    pub const fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Controls IPv4 interface discovery and UPnP port forwarding. SSU2 peer tests are
    /// independent. Use [`Config::listen`] to disable inbound links on both transports.
    ///
    /// ```
    /// assert!(!i2p::Config::new("i2p-data").upnp(false).upnp);
    /// ```
    #[must_use]
    pub const fn upnp(mut self, on: bool) -> Self {
        self.upnp = on;
        self
    }

    /// Sets the KiB/s that other routers' tunnels may use through this one, each way. The network
    /// lives on such shares, and your own traffic hides among theirs. Below 12 the router takes
    /// part in no tunnel of others, and says so.
    ///
    /// ```
    /// assert_eq!(i2p::Config::new("i2p-data").share(128).share, 128);
    /// ```
    #[must_use]
    pub const fn share(mut self, kib_per_second: u32) -> Self {
        self.share = kib_per_second;
        self
    }

    /// Limit simultaneous transit tunnels. Zero advertises rejection. The router also
    /// enforces eight per KiB/s of share and a ceiling of 1,000.
    /// ```
    /// assert_eq!(i2p::Config::new("router").transit_limit(32).transit_limit, 32);
    /// ```
    #[must_use]
    pub const fn transit_limit(mut self, tunnels: usize) -> Self {
        self.transit_limit = tunnels;
        self
    }

    /// Set the transit share to a percentage of a per-direction budget in KiB/s.
    /// Values above 100 are clamped. This does not throttle local applications.
    /// ```
    /// assert_eq!(i2p::Config::new("router").transit_budget(512, 25).share, 128);
    /// ```
    #[must_use]
    pub fn transit_budget(self, kib: u32, percent: u8) -> Self {
        self.share(u32::try_from(u64::from(kib) * u64::from(percent.min(100)) / 100).unwrap_or(kib))
    }

    /// Turns IPv6 on or off. On by default. The router uses IPv6 only if this computer has
    /// a public IPv6 address. A fixed address in [`Config::incoming`] turns IPv6 off.
    ///
    /// ```
    /// let config = i2p::Config::new("i2p-data").ipv6(false);
    /// assert!(!config.ipv6);
    /// ```
    #[must_use]
    pub const fn ipv6(mut self, on: bool) -> Self {
        self.ipv6 = on;
        self
    }

    /// Takes this for our public IPv6 address, for tests.
    #[doc(hidden)]
    #[must_use]
    pub const fn ipv6_address(mut self, ip: IpAddr) -> Self {
        self.ipv6_address = Some(ip);
        self
    }

    /// Asks other reseed hosts, for tests.
    #[doc(hidden)]
    #[must_use]
    pub const fn reseed_hosts(mut self, hosts: &'static [&'static str]) -> Self {
        self.reseed_hosts = hosts;
        self
    }

    /// Sends UPnP searches somewhere else, for tests.
    #[doc(hidden)]
    #[must_use]
    pub const fn ssdp(mut self, at: SocketAddr) -> Self {
        self.ssdp = at;
        self
    }

    /// Looks for our public address this often and in this way, for tests.
    #[doc(hidden)]
    #[must_use]
    pub const fn addresses(mut self, every: Duration, find: fn() -> Option<IpAddr>) -> Self {
        (self.mapping_renew, self.route_address) = (every, find);
        self
    }

    /// Turns reseeding on or off. Without it, a router with an empty data directory stays alone.
    ///
    /// ```
    /// assert!(!i2p::Config::new("i2p-data").reseed(false).reseed);
    /// ```
    #[must_use]
    pub const fn reseed(mut self, on: bool) -> Self {
        self.reseed = on;
        self
    }
}

/// Where a router is in its life.
///
/// ```
/// assert_eq!(i2p::State::default(), i2p::State::Stopped);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum State {
    /// Not running.
    #[default]
    Stopped,
    /// Running, but without a link to any other router yet.
    Starting,
    /// Has been in contact with other routers. [`Status::peers`] says with how many it is now, and
    /// [`Status::tunnels_ready`] whether traffic can flow.
    Started,
    /// Saying goodbye.
    Stopping,
}

/// A snapshot of a running router.
///
/// ```
/// let status = i2p::Status::default();
/// assert!(!status.tunnels_ready);
/// assert_eq!(status.peers, 0);
/// ```
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Status {
    /// Where the router is in its life.
    pub state: State,
    /// Whether tunnels both ways exist, so that names can be resolved and destinations opened.
    pub tunnels_ready: bool,
    /// Open links to other routers.
    pub peers: usize,
    /// Links that other routers opened since the start; see [`Config::listen`].
    pub links_accepted: u64,
    /// Those of them over NTCP2. A router that others can reach gets these and
    /// [`Status::ssu2_links_accepted`] both; with only one, a firewall or gateway lets the other
    /// transport through only one way.
    pub ntcp2_links_accepted: u64,
    /// Those of them over SSU2.
    pub ssu2_links_accepted: u64,
    /// Open links over SSU2, I2P's transport over UDP. The rest are NTCP2, over TCP.
    pub ssu2_links: usize,
    /// How long a link may carry nothing now before the router closes it: 11 minutes while a
    /// third of the links it may have or fewer are open, shrinking to 2 minutes as more are, as
    /// Java I2P does.
    pub link_idle: Duration,
    /// Whether others reach our UDP port, as the last peer test found; None before one ended.
    /// Other routers run the test for us, and it repeats every 20 minutes.
    pub udp_reachability: Option<Reachability>,
    /// The same for our IPv6 address, if this computer has one and [`Config::ipv6`] is on. Only
    /// an address found reachable is published.
    pub ipv6_reachability: Option<Reachability>,
    /// The address others dial to reach us, once known: from the gateway (see [`Config::upnp`]),
    /// [`Config::incoming`], or a peer test that found reachable where other routers see us.
    pub public_address: Option<SocketAddr>,
    /// Tunnels of other routers that this one is a hop of now; see [`Config::share`].
    pub transit_tunnels: usize,
    /// Effective maximum number of simultaneous transit tunnels.
    pub transit_limit: usize,
    /// Estimated cells dropped for replay or insufficient transit budget.
    pub transit_dropped: u64,
    /// Requests to be a hop that the router accepted since the start.
    pub transit_accepted: u64,
    /// Those that it refused: too busy, or not ready.
    pub transit_refused: u64,
    /// Transit build responses queued locally, including refusals. No remote acknowledgement is implied.
    pub transit_builds_queued: u64,
    /// Distinct transit tunnels that admitted data since startup, including expired tunnels.
    pub transit_tunnels_used: u64,
    /// Transit sends lost during routing, lookup, dialing or transport queue admission.
    pub transit_forward_failures: u64,
    /// The same losses, by why they happened.
    pub transit_failures: crate::core::ForwardFailures,
    /// Estimated bytes charged to the transit share before forwarding.
    pub transit_bytes: u64,
    /// Routers in the NetDB.
    pub known_routers: usize,
    /// Floodfills among them.
    pub floodfills: usize,
    /// Stores of our router info sent to floodfills since the start. Each publication asks the
    /// floodfills closest to us until four confirm, at most ten, every 30 minutes.
    pub router_info_stores_sent: u64,
    /// Those that a floodfill confirmed. A confirmed store is flooded to the floodfills near us,
    /// which is how the rest of the network learns about this router.
    pub router_info_stores_confirmed: u64,
    /// Working inbound tunnels.
    pub inbound_tunnels: usize,
    /// Working outbound tunnels.
    pub outbound_tunnels: usize,
    /// Tunnel builds sent since the start.
    pub builds_sent: u64,
    /// Those that all hops agreed to.
    pub builds_succeeded: u64,
    /// Those that a hop refused.
    pub builds_refused: u64,
    /// Those that nobody answered.
    pub builds_lost: u64,
    /// Hops of our tunnels that granted bandwidth when asked (proposal 168's `b`): today's Java
    /// routers do.
    pub hops_granted_bandwidth: u64,
    /// Dials that failed over one transport and were tried over the router's other one, as Java
    /// I2P does, rather than give up the messages waiting for the link.
    pub dials_retried: u64,
    /// Tunnel tests that came back.
    pub tests_passed: u64,
    /// Tunnel tests that did not.
    pub tests_failed: u64,
    /// Local destinations, for example SAM sessions.
    pub destinations: usize,
    /// Open streams.
    pub streams: usize,
    /// Bytes received from other routers.
    pub bytes_received: u64,
    /// Bytes sent to other routers.
    pub bytes_sent: u64,
    /// How long the router has been running.
    pub uptime: Duration,
    /// What went wrong last, for people to read.
    pub last_error: Option<String>,
    /// Our router info as we publish it now, for tests.
    #[doc(hidden)]
    pub info: Option<RouterInfo>,
}

/// What the public handle and the driver share.
#[derive(Default)]
struct Shared {
    /// The last snapshot.
    status: Mutex<Status>,
    /// Bytes received over links.
    received: AtomicU64,
    /// Bytes sent over links.
    sent: AtomicU64,
}

impl Shared {
    /// Changes the status. A panic elsewhere while it was locked leaves a valid status behind.
    fn update(&self, change: impl FnOnce(&mut Status)) {
        change(&mut self.status.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

/// A running I2P router. Dropping it stops it.
///
/// ```
/// use i2p::{Config, Router, State};
///
/// let dir = std::env::temp_dir().join(format!("i2p-doc-{}", std::process::id()));
/// let router = Router::start(Config::new(&dir).reseed(false)).unwrap();
/// assert_ne!(router.status().state, State::Stopped);
/// router.stop();
/// # std::fs::remove_dir_all(dir).unwrap();
/// ```
pub struct Router {
    /// Runs everything; taken when stopping.
    runtime: Option<tokio::runtime::Runtime>,
    /// Talks to the driver.
    handle: Handle,
    /// Status and counters.
    shared: Arc<Shared>,
    /// Ends when the driver has.
    done: std::sync::mpsc::Receiver<()>,
    /// Where the SAM bridge listens.
    sam: Option<SocketAddr>,
    proxies: (Option<SocketAddr>, Option<SocketAddr>),
    i2cp: Option<SocketAddr>,
}

impl Router {
    /// Starts a router. Returns as soon as it runs. Tunnels take longer: seconds when the data
    /// directory has known routers, more the first time. Watch [`Router::status`].
    ///
    /// Fails if the data directory or the keys in it cannot be used, or if the SAM bridge cannot
    /// listen, or the address for [`Config::incoming`] cannot be used. Trouble with the network is no
    /// failure; [`Status::last_error`] tells of it.
    ///
    /// ```
    /// use i2p::{Config, Router};
    ///
    /// // A data directory that cannot be created is an error right away. This one is inside a file.
    /// assert!(Router::start(Config::new("Cargo.toml/i2p")).is_err());
    /// ```
    pub fn start(config: Config) -> Result<Self> {
        Self::start_via(config, |at| at)
    }

    /// [`Router::start`] for tests: `route` says where a dialed address really leads. What may be
    /// dialed is decided before, so private addresses stay off limits.
    #[doc(hidden)]
    pub fn start_via(
        mut config: Config,
        route: impl Fn(SocketAddr) -> SocketAddr + Send + Sync + 'static,
    ) -> Result<Self> {
        if !config.listen {
            config.incoming = None;
        }
        if config.sam.is_some_and(|at| !at.ip().is_loopback()) {
            return Err(Error::Invalid("the SAM bridge must listen on a loopback address"));
        }
        if config.incoming.is_some_and(|(_, public)| !can_be_dialed(public)) {
            return Err(Error::Invalid("others can only dial a public IPv4 address with a port"));
        }
        std::fs::create_dir_all(&config.data_dir)?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("i2p")
            .enable_all()
            .build()?;
        let mut config = config;
        if config.transit_limit == 0 {
            config.share = 0;
        }
        let shared = Arc::new(Shared::default());
        let (commands, receiver) = mpsc::channel(EVENT_QUEUE);
        let handle = Handle::new(commands);
        let (done_sender, done) = std::sync::mpsc::channel();

        shared.update(|status| status.state = State::Starting);
        if config.sam_udp.is_some() && config.sam.is_none() {
            return Err(Error::Invalid("UDP requires SAM TCP"));
        }
        let sam = match config.sam {
            Some(at) => Some(runtime.block_on(crate::sam::listen_udp(
                at,
                config.sam_udp,
                handle.clone(),
                &config.data_dir,
            ))?),
            None => None,
        };
        let proxy = |addr: Option<SocketAddr>, socks| {
            addr.map(|at| {
                runtime.block_on(crate::sam::proxy::listen(at, handle.clone(), &config.data_dir, socks))
            })
            .transpose()
        };
        let proxies = (proxy(config.http_proxy, false)?, proxy(config.socks_proxy, true)?);
        let i2cp = config
            .i2cp
            .map(|at| runtime.block_on(crate::sam::i2cp::listen(at, handle.clone(), &config.data_dir)))
            .transpose()?;
        let listener = match config.incoming {
            Some((listen, _)) => Some(runtime.block_on(TcpListener::bind(listen))?),
            None => None,
        };
        let driver = Driver::new(config, shared.clone(), Arc::new(route))?;
        let watched = shared.clone();
        let driving = runtime.spawn(driver.run(receiver, listener));
        runtime.spawn(async move {
            // A bug must not leave a dead router that claims to run.
            if driving.await.is_err_and(|error| error.is_panic()) {
                watched.update(|status| {
                    *status = Status { last_error: Some("the router crashed".into()), ..Status::default() };
                });
            }
            drop(done_sender);
        });
        Ok(Self { runtime: Some(runtime), handle, shared, done, sam, proxies, i2cp })
    }

    /// What the router is doing: a snapshot, taken without waiting for the network.
    ///
    /// ```
    /// use i2p::{Config, Router, State};
    ///
    /// # let dir = std::env::temp_dir().join(format!("i2p-doc-status-{}", std::process::id()));
    /// let router = Router::start(Config::new(&dir).reseed(false))?;
    /// let status = router.status();
    /// assert_eq!(status.state, State::Starting); // Nobody to talk to: no reseeding, no NetDB.
    /// assert_eq!((status.known_routers, status.tunnels_ready), (0, false));
    /// # router.stop();
    /// # std::fs::remove_dir_all(dir)?;
    /// # Ok::<(), i2p::Error>(())
    /// ```
    pub fn status(&self) -> Status {
        let mut status = self.shared.status.lock().unwrap_or_else(PoisonError::into_inner).clone();
        status.bytes_received = self.shared.received.load(Ordering::Relaxed);
        status.bytes_sent = self.shared.sent.load(Ordering::Relaxed);
        status
    }

    /// All streams and tunnels, one line each (`Core::trace`), for `I2P_TRACE` in
    /// `examples/router.rs`.
    #[doc(hidden)]
    pub fn trace(&self) -> Vec<String> {
        self.handle.trace()
    }

    /// Where the SAM bridge listens, with the real port; `None` if [`Config::sam`] is off.
    ///
    /// ```
    /// use i2p::{Config, Router};
    ///
    /// # let dir = std::env::temp_dir().join(format!("i2p-doc-sam-{}", std::process::id()));
    /// let config = Config::new(&dir).reseed(false).sam("127.0.0.1:0".parse().unwrap());
    /// let router = Router::start(config)?;
    /// let at = router.sam_address().unwrap();
    /// assert_ne!(at.port(), 0);
    /// println!("point your SAM client at {at}");
    /// # router.stop();
    /// # std::fs::remove_dir_all(dir)?;
    /// # Ok::<(), i2p::Error>(())
    /// ```
    pub const fn sam_address(&self) -> Option<SocketAddr> {
        self.sam
    }

    /// Bound I2CP address.
    /// ```
    /// # let dir=std::env::temp_dir().join(format!("i2cp-{}",std::process::id()));
    /// let mut config=i2p::Config::new(&dir).listen(false).reseed(false);
    /// config.i2cp=Some("127.0.0.1:0".parse().unwrap());
    /// let router=i2p::Router::start(config).unwrap();
    /// assert!(router.i2cp_address().is_some());
    /// router.stop();
    /// # std::fs::remove_dir_all(dir).unwrap();
    /// ```
    pub const fn i2cp_address(&self) -> Option<SocketAddr> {
        self.i2cp
    }

    /// Bound HTTP and SOCKS5 addresses, respectively.
    /// ```
    /// # use i2p::{Config,Router};
    /// # let dir=std::env::temp_dir().join(format!("proxy-doc-{}",std::process::id()));
    /// let mut config=Config::new(&dir).reseed(false).listen(false);
    /// config.http_proxy=Some("127.0.0.1:0".parse().unwrap());
    /// let router=Router::start(config).unwrap();
    /// assert!(router.proxy_addresses().0.is_some());
    /// router.stop();
    /// # std::fs::remove_dir_all(dir).unwrap();
    /// ```
    pub const fn proxy_addresses(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        self.proxies
    }

    /// Stops the router: closes streams and links, saves the NetDB, and ends its threads.
    /// Takes up to a few seconds. If a reseed host is slow to answer, the thread that asked it ends
    /// up to 45 seconds later; it asks no other and changes nothing.
    ///
    /// ```
    /// use std::net::TcpStream;
    /// use i2p::{Config, Router};
    ///
    /// # let dir = std::env::temp_dir().join(format!("i2p-doc-stop-{}", std::process::id()));
    /// let config = Config::new(&dir).reseed(false).sam("127.0.0.1:0".parse().unwrap());
    /// let router = Router::start(config)?;
    /// let at = router.sam_address().unwrap();
    /// router.stop();
    /// assert!(TcpStream::connect(at).is_err()); // Nothing is left running.
    /// # std::fs::remove_dir_all(dir)?;
    /// # Ok::<(), i2p::Error>(())
    /// ```
    pub fn stop(mut self) {
        self.shut_down();
    }

    /// Stops the router after the tunnels of others that pass through it have ended, or after
    /// `patience`, whichever comes first. It takes no new ones meanwhile. Tunnels last ten minutes,
    /// so this can take that long; the routers that use them lose nothing.
    ///
    /// ```
    /// use std::time::Duration;
    /// use i2p::{Config, Router};
    ///
    /// # let dir = std::env::temp_dir().join(format!("i2p-doc-graceful-{}", std::process::id()));
    /// let router = Router::start(Config::new(&dir).reseed(false))?;
    /// router.stop_gracefully(Duration::from_mins(11)); // Returns at once: nobody passes through.
    /// # std::fs::remove_dir_all(dir)?;
    /// # Ok::<(), i2p::Error>(())
    /// ```
    pub fn stop_gracefully(mut self, patience: Duration) {
        self.handle.drain();
        let deadline = Instant::now() + patience;
        while self.status().transit_tunnels > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(500));
        }
        self.shut_down();
    }

    /// Does the work of [`Router::stop`], once.
    fn shut_down(&mut self) {
        let Some(runtime) = self.runtime.take() else { return };
        self.shared.update(|status| status.state = State::Stopping);
        self.handle.stop();
        // An error means that the driver is gone, which is what we wait for.
        let _ = self.done.recv_timeout(STOP_TIMEOUT);
        runtime.shutdown_timeout(STOP_TIMEOUT);
        self.shared.update(|status| {
            *status = Status { last_error: status.last_error.take(), ..Status::default() };
        });
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        self.shut_down();
    }
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router").field("sam", &self.sam).finish_non_exhaustive()
    }
}

/// Milliseconds since the epoch.
pub(crate) fn now_ms() -> u64 {
    crate::clock::SHARED.now_ms()
}

/// News from the tasks.
enum Event {
    /// A link is open; messages for it go here.
    Up(Hash, u64, mpsc::Sender<Message>),
    /// A link is gone.
    Down(Hash, u64),
    /// A message came in.
    Message(Hash, Message),
    /// A router sent its current router info.
    Info(Hash, Vec<u8>),
    /// A router dialed us, and the handshake is over.
    Accepted(Box<(RouterInfo, LinkReader, LinkWriter)>),
    /// A reseed host sent routers, or none could.
    Reseeded(Result<Vec<RouterInfo>>),
    /// Others can dial us at this address, and over UDP too if it is forwarded.
    Reachable(SocketAddr, bool),
    /// The gateway would not forward the port, or no longer does; nobody can dial us now.
    Unmapped(String),
}

/// The driver's side of a link.
struct LinkTask {
    /// Tells this link from an earlier one to the same router.
    generation: u64,
    /// The transport.
    way: Way,
    /// When we dialed; none if the other router did.
    dialed: Option<Instant>,
}

/// How a link goes.
enum Way {
    /// NTCP2: a task of its own.
    Tcp {
        /// Messages to send; none until the link is open.
        queue: Option<mpsc::Sender<Message>>,
        /// Ends the task.
        abort: AbortHandle,
    },
    /// SSU2: a session of the endpoint.
    Udp {
        /// The session.
        id: u64,
        /// Whether the handshake is over.
        up: bool,
    },
}

impl LinkTask {
    /// Whether the link is open, not just being dialed.
    const fn is_open(&self) -> bool {
        match &self.way {
            Way::Tcp { queue, .. } => queue.is_some(),
            Way::Udp { up, .. } => *up,
        }
    }
}

/// The transports, for remembering which one failed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Transport {
    /// Over TCP.
    Ntcp2,
    /// Over UDP.
    Ssu2,
}

/// SSU2: the socket and every session on it.
struct Udp {
    /// The socket; bound before the driver runs, and made a Tokio socket when it starts.
    socket: Option<Arc<UdpSocket>>,
    /// The socket until then.
    unstarted: Option<std::net::UdpSocket>,
    /// The IPv6 socket on the same port, if this computer has a public IPv6 address.
    socket6: Option<Arc<UdpSocket>>,
    /// It until the driver runs.
    unstarted6: Option<std::net::UdpSocket>,
    /// Its port.
    port: u16,
    /// The sessions.
    endpoint: Endpoint,
}

/// Where a dialed address really leads.
type Route = crate::transport::ssu2::endpoint::Route;

/// Owns the sockets and the core.
struct Driver {
    /// Maps addresses before dialing; only tests change any.
    route: Route,
    /// The settings.
    config: Config,
    /// Status and counters.
    shared: Arc<Shared>,
    /// Router keys.
    keys: Keys,
    /// What the clock said last.
    clock: u64,
    /// NTCP2 static key, and what else it takes to answer dialers.
    door: Arc<Door>,
    /// Whether any router has dialed us and shaken hands, whether or not its link could stay.
    reached: bool,
    /// Links that others opened.
    accepted: u64,
    /// Those of them over SSU2.
    accepted_udp: u64,
    /// The congestion letter of the caps we publish.
    congestion: Option<char>,
    /// Our router info, for handshakes.
    info: RouterInfo,
    /// The brain.
    core: Core,
    /// Links by router.
    links: HashMap<Hash, LinkTask>,
    /// All tasks of links.
    tasks: JoinSet<()>,
    /// Number of the next link.
    generation: u64,
    /// When the router started.
    started: Instant,
    /// When we last asked reseed hosts.
    reseeded: Option<Instant>,
    /// When the NetDB was last saved.
    saved: Instant,
    /// Where others dial us, once known.
    public: Option<SocketAddr>,
    /// The task that answers dialers.
    listener: Option<AbortHandle>,
    /// The port it answers on.
    tcp_port: Option<u16>,
    /// The task that finds the public address and keeps the port open at the gateway.
    reaching: Option<tokio::task::JoinHandle<()>>,
    /// Mappings to remove on shutdown, even when a later renewal failed.
    mappings: Arc<Mappings>,
    /// SSU2, unless no UDP port could be had.
    udp: Option<Udp>,
    /// Whether the address that UPnP or [`Config::incoming`] gave takes UDP.
    udp_public: bool,
    /// Where routers say they see us, by router.
    observed: Observations,
    /// The last peer test: the address, what it found, when.
    udp_tested: Option<(SocketAddr, Reachability, Instant)>,
    /// Decisions for publication, independent of retry timers and diagnostic status.
    decision: Verdict,
    decision6: Verdict,
    /// Our public IPv6 address, if we use IPv6.
    ipv6: Option<IpAddr>,
    /// The last peer test of our IPv6 address.
    udp6_tested: Option<(SocketAddr, Reachability, Instant)>,
    /// The task that answers dialers over IPv6.
    listener6: Option<AbortHandle>,
    /// When we last dialed routers that could introduce us.
    sought: Option<Instant>,
    /// Routers to dial over SSU2 whatever else they offer: those that could introduce us.
    over_udp: HashSet<Hash>,
    /// Routers whose dial failed over one transport, to dial over the other.
    redial: Vec<Hash>,
    /// How many dials were tried again that way.
    dials_retried: u64,
    /// Routers to dial over SSU2 and IPv6: those that could test our IPv6 address.
    over_ipv6: HashSet<Hash>,
    /// When we last dialed routers to test our IPv6 address.
    sought6: Option<Instant>,
    /// When a dial over a transport to a router last failed.
    failed: HashMap<(Hash, Transport), Instant>,
}

impl Driver {
    /// Loads or makes keys and loads the NetDB.
    fn new(config: Config, shared: Arc<Shared>, route: Route) -> Result<Self> {
        let (keys, transport) = load_keys(&config.data_dir.join("router.keys"))?;
        // The IV is public and must stay the same, as others keep it with our address.
        let mut iv = [0; 16];
        iv.copy_from_slice(&hkdf1(&transport.secret(), b"NTCP2 published IV", "")[..16]);
        let public = config.incoming.map(|(_, public)| public);
        let (ssu2_keys, intro) = ssu2_keys(&transport);
        let unstarted = bind_udp(&config);
        let udp_port = unstarted.as_ref().and_then(|socket| socket.local_addr().ok()).map(|at| at.port());
        // IPv6 on the same port, if we have a public address; never with a fixed address of ours.
        let ipv6 = config
            .ipv6
            .then(|| config.ipv6_address.or_else(route_address_v6))
            .flatten()
            .filter(|ip| ip.is_ipv6() && crate::data::is_public(*ip) && config.incoming.is_none());
        let unstarted6 = ipv6.and(udp_port).and_then(bind_udp_v6);
        let ipv6 = ipv6.filter(|_| unstarted6.is_some());
        let ssu2 = udp_port.map(|_| Ssu2Address {
            key: *ssu2_keys.public(),
            intro,
            public: config.incoming.map(|(_, public)| public),
            introducers: Vec::new(),
            ipv6: None,
            talks_ipv6: ipv6.is_some(),
        });
        // Before the first transit tunnel, only a router that shares nothing is congested.
        let congestion = (u64::from(config.share) * 1024 < crate::core::MIN_SHARE).then_some('E');
        let standing = Standing { reached: false, share: config.share, congestion };
        let info = describe(&keys, &transport, public, &iv, standing, ssu2.as_ref())?;
        let udp = unstarted.zip(udp_port).map(|(unstarted, port)| Udp {
            socket: None,
            unstarted: Some(unstarted),
            socket6: None,
            unstarted6,
            port,
            endpoint: endpoint(&keys, &transport, &info, &config, &route, ipv6.is_some()),
        });
        let mut netdb = NetDb::new(info.hash());
        netdb.set_ipv6(ipv6.is_some());
        // Before loading: it is from then on that old router infos are kept for longer.
        netdb.set_started(now_ms());
        netdb.load(&config.data_dir.join("netdb.dat"), now_ms());
        let mut core = Core::new(keys.clone(), info.clone(), netdb, now_ms());
        core.set_share(config.share);
        core.set_transit_limit(config.transit_limit);
        Ok(Self {
            route,
            config,
            shared,
            keys,
            clock: now_ms(),
            door: Arc::new(Door::new(transport, info.hash(), iv)),
            reached: false,
            accepted: 0,
            accepted_udp: 0,
            congestion,
            info,
            core,
            links: HashMap::new(),
            tasks: JoinSet::new(),
            generation: 0,
            started: Instant::now(),
            reseeded: None,
            saved: Instant::now(),
            public,
            listener: None,
            tcp_port: None,
            reaching: None,
            mappings: Arc::default(),
            udp_public: public.is_some(),
            observed: Observations::default(),
            udp_tested: None,
            decision: Verdict::default(),
            decision6: Verdict::default(),
            ipv6,
            udp6_tested: None,
            listener6: None,
            sought: None,
            over_udp: HashSet::new(),
            redial: Vec::new(),
            dials_retried: 0,
            over_ipv6: HashSet::new(),
            sought6: None,
            udp,
            failed: HashMap::new(),
        })
    }

    /// Runs until told to stop.
    async fn run(mut self, mut commands: mpsc::Receiver<Command>, listener: Option<TcpListener>) {
        let (events, mut incoming) = mpsc::channel(EVENT_QUEUE);
        self.listener = listener
            .map(|listener| tokio::spawn(listen(listener, self.door.clone(), events.clone())).abort_handle());
        let mut slow = tokio::time::interval(Duration::from_secs(1));
        let (socket, socket6) = self.start_udp();
        let (mut datagram, mut datagram6) = (vec![0; 2048], vec![0; 2048]);
        loop {
            let mut pace = Duration::from_millis(if self.core.busy() { 50 } else { 1000 });
            if let Some(udp) = &self.udp {
                let now = now_ms();
                pace = pace.min(Duration::from_millis(udp.endpoint.wakeup(now).saturating_sub(now)));
            }
            tokio::select! {
                command = commands.recv() => match command {
                    None | Some(Command::Stop) => break,
                    Some(command) => command.run(&mut self.core, now_ms()),
                },
                Some(event) = incoming.recv() => self.handle(event, &events),
                received = receive(socket.as_deref(), &mut datagram) => {
                    if let Ok((len, from)) = received {
                        self.datagram(from, datagram.get(..len).unwrap_or_default());
                        // More may be waiting; reading them now saves trips through the loop.
                        for _ in 1..DATAGRAMS_AT_ONCE {
                            let Some(Ok((len, from))) = socket.as_deref().map(|s| s.try_recv_from(&mut datagram)) else { break };
                            self.datagram(from, datagram.get(..len).unwrap_or_default());
                        }
                    }
                }
                received = receive(socket6.as_deref(), &mut datagram6) => {
                    if let Ok((len, from)) = received {
                        self.datagram(from, datagram6.get(..len).unwrap_or_default());
                    }
                }
                _ = slow.tick() => self.housekeeping(&events),
                () = tokio::time::sleep(pace) => {}
                Some(_) = self.tasks.join_next() => {}
            }
            self.watch_clock();
            self.core.tick(now_ms());
            self.act(&events);
            self.udp_out();
        }
        for task in [self.listener.take(), self.listener6.take()].into_iter().flatten() {
            task.abort();
        }
        if let Some(task) = self.reaching.take() {
            task.abort();
            let _ = task.await;
        }
        for protocol in [Protocol::Tcp, Protocol::Udp] {
            let _ = tokio::time::timeout(UNMAP_TIMEOUT, self.mappings.remove(protocol)).await;
        }
        self.core.stop();
        self.act(&events);
        if let Some(udp) = &mut self.udp {
            udp.endpoint.close_all(now_ms());
        }
        self.udp_out();
        self.save();
        // Links get a moment to say goodbye.
        self.links.clear();
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
        self.tasks.shutdown().await;
    }

    /// Keeps up with the clock, which other routers or its owner correct, and which goes on while
    /// the computer sleeps and [`Instant`] does not. Our router info gets a date that others
    /// believe. The core sees to its own timers.
    fn watch_clock(&mut self) {
        let now = now_ms();
        let before = std::mem::replace(&mut self.clock, now);
        let signed = self.info.published();
        if now.saturating_add(TURNED_BACK) < before {
            self.restart_ssu2(now);
        } else if signed > now.saturating_add(DATED_AHEAD) || now.saturating_sub(signed) > RENEW_EVERY {
            self.renew();
        }
    }

    /// Starts SSU2 anew after the clock turned back. It notes when to do what by that clock:
    /// sessions, dials and peer tests would stand still until the clock is there again.
    fn restart_ssu2(&mut self, now: u64) {
        if let Some(udp) = &mut self.udp {
            udp.endpoint.close_all(now);
        }
        self.udp_out();
        let ipv6 = self.ipv6.is_some();
        if let Some(udp) = &mut self.udp {
            udp.endpoint = endpoint(&self.keys, &self.door.keys, &self.info, &self.config, &self.route, ipv6);
        }
        let sessions = self.links.extract_if(|_, link| matches!(link.way, Way::Udp { .. }));
        for (router, _) in sessions.collect::<Vec<_>>() {
            self.core.link_down(router, now);
        }
        (self.udp_tested, self.udp6_tested) = (None, None);
        // Our introducers went with their sessions, and the date is wrong too.
        self.renew();
    }

    /// Passes news on to the core.
    fn handle(&mut self, event: Event, events: &mpsc::Sender<Event>) {
        let now = now_ms();
        match event {
            Event::Up(router, generation, queue) => {
                if let Some(link) = self.links.get_mut(&router).filter(|link| link.generation == generation)
                    && let Way::Tcp { queue: waiting, .. } = &mut link.way
                {
                    *waiting = Some(queue);
                    self.core.link_up(router, now);
                }
            }
            Event::Down(router, generation) => {
                if let Some(link) = self.links.remove(&router) {
                    if link.generation == generation {
                        if link.dialed.is_some() && !link.is_open() {
                            self.failed.insert((router, Transport::Ntcp2), Instant::now());
                            if self.try_again(router) {
                                return;
                            }
                        }
                        self.core.link_down(router, now);
                    } else {
                        self.links.insert(router, link);
                    }
                }
            }
            Event::Message(from, message) => self.core.receive(from, message, now),
            Event::Info(from, raw) => self.core.info_received(from, &raw, now),
            Event::Accepted(link) => self.accept(*link, events),
            Event::Reseeded(Ok(infos)) => {
                self.core.netdb.add_undated(infos, now);
                self.save();
            }
            Event::Reseeded(Err(error)) => {
                self.shared.update(|status| status.last_error = Some(format!("reseeding failed: {error}")));
            }
            Event::Reachable(at, udp) => {
                if self.public != Some(at) || self.udp_public != udp {
                    self.public = Some(at);
                    self.udp_public = udp;
                    self.renew();
                }
            }
            Event::Unmapped(error) => {
                self.shared.update(|status| status.last_error = Some(error));
                if self.public.is_some() {
                    self.public = None;
                    self.udp_public = false;
                    self.renew();
                }
            }
        }
    }

    /// After a dial failed over one transport, whether the router offers another that has not
    /// failed of late; if so it is dialed over that one, and the core, whose messages wait for the
    /// link, never sees the failure. Java I2P tries each transport a router has before it gives
    /// a message up.
    fn try_again(&mut self, router: Hash) -> bool {
        let Some(info) = self.core.netdb.get(&router) else { return false };
        let ipv6 = self.ipv6.is_some();
        let fresh =
            |transport| self.failed.get(&(router, transport)).is_none_or(|at| at.elapsed() >= FAILED_FOR);
        let tcp = info.ntcp2_on(ipv6).is_some() && fresh(Transport::Ntcp2);
        let udp = self.udp.is_some()
            && (info.ssu2_on(ipv6).is_some() || info.introduced().is_some())
            && fresh(Transport::Ssu2);
        if tcp || udp {
            self.redial.push(router);
            self.dials_retried += 1;
        }
        tcp || udp
    }

    /// Does what the core asks for.
    fn act(&mut self, events: &mpsc::Sender<Event>) {
        for router in std::mem::take(&mut self.redial) {
            match self.core.netdb.get(&router).cloned() {
                Some(info) if !self.links.contains_key(&router) => self.dial(&info, events),
                Some(_) => {}
                None => self.core.link_down(router, now_ms()),
            }
        }
        for action in self.core.take_actions() {
            match action {
                Action::Dial(info) => self.dial(&info, events),
                Action::Send(router, message, traffic) => {
                    let queued = match self.links.get(&router).map(|link| &link.way) {
                        Some(Way::Tcp { queue: Some(queue), .. }) => queue.try_send(message).is_ok(),
                        Some(Way::Udp { id, up: true }) => {
                            self.udp.as_mut().is_some_and(|udp| udp.endpoint.send(*id, &message, now_ms()))
                        }
                        _ => false,
                    };
                    self.core.transport_result(traffic, queued);
                }
                Action::Close(router) => {
                    if let Some(link) = self.links.remove(&router) {
                        self.end(link);
                    }
                }
            }
        }
    }

    /// Ends a link: a dial is cut short; the writer of an open link says goodbye, as does SSU2.
    fn end(&mut self, link: LinkTask) {
        match link.way {
            Way::Tcp { queue: None, abort } => abort.abort(),
            // Without its queue the writer says goodbye and ends.
            Way::Tcp { .. } => {}
            Way::Udp { id, .. } => {
                if let Some(udp) = &mut self.udp {
                    udp.endpoint.close(id, now_ms());
                }
            }
        }
    }

    /// Dials a router over SSU2 or NTCP2: the one it has, or either if it has both, but not the
    /// one that failed to it lately.
    fn dial(&mut self, info: &RouterInfo, events: &mpsc::Sender<Event>) {
        let router = info.hash();
        let failed =
            |transport| self.failed.get(&(router, transport)).is_some_and(|at| at.elapsed() < FAILED_FOR);
        let forced = self.over_udp.remove(&router);
        let ipv6 = self.ipv6.is_some();
        // A helper for an IPv6 peer test must be reached over IPv6.
        let over_ipv6 = self.over_ipv6.remove(&router).then(|| ssu2_v6(info)).flatten();
        if let (Some(at), Some(udp)) = (over_ipv6, &mut self.udp) {
            self.generation += 1;
            let id = udp.endpoint.dial(info, (self.route)(at), now_ms());
            let way = Way::Udp { id, up: false };
            self.links
                .insert(router, LinkTask { generation: self.generation, way, dialed: Some(Instant::now()) });
            return;
        }
        let udp = self.udp.is_some() && (info.ssu2_on(ipv6).is_some() || info.introduced().is_some());
        let by_udp = match (info.ntcp2_on(ipv6).is_some(), udp) {
            (_, false) => false,
            (false, true) => true,
            (true, true) if forced => true,
            (true, true) if failed(Transport::Ssu2) => false,
            (true, true) if failed(Transport::Ntcp2) => true,
            (true, true) => crate::crypto::random_below(2) == 0,
        };
        if by_udp
            && let Some(at) = info.ssu2_on(ipv6).and_then(Address::socket)
            && let Some(udp) = &mut self.udp
        {
            self.generation += 1;
            let id = udp.endpoint.dial(info, (self.route)(at), now_ms());
            let way = Way::Udp { id, up: false };
            self.links
                .insert(router, LinkTask { generation: self.generation, way, dialed: Some(Instant::now()) });
            return;
        }
        if by_udp && let Some(udp) = &mut self.udp {
            // Nobody can dial it: an introducer brings us together.
            let known: Vec<RouterInfo> = info
                .introduced()
                .map_or_else(Vec::new, Address::introducers)
                .iter()
                .filter_map(|(introducer, ..)| self.core.netdb.get(introducer).cloned())
                .collect();
            self.generation += 1;
            let (id, introducer) = udp.endpoint.introduce(info, &known, now_ms());
            let way = Way::Udp { id, up: false };
            self.links
                .insert(router, LinkTask { generation: self.generation, way, dialed: Some(Instant::now()) });
            if let Some(introducer) = introducer {
                // The request goes out once the link is up.
                self.core.want_link(introducer.hash(), now_ms());
            }
            return;
        }
        self.generation += 1;
        let generation = self.generation;
        let target = info.ntcp2_on(ipv6).and_then(|address| {
            let peer = Peer { hash: router, static_key: address.static_key()?, iv: address.iv()? };
            Some(((self.route)(address.socket()?), peer))
        });
        let (door, our_info) = (self.door.clone(), self.info.clone());
        let (shared, events) = (self.shared.clone(), events.clone());
        // Of a router that somebody made us dial we do not ask the time.
        let chosen = self.core.chose(&router);
        let sample = move |skew| {
            if chosen {
                crate::clock::SHARED.sample(router, skew);
            }
        };
        let abort = self.tasks.spawn(async move {
            if let Some((at, peer)) = target {
                let clock = || seconds(now_ms());
                match link::dial(at, &peer, &door.keys, &our_info, clock).await {
                    Ok((reader, writer, skew)) => {
                        sample(skew);
                        run_link(router, generation, reader, writer, &shared, &events).await;
                    }
                    // A wrong clock of ours is what most such failures mean, once enough routers say so.
                    Err(Error::Skew(skew)) => sample(skew),
                    Err(_) => {}
                }
            }
            // The driver may have stopped listening.
            let _ = events.send(Event::Down(router, generation)).await;
        });
        let way = Way::Tcp { queue: None, abort };
        self.links.insert(router, LinkTask { generation, way, dialed: Some(Instant::now()) });
    }

    /// Whether to take a router that dialed us over a transport. Makes room for it if so.
    fn admit(&mut self, info: RouterInfo, transport: Transport) -> bool {
        let (router, now) = (info.hash(), now_ms());
        if !std::mem::replace(&mut self.reached, true) {
            self.renew(); // Now we know that the address we publish works.
        }
        self.core.netdb.add(info, now);
        if let Some(link) = self.links.get(&router) {
            // If both dialed at once, both must keep the same link: the one of the smaller hash.
            let crossed = link.dialed.is_some_and(|at| at.elapsed() < CROSSING);
            if crossed && self.info.hash() < router {
                return false;
            }
            // Otherwise the other router no longer has the old link, or it would not dial.
            if !crossed && link.is_open() {
                self.core.link_down(router, now);
            }
            if let Some(link) = self.links.remove(&router) {
                self.end(link);
            }
        }
        let stays = self.core.link_offered(router, now);
        if stays {
            self.accepted += 1;
            self.accepted_udp += u64::from(transport == Transport::Ssu2);
        }
        stays
    }

    /// Takes in a router that dialed us over NTCP2.
    fn accept(
        &mut self,
        (info, reader, writer): (RouterInfo, LinkReader, LinkWriter),
        events: &mpsc::Sender<Event>,
    ) {
        let router = info.hash();
        if !self.admit(info, Transport::Ntcp2) {
            return;
        }
        self.generation += 1;
        let generation = self.generation;
        let (shared, events) = (self.shared.clone(), events.clone());
        let abort = self.tasks.spawn(async move {
            run_link(router, generation, reader, writer, &shared, &events).await;
            // The driver may have stopped listening.
            let _ = events.send(Event::Down(router, generation)).await;
        });
        self.links
            .insert(router, LinkTask { generation, way: Way::Tcp { queue: None, abort }, dialed: None });
    }

    /// Makes the UDP sockets Tokio ones, now that the runtime runs. Returns them, IPv4 first.
    fn start_udp(&mut self) -> (Option<Arc<UdpSocket>>, Option<Arc<UdpSocket>>) {
        let Some(udp) = self.udp.as_mut() else { return (None, None) };
        let start = |socket: Option<std::net::UdpSocket>| {
            socket.and_then(|socket| UdpSocket::from_std(socket).ok()).map(Arc::new)
        };
        let (socket, socket6) = (start(udp.unstarted.take()), start(udp.unstarted6.take()));
        udp.socket.clone_from(&socket);
        udp.socket6.clone_from(&socket6);
        if socket6.is_none() {
            udp.endpoint.set_ipv6(false);
            self.core.netdb.set_ipv6(false);
            self.ipv6 = None;
        }
        if socket.is_none() {
            self.udp = None;
        }
        (socket, socket6)
    }

    /// Takes a datagram.
    fn datagram(&mut self, from: SocketAddr, datagram: &[u8]) {
        self.shared.received.fetch_add(u64::try_from(datagram.len()).unwrap_or(0), Ordering::Relaxed);
        if let Some(udp) = &mut self.udp {
            udp.endpoint.receive(from, datagram, now_ms());
        }
    }

    /// Sends what SSU2 has to send, and passes on what happened.
    fn udp_out(&mut self) {
        // Refusing a router that dialed closes its session, whose goodbye the next round sends.
        for _ in 0..3 {
            let Some(udp) = &mut self.udp else { return };
            let outputs = udp.endpoint.poll(now_ms());
            if outputs.is_empty() {
                return;
            }
            let sockets = (udp.socket.clone(), udp.socket6.clone());
            self.udp_outputs(outputs, (sockets.0.as_deref(), sockets.1.as_deref()));
        }
    }

    /// Passes on what SSU2 reported.
    fn udp_outputs(&mut self, outputs: Vec<Output>, sockets: (Option<&UdpSocket>, Option<&UdpSocket>)) {
        let now = now_ms();
        for output in outputs {
            match output {
                Output::Send(at, packet) => {
                    // A full socket buffer loses the datagram, which SSU2 sends again.
                    if let Some(socket) = if at.is_ipv4() { sockets.0 } else { sockets.1 }
                        && socket.try_send_to(&packet, at).is_ok()
                    {
                        self.shared
                            .sent
                            .fetch_add(u64::try_from(packet.len()).unwrap_or(0), Ordering::Relaxed);
                    }
                }
                Output::Up { id, router } => {
                    if let Some(link) = self.links.get_mut(&router)
                        && let Way::Udp { id: ours, up } = &mut link.way
                        && *ours == id
                    {
                        *up = true;
                        self.core.link_up(router, now);
                    } else if let Some(udp) = &mut self.udp {
                        // Nobody waits for this one any more: kept open, it would use a session here
                        // and there, and the other router would drop an older link in its favour.
                        udp.endpoint.close(id, now);
                    }
                }
                Output::Down { id, router } => {
                    if self
                        .links
                        .get(&router)
                        .is_some_and(|link| matches!(link.way, Way::Udp { id: ours, .. } if ours == id))
                        && let Some(link) = self.links.remove(&router)
                    {
                        if link.dialed.is_some() && !link.is_open() {
                            self.failed.insert((router, Transport::Ssu2), Instant::now());
                            if self.try_again(router) {
                                continue;
                            }
                        }
                        self.core.link_down(router, now);
                    }
                }
                Output::Accepted { id, info } => {
                    let router = info.hash();
                    if self.admit(*info, Transport::Ssu2) {
                        self.generation += 1;
                        let way = Way::Udp { id, up: true };
                        self.links
                            .insert(router, LinkTask { generation: self.generation, way, dialed: None });
                        self.core.link_up(router, now);
                    } else if let Some(udp) = &mut self.udp {
                        udp.endpoint.close(id, now);
                    }
                }
                Output::Message(router, message) => self.core.receive(router, message, now),
                Output::Info(raw) => {
                    if let Ok(info) = RouterInfo::parse(&raw) {
                        self.core.netdb.add(info, now);
                    }
                }
                Output::Observed(router, at) => {
                    self.observed.record(router, at);
                }
                Output::Tested(outcome) if outcome.tested.is_ipv6() => {
                    let before = self.udp6_published();
                    self.decision6.record(outcome);
                    self.udp6_tested = Some((outcome.tested, outcome.result, Instant::now()));
                    if self.udp6_published() != before {
                        self.renew();
                    }
                }
                Output::Tested(outcome) => {
                    let before = self.udp_published();
                    self.decision.record(outcome);
                    self.udp_tested = Some((outcome.tested, outcome.result, Instant::now()));
                    // Behind a firewall, others reach us through introducers.
                    let firewalled = self.firewalled();
                    if let Some(udp) = &mut self.udp {
                        udp.endpoint.want_introducers(firewalled && self.config.listen, now);
                    }
                    if self.udp_published() != before {
                        self.renew();
                    }
                }
                Output::Introducers => {
                    // An introducer lives as long as its link.
                    let kept = self.udp.as_ref().map_or_else(Vec::new, |udp| udp.endpoint.introducers());
                    self.core.keep_links(kept.iter().map(|introducer| introducer.router).collect());
                    self.renew();
                }
                Output::Block(..) => {}
            }
        }
    }

    /// Where others reach our UDP port, if they can: the port that [`Config::incoming`] gives, or
    /// ours at the public address.
    fn udp_public(&self) -> Option<SocketAddr> {
        let udp = self.udp.as_ref()?;
        let public = self.public.filter(|_| self.udp_public)?;
        Some(if self.config.incoming.is_some() { public } else { SocketAddr::new(public.ip(), udp.port) })
    }

    /// The address whose UDP port to test: the one that UPnP or [`Config::incoming`] gave, else
    /// a public one that two routers or more say they see us at.
    fn udp_candidate(&self) -> Option<SocketAddr> {
        if !self.config.listen {
            return None;
        }
        self.udp_public().or_else(|| self.observed.candidate())
    }

    /// The address we publish for SSU2: the candidate once a peer test found it reachable, or the
    /// one that UPnP or [`Config::incoming`] gave unless a test found it is not.
    fn udp_published(&self) -> Option<SocketAddr> {
        let candidate = self.udp_candidate()?;
        match self.decision.at(candidate) {
            Some(Reachability::Reachable) => Some(candidate),
            Some(Reachability::Firewalled | Reachability::SymmetricNat) => None,
            Some(Reachability::Unknown) | None => self.udp_public(),
        }
    }

    /// Our IPv6 address with the UDP port, if we use IPv6: there is no NAT to find it through.
    fn udp6_candidate(&self) -> Option<SocketAddr> {
        if !self.config.listen {
            return None;
        }
        Some(SocketAddr::new(self.ipv6?, self.udp.as_ref()?.port))
    }

    /// The IPv6 address we publish, for both transports: only once a peer test found it reachable.
    fn udp6_published(&self) -> Option<SocketAddr> {
        let candidate = self.udp6_candidate()?;
        (self.decision6.at(candidate) == Some(Reachability::Reachable)).then_some(candidate)
    }

    fn firewalled(&self) -> bool {
        self.udp_candidate().and_then(|at| self.decision.at(at)) == Some(Reachability::Firewalled)
    }

    /// Behind a firewall with fewer than three introducers, dials routers that could be ones:
    /// once linked, they are asked for a tag.
    fn seek_introducers(&mut self) {
        let firewalled = self.firewalled();
        let Some(udp) = &self.udp else { return };
        let missing = MAX_INTRODUCERS.saturating_sub(udp.endpoint.introducers().len());
        if !firewalled
            || !self.config.listen
            || missing == 0
            || self.sought.is_some_and(|at| at.elapsed() < SEEK_INTRODUCERS)
        {
            return;
        }
        self.sought = Some(Instant::now());
        let links = &self.links;
        let found = self
            .core
            .netdb
            .pick(missing, now_ms(), |info| introduces_others(info) && !links.contains_key(&info.hash()));
        for router in found {
            if !self.core.is_linked(&router) && self.core.want_link(router, now_ms()) {
                self.over_udp.insert(router);
            }
        }
    }

    /// Asks others whether they reach our UDP port, over IPv4 and IPv6, when it is time to. One
    /// test runs at a time.
    fn peer_test(&mut self) {
        let due = |candidate: SocketAddr, tested: Option<(SocketAddr, Reachability, Instant)>| {
            tested.is_none_or(|(at, result, when)| {
                let again = if result == Reachability::Unknown { RETEST_UNKNOWN } else { RETEST };
                at != candidate || when.elapsed() >= again
            })
        };
        let tests = [(self.udp_candidate(), self.udp_tested), (self.udp6_candidate(), self.udp6_tested)];
        for (candidate, tested) in tests {
            let Some(candidate) = candidate.filter(|candidate| due(*candidate, tested)) else { continue };
            let Some(udp) = &mut self.udp else { return };
            if udp.endpoint.peer_test(candidate, now_ms()) {
                return;
            }
            if candidate.is_ipv6() && !udp.endpoint.testing() {
                self.seek_ipv6_helpers();
            }
        }
    }

    /// Dials, over IPv6, routers that help test IPv6 addresses: we dial most routers over IPv4,
    /// and an IPv6 address is tested only through a router that we reach over IPv6.
    fn seek_ipv6_helpers(&mut self) {
        if self.sought6.is_some_and(|at| at.elapsed() < SEEK_INTRODUCERS) {
            return;
        }
        self.sought6 = Some(Instant::now());
        let links = &self.links;
        let found = self.core.netdb.pick(2, now_ms(), |info| {
            tests_others(info, true) && ssu2_v6(info).is_some() && !links.contains_key(&info.hash())
        });
        for router in found {
            if !self.core.is_linked(&router) && self.core.want_link(router, now_ms()) {
                self.over_ipv6.insert(router);
            }
        }
    }

    /// Where others dial us over NTCP2: the address that UPnP or [`Config::incoming`] gave, else,
    /// as Java I2P's `i2np.ntcp.autoip`, the IPv4 address that a peer test found reachable for
    /// SSU2, on the port we accept links on.
    fn ntcp2_public(&self) -> Option<SocketAddr> {
        self.public.or_else(|| {
            let found = self.udp_published().filter(SocketAddr::is_ipv4)?;
            Some(SocketAddr::new(found.ip(), self.tcp_port?))
        })
    }

    /// Signs a new router info.
    fn renew(&mut self) {
        let (public, reached, share) = (self.ntcp2_public(), self.reached, self.config.share);
        let ssu2 = self.udp.as_ref().map(|udp| Ssu2Address {
            key: *udp.endpoint.static_key(),
            intro: *udp.endpoint.intro_key(),
            public: self.udp_published(),
            introducers: udp.endpoint.introducers(),
            ipv6: self.udp6_published().filter(|_| self.listener6.is_some()),
            talks_ipv6: self.ipv6.is_some(),
        });
        let congestion = self.congestion;
        let (keys, door) = (&self.keys, &self.door);
        let standing = Standing { reached, share, congestion };
        if let Ok(info) = describe(keys, &door.keys, public, &door.iv, standing, ssu2.as_ref()) {
            self.core.set_info(info.clone());
            if let Some(udp) = &mut self.udp {
                udp.endpoint.set_info(info.clone());
            }
            self.info = info;
        }
    }

    /// Updates the status, reseeds, renews our router info and saves, whenever each is due.
    fn housekeeping(&mut self, events: &mpsc::Sender<Event>) {
        let counters = self.core.counters();
        if let Some(congestion) = self.core.congestion_to_publish(now_ms()) {
            self.congestion = congestion;
            self.renew(); // Our caps tell how busy we are; set_info republishes within a minute.
        }
        let ready = self.core.ready();
        let (uptime, accepted, public) = (self.started.elapsed(), self.accepted, self.ntcp2_public());
        let accepted_udp = self.accepted_udp;
        let dials_retried = self.dials_retried;
        let ssu2_links = self.udp.as_ref().map_or(0, |udp| udp.endpoint.sessions());
        let udp_reachability = self.udp_tested.map(|(_, result, _)| result);
        let ipv6_reachability = self.udp6_tested.map(|(_, result, _)| result);
        let info = self.info.clone();
        let candidate = self.udp_candidate();
        if let Some(udp) = &mut self.udp {
            udp.endpoint.set_address(candidate);
        }
        self.peer_test();
        self.seek_introducers();
        self.failed.retain(|_, at| at.elapsed() < FAILED_FOR);
        if counters.links > 0 {
            self.start_listening(events);
        }
        self.shared.update(|status| {
            if status.state == State::Starting && counters.links > 0 {
                status.state = State::Started;
            }
            status.tunnels_ready = ready;
            status.peers = counters.links;
            status.links_accepted = accepted;
            status.ntcp2_links_accepted = accepted - accepted_udp;
            status.ssu2_links_accepted = accepted_udp;
            status.ssu2_links = ssu2_links;
            status.link_idle = Duration::from_millis(counters.link_idle);
            status.udp_reachability = udp_reachability;
            status.ipv6_reachability = ipv6_reachability;
            status.public_address = public;
            status.info = Some(info);
            status.transit_tunnels = counters.transit.tunnels;
            status.transit_limit = counters.transit.limit;
            status.transit_dropped = counters.transit.dropped;
            status.transit_accepted = counters.transit.accepted;
            status.transit_refused = counters.transit.refused;
            status.transit_bytes = counters.transit.bytes;
            status.transit_builds_queued = counters.transit.builds_queued;
            status.transit_tunnels_used = counters.transit.active_total;
            status.transit_forward_failures = counters.transit.forward_failures;
            status.transit_failures = counters.transit.failures;
            status.known_routers = counters.routers;
            status.floodfills = counters.floodfills;
            status.router_info_stores_sent = counters.info_stores_sent;
            status.router_info_stores_confirmed = counters.info_stores_confirmed;
            status.inbound_tunnels = counters.tunnels.inbound;
            status.outbound_tunnels = counters.tunnels.outbound;
            status.builds_sent = counters.tunnels.asked;
            status.builds_succeeded = counters.tunnels.built;
            status.builds_refused = counters.tunnels.refused;
            status.builds_lost = counters.tunnels.lost;
            status.hops_granted_bandwidth = counters.tunnels.granted;
            status.dials_retried = dials_retried;
            status.tests_passed = counters.tunnels.tests_passed;
            status.tests_failed = counters.tunnels.tests_failed;
            status.destinations = counters.clients;
            status.streams = counters.streams;
            status.uptime = uptime;
        });
        let may_reseed = self.reseeded.is_none_or(|at| at.elapsed() > RESEED_PAUSE);
        // Routers with an old date may all be gone.
        if self.config.reseed && may_reseed && self.core.netdb.fresh_routers(now_ms()) < RESEED_BELOW {
            self.reseeded = Some(Instant::now());
            let events = events.clone();
            let hosts = self.config.reseed_hosts;
            // A thread of its own: stopping does not wait for a slow host, and asks no other.
            std::thread::spawn(move || {
                // The driver stops listening when the router stops.
                let tell = |news| drop(events.blocking_send(Event::Reseeded(news)));
                let (going, give) = (|| !events.is_closed(), |infos| tell(Ok(infos)));
                let now = || now_ms() / 1000;
                if let Err(error) =
                    crate::reseed::reseed(hosts, RESEED_WANTED, RESEED_TRIES, now, going, give)
                {
                    tell(Err(error));
                }
            });
        }
        if self.saved.elapsed() > SAVE_EVERY {
            self.save();
        }
    }

    /// Once the router has met others: listens for links on our port, and starts finding the
    /// public address that leads there. Nothing to do with [`Config::incoming`], which listens
    /// from the start, or without [`Config::listen`].
    fn start_listening(&mut self, events: &mpsc::Sender<Event>) {
        if self.listener.is_some() || !self.config.listen || self.config.incoming.is_some() {
            return;
        }
        let Some(listener) = bind_port(&self.config) else {
            self.shared.update(|status| status.last_error = Some("no port to accept links on".into()));
            self.config.listen = false;
            if let Some(udp) = &mut self.udp {
                udp.endpoint.set_listening(false);
                udp.endpoint.want_introducers(false, now_ms());
            }
            self.renew();
            return;
        };
        let Ok(port) = listener.local_addr().map(|at| at.port()) else { return };
        let task = tokio::spawn(listen(listener, self.door.clone(), events.clone()));
        self.listener = Some(task.abort_handle());
        self.tcp_port = Some(port);
        // Over IPv6 on the same port, published once peer tests find the address reachable.
        if let Some(candidate) = self.udp6_candidate()
            && let Some(listener6) = bind_tcp_v6(candidate.port())
        {
            self.listener6 =
                Some(tokio::spawn(listen(listener6, self.door.clone(), events.clone())).abort_handle());
        }
        if self.config.upnp {
            let (config, events) = (self.config.clone(), events.clone());
            // UDP is forwarded only if it is on the same port, which is how routers publish it.
            let udp = self.udp.as_ref().is_some_and(|udp| udp.port == port);
            self.reaching = Some(tokio::spawn(reach(port, udp, config, events, self.mappings.clone())));
        }
    }

    /// Saves the NetDB.
    fn save(&mut self) {
        self.saved = Instant::now();
        if let Err(error) = self.core.netdb.save(&self.config.data_dir.join("netdb.dat")) {
            self.shared.update(|status| status.last_error = Some(format!("saving the NetDB: {error}")));
        }
    }
}

/// Moves messages both ways until either side ends.
async fn run_link(
    router: Hash,
    generation: u64,
    mut reader: LinkReader,
    writer: LinkWriter,
    shared: &Shared,
    events: &mpsc::Sender<Event>,
) {
    let (queue, outgoing) = mpsc::channel::<Message>(LINK_QUEUE);
    if events.send(Event::Up(router, generation, queue)).await.is_err() {
        return;
    }
    let reading = async {
        loop {
            let Ok(Ok((blocks, size))) = tokio::time::timeout(LINK_DEAD, reader.next()).await else { return };
            shared.received.fetch_add(u64::try_from(size).unwrap_or(0), Ordering::Relaxed);
            for block in blocks {
                let event = match block {
                    Block::I2np(message) => Event::Message(router, message),
                    Block::RouterInfo(raw) => Event::Info(router, raw),
                    Block::Termination(_) => return,
                    Block::DateTime(_) => continue,
                };
                if events.send(event).await.is_err() {
                    return;
                }
            }
        }
    };
    tokio::select! {
        () = reading => {}
        () = write_link(writer, outgoing, &shared.sent, LINK_PATIENCE) => {}
    }
}

/// Sends the messages of a queue over a link, and says goodbye once the queue is closed. Ends
/// early if the router does not accept a frame within the first `patience`, or what is left after
/// closing within the second. Counts the bytes in `sent`. Public for tests only.
#[doc(hidden)]
pub async fn write_link(
    mut writer: LinkWriter,
    mut outgoing: mpsc::Receiver<Message>,
    sent: &AtomicU64,
    patience: (Duration, Duration),
) {
    let mut end = None;
    loop {
        let message = tokio::time::timeout(KEEPALIVE, outgoing.recv()).await;
        if outgoing.is_closed() && end.is_none() {
            end = Some(tokio::time::Instant::now() + patience.1);
        }
        let last = matches!(message, Ok(None));
        let frame = match message {
            Ok(Some(message)) => writer.sealer.message(&message.to_short()),
            Ok(None) => writer.sealer.termination(0, 0),
            Err(_) => writer.sealer.keepalive(seconds(now_ms())),
        };
        let Ok(frame) = frame else { break };
        let limit = tokio::time::Instant::now() + patience.0;
        let limit = end.map_or(limit, |end| end.min(limit));
        // A frame that went out in part cannot be followed by another.
        if !matches!(tokio::time::timeout_at(limit, writer.send(&frame)).await, Ok(Ok(()))) {
            return;
        }
        sent.fetch_add(u64::try_from(frame.len()).unwrap_or(0), Ordering::Relaxed);
        if last {
            break;
        }
    }
    writer.shutdown().await;
}

/// Binds the port for links from others: the one configured, else the one kept in the data
/// directory, else a new one, which is kept there.
fn bind_port(config: &Config) -> Option<TcpListener> {
    let bind = |port: u16| {
        let listener = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).ok()?;
        listener.set_nonblocking(true).ok()?;
        TcpListener::from_std(listener).ok()
    };
    if config.port != 0 {
        return bind(config.port);
    }
    let file = config.data_dir.join(PORT_FILE);
    let kept = std::fs::read_to_string(&file).ok().and_then(|text| text.trim().parse::<u16>().ok());
    if let Some(listener) = kept.filter(|port| *port != 0).and_then(bind) {
        return Some(listener);
    }
    // Taken by another program, or never chosen: choose again, a few times.
    for _ in 0..8 {
        let span = usize::from(PORTS.1 - PORTS.0) + 1;
        let port = PORTS.0 + u16::try_from(crate::crypto::random_below(span)).unwrap_or(0);
        if let Some(listener) = bind(port) {
            let _ = std::fs::write(&file, format!("{port}\n"));
            return Some(listener);
        }
    }
    None
}

/// Binds the UDP port for SSU2: the one for links from others if we take them, so that both
/// transports share a port, else any.
fn bind_udp(config: &Config) -> Option<std::net::UdpSocket> {
    let bind = |port: u16| {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).ok()?;
        socket.set_nonblocking(true).ok()?;
        Some(socket)
    };
    if let Some((listen, _)) = config.incoming {
        let socket = std::net::UdpSocket::bind(listen).ok()?;
        socket.set_nonblocking(true).ok()?;
        return Some(socket);
    }
    if !config.listen {
        return bind(0);
    }
    if config.port != 0 {
        return bind(config.port).or_else(|| bind(0));
    }
    let file = config.data_dir.join(PORT_FILE);
    let kept = std::fs::read_to_string(&file).ok().and_then(|text| text.trim().parse::<u16>().ok());
    if let Some(socket) = kept.filter(|port| *port != 0).and_then(bind) {
        return Some(socket);
    }
    for _ in 0..8 {
        let span = usize::from(PORTS.1 - PORTS.0) + 1;
        let port = PORTS.0 + u16::try_from(crate::crypto::random_below(span)).unwrap_or(0);
        // Both transports use the port: it must be free for TCP too.
        if std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_err() {
            continue;
        }
        if let Some(socket) = bind(port) {
            let _ = std::fs::write(&file, format!("{port}\n"));
            return Some(socket);
        }
    }
    bind(0)
}

/// The next datagram, or never without a socket.
async fn receive(socket: Option<&UdpSocket>, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buffer).await,
        None => std::future::pending().await,
    }
}

/// Keeps finding out where others can dial us: on a network interface, or at the gateway, which has
/// to forward the port again and again. Addresses change, gateways restart, and laptops move, so
/// this goes on as long as the router runs, sooner after an error.
async fn reach(port: u16, udp: bool, config: Config, events: mpsc::Sender<Event>, mappings: Arc<Mappings>) {
    let mut gateway = None;
    let (mut lease, mut reachable, mut told) = (MAPPING_LEASE, false, None);
    loop {
        let own = (config.route_address)().filter(|ip| crate::data::is_public(*ip));
        let found = if let Some(ip) = own {
            Ok(Some((SocketAddr::new(ip, port), udp)))
        } else {
            if gateway.is_none() {
                gateway = upnp::find_gateway(config.ssdp).await;
            }
            match &gateway {
                Some(gateway) => map(gateway, port, udp, &mut lease, &mappings).await.map(Some),
                // No gateway that speaks UPnP: others reach us over links that we open.
                None if reachable => Err("no public address any more".to_owned()),
                None => Ok(None),
            }
        };
        reachable = matches!(found, Ok(Some(_)));
        let pause = match found {
            Ok(Some((at, udp))) => {
                told = None;
                let _ = events.send(Event::Reachable(at, udp)).await;
                config.mapping_renew
            }
            Ok(None) => config.mapping_renew,
            Err(error) => {
                // It may be another gateway by now, or the same one at another address.
                gateway = None;
                if told.as_ref() != Some(&error) {
                    let _ = events.send(Event::Unmapped(error.clone())).await;
                    told = Some(error);
                }
                config.mapping_renew / 4
            }
        };
        tokio::time::sleep(pause).await;
    }
}

/// Asks the gateway to forward the port. Returns the address that leads here, and whether UDP does
/// too. A gateway that forwards only without end gets a `lease` of 0 from then on.
async fn map(
    gateway: &upnp::Gateway,
    port: u16,
    udp: bool,
    lease: &mut u32,
    mappings: &Mappings,
) -> std::result::Result<(SocketAddr, bool), String> {
    let failed = |error: Error| format!("UPnP: {error}");
    let external = IpAddr::V4(upnp::external_address(gateway).await.map_err(failed)?);
    // A gateway behind another one (a provider's NAT, say) has no public address to give.
    if !crate::data::is_public(external) {
        return Err("UPnP: the gateway has no public address".to_owned());
    }
    let mut mapped = mappings.forward(gateway, Protocol::Tcp, port, *lease).await;
    if *lease != 0 && mapped.as_ref().is_err_and(upnp::only_permanent) {
        *lease = 0;
        mapped = mappings.forward(gateway, Protocol::Tcp, port, *lease).await;
    }
    mapped.map_err(failed)?;
    // SSU2 is a bonus: without the UDP port, NTCP2 still works.
    let udp = udp && mappings.forward(gateway, Protocol::Udp, port, *lease).await.is_ok();
    Ok((SocketAddr::new(external, port), udp))
}

/// The public IPv6 address of a router's SSU2, if it has one we can dial.
fn ssu2_v6(info: &RouterInfo) -> Option<SocketAddr> {
    info.addresses()
        .iter()
        .filter(|address| address.dialable_ssu2_on(true))
        .filter_map(Address::socket)
        .find(SocketAddr::is_ipv6)
}

/// Our IPv6 address on the way to the internet, if any. Finding it sends nothing.
fn route_address_v6() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(ROUTE_PROBE_V6).ok()?;
    socket.local_addr().ok().map(|at| at.ip())
}

/// A socket of `kind` for IPv6 only, bound to `port` on every address, so that the IPv4 socket
/// of the same port stays apart on every system.
fn bind_v6(kind: socket2::Type, port: u16) -> Option<socket2::Socket> {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, kind, None).ok()?;
    socket.set_only_v6(true).ok()?;
    socket.set_nonblocking(true).ok()?;
    let at = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port);
    socket.bind(&at.into()).ok()?;
    Some(socket)
}

/// The UDP socket for SSU2 over IPv6.
fn bind_udp_v6(port: u16) -> Option<std::net::UdpSocket> {
    bind_v6(socket2::Type::DGRAM, port).map(Into::into)
}

/// The port for links from others over IPv6.
fn bind_tcp_v6(port: u16) -> Option<TcpListener> {
    let socket = bind_v6(socket2::Type::STREAM, port)?;
    socket.listen(128).ok()?;
    TcpListener::from_std(socket.into()).ok()
}

/// Our address on the way to the internet. Finding it sends nothing.
fn route_address() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect(ROUTE_PROBE).ok()?;
    socket.local_addr().ok().map(|at| at.ip())
}

/// Answers routers that dial us, a few at a time.
async fn listen(listener: TcpListener, door: Arc<Door>, events: mpsc::Sender<Event>) {
    let mut greeting: JoinSet<IpAddr> = JoinSet::new();
    let mut from: HashMap<IpAddr, usize> = HashMap::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if greeting.len() < MAX_GREETING.0 => {
                let Ok((socket, at)) = accepted else {
                    // Out of files, most likely. Trying again at once would only burn time.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                };
                let network = neighborhood(at.ip());
                let count = from.entry(network).or_default();
                if *count < MAX_GREETING.1 {
                    *count += 1;
                    let (door, events) = (door.clone(), events.clone());
                    greeting.spawn(async move {
                        greet(socket, &door, &events).await;
                        network
                    });
                }
            }
            Some(Ok(ip)) = greeting.join_next() => {
                if let Some(count) = from.get_mut(&ip) {
                    *count -= 1;
                    if *count == 0 {
                        from.remove(&ip);
                    }
                }
            }
        }
    }
}

/// Shakes hands with one dialer.
async fn greet(socket: TcpStream, door: &Door, events: &mpsc::Sender<Event>) {
    // Failures are the dialer's problem: scanners fail here all day.
    if let Ok(link) = door.answer(socket, || seconds(now_ms())).await {
        // The driver may have stopped listening.
        let _ = events.send(Event::Accepted(Box::new(link))).await;
    }
}

/// Those we count as one stranger: an IPv4 address, or the /64 of an IPv6 address, which is what a
/// single customer gets and can take any number of addresses from. Public for tests only.
#[doc(hidden)]
pub const fn neighborhood(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(std::net::Ipv6Addr::from_bits(v6.to_bits() >> 64 << 64)),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Whether other routers would dial this address.
fn can_be_dialed(at: SocketAddr) -> bool {
    at.is_ipv4() && at.port() != 0 && crate::data::is_public(at.ip())
}

/// What we tell the network about us: the bandwidth class of our share; `U` if nobody can dial
/// us, `R` once somebody has; and how congested our transit is, `E` if we take part in no tunnel
/// of others (see [`TransitStats::congestion`](crate::core::TransitStats::congestion)).
pub(crate) fn caps(share: u32, public: bool, reached: bool, congestion: Option<char>) -> String {
    let class = match share {
        0..12 => 'K',
        12..=48 => 'L',
        49..=64 => 'M',
        65..=128 => 'N',
        129..=256 => 'O',
        257..=2000 => 'P',
        _ => 'X',
    };
    let reach = match (public, reached) {
        (false, _) => "U",
        (true, true) => "R",
        (true, false) => "",
    };
    let congestion = congestion.map_or_else(String::new, String::from);
    format!("{class}{reach}{congestion}")
}

/// Our SSU2 static key and intro key. Others keep them with our address, so they stay the same.
fn ssu2_keys(transport: &KeyPair) -> (KeyPair, [u8; 32]) {
    let keys = KeyPair::from_secret(&hkdf1(&transport.secret(), b"SSU2 static key", ""));
    let mut intro = [0; 32];
    intro.copy_from_slice(&hkdf1(&transport.secret(), b"SSU2 intro key", "")[..]);
    (keys, intro)
}

/// SSU2 without any session yet.
fn endpoint(
    keys: &Keys,
    transport: &KeyPair,
    info: &RouterInfo,
    config: &Config,
    route: &Route,
    ipv6: bool,
) -> Endpoint {
    let (ssu2_keys, intro) = ssu2_keys(transport);
    let mut endpoint = Endpoint::new(keys.clone(), ssu2_keys, intro, info.clone());
    endpoint.set_listening(config.listen);
    endpoint.set_route(route.clone());
    endpoint.set_ipv6(ipv6);
    endpoint
}

/// What we publish for SSU2.
struct Ssu2Address {
    /// The static key.
    key: [u8; 32],
    /// The intro key.
    intro: [u8; 32],
    /// Where others reach our UDP port, if they can.
    public: Option<SocketAddr>,
    /// The routers that introduce us, if others cannot reach us.
    introducers: Vec<Introducer>,
    /// Our IPv6 address and port, for SSU2 and NTCP2 both, once others are known to reach it.
    ipv6: Option<SocketAddr>,
    /// Whether we talk IPv6 at all: addresses without a host then say so, caps `46`, or routers
    /// refuse our handshakes over IPv6.
    talks_ipv6: bool,
}

/// What our caps say besides our addresses.
#[derive(Clone, Copy)]
struct Standing {
    /// Whether somebody has dialed us.
    reached: bool,
    /// KiB/s we share.
    share: u32,
    /// How congested our transit is.
    congestion: Option<char>,
}

/// Signs a router info that says what we are: where to dial us, whether that has worked, and what
/// we share.
fn describe(
    keys: &Keys,
    transport: &KeyPair,
    public: Option<SocketAddr>,
    iv: &[u8; 16],
    standing: Standing,
    ssu2: Option<&Ssu2Address>,
) -> Result<RouterInfo> {
    let Standing { reached, share, congestion } = standing;
    let reachable = public.is_some() || ssu2.is_some_and(|ssu2| ssu2.public.is_some() || ssu2.ipv6.is_some());
    let caps = caps(share, reachable, reached, congestion);
    let options = Mapping::of(&[("caps", &*caps), ("netId", "2"), ("router.version", ROUTER_VERSION)]);
    let key = base64_encode(transport.public());
    let address = if let Some(at) = public {
        let (host, port, iv) = (at.ip().to_string(), at.port().to_string(), base64_encode(iv));
        let options = [("host", &*host), ("i", &*iv), ("port", &*port), ("s", &*key), ("v", "2")];
        Address { cost: 8, style: "NTCP2".to_owned(), options: Mapping::of(&options) }
    } else {
        // Without host and port: we can dial, but nobody can dial us.
        let options = Mapping::of(&[("caps", families(ssu2)), ("s", &key), ("v", "2")]);
        Address { cost: 14, style: "NTCP2".to_owned(), options }
    };
    let mut addresses = vec![address];
    if let Some(ssu2) = ssu2 {
        let (key, intro) = (base64_encode(&ssu2.key), base64_encode(&ssu2.intro));
        addresses.push(if let Some(at) = ssu2.public {
            let (host, port) = (at.ip().to_string(), at.port().to_string());
            // B: we help others test whether they can be reached; C: we introduce them.
            let options = [
                ("caps", "BC"),
                ("host", &*host),
                ("i", &*intro),
                ("port", &*port),
                ("s", &*key),
                ("v", "2"),
            ];
            Address { cost: 8, style: "SSU2".to_owned(), options: Mapping::of(&options) }
        } else {
            let mut options: Vec<(String, String)> =
                [("caps", families(Some(ssu2))), ("i", &*intro), ("s", &*key), ("v", "2")]
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .into();
            for (n, introducer) in ssu2.introducers.iter().enumerate() {
                options.push((format!("ih{n}"), base64_encode(&introducer.router.0)));
                options.push((format!("iexp{n}"), introducer.expires.to_string()));
                options.push((format!("itag{n}"), introducer.tag.to_string()));
            }
            let options: Vec<(&str, &str)> = options.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            // Through introducers, others reach us at a cost between a host and nothing.
            let cost = if ssu2.introducers.is_empty() { 14 } else { 11 };
            Address { cost, style: "SSU2".to_owned(), options: Mapping::of(&options) }
        });
        if let Some(at) = ssu2.ipv6 {
            let (host, port) = (at.ip().to_string(), at.port().to_string());
            let (ssu2_key, ntcp2_key) = (base64_encode(&ssu2.key), base64_encode(transport.public()));
            let (intro, iv) = (base64_encode(&ssu2.intro), base64_encode(iv));
            // B: we help others test IPv6 addresses. Introductions stay in IPv4.
            let udp = [
                ("caps", "B"),
                ("host", &*host),
                ("i", &*intro),
                ("port", &*port),
                ("s", &*ssu2_key),
                ("v", "2"),
            ];
            let tcp = [("host", &*host), ("i", &*iv), ("port", &*port), ("s", &*ntcp2_key), ("v", "2")];
            addresses.push(Address { cost: 9, style: "NTCP2".to_owned(), options: Mapping::of(&tcp) });
            addresses.push(Address { cost: 9, style: "SSU2".to_owned(), options: Mapping::of(&udp) });
        }
    }
    RouterInfo::create(keys, now_ms(), &addresses, &options)
}

/// What an address without a host says we talk: IPv4, and IPv6 too if we use it.
fn families(ssu2: Option<&Ssu2Address>) -> &'static str {
    if ssu2.is_some_and(|ssu2| ssu2.talks_ipv6) { "46" } else { "4" }
}

/// Loads the router's keys, or makes new ones the first time.
fn load_keys(path: &Path) -> Result<(Keys, KeyPair)> {
    match std::fs::read(path).map(zeroize::Zeroizing::new) {
        // An empty file, which earlier versions could leave on a full disk, holds no identity.
        Ok(data) if !data.is_empty() => {
            let (secret, keys) = data.split_first_chunk::<32>().ok_or(Error::Truncated)?;
            Ok((Keys::from_bytes(keys)?, KeyPair::from_secret(&crate::crypto::Key::new(*secret))))
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
        _ => {
            let (keys, transport) = (Keys::router(), KeyPair::generate());
            let mut data = zeroize::Zeroizing::new(transport.secret().to_vec());
            data.extend_from_slice(&keys.to_bytes());
            write_private(path, &data)?;
            Ok((keys, transport))
        }
    }
}

/// Writes a file that only its owner can read: all of it or nothing, even if the disk is full or
/// the power fails.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let partial = path.with_extension("part");
    // One that an earlier attempt left may have other permissions.
    match std::fs::remove_file(&partial) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
        _ => {}
    }
    let written = write_new_private(&partial, data).and_then(|()| Ok(std::fs::rename(&partial, path)?));
    if written.is_err() {
        // Part of a secret is of no use to anybody. The first error is the one to report.
        let _ = std::fs::remove_file(&partial);
    }
    written
}

/// Creates a file that only its owner can read, and waits until it is on the disk.
fn write_new_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(data)?;
    Ok(file.sync_all()?)
}
