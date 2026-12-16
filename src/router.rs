// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The embeddable router: its settings, its status, and the threads that drive it.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::{TcpListener, TcpStream};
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

/// The protocol version we claim, because we behave like it.
const ROUTER_VERSION: &str = "0.9.71";
/// What we are: a slow router (L) that takes no part in others' tunnels (G).
const CAPS: &str = "LG";
/// The same behind a firewall (U).
const CAPS_FIREWALLED: &str = "LUG";
/// The same after somebody has reached us (R).
const CAPS_REACHABLE: &str = "LRG";
/// Dialers whose handshake may be under way at the same time, in all and from one address.
const MAX_GREETING: (usize, usize) = (64, 4);
/// How long two routers may have taken to dial each other at once.
const CROSSING: Duration = Duration::from_secs(20);
/// Below this many routers we ask a reseed host for more.
const RESEED_BELOW: usize = 40;
/// How many routers one reseed should bring.
const RESEED_WANTED: usize = 100;
/// Hosts asked in one attempt.
const RESEED_TRIES: usize = 4;
/// How long to wait after an attempt before the next one.
const RESEED_PAUSE: Duration = Duration::from_mins(15);
/// How often the NetDB is saved.
const SAVE_EVERY: Duration = Duration::from_mins(10);
/// How old our own router info may get before we sign a new one.
const RENEW_EVERY: Duration = Duration::from_mins(25);
/// Messages that may wait for one link. More are dropped, as a full network queue would.
const LINK_QUEUE: usize = 1024;
/// Messages from all links that may wait for the core.
const EVENT_QUEUE: usize = 4096;
/// A link sends its clock after this much silence.
const KEEPALIVE: Duration = Duration::from_secs(100);
/// A link that brings nothing for this long is dead.
const LINK_DEAD: Duration = Duration::from_mins(15);
/// How long stopping may take before remaining tasks are cut off.
const STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// Settings of a [`Router`].
///
/// ```
/// let config = i2p::Config::new("/var/lib/example/i2p").sam("127.0.0.1:0".parse().unwrap());
/// assert_eq!(config.data_dir.to_str(), Some("/var/lib/example/i2p"));
/// ```
#[derive(Debug, Clone)]
pub struct Config {
    /// Where keys, known routers and the address book live. Created if missing.
    pub data_dir: PathBuf,
    /// Where the SAM bridge listens; nowhere if `None`. Only loopback addresses are accepted: SAM
    /// has no passwords.
    pub sam: Option<SocketAddr>,
    /// Whether to ask reseed hosts for routers when too few are known.
    pub reseed: bool,
    /// Where to accept links from other routers, and the public address that leads there. `None`
    /// is for routers behind a firewall.
    pub incoming: Option<(SocketAddr, SocketAddr)>,
}

impl Config {
    /// Default settings: no SAM bridge, reseeding when needed.
    ///
    /// ```
    /// assert!(i2p::Config::new("i2p-data").reseed);
    /// ```
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self { data_dir: data_dir.into(), sam: None, reseed: true, incoming: None }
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
    /// that the gateway forwards. The router does not ask the gateway for one, and it does not find
    /// out its own address. Without this setting everything works too, but every link is one that we
    /// dialed. [`Status::links_accepted`] tells whether somebody has come through.
    ///
    /// This has been tested on loopback only, never by a router on the live network. It is off unless
    /// you call this.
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
    /// In contact with other routers. Whether traffic can flow is [`Status::tunnels_ready`].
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
    /// Links that other routers opened since the start; see [`Config::incoming`].
    pub links_accepted: u64,
    /// Routers in the NetDB.
    pub known_routers: usize,
    /// Floodfills among them.
    pub floodfills: usize,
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
        config: Config,
        route: impl Fn(SocketAddr) -> SocketAddr + Send + Sync + 'static,
    ) -> Result<Self> {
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
        let shared = Arc::new(Shared::default());
        let (commands, receiver) = mpsc::channel(EVENT_QUEUE);
        let handle = Handle::new(commands);
        let (done_sender, done) = std::sync::mpsc::channel();

        shared.update(|status| status.state = State::Starting);
        let sam = match config.sam {
            Some(at) => Some(runtime.block_on(crate::sam::listen(at, handle.clone(), &config.data_dir))?),
            None => None,
        };
        let listener = match config.incoming {
            Some((listen, _)) => Some(runtime.block_on(TcpListener::bind(listen))?),
            None => None,
        };
        let driver = Driver::new(config, shared.clone(), Box::new(route))?;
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
        Ok(Self { runtime: Some(runtime), handle, shared, done, sam })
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

    /// Stops the router: closes streams and links, saves the NetDB, and ends all its threads.
    /// Takes up to a few seconds.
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
fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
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
    Info(Vec<u8>),
    /// A router dialed us, and the handshake is over.
    Accepted(Box<(RouterInfo, LinkReader, LinkWriter)>),
    /// Reseeding ended.
    Reseeded(Result<Vec<RouterInfo>>),
}

/// The driver's side of a link.
struct LinkTask {
    /// Tells this link from an earlier one to the same router.
    generation: u64,
    /// Messages to send; none until the link is open.
    queue: Option<mpsc::Sender<Message>>,
    /// Ends the task.
    abort: AbortHandle,
    /// When we dialed; none if the other router did.
    dialed: Option<Instant>,
}

/// Where a dialed address really leads.
type Route = Box<dyn Fn(SocketAddr) -> SocketAddr + Send + Sync>;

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
    /// NTCP2 static key, and what else it takes to answer dialers.
    door: Arc<Door>,
    /// Links that others opened.
    accepted: u64,
    /// Our router info, for handshakes.
    info: RouterInfo,
    /// When it was signed.
    renewed: Instant,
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
}

impl Driver {
    /// Loads or makes keys and loads the NetDB.
    fn new(config: Config, shared: Arc<Shared>, route: Route) -> Result<Self> {
        let (keys, transport) = load_keys(&config.data_dir.join("router.keys"))?;
        // The IV is public and must stay the same, as others keep it with our address.
        let mut iv = [0; 16];
        iv.copy_from_slice(&hkdf1(&transport.secret(), b"NTCP2 published IV", "")[..16]);
        let public = config.incoming.map(|(_, public)| public);
        let info = describe(&keys, &transport, public, &iv, false)?;
        let mut netdb = NetDb::new(info.hash());
        netdb.load(&config.data_dir.join("netdb.dat"), now_ms());
        let core = Core::new(keys.clone(), info.clone(), netdb, now_ms());
        Ok(Self {
            route,
            config,
            shared,
            keys,
            door: Arc::new(Door::new(transport, info.hash(), iv)),
            accepted: 0,
            info,
            renewed: Instant::now(),
            core,
            links: HashMap::new(),
            tasks: JoinSet::new(),
            generation: 0,
            started: Instant::now(),
            reseeded: None,
            saved: Instant::now(),
        })
    }

    /// Runs until told to stop.
    async fn run(mut self, mut commands: mpsc::Receiver<Command>, listener: Option<TcpListener>) {
        let (events, mut incoming) = mpsc::channel(EVENT_QUEUE);
        let listening =
            listener.map(|listener| tokio::spawn(listen(listener, self.door.clone(), events.clone())));
        let mut slow = tokio::time::interval(Duration::from_secs(1));
        loop {
            let pace = Duration::from_millis(if self.core.busy() { 50 } else { 1000 });
            tokio::select! {
                command = commands.recv() => match command {
                    None | Some(Command::Stop) => break,
                    Some(command) => command.run(&mut self.core, now_ms()),
                },
                Some(event) = incoming.recv() => self.handle(event, &events),
                _ = slow.tick() => self.housekeeping(&events),
                () = tokio::time::sleep(pace) => {}
                Some(_) = self.tasks.join_next() => {}
            }
            self.core.tick(now_ms());
            self.act(&events);
        }
        if let Some(listening) = listening {
            listening.abort();
        }
        self.core.stop();
        self.act(&events);
        self.save();
        // Links get a moment to say goodbye.
        self.links.clear();
        let _ = tokio::time::timeout(Duration::from_millis(500), async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
        self.tasks.shutdown().await;
    }

    /// Passes news on to the core.
    fn handle(&mut self, event: Event, events: &mpsc::Sender<Event>) {
        let now = now_ms();
        match event {
            Event::Up(router, generation, queue) => {
                if let Some(link) = self.links.get_mut(&router).filter(|link| link.generation == generation) {
                    link.queue = Some(queue);
                    self.core.link_up(router, now);
                }
            }
            Event::Down(router, generation) => {
                if self.links.get(&router).is_some_and(|link| link.generation == generation) {
                    self.links.remove(&router);
                    self.core.link_down(router, now);
                }
            }
            Event::Message(from, message) => self.core.receive(from, message, now),
            Event::Info(raw) => {
                if let Ok(info) = RouterInfo::parse(&raw) {
                    self.core.netdb.add(info, now);
                }
            }
            Event::Accepted(link) => self.accept(*link, events),
            Event::Reseeded(Ok(infos)) => {
                for info in infos {
                    self.core.netdb.add(info, now);
                }
                self.save();
            }
            Event::Reseeded(Err(error)) => {
                self.shared.update(|status| status.last_error = Some(format!("reseeding failed: {error}")));
            }
        }
    }

    /// Does what the core asks for.
    fn act(&mut self, events: &mpsc::Sender<Event>) {
        for action in self.core.take_actions() {
            match action {
                Action::Dial(info) => self.dial(&info, events),
                Action::Send(router, message) => {
                    if let Some(queue) = self.links.get(&router).and_then(|link| link.queue.as_ref()) {
                        // A full queue drops the message, as any congested network would.
                        let _ = queue.try_send(message);
                    }
                }
                Action::Close(router) => {
                    // Without its queue the writer says goodbye and ends; a dial is cut short.
                    if let Some(link) = self.links.remove(&router)
                        && link.queue.is_none()
                    {
                        link.abort.abort();
                    }
                }
            }
        }
    }

    /// Starts the task of a new link.
    fn dial(&mut self, info: &RouterInfo, events: &mpsc::Sender<Event>) {
        self.generation += 1;
        let generation = self.generation;
        let router = info.hash();
        let target = info.ntcp2().and_then(|address| {
            let peer = Peer { hash: router, static_key: address.static_key()?, iv: address.iv()? };
            Some(((self.route)(address.socket()?), peer))
        });
        let (door, our_info) = (self.door.clone(), self.info.clone());
        let (shared, events) = (self.shared.clone(), events.clone());
        let abort = self.tasks.spawn(async move {
            if let Some((at, peer)) = target {
                let clock = || seconds(now_ms());
                if let Ok((reader, writer, _)) = link::dial(at, &peer, &door.keys, &our_info, clock).await {
                    run_link(router, generation, reader, writer, &shared, &events).await;
                }
            }
            // The driver may have stopped listening.
            let _ = events.send(Event::Down(router, generation)).await;
        });
        self.links.insert(router, LinkTask { generation, queue: None, abort, dialed: Some(Instant::now()) });
    }

    /// Takes in a router that dialed us.
    fn accept(
        &mut self,
        (info, reader, writer): (RouterInfo, LinkReader, LinkWriter),
        events: &mpsc::Sender<Event>,
    ) {
        let (router, now) = (info.hash(), now_ms());
        self.accepted += 1;
        if self.accepted == 1 {
            self.renew(); // Now we know that the address we publish works.
        }
        self.core.netdb.add(info, now);
        if let Some(link) = self.links.get(&router) {
            // If both dialed at once, both must keep the same link: the one of the smaller hash.
            let crossed = link.dialed.is_some_and(|at| at.elapsed() < CROSSING);
            if crossed && self.info.hash() < router {
                return;
            }
            // Otherwise the other router no longer has the old link, or it would not dial.
            if !crossed && link.queue.is_some() {
                self.core.link_down(router, now);
            }
            if let Some(link) = self.links.remove(&router).filter(|link| link.queue.is_none()) {
                link.abort.abort();
            }
        }
        if !self.core.link_offered(router, now) {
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
        self.links.insert(router, LinkTask { generation, queue: None, abort, dialed: None });
    }

    /// Signs a new router info.
    fn renew(&mut self) {
        self.renewed = Instant::now();
        let public = self.config.incoming.map(|(_, public)| public);
        if let Ok(info) = describe(&self.keys, &self.door.keys, public, &self.door.iv, self.accepted > 0) {
            self.core.set_info(info.clone());
            self.info = info;
        }
    }

    /// Updates the status, reseeds, renews our router info and saves, whenever each is due.
    fn housekeeping(&mut self, events: &mpsc::Sender<Event>) {
        let counters = self.core.counters();
        let ready = self.core.ready();
        let (uptime, accepted) = (self.started.elapsed(), self.accepted);
        self.shared.update(|status| {
            if status.state == State::Starting && counters.links > 0 {
                status.state = State::Started;
            }
            status.tunnels_ready = ready;
            status.peers = counters.links;
            status.links_accepted = accepted;
            status.known_routers = counters.routers;
            status.floodfills = counters.floodfills;
            status.inbound_tunnels = counters.tunnels.inbound;
            status.outbound_tunnels = counters.tunnels.outbound;
            status.builds_sent = counters.tunnels.asked;
            status.builds_succeeded = counters.tunnels.built;
            status.builds_refused = counters.tunnels.refused;
            status.builds_lost = counters.tunnels.lost;
            status.tests_passed = counters.tunnels.tests_passed;
            status.tests_failed = counters.tunnels.tests_failed;
            status.destinations = counters.clients;
            status.streams = counters.streams;
            status.uptime = uptime;
        });
        let may_reseed = self.reseeded.is_none_or(|at| at.elapsed() > RESEED_PAUSE);
        if self.config.reseed && may_reseed && counters.routers < RESEED_BELOW {
            self.reseeded = Some(Instant::now());
            let events = events.clone();
            tokio::task::spawn_blocking(move || {
                let found = crate::reseed::reseed(RESEED_WANTED, RESEED_TRIES, now_ms() / 1000, |_| {});
                let _ = events.blocking_send(Event::Reseeded(found));
            });
        }
        if self.renewed.elapsed() > RENEW_EVERY {
            self.renew();
        }
        if self.saved.elapsed() > SAVE_EVERY {
            self.save();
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
    mut writer: LinkWriter,
    shared: &Shared,
    events: &mpsc::Sender<Event>,
) {
    let (queue, mut outgoing) = mpsc::channel::<Message>(LINK_QUEUE);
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
                    Block::RouterInfo(raw) => Event::Info(raw),
                    Block::Termination(_) => return,
                    Block::DateTime(_) => continue,
                };
                if events.send(event).await.is_err() {
                    return;
                }
            }
        }
    };
    let writing = async {
        loop {
            let frame = match tokio::time::timeout(KEEPALIVE, outgoing.recv()).await {
                Ok(Some(message)) => writer.sealer.message(&message.to_short()),
                Err(_) => writer.sealer.keepalive(seconds(now_ms())),
                Ok(None) => break,
            };
            let Ok(frame) = frame else { break };
            if writer.send(&frame).await.is_err() {
                return;
            }
            shared.sent.fetch_add(u64::try_from(frame.len()).unwrap_or(0), Ordering::Relaxed);
        }
        if let Ok(frame) = writer.sealer.termination(0, 0) {
            let _ = writer.send(&frame).await;
        }
        writer.shutdown().await;
    };
    tokio::select! {
        () = reading => {}
        () = writing => {}
    }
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
                let count = from.entry(at.ip()).or_default();
                if *count < MAX_GREETING.1 {
                    *count += 1;
                    let (door, events) = (door.clone(), events.clone());
                    greeting.spawn(async move {
                        greet(socket, &door, &events).await;
                        at.ip()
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

/// Whether other routers would dial this address.
fn can_be_dialed(at: SocketAddr) -> bool {
    at.is_ipv4() && at.port() != 0 && crate::data::is_public(at.ip())
}

/// Signs a router info that says what we are: where to dial us, and whether that has worked.
fn describe(
    keys: &Keys,
    transport: &KeyPair,
    public: Option<SocketAddr>,
    iv: &[u8; 16],
    reached: bool,
) -> Result<RouterInfo> {
    let caps = match public {
        None => CAPS_FIREWALLED,
        Some(_) if reached => CAPS_REACHABLE,
        Some(_) => CAPS,
    };
    let options = Mapping::of(&[("caps", caps), ("netId", "2"), ("router.version", ROUTER_VERSION)]);
    let key = base64_encode(transport.public());
    let address = if let Some(at) = public {
        let (host, port, iv) = (at.ip().to_string(), at.port().to_string(), base64_encode(iv));
        let options = [("host", &*host), ("i", &*iv), ("port", &*port), ("s", &*key), ("v", "2")];
        Address { cost: 8, style: "NTCP2".to_owned(), options: Mapping::of(&options) }
    } else {
        // Without host and port: we can dial, but nobody can dial us.
        let options = Mapping::of(&[("caps", "4"), ("s", &key), ("v", "2")]);
        Address { cost: 14, style: "NTCP2".to_owned(), options }
    };
    RouterInfo::create(keys, now_ms(), &[address], &options)
}

/// Loads the router's keys, or makes new ones the first time.
fn load_keys(path: &Path) -> Result<(Keys, KeyPair)> {
    match std::fs::read(path).map(zeroize::Zeroizing::new) {
        Ok(data) => {
            let (secret, keys) = data.split_first_chunk::<32>().ok_or(Error::Truncated)?;
            Ok((Keys::from_bytes(keys)?, KeyPair::from_secret(&crate::crypto::Key::new(*secret))))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (keys, transport) = (Keys::router(), KeyPair::generate());
            let mut data = zeroize::Zeroizing::new(transport.secret().to_vec());
            data.extend_from_slice(&keys.to_bytes());
            write_private(path, &data)?;
            Ok((keys, transport))
        }
        Err(error) => Err(error.into()),
    }
}

/// Writes a file that only its owner can read.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(data)?;
    Ok(file.sync_all()?)
}
