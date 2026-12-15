// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The embeddable router: its settings, its status, and the threads that drive it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};

use crate::core::{Action, Core};
use crate::crypto::KeyPair;
use crate::data::{Address, Hash, Keys, Mapping, RouterInfo};
use crate::encoding::base64_encode;
use crate::error::{Error, Result};
use crate::handle::{Command, Handle};
use crate::i2np::{Message, seconds};
use crate::netdb::NetDb;
use crate::transport::link::{self, LinkReader, LinkWriter};
use crate::transport::ntcp2::{Block, Peer};

/// The protocol version we claim, because we behave like it.
const ROUTER_VERSION: &str = "0.9.71";
/// What we are: a slow router (L) behind a firewall (U) that takes no part in others' tunnels (G).
const CAPS: &str = "LUG";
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
}

impl Config {
    /// Default settings: no SAM bridge, reseeding when needed.
    ///
    /// ```
    /// assert!(i2p::Config::new("i2p-data").reseed);
    /// ```
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self { data_dir: data_dir.into(), sam: None, reseed: true }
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
    /// listen. Trouble with the network is no failure; [`Status::last_error`] tells of it.
    ///
    /// ```
    /// use i2p::{Config, Router};
    ///
    /// // A data directory that cannot be created is an error right away.
    /// assert!(Router::start(Config::new("/dev/null/i2p")).is_err());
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
        let driver = Driver::new(config, shared.clone(), Box::new(route))?;
        let watched = shared.clone();
        let driving = runtime.spawn(driver.run(receiver));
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
    /// NTCP2 static key.
    transport: Arc<KeyPair>,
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
        let info = describe(&keys, &transport)?;
        let mut netdb = NetDb::new(info.hash());
        netdb.load(&config.data_dir.join("netdb.dat"), now_ms());
        let core = Core::new(keys.clone(), info.clone(), netdb, now_ms());
        Ok(Self {
            route,
            config,
            shared,
            keys,
            transport: Arc::new(transport),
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
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let (events, mut incoming) = mpsc::channel(EVENT_QUEUE);
        let mut slow = tokio::time::interval(Duration::from_secs(1));
        loop {
            let pace = Duration::from_millis(if self.core.busy() { 50 } else { 1000 });
            tokio::select! {
                command = commands.recv() => match command {
                    None | Some(Command::Stop) => break,
                    Some(command) => command.run(&mut self.core, now_ms()),
                },
                Some(event) = incoming.recv() => self.handle(event),
                _ = slow.tick() => self.housekeeping(&events),
                () = tokio::time::sleep(pace) => {}
                Some(_) = self.tasks.join_next() => {}
            }
            self.core.tick(now_ms());
            self.act(&events);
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
    fn handle(&mut self, event: Event) {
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
        let (ours, our_info) = (self.transport.clone(), self.info.clone());
        let (shared, events) = (self.shared.clone(), events.clone());
        let abort = self.tasks.spawn(async move {
            if let Some((at, peer)) = target {
                let clock = || seconds(now_ms());
                if let Ok((reader, writer, _)) = link::dial(at, &peer, &ours, &our_info, clock).await {
                    run_link(router, generation, reader, writer, &shared, &events).await;
                }
            }
            // The driver may have stopped listening.
            let _ = events.send(Event::Down(router, generation)).await;
        });
        self.links.insert(router, LinkTask { generation, queue: None, abort });
    }

    /// Updates the status, reseeds, renews our router info and saves, whenever each is due.
    fn housekeeping(&mut self, events: &mpsc::Sender<Event>) {
        let counters = self.core.counters();
        let ready = self.core.ready();
        let uptime = self.started.elapsed();
        self.shared.update(|status| {
            if status.state == State::Starting && counters.links > 0 {
                status.state = State::Started;
            }
            status.tunnels_ready = ready;
            status.peers = counters.links;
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
            self.renewed = Instant::now();
            if let Ok(info) = describe(&self.keys, &self.transport) {
                self.core.set_info(info.clone());
                self.info = info;
            }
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

/// Signs a router info that says what we are.
fn describe(keys: &Keys, transport: &KeyPair) -> Result<RouterInfo> {
    let options = Mapping::of(&[("caps", CAPS), ("netId", "2"), ("router.version", ROUTER_VERSION)]);
    // Without host and port: we can dial, but nobody can dial us.
    let address = Address {
        cost: 14,
        style: "NTCP2".to_owned(),
        options: Mapping::of(&[("caps", "4"), ("s", &base64_encode(transport.public())), ("v", "2")]),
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
