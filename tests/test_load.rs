// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! What a busy router costs: `make load`. A router in a process of its own, with hundreds of others
//! linked to it over real sockets on loopback and tunnels through it, so that its processor time is
//! its alone. Prints that time for a few amounts of traffic.
//!
//! `LOAD_SSU2`, `LOAD_NTCP2` and `LOAD_TUNNELS` set the size, `LOAD_SECONDS` the length of each
//! step, and `LOAD_RATES` the cells per second, separated by commas. `LOAD_SAMPLE=DIR` has macOS
//! `sample` write a profile of each step there.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Hash, Keys, Mapping, RouterInfo};
use i2p::encoding::{base64_decode, base64_encode};
use i2p::garlic::{Clove, seal_tagged};
use i2p::i2np::{Body, Message};
use i2p::netdb::NetDb;
use i2p::transport::link::dial;
use i2p::transport::ntcp2::{Block, Peer};
use i2p::transport::ssu2::endpoint::{Endpoint, Output};
use i2p::tunnel::build::{Build, Direction, Hop};
use i2p::tunnel::gateway::{Assembler, Delivery, Packer};
use i2p::{Config, Router};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Tells the test binary to be the router, on this address, and where to keep its data.
const ROLE: (&str, &str) = ("LOAD_ROUTER", "LOAD_DIR");

/// How many members wait for the router to dial them: it builds its own tunnels through routers
/// that it chose, and takes part in those of others only once it has some.
const WAITING: usize = 40;

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn now() -> u32 {
    (now_ms() / 1000) as u32
}

fn setting(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

/// Everybody publishes a public address that leads to loopback.
fn home(at: SocketAddr) -> SocketAddr {
    SocketAddr::new([127, 0, 0, 1].into(), at.port())
}

/// The router under load: answers each line on its input with one about itself.
fn be_router(at: SocketAddr) {
    let dir = std::env::var(ROLE.1).unwrap();
    let public = SocketAddr::new([11, 254, 7, 7].into(), at.port());
    let config = Config::new(&dir).ipv6(false).reseed(false).share(8000).incoming(at, public);
    let router = Router::start_via(config, home).unwrap();
    for _ in std::io::stdin().lock().lines() {
        let s = router.status();
        let info = s.info.as_ref().map_or_else(String::new, |info| base64_encode(info.as_bytes()));
        println!(
            "\nLOAD {} {} {} {} {} {info}",
            u8::from(s.tunnels_ready),
            s.peers,
            s.ssu2_links,
            s.transit_tunnels,
            s.transit_bytes
        );
    }
    router.stop();
}

/// What the router says about itself.
#[derive(Debug)]
struct Told {
    ready: bool,
    links: usize,
    ssu2: usize,
    tunnels: usize,
    bytes: u64,
    info: RouterInfo,
}

/// The router's process.
struct Running {
    child: Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Running {
    fn start(at: SocketAddr, dir: &Path) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--nocapture", "test_what_a_busy_router_costs"])
            .env(ROLE.0, at.to_string())
            .env(ROLE.1, dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap()).lines();
        Self { child, lines }
    }

    fn ask(&mut self) -> Told {
        self.child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
        loop {
            let line = self.lines.next().unwrap().unwrap();
            let Some(line) = line.strip_prefix("LOAD ") else { continue };
            let words: Vec<&str> = line.split(' ').collect();
            let Some(raw) = words.get(5).filter(|raw| !raw.is_empty()) else {
                std::thread::sleep(Duration::from_millis(50));
                self.child.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
                continue;
            };
            return Told {
                ready: words[0] == "1",
                links: words[1].parse().unwrap(),
                ssu2: words[2].parse().unwrap(),
                tunnels: words[3].parse().unwrap(),
                bytes: words[4].parse().unwrap(),
                info: RouterInfo::parse(&base64_decode(raw).unwrap()).unwrap(),
            };
        }
    }

    /// Its processor time so far, in seconds.
    fn cost(&self) -> f64 {
        let id = self.child.id().to_string();
        let out = Command::new("ps").args(["-o", "time=", "-p", &id]).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        text.trim().split(':').fold(0.0, |sum, part| sum * 60.0 + part.parse::<f64>().unwrap())
    }
}

/// A tunnel that a peer is a hop of: its layer, what gathers messages, and where it leads.
type Joined = (common::Joined, Assembler);

/// A router linked to the one under load.
struct Member {
    keys: Keys,
    tunnels: Mutex<HashMap<u32, Joined>>,
    /// Its link.
    link: mpsc::UnboundedSender<Message>,
}

/// All of them. What they have to say to each other needs no sockets.
struct Crowd {
    members: Mutex<HashMap<Hash, Arc<Member>>>,
    router: OnceLock<Hash>,
    /// Cells that came out of tunnels the load goes through.
    arrived: AtomicU64,
    /// Links that ended.
    down: AtomicUsize,
}

impl Crowd {
    fn router(&self) -> Hash {
        *self.router.get().unwrap()
    }

    fn send(&self, from: &Hash, to: Hash, message: Message) {
        let member = |who| self.members.lock().unwrap().get(who).cloned();
        if self.router.get() == Some(&to) {
            if let Some(member) = member(from) {
                let _ = member.link.send(message);
            }
        } else if let Some(member) = member(&to) {
            self.handle(to, &member, message);
        }
    }

    /// What a hop does with a message.
    fn handle(&self, us: Hash, member: &Member, message: Message) {
        let fresh = |body| Message::new(now_ms() + 60_000, body);
        match message.body {
            Body::ShortBuild(mut records) => {
                let joined = common::join(us, member.keys.crypto().unwrap(), &mut records, 0);
                let (next, tunnel, id) = (joined.next_router, joined.next_tunnel, joined.next_message);
                let garlic = joined.garlic.clone();
                let hop = (joined, Assembler::default());
                member.tunnels.lock().unwrap().insert(hop.0.receive_tunnel, hop);
                let onward = if let Some((key, tag)) = garlic {
                    let reply = Message { id, ..fresh(Body::BuildReply(records)) };
                    let sealed = fresh(Body::Garlic(seal_tagged(&key, &tag, &[Clove::local(reply)])));
                    fresh(Body::TunnelGateway { tunnel, inner: sealed.to_standard() })
                } else {
                    Message { id, ..fresh(Body::ShortBuild(records)) }
                };
                self.send(&us, next, onward);
            }
            Body::TunnelGateway { tunnel, inner } => {
                let mut out = Vec::new();
                if let Some((hop, _)) = member.tunnels.lock().unwrap().get(&tunnel) {
                    let mut packer = Packer::default();
                    packer.push(Delivery::Local, &inner).unwrap();
                    for mut cell in packer.finish() {
                        hop.layer.encrypt(&mut cell);
                        let body = Body::TunnelData { tunnel: hop.next_tunnel, data: Box::new(cell) };
                        out.push((hop.next_router, fresh(body)));
                    }
                }
                for (to, message) in out {
                    self.send(&us, to, message);
                }
            }
            Body::TunnelData { tunnel, mut data } => {
                let mut out = Vec::new();
                if let Some((hop, assembler)) = member.tunnels.lock().unwrap().get_mut(&tunnel) {
                    self.arrived.fetch_add(1, Ordering::Relaxed);
                    hop.layer.encrypt(&mut data);
                    if hop.flags & 0x40 == 0 {
                        out.push((
                            hop.next_router,
                            fresh(Body::TunnelData { tunnel: hop.next_tunnel, data }),
                        ));
                    } else {
                        // The load is noise, which is no message.
                        for (delivery, inner) in assembler.push(&data, now_ms()).unwrap_or_default() {
                            match delivery {
                                Delivery::Tunnel(to, tunnel) => {
                                    out.push((to, fresh(Body::TunnelGateway { tunnel, inner })));
                                }
                                Delivery::Router(to) => {
                                    out.push((to, Message::from_standard(&inner).unwrap()));
                                }
                                Delivery::Local => {}
                            }
                        }
                    }
                }
                for (to, message) in out {
                    self.send(&us, to, message);
                }
            }
            _ => {}
        }
    }

    /// Adds a member that speaks SSU2, or else NTCP2, and opens its link to `router`; without one
    /// it waits to be dialed.
    async fn join(self: &Arc<Self>, number: usize, router: Option<&RouterInfo>, ssu2: bool) -> RouterInfo {
        let (keys, transport) = (Keys::router(), KeyPair::generate());
        let (intro, iv) = (random::<32>(), random::<16>());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port().to_string();
        let host = format!("{}.{}.8.8", 11 + number / 200, number % 200);
        let key = base64_encode(transport.public());
        let secret = if ssu2 { base64_encode(&intro) } else { base64_encode(&iv) };
        let options = [("host", &*host), ("port", &*port), ("s", &*key), ("i", &*secret), ("v", "2")];
        // Nobody listens for NTCP2: those members cannot be dialed, so they do not say where.
        let options = if ssu2 { Mapping::of(&options) } else { Mapping::of(&[options[2], options[4]]) };
        let address = Address { cost: 10, style: if ssu2 { "SSU2" } else { "NTCP2" }.into(), options };
        let caps = if ssu2 { "XR" } else { "XU" };
        let options = Mapping::of(&[("caps", caps), ("netId", "2"), ("router.version", "0.9.71")]);
        let info = RouterInfo::create(&keys, now_ms(), &[address], &options).unwrap();
        let ours = info.clone();
        let (us, (link, queue)) = (info.hash(), mpsc::unbounded_channel());
        let member = Arc::new(Member { keys: keys.clone(), tunnels: Mutex::default(), link });
        self.members.lock().unwrap().insert(us, member.clone());
        if ssu2 {
            let mut endpoint = Endpoint::new(keys, transport, intro, info);
            let (up, is_up) = tokio::sync::oneshot::channel();
            let session = router.map(|router| {
                let at = home(router.ssu2().unwrap().socket().unwrap());
                endpoint.dial(router, at, now_ms())
            });
            let crowd = self.clone();
            tokio::spawn(
                async move { crowd.over_udp(us, &member, endpoint, &socket, session, queue, up).await },
            );
            if session.is_some() {
                is_up.await.unwrap();
            }
        } else {
            self.over_tcp(us, member, &transport, &info, router.unwrap(), queue).await;
        }
        ours
    }

    async fn over_tcp(
        self: &Arc<Self>,
        us: Hash,
        member: Arc<Member>,
        transport: &KeyPair,
        info: &RouterInfo,
        router: &RouterInfo,
        mut queue: mpsc::UnboundedReceiver<Message>,
    ) {
        let address = router.ntcp2().unwrap();
        let (static_key, iv) = (address.static_key().unwrap(), address.iv().unwrap());
        let peer = Peer { hash: router.hash(), static_key, iv };
        let at = home(address.socket().unwrap());
        let (mut reader, mut writer, _) = dial(at, &peer, transport, info, now).await.unwrap();
        tokio::spawn(async move {
            while let Some(message) = queue.recv().await {
                let frame = writer.sealer.message(&message.to_short()).unwrap();
                if writer.send(&frame).await.is_err() {
                    return;
                }
            }
        });
        let crowd = self.clone();
        tokio::spawn(async move {
            while let Ok((blocks, _)) = reader.next().await {
                for block in blocks {
                    if let Block::I2np(message) = block {
                        crowd.handle(us, &member, message);
                    }
                }
            }
            crowd.down.fetch_add(1, Ordering::Relaxed);
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn over_udp(
        &self,
        us: Hash,
        member: &Member,
        mut endpoint: Endpoint,
        socket: &UdpSocket,
        mut session: Option<u64>,
        mut queue: mpsc::UnboundedReceiver<Message>,
        up: tokio::sync::oneshot::Sender<()>,
    ) {
        let mut up = Some(up);
        let mut buffer = vec![0; 2048];
        loop {
            for output in endpoint.poll(now_ms()) {
                match output {
                    Output::Send(to, packet) => drop(socket.send_to(&packet, to).await),
                    Output::Up { id, .. } => {
                        session = Some(id);
                        up.take().map(|up| up.send(()));
                    }
                    Output::Accepted { id, .. } => session = Some(id),
                    Output::Message(_, message) => self.handle(us, member, message),
                    Output::Down { .. } => drop(self.down.fetch_add(1, Ordering::Relaxed)),
                    _ => {}
                }
            }
            let wait = endpoint.wakeup(now_ms()).saturating_sub(now_ms());
            tokio::select! {
                received = socket.recv_from(&mut buffer) => {
                    if let Ok((len, from)) = received {
                        endpoint.receive(from, &buffer[..len], now_ms());
                    }
                }
                Some(message) = queue.recv() => {
                    session.map(|session| endpoint.send(session, &message, now_ms()));
                }
                () = tokio::time::sleep(Duration::from_millis(wait)) => {}
            }
        }
    }
}

/// Sends `rate` cells a second through the tunnels in turn, for as long as `lasting`.
async fn load(crowd: &Crowd, tunnels: &[(Hash, u32)], rate: u64, lasting: Duration) -> u64 {
    let (started, mut sent) = (Instant::now(), 0u64);
    while started.elapsed() < lasting {
        let due = started.elapsed().as_millis() as u64 * rate / 1000;
        while sent < due {
            let (from, tunnel) = tunnels[sent as usize % tunnels.len()];
            let body = Body::TunnelData { tunnel, data: Box::new(random()) };
            crowd.send(&from, crowd.router(), Message::new(now_ms() + 60_000, body));
            sent += 1;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    sent
}

/// Asks the router into `count` tunnels, each from one member to another across the crowd.
async fn build(crowd: &Crowd, members: &[Hash], count: usize, router: &RouterInfo) -> Vec<(Hash, u32)> {
    let ours = Hop { router: router.hash(), key: *router.identity().x25519().unwrap() };
    let mut tunnels = Vec::new();
    for at in 0..count {
        let (from, to) = (members[at % members.len()], members[(at + members.len() / 2) % members.len()]);
        let key = *crowd.members.lock().unwrap()[&to].keys.crypto().unwrap().public();
        let direction = Direction::Outbound { reply_gateway: from, reply_tunnel: 7 };
        let build = Build::new(&[ours, Hop { router: to, key }], direction, now()).unwrap();
        crowd.send(
            &from,
            crowd.router(),
            Message::new(now_ms() + 60_000, Body::ShortBuild(build.records.clone())),
        );
        tunnels.push((from, build.first_tunnel));
        // The router reads 40 requests a second.
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    tunnels
}

#[test]
#[ignore = "a load to measure: make load"]
fn test_what_a_busy_router_costs() {
    if let Ok(at) = std::env::var(ROLE.0) {
        return be_router(at.parse().unwrap());
    }
    let (ssu2, ntcp2) = (setting("LOAD_SSU2", 530), setting("LOAD_NTCP2", 460));
    let (tunnels, seconds) = (setting("LOAD_TUNNELS", 470), setting("LOAD_SECONDS", 8) as u64);
    let rates = std::env::var("LOAD_RATES").unwrap_or_else(|_| "0,70,1000,5000".into());
    let at = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let crowd = Arc::new(Crowd {
        members: Mutex::default(),
        router: OnceLock::new(),
        arrived: AtomicU64::new(0),
        down: AtomicUsize::new(0),
    });
    let dir = std::env::temp_dir().join(format!("i2p-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut known = NetDb::default();
    for number in 0..WAITING {
        assert!(known.add(runtime.block_on(crowd.join(2000 + number, None, true)), now_ms()));
    }
    known.save(&dir.join("netdb.dat")).unwrap();
    let mut router = Running::start(at, &dir);
    let info = router.ask().info;
    crowd.router.set(info.hash()).unwrap();
    // NTCP2 and SSU2 members alternate, so that tunnels lead from each to each.
    let mut members = Vec::new();
    let before = router.cost();
    for number in 0..ssu2.max(ntcp2) {
        if number < ssu2 {
            members.push(runtime.block_on(crowd.join(number, Some(&info), true)).hash());
        }
        if number < ntcp2 {
            members.push(runtime.block_on(crowd.join(1000 + number, Some(&info), false)).hash());
        }
    }
    println!("{} links cost {:.2} s", members.len(), router.cost() - before);
    let end = Instant::now() + Duration::from_secs(60);
    while !router.ask().ready {
        assert!(Instant::now() < end, "the router has no tunnels");
        std::thread::sleep(Duration::from_millis(200));
    }
    let before = router.cost();
    let through = runtime.block_on(build(&crowd, &members, tunnels, &info));
    println!("{tunnels} tunnels cost {:.2} s", router.cost() - before);
    std::thread::sleep(Duration::from_secs(2));
    let told = router.ask();
    println!("links {} (ssu2 {}), tunnels {}", told.links, told.ssu2, told.tunnels);
    for rate in rates.split(',').map(|rate| rate.parse::<u64>().unwrap()) {
        let profile = std::env::var("LOAD_SAMPLE").ok().map(|dir| {
            let (id, file) = (router.child.id().to_string(), format!("{dir}/{rate}.txt"));
            let length = (seconds - 1).to_string();
            Command::new("sample")
                .args([&*id, &*length, "1", "-file", &*file])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        });
        let (bytes, arrived) = (router.ask().bytes, crowd.arrived.load(Ordering::Relaxed));
        let (before, started) = (router.cost(), Instant::now());
        let sent = runtime.block_on(load(&crowd, &through, rate, Duration::from_secs(seconds)));
        let (cost, took) = (router.cost() - before, started.elapsed().as_secs_f64());
        std::thread::sleep(Duration::from_millis(1100));
        let arrived = crowd.arrived.load(Ordering::Relaxed) - arrived;
        println!(
            "{rate:>6} cells/s: {:6.2}% of a core; {sent} sent, {arrived} arrived, {} bytes passed on",
            cost / took * 100.0,
            router.ask().bytes - bytes
        );
        profile.map(|mut profile| profile.wait());
    }
    println!("links lost {}", crowd.down.load(Ordering::Relaxed));
    drop(router.child.stdin.take());
    assert!(router.child.wait().unwrap().success());
    std::fs::remove_dir_all(dir).unwrap();
}
