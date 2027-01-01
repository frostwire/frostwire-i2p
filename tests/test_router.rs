// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The whole router with real sockets: other routers answer on loopback, under public addresses.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::bob::{Fault, respond};
use common::igd::{Asked, gateway, refusing_gateway};
use common::net::describe;
use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::i2np::{Body, Message};
use i2p::netdb::NetDb;
use i2p::reseed::reseed_from;
use i2p::transport::link::{LinkReader, LinkWriter, dial};
use i2p::transport::ntcp2::{Block, Peer};
use i2p::{Config, Error, Router, State, Status};
use tokio::io::AsyncWriteExt as _;
use tokio::net::{TcpListener, UdpSocket};
use tokio::runtime::Runtime;

#[tokio::test]
async fn test_udp_batches_preserve_order_and_leave_the_rest_for_next_turn() {
    for address in ["[::1]:0", "127.0.0.1:0"] {
        let socket = UdpSocket::bind(address).await.unwrap();
        let local = socket.local_addr().unwrap();
        for number in 0..70 {
            socket.send_to(&[number], local).await.unwrap();
        }

        let mut buffer = [0; 8];
        for expected in [0..64, 64..70] {
            let first = socket.recv_from(&mut buffer).await.unwrap();
            let mut numbers = Vec::new();
            i2p::transport::receive_batch(&socket, &mut buffer, first, |from, bytes| {
                assert_eq!(from, local);
                numbers.push(bytes[0]);
            });
            assert_eq!(numbers.len(), expected.len(), "{address}");
            assert!(numbers.into_iter().eq(expected));
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn now() -> u32 {
    (now_ms() / 1000) as u32
}

/// What the other routers saw.
#[derive(Default)]
struct Seen {
    /// Who dialed, as it described itself.
    dialers: Mutex<Vec<RouterInfo>>,
    /// Close links as soon as something comes in.
    unfriendly: AtomicBool,
    /// Greet with a few messages: the router soon closes links that bring next to nothing.
    chatty: AtomicBool,
    messages: AtomicUsize,
    goodbyes: AtomicUsize,
}

/// A router that answers links.
struct Served {
    transport: KeyPair,
    info: RouterInfo,
}

/// Starts a router that answers links.
async fn serve(number: usize, seen: Arc<Seen>) -> Served {
    serve_with(number, seen, vec![]).await
}

/// [`serve`], publishing `extra` addresses too.
async fn serve_with(number: usize, seen: Arc<Seen>, extra: Vec<Address>) -> Served {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (keys, transport, iv) = (Keys::router(), KeyPair::generate(), random::<16>());
    let (host, key) = (format!("11.{number}.7.7"), base64_encode(transport.public()));
    let options = [("host", &*host), ("port", &*port), ("s", &*key), ("i", &*base64_encode(&iv)), ("v", "2")];
    let address = Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) };
    let caps = if number.is_multiple_of(2) { "XfR" } else { "PR" };
    let options = Mapping::of(&[("caps", caps), ("netId", "2"), ("router.version", "0.9.71")]);
    let info = RouterInfo::create(&keys, now_ms(), &[vec![address], extra].concat(), &options).unwrap();
    let peer = Peer { hash: info.hash(), static_key: *transport.public(), iv };
    let ours = info.clone();
    let served = Served { transport: transport.clone(), info };
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let Some(mut bob) = respond(socket, &transport, &peer, Fault::None, now()).await else {
                continue;
            };
            seen.dialers.lock().unwrap().push(bob.alice.1.clone());
            let hello = [bob.sealer.keepalive(now()).unwrap(), bob.sealer.router_info(&ours).unwrap()];
            bob.socket.write_all(&hello.concat()).await.unwrap();
            for id in 0..if seen.chatty.load(Ordering::Relaxed) { 3 } else { 0 } {
                let status = Body::DeliveryStatus { id, time: now_ms() };
                let message = Message::new(now_ms() + 60_000, status);
                bob.socket.write_all(&bob.sealer.message(&message.to_short()).unwrap()).await.unwrap();
            }
            while let Some(blocks) = bob.next().await {
                if seen.unfriendly.load(Ordering::Relaxed) {
                    break;
                }
                for block in blocks {
                    match block {
                        // Send it back: a message nobody asked for must do no harm.
                        Block::I2np(message) => {
                            seen.messages.fetch_add(1, Ordering::Relaxed);
                            let echo = bob.sealer.message(&message.to_short()).unwrap();
                            let _ = bob.socket.write_all(&echo).await;
                        }
                        Block::Termination(_) => {
                            seen.goodbyes.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {}
                    }
                }
            }
        }
    });
    served
}

/// A router that speaks only SSU2, on a UDP socket on loopback, and echoes what it gets. It helps
/// with peer tests.
async fn serve_udp(number: usize, seen: Arc<Seen>) -> RouterInfo {
    use i2p::transport::ssu2::endpoint::{Endpoint, Output};
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port().to_string();
    let (keys, transport, intro) = (Keys::router(), KeyPair::generate(), random::<32>());
    let (host, key) = (format!("11.{number}.8.8"), base64_encode(transport.public()));
    let intro64 = base64_encode(&intro);
    let options =
        [("caps", "B"), ("host", &*host), ("port", &*port), ("s", &*key), ("i", &*intro64), ("v", "2")];
    let address = Address { cost: 10, style: "SSU2".into(), options: Mapping::of(&options) };
    let caps = if number.is_multiple_of(2) { "XfR" } else { "PR" };
    let options = Mapping::of(&[("caps", caps), ("netId", "2"), ("router.version", "0.9.71")]);
    let info = RouterInfo::create(&keys, now_ms(), &[address], &options).unwrap();
    let mut endpoint = Endpoint::new(keys, transport, intro, info.clone());
    tokio::spawn(async move {
        let mut sessions = std::collections::HashMap::new();
        let mut buffer = vec![0; 2048];
        loop {
            tokio::select! {
                received = socket.recv_from(&mut buffer) => {
                    let Ok((len, from)) = received else { return };
                    endpoint.receive(from, &buffer[..len], now_ms());
                }
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            for output in endpoint.poll(now_ms()) {
                match output {
                    Output::Send(to, packet) => drop(socket.send_to(&packet, to).await),
                    Output::Accepted { id, info } => {
                        sessions.insert(info.hash(), id);
                        seen.dialers.lock().unwrap().push(*info);
                    }
                    Output::Message(router, message) => {
                        seen.messages.fetch_add(1, Ordering::Relaxed);
                        if let Some(id) = sessions.get(&router) {
                            endpoint.send(*id, &message, now_ms());
                        }
                    }
                    Output::Down { .. } => drop(seen.goodbyes.fetch_add(1, Ordering::Relaxed)),
                    _ => {}
                }
            }
        }
    });
    info
}

/// The directory of a router that knows 12 others, which are running.
fn surrounded(name: &str, runtime: &Runtime, seen: &Arc<Seen>) -> (PathBuf, Vec<Served>) {
    let (dir, mut netdb) = (data_dir(name), NetDb::default());
    let served: Vec<_> = (0..12).map(|number| runtime.block_on(serve(number, seen.clone()))).collect();
    for other in &served {
        assert!(netdb.add(other.info.clone(), now_ms()));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    (dir, served)
}

/// Public addresses lead to loopback.
fn home(at: SocketAddr) -> SocketAddr {
    assert_eq!(at.ip().to_string().split('.').next(), Some("11"));
    SocketAddr::new("127.0.0.1".parse().unwrap(), at.port())
}

fn wait(router: &Router, what: impl Fn(&Status) -> bool) -> Status {
    wait_up_to(30, router, what)
}

fn wait_up_to(seconds: u64, router: &Router, what: impl Fn(&Status) -> bool) -> Status {
    let end = Instant::now() + Duration::from_secs(seconds);
    loop {
        let status = router.status();
        if what(&status) {
            return status;
        }
        assert!(Instant::now() < end, "{status:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn data_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("i2p-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_a_router_links_to_others_talks_and_says_goodbye() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let seen = Arc::new(Seen::default());
    let (dir, _served) = surrounded("links", &runtime, &seen);
    // It listens once it has links, but without UPnP nobody learns where.
    let router = Router::start_via(Config::new(&dir).ipv6(false).reseed(false).upnp(false), home).unwrap();
    let status =
        wait(&router, |s| s.peers > 0 && s.builds_sent > 0 && s.bytes_sent > 0 && s.bytes_received > 0);
    assert_eq!((status.state, status.known_routers, status.floodfills), (State::Started, 12, 6));
    // They echo instead of building, so nothing gets ready.
    assert!(!status.tunnels_ready && status.last_error.is_none(), "{status:?}");
    let end = Instant::now() + Duration::from_secs(30);
    while seen.messages.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < end, "no message came");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen.dialers.lock().unwrap().iter().all(|info| info.caps() == "MU" && info.ntcp2().is_none()));
    assert!(router.trace().is_empty(), "a trace lists tunnels that work, and streams");
    router.stop();
    let end = Instant::now() + Duration::from_secs(10);
    while seen.goodbyes.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < end, "nobody heard a goodbye");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(NetDb::default().load(&dir.join("netdb.dat"), now_ms()), 12);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_links_over_ssu2_to_routers_that_have_only_that() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let seen = Arc::new(Seen::default());
    let (dir, mut netdb) = (data_dir("ssu2"), NetDb::default());
    for number in 0..12 {
        assert!(netdb.add(runtime.block_on(serve_udp(number, seen.clone())), now_ms()));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    let router = Router::start_via(Config::new(&dir).ipv6(false).reseed(false).upnp(false), home).unwrap();
    let status = wait(&router, |s| s.ssu2_links > 0 && s.peers > 0 && s.bytes_received > 0);
    assert_eq!(status.state, State::Started);
    let end = Instant::now() + Duration::from_secs(30);
    while seen.messages.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < end, "no message came");
        std::thread::sleep(Duration::from_millis(20));
    }
    // We cannot be dialed, and say so; the SSU2 address carries the keys only.
    let dialers = seen.dialers.lock().unwrap().clone();
    let ssu2 = dialers[0].addresses().iter().find(|a| a.style == "SSU2").unwrap().clone();
    assert!(ssu2.socket().is_none() && ssu2.is_ssu2() && ssu2.options.get("caps") == Some("4"));
    assert!(dialers.iter().all(|info| info.caps() == "MU" && info.ssu2().is_none()));
    router.stop();
    let end = Instant::now() + Duration::from_secs(10);
    while seen.goodbyes.load(Ordering::Relaxed) == 0 {
        assert!(Instant::now() < end, "nobody heard a goodbye");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_asks_others_whether_they_reach_its_udp_port() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let seen = Arc::new(Seen::default());
    let (dir, mut netdb) = (data_dir("peer-test"), NetDb::default());
    for number in 0..4 {
        assert!(netdb.add(runtime.block_on(serve_udp(number, seen.clone())), now_ms()));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    // The routers that help see us on loopback, not at the address we publish: Bob refuses, and
    // the test tells nothing, so the address stays published.
    let (listen, public) = ("127.0.0.1:0".parse().unwrap(), "11.99.0.1:9111".parse().unwrap());
    let config = Config::new(&dir).ipv6(false).reseed(false).upnp(false).incoming(listen, public);
    let router = Router::start_via(config, home).unwrap();
    let status = wait(&router, |s| s.udp_reachability.is_some());
    assert_eq!(status.udp_reachability, Some(i2p::Reachability::Unknown));
    let dialers = seen.dialers.lock().unwrap().clone();
    let ssu2 = dialers.last().unwrap().ssu2().unwrap().clone();
    assert_eq!((ssu2.socket(), ssu2.options.get("caps")), (Some(public), Some("BC")));
    // Reachable, so no U; nobody dialed us yet, so no R.
    assert_eq!(dialers.last().unwrap().caps(), "M");
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

/// Where the helpers of [`cast`] see us, in each family.
const US: [&str; 2] = ["11.99.0.1", "2a00::99"];

/// Routers on loopback that behave as if on the internet, to test peer tests and introductions
/// for real, one for each of `caps`: `B` helps test, `C` introduces. Each has sessions with the
/// others. They see senders on loopback at public addresses: one another at those they publish,
/// us at [`US`]. With `firewall`, they play the NAT in front of us: nothing of theirs reaches us
/// before we sent them something.
fn cast(runtime: &Runtime, caps: &[&str], ipv6: bool, firewall: bool) -> Vec<RouterInfo> {
    use i2p::transport::ssu2::endpoint::{Endpoint, Output};
    let loopback = if ipv6 { IpAddr::V6(Ipv6Addr::LOCALHOST) } else { IpAddr::V4(Ipv4Addr::LOCALHOST) };
    let us = SocketAddr::new(US[usize::from(ipv6)].parse().unwrap(), 0);
    let (mut helpers, mut public) = (Vec::new(), HashMap::new());
    for (number, caps) in caps.iter().enumerate() {
        let socket = std::net::UdpSocket::bind((loopback, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let host = if ipv6 { format!("2a00::8:{number}") } else { format!("11.{number}.8.8") };
        public.insert(port, SocketAddr::new(host.parse().unwrap(), port));
        let (keys, transport, intro) = (Keys::router(), KeyPair::generate(), random::<32>());
        let (key, intro64, port) =
            (base64_encode(transport.public()), base64_encode(&intro), port.to_string());
        let options =
            [("caps", *caps), ("host", &*host), ("port", &*port), ("s", &*key), ("i", &*intro64), ("v", "2")];
        let address = Address { cost: 10, style: "SSU2".into(), options: Mapping::of(&options) };
        let options = Mapping::of(&[("caps", "XfR"), ("netId", "2"), ("router.version", "0.9.71")]);
        let info = RouterInfo::create(&keys, now_ms(), &[address], &options).unwrap();
        let mut endpoint = Endpoint::new(keys, transport, intro, info.clone());
        endpoint.set_ipv6(ipv6);
        helpers.push((socket, endpoint, info));
    }
    let infos: Vec<RouterInfo> = helpers.iter().map(|(.., info)| info.clone()).collect();
    for (number, (socket, mut endpoint, _)) in helpers.into_iter().enumerate() {
        let (public, others) = (public.clone(), infos[..number].to_vec());
        runtime.spawn(async move {
            socket.set_nonblocking(true).unwrap();
            let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
            for other in &others {
                endpoint.dial(other, other.ssu2_on(true).and_then(Address::socket).unwrap(), now_ms());
            }
            let (mut heard, mut buffer) = (HashSet::new(), vec![0; 2048]);
            loop {
                tokio::select! {
                    received = socket.recv_from(&mut buffer) => {
                        let Ok((len, from)) = received else { return };
                        let from = public.get(&from.port()).copied().unwrap_or(SocketAddr::new(us.ip(), from.port()));
                        heard.insert(from);
                        endpoint.receive(from, &buffer[..len], now_ms());
                    }
                    () = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
                for output in endpoint.poll(now_ms()) {
                    if let Output::Send(to, packet) = output {
                        let to_us = !public.values().any(|at| *at == to);
                        if !(firewall && to_us && !heard.contains(&to)) {
                            drop(socket.send_to(&packet, SocketAddr::new(loopback, to.port())).await);
                        }
                    }
                }
            }
        });
    }
    infos
}

/// A router among the routers of [`cast`].
fn among(name: &str, infos: Vec<RouterInfo>, config: impl FnOnce(Config) -> Config) -> (Router, PathBuf) {
    let (dir, mut netdb) = (data_dir(name), NetDb::default());
    for info in infos {
        assert!(netdb.add(info, now_ms()));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    let home = |at: SocketAddr| {
        let loopback =
            if at.is_ipv4() { IpAddr::V4(Ipv4Addr::LOCALHOST) } else { IpAddr::V6(Ipv6Addr::LOCALHOST) };
        SocketAddr::new(loopback, at.port())
    };
    let config = config(Config::new(&dir).reseed(false).upnp(false));
    (Router::start_via(config, home).unwrap(), dir)
}

#[test]
fn test_outbound_only_does_not_publish_an_observed_udp_address() {
    let runtime = Runtime::new().unwrap();
    let helpers = cast(&runtime, &["BC", "C", "C", "B", "B"], false, false);
    let (router, dir) = among("outbound-only", helpers[..3].to_vec(), |c| c.ipv6(false).listen(false));
    let status = wait(&router, |s| s.ssu2_links >= 2 && s.uptime >= Duration::from_secs(5));
    assert_eq!(status.udp_reachability, None);
    let info = status.info.unwrap();
    assert!(info.ssu2().is_none() && info.introduced().is_none() && info.caps().contains('U'));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_firewalled_router_finds_so_and_publishes_introducers() {
    let runtime = Runtime::new().unwrap();
    // We know a Bob and two more that introduce; the Charlies we do not know, or they would refuse
    // to test a router they have a session with.
    let cast = cast(&runtime, &["BC", "C", "C", "B", "B"], false, true);
    let (router, dir) = among("introduced", cast[..3].to_vec(), |config| config.ipv6(false));
    // The helpers see us at the same address: it is our candidate, and the test says firewalled.
    let status = wait(&router, |s| s.udp_reachability.is_some_and(|r| r != i2p::Reachability::Unknown));
    assert_eq!(status.udp_reachability, Some(i2p::Reachability::Firewalled));
    // Then we ask them for relay tags, and publish them: no host, introducers instead.
    let status = wait(&router, |s| {
        s.info
            .as_ref()
            .and_then(RouterInfo::introduced)
            .is_some_and(|address| address.introducers().len() == 3)
    });
    let info = status.info.unwrap();
    assert!(info.ssu2().is_none() && info.caps().contains('U'));
    assert_eq!(info.introduced().unwrap().options.get("caps"), Some("4"));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_others_reach_at_an_address_they_see_publishes_it_for_both_transports() {
    let runtime = Runtime::new().unwrap();
    // No gateway, no configured address: only what the helpers see, as on a cloud server whose
    // interface has a private address.
    let cast = cast(&runtime, &["BC", "C", "C", "B", "B"], false, false);
    let (router, dir) = among("autoip", cast[..3].to_vec(), |config| config.ipv6(false));
    let status = wait(&router, |s| s.udp_reachability.is_some_and(|r| r != i2p::Reachability::Unknown));
    assert_eq!(status.udp_reachability, Some(i2p::Reachability::Reachable));
    let status = wait(&router, |s| s.info.as_ref().is_some_and(|info| info.ssu2().is_some()));
    let info = status.info.unwrap();
    let ssu2 = info.ssu2().and_then(Address::socket).unwrap();
    // As Java I2P's i2np.ntcp.autoip: NTCP2 is published at the address SSU2 found reachable, on
    // the port we accept links on, so that others can dial us over both transports.
    let ntcp2 = info.ntcp2().and_then(Address::socket).expect("an NTCP2 address with a host");
    assert_eq!((ntcp2.ip(), ssu2.ip().to_string()), (ssu2.ip(), US[0].to_owned()));
    assert!(std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, ntcp2.port())).is_ok());
    assert!(!info.caps().contains('U'));
    assert_eq!(router.status().public_address, Some(ntcp2));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_publishes_its_ipv6_address_once_others_reach_it() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("no IPv6 loopback here");
        return;
    }
    let runtime = Runtime::new().unwrap();
    let cast = cast(&runtime, &["B", "B", "B"], true, false);
    // Only over IPv6 can we reach them. We know only Bob.
    assert!(cast.iter().all(|info| !info.dialable() && info.dialable_on(true)));
    // Force UDP to fall back to a different port from TCP on IPv4.
    let busy = free_for_both(31_000..31_500);
    let port = busy.local_addr().unwrap().port();
    let (router, dir) =
        among("ipv6", cast[..1].to_vec(), |config| config.port(port).ipv6_address(US[1].parse().unwrap()));
    let status = wait(&router, |s| s.ipv6_reachability.is_some());
    assert_eq!(status.ipv6_reachability, Some(i2p::Reachability::Reachable));
    // Both transports, on the IPv6 address; our addresses without a host say we talk IPv6.
    let status = wait(&router, |s| s.info.as_ref().is_some_and(|info| info.ssu2_on(true).is_some()));
    let info = status.info.unwrap();
    let (ssu2, ntcp2) = (info.ssu2_on(true).unwrap(), info.ntcp2_on(true).unwrap());
    assert_eq!(ssu2.socket(), ntcp2.socket());
    assert!(std::net::TcpStream::connect((Ipv6Addr::LOCALHOST, ntcp2.socket().unwrap().port())).is_ok());
    assert_eq!(ssu2.socket().unwrap().ip().to_string(), US[1]);
    assert_eq!(ssu2.options.get("caps"), Some("B"));
    assert!(
        info.addresses().iter().filter(|a| a.socket().is_none()).all(|a| a.options.get("caps") == Some("46"))
    );
    assert!(info.caps().contains('R') || !info.caps().contains('U'));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_without_ipv6_says_so_and_leaves_ipv6_routers_alone() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let seen = Arc::new(Seen::default());
    let (dir, mut netdb) = (data_dir("no-ipv6"), NetDb::default());
    for number in 0..4 {
        assert!(netdb.add(runtime.block_on(serve_udp(number, seen.clone())), now_ms()));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    let config =
        Config::new(&dir).ipv6(false).ipv6_address("2a00::99".parse().unwrap()).reseed(false).upnp(false);
    let router = Router::start_via(config, home).unwrap();
    let status = wait(&router, |s| s.ssu2_links > 0);
    assert_eq!(status.ipv6_reachability, None, "never tested");
    let dialers = seen.dialers.lock().unwrap().clone();
    let ssu2 = dialers.last().unwrap().addresses().iter().find(|a| a.style == "SSU2").unwrap().clone();
    assert_eq!(ssu2.options.get("caps"), Some("4"));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_whose_ssu2_address_is_dead_is_reached_over_ntcp2() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let seen = Arc::new(Seen::default());
    let (dir, mut netdb) = (data_dir("dead-udp"), NetDb::default());
    for number in 0..12 {
        // Each also publishes an SSU2 address where nobody listens.
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string();
        let (host, key, intro) =
            (format!("11.{number}.7.7"), base64_encode(&random::<32>()), base64_encode(&random::<32>()));
        let options = [("host", &*host), ("port", &*dead), ("s", &*key), ("i", &*intro), ("v", "2")];
        let ssu2 = Address { cost: 5, style: "SSU2".into(), options: Mapping::of(&options) };
        let one = runtime.block_on(serve_with(number, seen.clone(), vec![ssu2]));
        assert!(one.info.ntcp2().is_some() && one.info.ssu2().is_some());
        assert!(netdb.add(one.info, now_ms()));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    let router = Router::start_via(Config::new(&dir).ipv6(false).reseed(false).upnp(false), home).unwrap();
    // A dial over SSU2 fails after 15 s; as Java I2P does, the router tries NTCP2 at once rather
    // than give up the messages waiting for the link. Each dial picks a transport at random: of
    // twelve, some pick SSU2 first. Not all twelve need be linked at once: a link that brought
    // only a build the router refused while it had no tunnels, or a floodfill's confirmation of its
    // router info, closes after 10 idle seconds, as in Java I2P.
    let end = Instant::now() + Duration::from_secs(90);
    let reached = |status: &Status| status.dials_retried > 0 && status.peers >= 8;
    while !reached(&router.status()) {
        assert!(Instant::now() < end, "{:?}", router.status());
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(router.status().ssu2_links, 0, "every link is NTCP2");
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_routers_that_cannot_be_dialed_leave_us_starting() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = data_dir("alone");
    let mut netdb = NetDb::default();
    for number in 0..4 {
        netdb.add(runtime.block_on(serve(number, Arc::default())).info, now_ms());
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    drop(runtime); // Nobody listens any more.
    let dialed = Arc::new(AtomicUsize::new(0));
    let count = dialed.clone();
    let home = move |at: SocketAddr| {
        count.fetch_add(1, Ordering::Relaxed);
        SocketAddr::new("127.0.0.1".parse().unwrap(), at.port())
    };
    let router = Router::start_via(Config::new(&dir).ipv6(false).reseed(false), home).unwrap();
    let status = wait(&router, |status| dialed.load(Ordering::Relaxed) > 1 && status.uptime.as_secs() > 1);
    assert_eq!((status.state, status.peers, status.bytes_sent), (State::Starting, 0, 0));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

/// Waits until `what` is true.
fn until(what: impl Fn() -> bool, why: &str) {
    let end = Instant::now() + Duration::from_secs(30);
    while !what() {
        assert!(Instant::now() < end, "{why}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Dials a router under somebody's name.
fn knock(runtime: &Runtime, at: &RouterInfo, who: &Served) -> (LinkReader, LinkWriter) {
    let address = at.ntcp2().unwrap();
    let peer = Peer { hash: at.hash(), static_key: address.static_key().unwrap(), iv: address.iv().unwrap() };
    let at = home(address.socket().unwrap());
    let (reader, writer, _) = runtime.block_on(dial(at, &peer, &who.transport, &who.info, now)).unwrap();
    (reader, writer)
}

/// Whether the other side ends a link within two seconds.
fn ends(runtime: &Runtime, reader: &mut LinkReader) -> bool {
    runtime.block_on(ended(reader, Duration::from_secs(2)))
}

/// Whether the other side ends a link within `wait`.
async fn ended(reader: &mut LinkReader, wait: Duration) -> bool {
    let reading = async {
        loop {
            match reader.next().await {
                Err(_) => return,
                Ok((blocks, _)) if matches!(blocks[..], [Block::Termination(_), ..]) => return,
                Ok(_) => {}
            }
        }
    };
    tokio::time::timeout(wait, reading).await.is_ok()
}

/// A router that accepts links, and where it says to dial it.
fn open_router(
    name: &str,
    runtime: &Runtime,
    seen: &Arc<Seen>,
) -> (Router, RouterInfo, Vec<Served>, PathBuf) {
    let (dir, served) = surrounded(name, runtime, seen);
    // The router listens for SSU2 on the port of NTCP2: one free for both, else it runs without
    // SSU2 (seen on Windows).
    let free = (0..100)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap())
        .find(|free| std::net::UdpSocket::bind(free).is_ok())
        .unwrap();
    let public = SocketAddr::new("11.77.7.7".parse().unwrap(), free.port());
    let router =
        Router::start_via(Config::new(&dir).ipv6(false).reseed(false).incoming(free, public), home).unwrap();
    until(|| !seen.dialers.lock().unwrap().is_empty(), "it dials nobody");
    let info = seen.dialers.lock().unwrap()[0].clone();
    assert_eq!((info.caps(), info.ntcp2().unwrap().socket()), ("M", Some(public)));
    (router, info, served, dir)
}

#[test]
fn test_others_can_dial_a_router_that_listens() {
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    // As below: all twelve links at once can take a while, and quiet ones would close meanwhile.
    seen.chatty.store(true, Ordering::Relaxed);
    let (router, info, _served, dir) = open_router("open", &runtime, &seen);
    wait_up_to(180, &router, |status| status.peers == 12);
    assert_eq!(router.status().links_accepted, 0);
    // A port scanner is nobody.
    drop(std::net::TcpStream::connect(home(info.ntcp2().unwrap().socket().unwrap())).unwrap());
    let theirs = Runtime::new().unwrap();
    let stranger = theirs.block_on(serve(50, Arc::default()));
    let (mut reader, _writer) = knock(&runtime, &info, &stranger);
    let status = wait(&router, |status| status.links_accepted == 1 && status.peers == 13);
    assert_eq!(status.known_routers, 13);
    assert_eq!((status.ntcp2_links_accepted, status.ssu2_links_accepted), (1, 0));
    // It dials again because its old link is gone, whatever we think. The new one counts.
    let (mut again, writer) = knock(&runtime, &info, &stranger);
    assert!(ends(&runtime, &mut reader), "the old link has to go");
    assert!(!ends(&runtime, &mut again));
    assert_eq!(wait(&router, |status| status.links_accepted == 2).peers, 13);
    // It is gone for good, or the router might dial it again for a tunnel before we look.
    drop(theirs);
    drop((again, writer));
    wait(&router, |status| status.peers == 12);
    // From now on it tells others that it can be reached.
    seen.unfriendly.store(true, Ordering::Relaxed);
    let reachable = |info: &RouterInfo| info.caps() == "MR";
    until(|| seen.dialers.lock().unwrap().iter().any(reachable), "it keeps that for itself");
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_others_can_dial_a_router_that_listens_over_ssu2() {
    use i2p::transport::ssu2::endpoint::{Endpoint, Output};
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    // As below: all twelve links at once can take a while, and quiet ones would close meanwhile.
    seen.chatty.store(true, Ordering::Relaxed);
    let (router, info, _served, dir) = open_router("open-udp", &runtime, &seen);
    wait_up_to(180, &router, |status| status.peers == 12);
    // UDP is published where TCP is.
    let address = info.ssu2().unwrap().clone();
    assert_eq!(address.socket(), info.ntcp2().unwrap().socket());
    let up = runtime.block_on(async {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port().to_string();
        let (keys, transport, intro) = (Keys::router(), KeyPair::generate(), random::<32>());
        let key = base64_encode(transport.public());
        let options = [
            ("host", "11.60.8.8"),
            ("port", &*port),
            ("s", &*key),
            ("i", &*base64_encode(&intro)),
            ("v", "2"),
        ];
        let ours = Address { cost: 10, style: "SSU2".into(), options: Mapping::of(&options) };
        let options = Mapping::of(&[("caps", "PR"), ("netId", "2"), ("router.version", "0.9.71")]);
        let stranger = RouterInfo::create(&keys, now_ms(), &[ours], &options).unwrap();
        let mut endpoint = Endpoint::new(keys, transport, intro, stranger);
        let id = endpoint.dial(&info, home(address.socket().unwrap()), now_ms());
        let mut buffer = vec![0; 2048];
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            for output in endpoint.poll(now_ms()) {
                match output {
                    Output::Send(to, packet) => drop(socket.send_to(&packet, to).await),
                    Output::Up { id: up, .. } => return up == id,
                    Output::Down { .. } => return false,
                    _ => {}
                }
            }
            if let Ok(Ok((len, from))) =
                tokio::time::timeout(Duration::from_millis(50), socket.recv_from(&mut buffer)).await
            {
                endpoint.receive(from, &buffer[..len], now_ms());
            }
        }
        false
    });
    assert!(up, "the handshake never ended");
    let status = wait(&router, |status| status.links_accepted == 1 && status.ssu2_links == 1);
    assert_eq!((status.peers, status.known_routers), (13, 13));
    assert_eq!((status.ntcp2_links_accepted, status.ssu2_links_accepted), (0, 1));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_two_routers_that_dial_each_other_keep_the_same_link() {
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    // All twelve links have to be there at once. The router dials whom its tunnels happen to need, so
    // the last one may take half a minute; the others have to stay until then.
    seen.chatty.store(true, Ordering::Relaxed);
    let (router, info, served, dir) = open_router("crossing", &runtime, &seen);
    wait_up_to(180, &router, |status| status.peers == 12);
    // All at once: only links that are a few seconds old can have crossed.
    let links: Vec<_> = served.iter().map(|other| knock(&runtime, &info, other)).collect();
    // Watched together, and for long enough that a slow machine settles all twelve; one at a time,
    // two seconds each, the router could still be busy with the others when its turn came.
    let (readers, _writers): (Vec<_>, Vec<_>) = links.into_iter().unzip();
    let watching: Vec<_> = readers
        .into_iter()
        .map(|mut reader| runtime.spawn(async move { ended(&mut reader, Duration::from_secs(10)).await }))
        .collect();
    let mut ours = 0;
    for (other, watch) in served.iter().zip(watching) {
        // The link that the smaller hash dialed stays: ours, or the one that the router had.
        let ours_stays = info.hash() < other.info.hash();
        assert_eq!(runtime.block_on(watch).unwrap(), ours_stays);
        ours += usize::from(ours_stays);
    }
    // Links that did not stay are not counted.
    assert_eq!(router.status().links_accepted, (served.len() - ours) as u64);
    // Every link we kept open is one of the router's. A link the router dialed itself may since
    // have closed for a good reason: one that brought only a build it refused, or a floodfill's
    // confirmation of our router info, goes after 10 idle seconds, as Java I2P's mayDisconnect().
    assert!(router.status().peers >= ours, "{} links, {ours} of them ours", router.status().peers);
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

// Outside both the router's random port range and the usual ephemeral range. An
// ephemeral TCP port can already be taken by an unrelated UDP test (and vice versa).
fn free_for_both(mut ports: std::ops::Range<u16>) -> std::net::UdpSocket {
    ports
        .find_map(|port| {
            let at = (Ipv4Addr::UNSPECIFIED, port);
            let socket = std::net::UdpSocket::bind(at).ok()?;
            std::net::TcpListener::bind(at).ok()?;
            Some(socket)
        })
        .unwrap()
}

#[test]
fn test_a_router_opens_its_port_at_the_gateway_and_closes_it_when_it_stops() {
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    let asked = Arc::new(Asked::default());
    let ssdp = runtime.block_on(gateway("11.22.33.44", asked.clone()));
    let (dir, _served) = surrounded("upnp", &runtime, &seen);
    // The port chosen at an earlier start, kept in the data directory.
    let port = free_for_both(31_500..32_000).local_addr().unwrap().port();
    std::fs::write(dir.join("router.port"), format!("{port}\n")).unwrap();
    let router = Router::start_via(Config::new(&dir).ipv6(false).reseed(false).ssdp(ssdp), home).unwrap();
    let status = wait(&router, |status| status.public_address.is_some());
    assert_eq!(status.public_address, Some(SocketAddr::new("11.22.33.44".parse().unwrap(), port)));
    // It listens there, on every interface, for TCP and UDP both.
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
    assert!(std::net::UdpSocket::bind(("0.0.0.0", port)).is_err(), "the UDP port is ours");
    // Others learn both addresses, once they hear from us again.
    seen.unfriendly.store(true, Ordering::Relaxed);
    let published = |info: &RouterInfo| {
        let at = Some(SocketAddr::new("11.22.33.44".parse().unwrap(), port));
        info.ntcp2().and_then(Address::socket) == at && info.ssu2().and_then(Address::socket) == at
    };
    until(|| seen.dialers.lock().unwrap().iter().any(published), "both addresses published");
    router.stop();
    let calls = asked.calls.lock().unwrap().clone();
    let tail = &calls[calls.len() - 2..];
    assert_eq!(tail, ["DeletePortMapping TCP", "DeletePortMapping UDP"], "{calls:?}");
    for wanted in ["AddPortMapping TCP 0", "AddPortMapping UDP 0"] {
        assert!(calls.contains(&wanted.to_owned()), "{calls:?}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_gateway_without_a_public_address_leaves_the_router_firewalled() {
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    let asked = Arc::new(Asked::default());
    let ssdp = runtime.block_on(gateway("100.64.1.2", asked.clone()));
    let (dir, _served) = surrounded("cgnat", &runtime, &seen);
    let router = Router::start_via(Config::new(&dir).ipv6(false).reseed(false).ssdp(ssdp), home).unwrap();
    let status = wait(&router, |status| status.last_error.is_some());
    assert_eq!(status.public_address, None);
    assert_eq!(status.last_error.as_deref(), Some("UPnP: the gateway has no public address"));
    // A port was chosen, and kept for the next start.
    let port: u16 = std::fs::read_to_string(dir.join("router.port")).unwrap().trim().parse().unwrap();
    assert!((9111..=30777).contains(&port));
    assert!(!asked.calls.lock().unwrap().iter().any(|call| call.starts_with("AddPortMapping")));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_gateway_that_forwards_nothing_is_reported_and_the_port_is_ours() {
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    let asked = Arc::new(Asked::default());
    let ssdp = runtime.block_on(refusing_gateway("11.22.33.44", asked.clone()));
    let (dir, _served) = surrounded("refusing", &runtime, &seen);
    let port = std::net::TcpListener::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port();
    let router =
        Router::start_via(Config::new(&dir).ipv6(false).reseed(false).port(port).ssdp(ssdp), home).unwrap();
    let status = wait(&router, |status| status.last_error.is_some());
    assert!(status.last_error.unwrap().contains("718"));
    assert_eq!(status.public_address, None);
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
    assert!(!dir.join("router.port").exists(), "a port that was given is not kept");
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_that_shares_nothing_says_so() {
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    let (dir, _served) = surrounded("selfish", &runtime, &seen);
    let config = Config::new(&dir).ipv6(false).reseed(false).listen(false).share(0);
    let router = Router::start_via(config, home).unwrap();
    until(|| !seen.dialers.lock().unwrap().is_empty(), "it dials nobody");
    assert_eq!(seen.dialers.lock().unwrap()[0].caps(), "KUE");
    let status = wait(&router, |status| status.peers > 0);
    assert_eq!((status.transit_tunnels, status.transit_accepted, status.transit_bytes), (0, 0, 0));
    router.stop_gracefully(Duration::from_secs(5));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_addresses_that_nobody_can_dial_are_refused() {
    let here = "127.0.0.1:0".parse().unwrap();
    for public in ["192.168.1.2:9000", "127.0.0.1:9000", "11.1.1.1:0", "[2001:470::1]:9000"] {
        let config = Config::new(data_dir("refused")).reseed(false).incoming(here, public.parse().unwrap());
        assert!(matches!(Router::start(config), Err(Error::Invalid(_))), "{public}");
    }
    let taken = std::net::TcpListener::bind(here).unwrap();
    let dir = data_dir("refused");
    let config =
        Config::new(&dir).ipv6(false).incoming(taken.local_addr().unwrap(), "11.1.1.1:9000".parse().unwrap());
    assert!(matches!(Router::start(config.reseed(false)), Err(Error::Io(_))));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_keys_that_were_never_written_whole_do_not_stop_the_router() {
    let dir = data_dir("keys");
    let start = || {
        let router = Router::start(Config::new(&dir).reseed(false).listen(false))?;
        until(|| router.status().info.is_some(), "it describes itself");
        let us = router.status().info.unwrap().hash();
        router.stop();
        Ok::<_, Error>(us)
    };
    // What a full disk left of a first start: nothing in the file, or a part beside it.
    std::fs::write(dir.join("router.keys"), "").unwrap();
    std::fs::write(dir.join("router.part"), "half").unwrap();
    let us = start().unwrap();
    assert!(!dir.join("router.part").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.join("router.keys")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(start().unwrap(), us, "the identity stays");
    // Keys that somebody damaged are not replaced: they may still be of use to their owner.
    std::fs::write(dir.join("router.keys"), "damaged").unwrap();
    assert!(start().is_err());
    assert_eq!(std::fs::read(dir.join("router.keys")).unwrap(), b"damaged");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_stopping_does_not_wait_for_reseed_hosts() {
    // Hosts that take the connection and never answer.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let hosts = [1, 2, 3, 4].map(|n| &*format!("https://127.0.0.1:{port}/{n}/").leak());
    let dir = data_dir("reseeding");
    let router =
        Router::start(Config::new(&dir).listen(false).reseed_hosts(Vec::from(hosts).leak())).unwrap();
    let (first, _) = silent.accept().unwrap();
    let stopping = Instant::now();
    router.stop();
    assert!(stopping.elapsed() < Duration::from_secs(4), "{:?}", stopping.elapsed());
    // The one that was asked gives up. Nobody wants to hear from another any more.
    drop(first);
    silent.set_nonblocking(true).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(silent.accept().is_err());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_reseeding_prefers_two_hosts_and_does_with_one() {
    let infos = |number: usize| -> Vec<_> {
        (0..5).map(|n| describe(&Keys::router(), 10 * number + n, "PR")).collect()
    };
    let hosts = ["a", "b", "c", "d"];
    // One host has more than enough, but then its operator would choose every router we know.
    let mut asked = 0;
    let both = |_: &str| {
        asked += 1;
        Ok(infos(asked))
    };
    assert_eq!(reseed_from(&hosts, 3, 4, both, |_| {}).unwrap().len(), 10);
    assert_eq!(asked, 2);
    // If no other answers, it has to do.
    let mut asked = 0;
    let one = |_: &str| {
        asked += 1;
        if asked == 1 { Ok(infos(1)) } else { Err(Error::Timeout) }
    };
    assert_eq!(reseed_from(&hosts, 3, 4, one, |_| {}).unwrap().len(), 5);
    assert_eq!(asked, 4);
}

#[test]
fn test_a_gateway_that_fails_once_is_asked_again() {
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    let asked = Arc::new(Asked::default());
    asked.failing.store(1, Ordering::Relaxed);
    let ssdp = runtime.block_on(gateway("11.22.33.44", asked.clone()));
    let (dir, _served) = surrounded("restarting", &runtime, &seen);
    let config = Config::new(&dir).ipv6(false).reseed(false).ssdp(ssdp);
    let router = Router::start_via(config.addresses(Duration::from_millis(400), || None), home).unwrap();
    let status = wait(&router, |status| status.public_address.is_some());
    assert!(status.last_error.unwrap().starts_with("UPnP: "), "it failed first");
    // While it runs, too.
    asked.failing.store(1, Ordering::Relaxed);
    until(|| asked.failing.load(Ordering::Relaxed) == 0, "it asks no more");
    let forwarded = || asked.calls.lock().unwrap().iter().filter(|call| call.starts_with("Add")).count();
    let before = forwarded();
    until(|| forwarded() > before, "it gives up");
    wait(&router, |status| status.public_address.is_some());
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_public_address_that_changes_is_published_again() {
    static LAST: AtomicUsize = AtomicUsize::new(1);
    let find = || match LAST.load(Ordering::Relaxed) as u8 {
        0 => None,
        last => Some(IpAddr::V4(Ipv4Addr::new(11, 55, 5, last))),
    };
    let (runtime, seen) = (Runtime::new().unwrap(), Arc::new(Seen::default()));
    let (dir, _served) = surrounded("moving", &runtime, &seen);
    // Nothing answers there: this network has no gateway.
    let nobody = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let config = Config::new(&dir).ipv6(false).reseed(false).ssdp(nobody.local_addr().unwrap());
    let router = Router::start_via(config.addresses(Duration::from_millis(100), find), home).unwrap();
    let at = |status: &Status| status.public_address.map(|at| at.ip().to_string());
    wait(&router, |status| at(status).as_deref() == Some("11.55.5.1"));
    LAST.store(2, Ordering::Relaxed);
    wait(&router, |status| at(status).as_deref() == Some("11.55.5.2"));
    LAST.store(0, Ordering::Relaxed);
    wait(&router, |status| status.public_address.is_none());
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_whole_ipv6_network_counts_as_one_stranger() {
    let network = |ip: &str| i2p::neighborhood(ip.parse().unwrap());
    assert_eq!(network("2001:db8:1:2::1"), network("2001:db8:1:2:ffff:ffff:ffff:ffff"));
    assert_ne!(network("2001:db8:1:2::1"), network("2001:db8:1:3::1"));
    assert_ne!(network("11.1.1.1"), network("11.1.1.2"));
    // A socket for both families names IPv4 addresses like this.
    assert_eq!(network("::ffff:11.1.1.1"), network("11.1.1.1"));
}

#[test]
fn test_every_error_explains_itself() {
    use std::error::Error as _;
    let io = || std::io::Error::other("disk full");
    let cases = [
        (Error::Truncated, "input ended too early"),
        (Error::Invalid("a"), "invalid input: a"),
        (Error::Crypto("b"), "cryptographic check failed: b"),
        (Error::Unsupported("c"), "unsupported: c"),
        (Error::Io(io()), "disk full"),
        (Error::Network("d".into()), "network: d"),
        (Error::Stopped, "the router is stopped"),
        (Error::Timeout, "timed out"),
    ];
    for (error, text) in cases {
        assert_eq!((error.to_string(), error.source().is_some()), (text.to_owned(), text == "disk full"));
    }
}
