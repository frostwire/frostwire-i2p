// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The whole router with real sockets: other routers answer on loopback, under public addresses.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::bob::{Fault, respond};
use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::netdb::NetDb;
use i2p::transport::ntcp2::{Block, Peer};
use i2p::{Config, Error, Router, State, Status};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn now() -> u32 {
    (now_ms() / 1000) as u32
}

/// What the other routers saw.
#[derive(Default)]
struct Seen {
    messages: AtomicUsize,
    goodbyes: AtomicUsize,
}

/// A router that answers links. Returns what it publishes.
async fn serve(number: usize, seen: Arc<Seen>) -> RouterInfo {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (keys, transport, iv) = (Keys::router(), KeyPair::generate(), random::<16>());
    let (host, key) = (format!("11.{number}.7.7"), base64_encode(transport.public()));
    let options = [("host", &*host), ("port", &*port), ("s", &*key), ("i", &*base64_encode(&iv)), ("v", "2")];
    let address = Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) };
    let caps = if number.is_multiple_of(2) { "XfR" } else { "PR" };
    let options = Mapping::of(&[("caps", caps), ("netId", "2"), ("router.version", "0.9.71")]);
    let info = RouterInfo::create(&keys, now_ms(), &[address], &options).unwrap();
    let peer = Peer { hash: info.hash(), static_key: *transport.public(), iv };
    let ours = info.clone();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let Some(mut bob) = respond(socket, &transport, &peer, Fault::None, now()).await else {
                continue;
            };
            assert_eq!(bob.alice.1.caps(), "LUG", "what we publish is what we are");
            let hello = [bob.sealer.keepalive(now()).unwrap(), bob.sealer.router_info(&ours).unwrap()];
            bob.socket.write_all(&hello.concat()).await.unwrap();
            while let Some(blocks) = bob.next().await {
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
    info
}

fn wait(router: &Router, what: impl Fn(&Status) -> bool) -> Status {
    let end = Instant::now() + Duration::from_secs(30);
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
    let (dir, seen) = (data_dir("links"), Arc::new(Seen::default()));
    let mut netdb = NetDb::default();
    for number in 0..12 {
        assert!(netdb.add(runtime.block_on(serve(number, seen.clone())), now_ms()));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    let home = |at: SocketAddr| {
        assert_eq!(at.ip().to_string().split('.').next(), Some("11"));
        SocketAddr::new("127.0.0.1".parse().unwrap(), at.port())
    };
    let router = Router::start_via(Config::new(&dir).reseed(false), home).unwrap();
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
fn test_routers_that_cannot_be_dialed_leave_us_starting() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = data_dir("alone");
    let mut netdb = NetDb::default();
    for number in 0..4 {
        netdb.add(runtime.block_on(serve(number, Arc::default())), now_ms());
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    drop(runtime); // Nobody listens any more.
    let dialed = Arc::new(AtomicUsize::new(0));
    let count = dialed.clone();
    let home = move |at: SocketAddr| {
        count.fetch_add(1, Ordering::Relaxed);
        SocketAddr::new("127.0.0.1".parse().unwrap(), at.port())
    };
    let router = Router::start_via(Config::new(&dir).reseed(false), home).unwrap();
    let status = wait(&router, |status| dialed.load(Ordering::Relaxed) > 1 && status.uptime.as_secs() > 1);
    assert_eq!((status.state, status.peers, status.bytes_sent), (State::Starting, 0, 0));
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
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
