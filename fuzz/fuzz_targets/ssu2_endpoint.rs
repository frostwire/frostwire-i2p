// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! A whole SSU2 endpoint against one or two peers that finished a real handshake and then send what
//! they like. The harness seals with the session and intro keys, so that the input gets past
//! authentication. Whatever arrives, a session goes down once and stays down.
//!
//! The first byte says whether there are two peers. Then come steps, each a kind, an argument, a
//! big endian length and that many bytes:
//!
//! - 0: a data packet of a session with these bytes as its payload. Argument: 1 the second peer,
//!   2 from another address, 4 with the previous packet number, 8 asks for an immediate
//!   acknowledgement.
//! - 1: a Peer Test, or with 8 in the argument a Hole Punch, sealed with the endpoint's intro key:
//!   the time, then these bytes.
//! - 2: these bytes as a datagram.
//! - 3: time passes: 2 to the power of the argument, in ms.
#![no_main]

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::OnceLock;

use i2p::crypto::{KeyPair, random, seal};
use i2p::data::{Address, Hash, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::transport::ssu2::blocks::{self, Block};
use i2p::transport::ssu2::endpoint::{Endpoint, Output};
use i2p::transport::ssu2::handshake::{DataKeys, Initiator, Peer, connection_id, open_long, seal_long};
use i2p::transport::ssu2::header::{DATA, HOLE_PUNCH, Header, PEER_TEST, mask_short};
use libfuzzer_sys::fuzz_target;

const NOW: u64 = 1_800_000_000_000;
const MAX_STEPS: usize = 64;

/// A router: its keys and router info. `at` is where it is.
struct Router {
    identity: Keys,
    keys: KeyPair,
    intro: [u8; 32],
    info: RouterInfo,
    at: SocketAddr,
}

impl Router {
    fn new(n: u8) -> Self {
        let at = SocketAddr::from(([11, 0, 0, n], 9000));
        let (identity, keys, intro) = (Keys::router(), KeyPair::generate(), random::<32>());
        let (host, s, i) = (at.ip().to_string(), base64_encode(keys.public()), base64_encode(&intro));
        let options = [("host", &*host), ("port", "9000"), ("s", &*s), ("i", &*i), ("v", "2")];
        let address = Address { cost: 10, style: "SSU2".into(), options: Mapping::of(&options) };
        // It offers to help with peer tests and introductions.
        let more = Mapping::of(&[("caps", "BC"), ("netId", "2"), ("router.version", "0.9.71")]);
        let info = RouterInfo::create(&identity, NOW, &[address], &more).expect("a router info");
        Self { identity, keys, intro, info, at }
    }
}

/// The endpoint's router, then the two peers; made once, as making them takes longer than a run.
fn routers() -> &'static [Router; 3] {
    static ROUTERS: OnceLock<[Router; 3]> = OnceLock::new();
    ROUTERS.get_or_init(|| [Router::new(1), Router::new(2), Router::new(3)])
}

/// A peer's side of its session.
struct Link {
    keys: DataKeys,
    theirs_id: u64,
    at: SocketAddr,
    /// The next packet number; Session Confirmed used 0.
    next: u32,
}

/// The endpoint and what it has said so far.
struct World {
    endpoint: Endpoint,
    now: u64,
    links: Vec<Link>,
    /// Session IDs by router.
    sessions: HashMap<Hash, u64>,
    down: HashSet<u64>,
}

impl World {
    /// Takes what the endpoint has to say, and checks it. Returns the datagrams.
    fn check(&mut self) -> Vec<Vec<u8>> {
        let mut sent = Vec::new();
        for output in self.endpoint.poll(self.now) {
            match output {
                Output::Send(_, datagram) => {
                    assert!(datagram.len() <= 1500, "a datagram of {} bytes", datagram.len());
                    sent.push(datagram);
                }
                Output::Up { id, .. } => assert!(!self.down.contains(&id), "up after down"),
                Output::Accepted { id, info } => {
                    assert!(!self.down.contains(&id), "accepted after down");
                    self.sessions.insert(info.hash(), id);
                }
                Output::Down { id, .. } => assert!(self.down.insert(id), "down twice"),
                Output::Message(router, _) => {
                    let over = self.sessions.get(&router).is_some_and(|id| self.down.contains(id));
                    assert!(!over, "a message after down");
                }
                _ => {}
            }
        }
        assert!(self.endpoint.wakeup(self.now) >= self.now, "wakeup in the past");
        sent
    }

    /// A peer dials the endpoint, as a router does.
    fn connect(&mut self, me: &Router) {
        let bob = &routers()[0];
        let peer = Peer { static_key: *bob.keys.public(), intro_key: bob.intro };
        let secs = u32::try_from(self.now / 1000).expect("seconds");
        let (request, ours, theirs) = Initiator::token_request(&peer, secs).expect("a token request");
        self.endpoint.receive(me.at, &request, self.now);
        let mut packet = self.check().remove(0);
        connection_id(&mut packet, &bob.intro).expect("a Retry");
        let (retry, _) = open_long(&mut packet, &bob.intro).expect("a Retry");
        let ids = Some((ours, theirs));
        let mut dial = Initiator::new(&me.keys, &me.intro, &peer, retry.token, ids, secs, &[])
            .expect("a Session Request");
        self.endpoint.receive(me.at, &dial.request, self.now);
        let mut packet = self.check().remove(0);
        connection_id(&mut packet, &bob.intro).expect("a Session Created");
        dial.read_created(&mut packet).expect("a Session Created");
        let (packets, keys) = dial.confirm(&me.info, &[], 1472).expect("a Session Confirmed");
        for packet in packets {
            self.endpoint.receive(me.at, &packet, self.now);
        }
        self.check();
        self.links.push(Link { keys, theirs_id: theirs, at: me.at, next: 1 });
    }

    fn step(&mut self, kind: u8, arg: u8, bytes: &[u8]) {
        let other = SocketAddr::from(([11, 0, 1, arg >> 4], 9000));
        match kind % 4 {
            0 => {
                let count = self.links.len();
                let link = &mut self.links[usize::from(arg & 1) % count];
                let from = if arg & 2 == 0 { link.at } else { other };
                if arg & 4 == 0 {
                    link.next += 1;
                }
                let packet = data_packet(link, link.next - 1, arg & 8 != 0, bytes);
                self.endpoint.receive(from, &packet, self.now);
            }
            1 => {
                let kind = if arg & 8 == 0 { PEER_TEST } else { HOLE_PUNCH };
                let from = routers()[1 + usize::from(arg & 1)].at;
                let from = if arg & 2 == 0 { from } else { other };
                if let Some(packet) = long_packet(kind, self.now, bytes) {
                    self.endpoint.receive(from, &packet, self.now);
                }
            }
            2 => self.endpoint.receive(routers()[1 + usize::from(arg & 1)].at, bytes, self.now),
            _ => self.now += 1 << (arg % 20),
        }
    }
}

/// A data packet of the peer's session.
fn data_packet(link: &Link, number: u32, immediate: bool, payload: &[u8]) -> Vec<u8> {
    let mut payload = payload.to_vec();
    // A packet carries at least 8 bytes.
    if payload.len() < 8 {
        Block::Padding(8).write(&mut payload);
    }
    let header = Header::short(DATA, link.theirs_id, number, [u8::from(immediate), 0, 0]).short_bytes();
    let mut packet = header.to_vec();
    packet.extend_from_slice(&seal(&link.keys.send.key, u64::from(number), &header, &payload));
    mask_short(&mut packet, &link.keys.send.k1, &link.keys.send.k2).expect("long enough");
    packet
}

/// A message outside any session, with the time it must carry.
fn long_packet(kind: u8, now: u64, rest: &[u8]) -> Option<Vec<u8>> {
    let mut payload = blocks::write(&[Block::DateTime(u32::try_from(now / 1000).ok()?)]);
    payload.extend_from_slice(rest);
    seal_long(&Header::long(kind, 1, 2, 3, 4), &routers()[0].intro, &payload).ok()
}

fuzz_target!(|data: &[u8]| {
    let Some((&peers, mut rest)) = data.split_first() else { return };
    let [bob, first, second] = routers();
    let endpoint = Endpoint::new(bob.identity.clone(), bob.keys.clone(), bob.intro, bob.info.clone());
    let (links, sessions, down) = (Vec::new(), HashMap::new(), HashSet::new());
    let mut world = World { endpoint, now: NOW, links, sessions, down };
    world.endpoint.set_address(Some(bob.at));
    world.connect(first);
    if peers & 1 == 1 {
        world.connect(second);
    }
    for _ in 0..MAX_STEPS {
        let Some((&[kind, arg, high, low], tail)) = rest.split_first_chunk() else { return };
        let (bytes, tail) = tail.split_at(usize::from(u16::from_be_bytes([high, low])).min(tail.len()));
        rest = tail;
        world.step(kind, arg, bytes);
        world.check();
    }
});
