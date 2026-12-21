// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! A whole I2P network in memory: hops, gateways, endpoints and floodfills written from the
//! specifications, and the cores under test among them.

use std::collections::{HashMap, HashSet};

use i2p::core::{Action, Core};
use i2p::crypto::{KeyPair, random_below};
use i2p::data::{Address, Hash, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::garlic::{Clove, open_as_router, seal_tagged};
use i2p::i2np::{Body, Entry, LookupKind, Message, ShortRecord, Store};
use i2p::netdb::{NetDb, routing_key};
use i2p::tunnel::gateway::{Assembler, Delivery, Packer};

use super::{Joined, NOW, join};

/// A router that takes part in tunnels and stores entries.
pub struct Relay {
    pub keys: Keys,
    pub info: RouterInfo,
    tunnels: HashMap<u32, (Joined, Assembler)>,
    pub stored: HashMap<Hash, Entry>,
    /// Routers it has named in answers, whose router infos it therefore has.
    named: HashSet<Hash>,
    /// Answers builds with this code.
    pub code: u8,
    /// Takes messages and does nothing.
    pub deaf: bool,
    /// Builds it was asked to join.
    pub asked: usize,
    /// The flags and options of each build record it read.
    pub requests: Vec<(u8, Mapping)>,
    /// Exploratory lookups it answered.
    pub explored: usize,
    /// Lookups for floodfills near a random key: for a router that does not exist.
    pub sought: usize,
    /// How often it was asked for a lease set.
    pub lease_lookups: usize,
}

/// Who is who and what is on its way.
pub struct Net {
    pub now: u64,
    pub relays: HashMap<Hash, Relay>,
    pub cores: Vec<(Hash, Core)>,
    /// Arrival time, sender, receiver, message as it crosses the wire.
    flying: Vec<(u64, Hash, Hash, Vec<u8>)>,
    /// Links about to open: when, core, router.
    dialing: Vec<(u64, usize, Hash)>,
    links: HashSet<(usize, Hash)>,
    /// Routers that do not answer when dialed.
    pub unreachable: HashSet<Hash>,
    /// Out of 1000 messages between routers, how many vanish.
    pub loss: usize,
    /// How many more lease sets floodfills lose without a word.
    pub lost_stores: usize,
    /// How often each lease set was looked up.
    pub lease_lookups: HashMap<Hash, usize>,
    /// Hostile floodfills: records of a tunnel build that they put into answers about lease sets.
    pub forged_build: Option<Vec<ShortRecord>>,
    /// Hostile floodfills: a hash they name as a router in every answer.
    pub named_by_all: Option<Hash>,
    /// A floodfill that others do not name, and whether hostile ones name it in answers about lease
    /// sets.
    pub secret: Option<(Hash, bool)>,
    /// How often each router was looked up.
    pub router_lookups: HashMap<Hash, usize>,
    /// Hostile endpoints: they keep the answers to outbound builds, whose message IDs land here.
    pub held_replies: Option<Vec<u32>>,
}

/// A router info like a real one's.
pub fn describe(keys: &Keys, number: usize, caps: &str) -> RouterInfo {
    let host = format!("{}.{}.7.7", 11 + number / 200, number % 200);
    // A port of its own: routers on one port are taken to be run by one operator.
    let port = (10_000 + number % 50_000).to_string();
    let key = base64_encode(KeyPair::generate().public());
    let iv = base64_encode(&[7; 16]);
    let options = [("host", host.as_str()), ("port", port.as_str()), ("s", &key), ("i", &iv), ("v", "2")];
    let address = Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) };
    let options = Mapping::of(&[("caps", caps), ("netId", "2"), ("router.version", "0.9.71")]);
    RouterInfo::create(keys, u64::from(NOW) * 1000, &[address], &options).unwrap()
}

impl Relay {
    /// A router that has done nothing yet.
    fn new(keys: Keys, info: RouterInfo) -> Self {
        let (tunnels, stored, named) = Default::default();
        Self {
            keys,
            info,
            tunnels,
            stored,
            named,
            code: 0,
            deaf: false,
            asked: 0,
            requests: Vec::new(),
            explored: 0,
            sought: 0,
            lease_lookups: 0,
        }
    }

    /// Whether it is the last hop of a tunnel that ends at `router`.
    pub fn leads_to(&self, router: &Hash) -> bool {
        self.tunnels.values().any(|(joined, _)| joined.next_router == *router)
    }
}

impl Net {
    /// A network of `relays` routers, half of them floodfills, and `cores` routers under test
    /// that know `known` of them.
    pub fn new(relays: usize, cores: usize, known: usize) -> Self {
        let now = u64::from(NOW) * 1000;
        let relays: HashMap<_, _> = (0..relays)
            .map(|number| {
                let keys = Keys::router();
                let info = describe(&keys, number, if number % 2 == 0 { "XfR" } else { "PR" });
                (info.hash(), Relay::new(keys, info))
            })
            .collect();
        let cores = (0..cores)
            .map(|_| {
                let keys = Keys::router();
                let options = Mapping::of(&[("caps", "LUG"), ("netId", "2"), ("router.version", "0.9.71")]);
                let info = RouterInfo::create(&keys, now, &[], &options).unwrap();
                let mut netdb = NetDb::new(info.hash());
                for relay in relays.values().take(known) {
                    assert!(netdb.add(relay.info.clone(), now));
                }
                (info.hash(), Core::new(keys, info, netdb, now))
            })
            .collect();
        let (flying, dialing, links, unreachable) = Default::default();
        Self {
            now,
            relays,
            cores,
            flying,
            dialing,
            links,
            unreachable,
            loss: 0,
            lost_stores: 0,
            lease_lookups: HashMap::new(),
            forged_build: None,
            named_by_all: None,
            secret: None,
            router_lookups: HashMap::new(),
            held_replies: None,
        }
    }

    /// Lets time pass in steps of 50 ms until `done` or for at most `seconds`.
    pub fn run(&mut self, seconds: u64, mut done: impl FnMut(&mut Self) -> bool) -> bool {
        for _ in 0..seconds * 20 {
            self.step();
            if done(self) {
                return true;
            }
        }
        false
    }

    /// Breaks the link between a core and a router.
    pub fn cut(&mut self, core: usize, router: Hash) {
        self.links.remove(&(core, router));
        self.cores[core].1.link_down(router, self.now);
    }

    /// The floodfills that hold an entry stop or start listening.
    pub fn deafen(&mut self, key: &Hash, on: bool) {
        for relay in self.relays.values_mut().filter(|relay| relay.stored.contains_key(key)) {
            relay.deaf = on;
        }
    }

    /// Every tunnel stops working, and nobody is told.
    pub fn break_tunnels(&mut self) {
        self.relays.values_mut().for_each(|relay| relay.tunnels.clear());
    }

    /// The routers a core has links to.
    pub fn linked(&self, core: usize) -> Vec<Hash> {
        self.links.iter().filter(|(number, _)| *number == core).map(|(_, router)| *router).collect()
    }

    fn step(&mut self) {
        self.now += 50;
        let now = self.now;
        let (due, later) = std::mem::take(&mut self.dialing).into_iter().partition(|(at, ..)| *at <= now);
        self.dialing = later;
        let due: Vec<(u64, usize, Hash)> = due;
        for (_, core, router) in due {
            if self.unreachable.contains(&router) {
                self.cores[core].1.link_down(router, now);
            } else {
                self.links.insert((core, router));
                self.cores[core].1.link_up(router, now);
            }
        }
        let (due, later) = std::mem::take(&mut self.flying).into_iter().partition(|(at, ..)| *at <= now);
        self.flying = later;
        let due: Vec<(u64, Hash, Hash, Vec<u8>)> = due;
        for (_, from, to, raw) in due {
            let message = Message::from_short(&raw).unwrap();
            if let Some(core) = self.cores.iter().position(|(hash, _)| *hash == to) {
                // Nobody can dial a core: messages arrive only over links it opened.
                if self.links.contains(&(core, from)) {
                    self.cores[core].1.receive(from, message, now);
                }
            } else {
                self.relay(to, message);
            }
        }
        for core in 0..self.cores.len() {
            self.cores[core].1.tick(now);
            let us = self.cores[core].0;
            for action in self.cores[core].1.take_actions() {
                match action {
                    Action::Dial(info) => self.dialing.push((now + 100, core, info.hash())),
                    Action::Send(to, message, traffic) => {
                        self.cores[core].1.transport_result(traffic, true);
                        assert!(self.links.contains(&(core, to)), "sent over a closed link");
                        self.send(us, to, &message);
                    }
                    Action::Close(router) => {
                        self.links.remove(&(core, router));
                    }
                }
            }
        }
    }

    pub fn send(&mut self, from: Hash, to: Hash, message: &Message) {
        if random_below(1000) >= self.loss {
            self.flying.push((self.now + 50, from, to, message.to_short()));
        }
    }

    /// Adds a relay.
    pub fn add_relay(&mut self, keys: Keys, info: RouterInfo) -> Hash {
        let hash = info.hash();
        self.relays.insert(hash, Relay::new(keys, info));
        hash
    }

    pub fn message(&self, body: Body) -> Message {
        Message::new(self.now + 60_000, body)
    }

    /// Sends a message into a tunnel at its gateway.
    pub fn enter_tunnel(&mut self, from: Hash, gateway: Hash, tunnel: u32, message: &Message) {
        let message = self.message(Body::TunnelGateway { tunnel, inner: message.to_standard() });
        self.send(from, gateway, &message);
    }

    /// What a relay does with a message.
    fn relay(&mut self, us: Hash, message: Message) {
        let Some(relay) = self.relays.get_mut(&us).filter(|relay| !relay.deaf) else { return };
        match message.body {
            Body::ShortBuild(mut records) => {
                relay.asked += 1;
                let crypto = relay.keys.crypto().unwrap();
                let joined = join(us, crypto, &mut records, relay.code);
                relay.requests.push((joined.flags, joined.options.clone()));
                let (next, tunnel, id) = (joined.next_router, joined.next_tunnel, joined.next_message);
                let garlic = joined.garlic.clone();
                relay.tunnels.insert(joined.receive_tunnel, (joined, Assembler::default()));
                if let Some((key, tag)) = garlic {
                    if let Some(held) = &mut self.held_replies {
                        held.push(id);
                        return;
                    }
                    let reply = Message { id, ..self.message(Body::BuildReply(records)) };
                    let sealed = self.message(Body::Garlic(seal_tagged(&key, &tag, &[Clove::local(reply)])));
                    self.enter_tunnel(us, next, tunnel, &sealed);
                } else {
                    let onward = Message { id, ..self.message(Body::ShortBuild(records)) };
                    self.send(us, next, &onward);
                }
            }
            Body::TunnelGateway { tunnel, inner } => {
                let Some((hop, _)) = relay.tunnels.get(&tunnel) else { return };
                assert_eq!(hop.flags, 0x80, "only a gateway takes whole messages");
                let mut packer = Packer::default();
                packer.push(Delivery::Local, &inner).unwrap();
                let (next, tunnel) = (hop.next_router, hop.next_tunnel);
                let mut cells = packer.finish();
                for cell in &mut cells {
                    hop.layer.encrypt(cell);
                }
                for cell in cells {
                    let message = self.message(Body::TunnelData { tunnel, data: Box::new(cell) });
                    self.send(us, next, &message);
                }
            }
            Body::TunnelData { tunnel, mut data } => {
                let Some((hop, assembler)) = relay.tunnels.get_mut(&tunnel) else { return };
                hop.layer.encrypt(&mut data);
                if hop.flags & 0x40 == 0 {
                    let (next, tunnel) = (hop.next_router, hop.next_tunnel);
                    let message = self.message(Body::TunnelData { tunnel, data });
                    return self.send(us, next, &message);
                }
                for (delivery, inner) in assembler.push(&data, self.now).expect("a cell with all layers off")
                {
                    let message = Message::from_standard(&inner).unwrap();
                    match delivery {
                        Delivery::Tunnel(gateway, tunnel) => self.enter_tunnel(us, gateway, tunnel, &message),
                        Delivery::Router(router) => self.send(us, router, &message),
                        Delivery::Local => panic!("an outbound tunnel cannot deliver locally"),
                    }
                }
            }
            Body::Garlic(data) => {
                let payload = open_as_router(relay.keys.crypto().unwrap(), &data).unwrap();
                assert!(payload.time.is_some());
                for clove in payload.cloves {
                    self.relay(us, clove.message);
                }
            }
            Body::Store(Store { entry: Entry::LeaseSet(_), .. }) if self.lost_stores > 0 => {
                self.lost_stores -= 1;
            }
            Body::Store(store) => self.store(us, &store),
            Body::Lookup(lookup) => {
                relay.explored += usize::from(lookup.kind == LookupKind::Explore);
                if lookup.kind == LookupKind::LeaseSet {
                    *self.lease_lookups.entry(lookup.key).or_default() += 1;
                    relay.lease_lookups += 1;
                } else if lookup.kind == LookupKind::Router {
                    *self.router_lookups.entry(lookup.key).or_default() += 1;
                }
                let nobody = !self.relays.contains_key(&lookup.key);
                let relay = self.relays.get_mut(&us).unwrap();
                relay.sought += usize::from(lookup.kind == LookupKind::Router && nobody);
                let found = relay.stored.get(&lookup.key).cloned();
                // A floodfill knows the routers near it, and those that it names to others.
                let near =
                    relay.named.contains(&lookup.key) || self.closest(&lookup.key, 8, &[]).contains(&us);
                let router = self.relays.get(&lookup.key).filter(|_| near).map(|relay| relay.info.clone());
                let body = match (lookup.kind, found, router) {
                    (LookupKind::LeaseSet, Some(entry), _) => {
                        Body::Store(Store { key: lookup.key, reply: None, entry })
                    }
                    (LookupKind::Router, _, Some(info)) => Body::Store(Store::router(&info, None).unwrap()),
                    _ => {
                        let peers = if lookup.kind == LookupKind::Explore {
                            // Exploring asks for the routers that are no floodfills.
                            let others = self.relays.iter().filter(|(_, relay)| !relay.info.is_floodfill());
                            let mut others: Vec<Hash> = others.map(|(hash, _)| *hash).collect();
                            others.sort_by_key(|hash| hash.distance(&lookup.key));
                            others.truncate(3);
                            others
                        } else {
                            let mut peers = self.closest(&lookup.key, 3, &lookup.excluded);
                            if let Some((secret, true)) = self.secret
                                && lookup.kind == LookupKind::LeaseSet
                            {
                                peers.insert(0, secret);
                            }
                            peers
                        };
                        self.relays.get_mut(&us).unwrap().named.extend(peers.iter().copied());
                        Body::SearchReply { key: lookup.key, peers, from: us }
                    }
                };
                let body = match (body, self.named_by_all, &self.forged_build) {
                    (_, _, Some(records)) if lookup.kind == LookupKind::LeaseSet => {
                        Body::ShortBuild(records.clone())
                    }
                    (Body::SearchReply { key, mut peers, from }, Some(named), _) if key != named => {
                        peers.insert(0, named);
                        Body::SearchReply { key, peers, from }
                    }
                    (body, ..) => body,
                };
                let (key, tag) = lookup.encrypt.expect("lookups ask for encrypted answers");
                let answer = Clove::local(self.message(body));
                let sealed = self.message(Body::Garlic(seal_tagged(&key, &tag, &[answer])));
                let (gateway, tunnel) = lookup.reply_to;
                self.enter_tunnel(us, gateway, tunnel.expect("lookups hide who asks"), &sealed);
            }
            other => panic!("a relay got {other:?}"),
        }
    }

    /// The floodfills closest to a key today, which are those that real ones name.
    fn closest(&self, key: &Hash, count: usize, skip: &[Hash]) -> Vec<Hash> {
        let target = routing_key(key, self.now);
        let floodfills = self.relays.iter().filter(|(_, relay)| relay.info.is_floodfill());
        let secret = self.secret.map(|(router, _)| router);
        let mut near: Vec<Hash> = floodfills
            .map(|(hash, _)| *hash)
            .filter(|it| !skip.contains(it) && Some(*it) != secret)
            .collect();
        near.sort_by_key(|hash| target.distance(hash));
        near.truncate(count);
        near
    }

    /// Puts an entry where it belongs: only on the few floodfills closest to its key.
    pub fn publish(&mut self, key: Hash, entry: &Entry) {
        for hash in self.closest(&key, 4, &[]) {
            self.relays.get_mut(&hash).unwrap().stored.insert(key, entry.clone());
        }
    }

    /// A floodfill keeps an entry. As in Java I2P, only a store that asks for a reply is flooded to
    /// the others that should have it, and the reply goes straight to the gateway when the store
    /// names no tunnel.
    fn store(&mut self, us: Hash, store: &Store) {
        assert!(self.relays[&us].info.is_floodfill());
        let Some((id, tunnel, gateway)) = store.reply else {
            self.relays.get_mut(&us).unwrap().stored.insert(store.key, store.entry.clone());
            return;
        };
        self.publish(store.key, &store.entry);
        self.relays.get_mut(&us).unwrap().stored.insert(store.key, store.entry.clone());
        let status = self.message(Body::DeliveryStatus { id, time: self.now });
        if tunnel == 0 {
            self.send(us, gateway, &status);
        } else {
            self.enter_tunnel(us, gateway, tunnel, &status);
        }
    }
}
