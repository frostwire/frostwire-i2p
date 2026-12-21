// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! What hostile routers, floodfills and peers can find out about a router or make it do. Each test
//! is an attack that once worked.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::collections::HashSet;

use common::net::{Net, describe};
use i2p::core::{Action, ClientId, ClientSettings, StreamHandle};
use i2p::crypto::KeyPair;
use i2p::data::{Destination, Hash, Keys, Lease, LeaseSet, RouterInfo};
use i2p::garlic::Clove;
use i2p::garlic::ratchet::Sessions;
use i2p::i2np::{Body, Entry, Lookup, LookupKind, Message, Store, seconds};
use i2p::netdb::routing_key;
use i2p::tunnel::build::{Build, Direction, Hop};
use i2p::{Error, Result};
use tokio::sync::{mpsc, oneshot};

const SETTINGS: ClientSettings = ClientSettings { quantity: 2, length: 3 };

/// A destination on one of the cores.
struct Site {
    core: usize,
    client: ClientId,
    keys: Keys,
    _incoming: mpsc::Receiver<StreamHandle>,
}

impl Site {
    fn hash(&self) -> Hash {
        self.keys.public().hash()
    }
}

fn wait<T>(net: &mut Net, seconds: u64, mut answer: oneshot::Receiver<T>) -> T {
    let mut got = None;
    net.run(seconds, |_| {
        got = answer.try_recv().ok();
        got.is_some()
    });
    got.expect("an answer in time")
}

fn open(net: &mut Net, core: usize) -> Site {
    let keys = Keys::destination();
    let (inbound, incoming) = mpsc::channel(64);
    let (ready, is_ready) = oneshot::channel();
    let now = net.now;
    let client = net.cores[core].1.open_client(keys.clone(), SETTINGS, inbound, ready, now);
    wait(net, 120, is_ready).unwrap();
    Site { core, client, keys, _incoming: incoming }
}

/// Starts to open a stream.
fn dial(net: &mut Net, from: &Site, to: &Destination) -> oneshot::Receiver<Result<StreamHandle>> {
    let (reply, answer) = oneshot::channel();
    let now = net.now;
    net.cores[from.core].1.connect_stream(from.client, to.clone(), reply, now);
    answer
}

fn connect(net: &mut Net, from: &Site, to: &Destination) -> Result<StreamHandle> {
    let answer = dial(net, from, to);
    wait(net, 120, answer)
}

/// A lease of a destination, as anyone can look it up.
fn lease(net: &Net, destination: &Hash) -> Lease {
    let now = seconds(net.now);
    let raw = |entry: &Entry| match entry {
        Entry::LeaseSet(raw) => LeaseSet::parse(raw, now).ok(),
        _ => None,
    };
    let sets = net.relays.values().filter_map(|relay| relay.stored.get(destination).and_then(raw));
    sets.max_by_key(|set| set.published).unwrap().leases[0]
}

/// Keys of a destination for which a router is the closest of all floodfills.
fn keys_near(net: &Net, router: &Hash) -> Keys {
    let floodfills: Vec<Hash> =
        net.relays.values().filter(|it| it.info.is_floodfill()).map(|it| it.info.hash()).collect();
    let closest = |key: &Hash| {
        let target = routing_key(key, net.now);
        floodfills.iter().min_by_key(|it| target.distance(it)) == Some(router)
    };
    std::iter::repeat_with(Keys::destination).find(|keys| closest(&keys.public().hash())).unwrap()
}

/// Sends cloves to a destination as a peer of its own would, into one of its leases.
fn write_to(net: &mut Net, sessions: &mut Sessions, to: &Hash, cloves: &[Clove]) {
    let now = seconds(net.now);
    let raw = |entry: &Entry| match entry {
        Entry::LeaseSet(raw) => LeaseSet::parse(raw, now).ok(),
        _ => None,
    };
    let sets = net.relays.values().filter_map(|relay| relay.stored.get(to).and_then(raw));
    let set = sets.max_by_key(|set| set.published).unwrap();
    let garlic = sessions.encrypt(&set.x25519.unwrap(), cloves, net.now).unwrap();
    let garlic = net.message(Body::Garlic(garlic));
    let from = *net.relays.keys().next().unwrap();
    net.enter_tunnel(from, set.leases[0].gateway, set.leases[0].tunnel, &garlic);
}

/// What a core sends when `from` sends it a message over a link.
fn provoke(net: &mut Net, core: usize, from: Hash, message: Message) -> Vec<(Hash, Message)> {
    let now = net.now;
    let core = &mut net.cores[core].1;
    core.take_actions();
    core.receive(from, message, now);
    let sent = core.take_actions().into_iter().filter_map(|action| match action {
        Action::Send(to, message, _) => Some((to, message)),
        _ => None,
    });
    sent.collect()
}

fn lookup(net: &Net, key: Hash, reply_to: (Hash, Option<u32>)) -> Message {
    let kind = LookupKind::Router;
    net.message(Body::Lookup(Lookup { key, reply_to, kind, excluded: vec![], encrypt: None }))
}

/// A build whose only hop is a core.
fn build_for(net: &Net, core: usize, back_to: Hash) -> Build {
    let info = net.cores[core].1.router_info();
    let hop = Hop { router: info.hash(), key: *info.identity().x25519().unwrap() };
    Build::new(&[hop], Direction::Inbound { us: back_to, tunnel: 666 }, seconds(net.now)).unwrap()
}

#[test]
fn test_a_router_info_sent_down_a_lease_does_not_mark_the_router_behind_it() {
    let mut net = Net::new(60, 1, 60);
    let site = open(&mut net, 0);
    net.run(20, |_| false);
    let lease = lease(&net, &site.hash());
    // A floodfill, so that it would also be named as one close to its own hash.
    let marker = describe(&Keys::router(), 190, "XfR");
    let from = *net.relays.keys().find(|router| **router != lease.gateway).unwrap();
    let store = net.message(Body::Store(Store::router(&marker, None).unwrap()));
    net.enter_tunnel(from, lease.gateway, lease.tunnel, &store);
    // And over a link, which shows nothing by itself but would fill the NetDB.
    let us = net.cores[0].0;
    let peer = net.linked(0)[0];
    net.send(peer, us, &store);
    net.run(5, |_| false);
    assert!(net.cores[0].1.netdb.get(&marker.hash()).is_none());
}

#[test]
fn test_a_router_tells_us_only_about_itself() {
    let mut net = Net::new(60, 1, 10);
    let strangers: Vec<RouterInfo> = (0..2).map(|n| describe(&Keys::router(), 200 + n, "PR")).collect();
    let [one, other] = &strangers[..] else { unreachable!() };
    let now = net.now;
    let core = &mut net.cores[0].1;
    core.info_received(one.hash(), other.as_bytes(), now);
    core.info_received(one.hash(), &[1, 2, 3], now);
    assert!(core.netdb.get(&other.hash()).is_none());
    core.info_received(one.hash(), one.as_bytes(), now);
    assert!(core.netdb.get(&one.hash()).is_some());
}

#[test]
fn test_a_floodfill_cannot_make_whoever_asked_it_answer_a_build() {
    let mut net = Net::new(60, 1, 60);
    let site = open(&mut net, 0);
    let spy = *net.relays.keys().next().unwrap();
    net.forged_build = Some(build_for(&net, 0, spy).records);
    let count = |net: &Net| {
        let transit = net.cores[0].1.counters().transit;
        transit.accepted + transit.refused
    };
    let before = count(&net);
    let unknown = Keys::destination();
    let _answer = dial(&mut net, &site, unknown.public());
    net.run(10, |_| false);
    assert!(net.lease_lookups[&unknown.public().hash()] > 0);
    assert_eq!(count(&net), before);
}

#[test]
fn test_the_endpoint_of_a_tunnel_cannot_tell_who_built_it() {
    let mut net = Net::new(60, 2, 60);
    assert!(net.run(120, |net| net.cores.iter().all(|(_, core)| core.ready())));
    net.held_replies = Some(vec![]);
    let (inbound, _incoming) = mpsc::channel(4);
    let (ready, _ready) = oneshot::channel();
    let now = net.now;
    net.cores[0].1.open_client(Keys::destination(), SETTINGS, inbound, ready, now);
    assert!(net.run(20, |net| !net.held_replies.as_ref().unwrap().is_empty()));
    let id = net.held_replies.as_ref().unwrap()[0];
    for core in 0..2 {
        let peers = net.linked(core);
        let records = build_for(&net, core, peers[1]).records;
        let request = Message { id, ..net.message(Body::ShortBuild(records)) };
        let sent = provoke(&mut net, core, peers[0], request);
        let answered =
            sent.iter().any(|(to, sent)| *to == peers[1] && matches!(sent.body, Body::ShortBuild(_)));
        assert!(answered, "core {core} kept silent");
    }
}

#[test]
fn test_destinations_of_one_router_do_not_share_lease_sets() {
    let mut net = Net::new(60, 2, 60);
    let (a, b, peer) = (open(&mut net, 0), open(&mut net, 0), open(&mut net, 1));
    // The peer talks to A only, and hands it its lease set.
    connect(&mut net, &peer, a.keys.public()).unwrap();
    net.run(5, |_| false);
    // Then B has to ask for it like any router would.
    let lookups = |net: &Net, key: &Hash| net.lease_lookups.get(key).copied().unwrap_or(0);
    let before = lookups(&net, &peer.hash());
    connect(&mut net, &b, peer.keys.public()).unwrap();
    assert!(lookups(&net, &peer.hash()) > before);
    // One that comes over a link is nobody's.
    let other = Keys::destination();
    let key = other.public().hash();
    let leases = [lease(&net, &peer.hash())];
    let set = LeaseSet::create(&other, KeyPair::generate().public(), &leases, seconds(net.now)).unwrap();
    let store = Store { key, reply: None, entry: Entry::LeaseSet(set.as_bytes().to_vec()) };
    let (from, us) = (net.linked(0)[0], net.cores[0].0);
    let store = net.message(Body::Store(store));
    net.send(from, us, &store);
    net.run(1, |_| false);
    let _answer = dial(&mut net, &b, other.public());
    net.run(2, |_| false);
    assert!(lookups(&net, &key) > 0);
}

#[test]
fn test_a_name_that_was_looked_up_serves_one_destination_without_another_search() {
    // At once, a second floodfill's answer may still be on its way; it must not serve B either.
    for pause in [0, 0, 0, 0, 5] {
        let mut net = Net::new(60, 2, 60);
        let (a, b, peer) = (open(&mut net, 0), open(&mut net, 0), open(&mut net, 1));
        let (reply, answer) = oneshot::channel();
        let now = net.now;
        net.cores[0].1.resolve(peer.hash(), reply, now);
        wait(&mut net, 60, answer).unwrap();
        net.run(pause, |_| false);
        let asked = net.lease_lookups[&peer.hash()];
        connect(&mut net, &a, peer.keys.public()).unwrap();
        assert!(pause == 0 || net.lease_lookups[&peer.hash()] == asked);
        net.run(5, |_| false);
        let asked = net.lease_lookups[&peer.hash()];
        connect(&mut net, &b, peer.keys.public()).unwrap();
        assert!(net.lease_lookups[&peer.hash()] > asked);
    }
}

#[test]
fn test_routers_named_in_lookups_do_not_become_hops_next_to_us() {
    let mut net = Net::new(60, 1, 60);
    assert!(net.run(60, |net| net.cores[0].1.ready()));
    let us = net.cores[0].0;
    let senders = net.linked(0);
    let named: Vec<Hash> =
        net.relays.keys().filter(|router| !net.cores[0].1.is_linked(router)).take(40).copied().collect();
    assert!(named.len() == 40 && senders.len() >= 4);
    for (at, router) in named.iter().enumerate() {
        let ask = lookup(&net, us, (*router, Some(5)));
        net.send(senders[at / 10], us, &ask);
    }
    net.run(2, |_| false);
    // They got their answer, over links that we opened, but none of those counts as chosen.
    let linked = |net: &Net| named.iter().all(|router| net.cores[0].1.is_linked(router));
    assert!(linked(&net));
    let _sites = [open(&mut net, 0), open(&mut net, 0), open(&mut net, 0)];
    net.run(20, |_| false);
    let hops = net.relays.iter().filter(|(_, relay)| relay.leads_to(&us)).map(|(router, _)| *router);
    let hops: HashSet<Hash> = hops.collect();
    assert!(!hops.is_empty() && linked(&net));
    assert!(named.iter().all(|router| !hops.contains(router)));
}

#[test]
fn test_made_up_routers_do_not_push_out_those_that_served_us() {
    let mut netdb = i2p::netdb::NetDb::default();
    let now = u64::from(common::NOW) * 1000;
    let make = |number: usize, at: u64| {
        let info = describe(&Keys::router(), number, "XfR");
        RouterInfo::create(&Keys::router(), at, info.addresses(), info.options()).unwrap()
    };
    let honest: Vec<Hash> = (0..4000)
        .map(|number| {
            let info = make(number, now - 600_000);
            assert!(netdb.add(info.clone(), now));
            if number < 100 {
                netdb.succeeded(&info.hash());
            }
            info.hash()
        })
        .collect();
    assert!((0..200).all(|number| netdb.add(make(number, now), now)));
    assert_eq!(netdb.len(), 4000);
    let left = |routers: &[Hash]| routers.iter().filter(|router| netdb.get(router).is_some()).count();
    assert_eq!((left(&honest[..100]), left(&honest[100..])), (100, 3700));
}

#[test]
fn test_the_list_of_banned_routers_has_an_end() {
    let mut netdb = i2p::netdb::NetDb::default();
    let router = |number: u32| {
        let mut hash = [0; 32];
        hash[..4].copy_from_slice(&number.to_be_bytes());
        Hash(hash)
    };
    (0..5000).for_each(|number| netdb.ban(router(number), 1_000_000 + u64::from(number)));
    let banned: Vec<u32> = (0..5000).filter(|number| netdb.banned(&router(*number), 0)).collect();
    assert_eq!((banned.len(), banned[0]), (4000, 1000), "the ban that ends soonest goes first");
}

#[test]
fn test_a_floodfill_that_names_a_destination_as_a_router_does_not_block_it() {
    let mut net = Net::new(100, 2, 60);
    let (site, to) = (open(&mut net, 0), open(&mut net, 1));
    net.named_by_all = Some(to.hash());
    net.run(15, |_| false);
    let start = net.now;
    connect(&mut net, &site, to.keys.public()).unwrap();
    assert!(net.now - start < 15_000, "{} ms", net.now - start);
}

#[test]
fn test_a_search_that_has_asked_everybody_ends() {
    let mut net = Net::new(100, 1, 100);
    let site = open(&mut net, 0);
    net.run(30, |_| false);
    let start = net.now;
    assert!(matches!(connect(&mut net, &site, Keys::destination().public()), Err(Error::Network(_))));
    assert!(net.now - start < 30_000, "{} ms", net.now - start);
}

#[test]
fn test_a_floodfill_named_in_a_search_serves_that_one_only() {
    for known in [false, true] {
        let mut net = Net::new(60, 1, 60);
        let secret = Keys::router();
        let info = describe(&secret, 300, "XfR");
        let hash = net.add_relay(secret, info.clone());
        net.secret = Some((hash, true));
        let (a, b) = (open(&mut net, 0), open(&mut net, 0));
        if known {
            let now = net.now;
            assert!(net.cores[0].1.netdb.add(info, now));
        }
        // A looks for somebody near the secret floodfill, and the others name that one.
        let keys = [(); 3].map(|()| keys_near(&net, &hash));
        let _first = dial(&mut net, &a, keys[0].public());
        net.run(20, |_| false);
        // It is of use to A, and the one that named it cannot tell whether we knew it before.
        assert!(net.relays[&hash].lease_lookups > 0);
        assert!(net.router_lookups.get(&hash).is_some_and(|count| *count > 0), "known: {known}");
        if known {
            continue;
        }
        // Neither the router nor B uses it, and A not for anybody else: whoever planted it would
        // see whom A looks for.
        assert!(net.cores[0].1.netdb.get(&hash).is_none());
        net.secret = Some((hash, false));
        let asked = net.relays[&hash].lease_lookups;
        for (site, keys) in [(&b, &keys[1]), (&a, &keys[2])] {
            let _answer = dial(&mut net, site, keys.public());
            net.run(20, |_| false);
            assert!(net.lease_lookups[&keys.public().hash()] > 0);
            assert_eq!(net.relays[&hash].lease_lookups, asked);
        }
    }
}

#[test]
fn test_a_peer_cannot_make_other_destinations_forget_lease_sets() {
    let mut net = Net::new(60, 2, 60);
    let (a, b, peer) = (open(&mut net, 0), open(&mut net, 0), open(&mut net, 1));
    connect(&mut net, &b, peer.keys.public()).unwrap();
    net.run(5, |_| false);
    // Two thousand lease sets of its own, all with the key of its session.
    let keys = KeyPair::generate();
    let public = *keys.public();
    let mut sessions = Sessions::new(keys);
    let mut leases = [lease(&net, &peer.hash())];
    leases[0].expires += 300; // Those that expire first are forgotten first.
    let set = |net: &Net, keys: &Keys, key: &[u8; 32]| {
        let set = LeaseSet::create(keys, key, &leases, seconds(net.now)).unwrap();
        let entry = Entry::LeaseSet(set.as_bytes().to_vec());
        Clove::local(net.message(Body::Store(Store { key: keys.public().hash(), reply: None, entry })))
    };
    for _ in 0..205 {
        let cloves: Vec<Clove> = (0..10).map(|_| set(&net, &Keys::destination(), &public)).collect();
        write_to(&mut net, &mut sessions, &a.hash(), &cloves);
        net.run(1, |_| false);
    }
    let asked = net.lease_lookups[&peer.hash()];
    connect(&mut net, &b, peer.keys.public()).unwrap();
    assert_eq!(net.lease_lookups[&peer.hash()], asked);
    // Those of others it cannot hand out at all, only its own.
    let (own, other) = (Keys::destination(), Keys::destination());
    let cloves = [set(&net, &own, &public), set(&net, &other, KeyPair::generate().public())];
    write_to(&mut net, &mut sessions, &a.hash(), &cloves);
    net.run(3, |_| false);
    for (keys, looked_up) in [(own, false), (other, true)] {
        let _answer = dial(&mut net, &a, keys.public());
        net.run(3, |_| false);
        assert_eq!(net.lease_lookups.contains_key(&keys.public().hash()), looked_up);
    }
}
