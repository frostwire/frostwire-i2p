// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Whole routers on a network in memory: tunnels, the NetDB, destinations and streams.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::collections::HashSet;
use std::sync::atomic::Ordering;

use common::net::Net;
use i2p::core::{ClientId, ClientSettings, Sink, StreamHandle};
use i2p::data::{Destination, Hash, Keys, Lease, LeaseSet, Mapping};
use i2p::i2np::Entry;
use i2p::{Error, Result};
use tokio::sync::{mpsc, oneshot};

const SETTINGS: ClientSettings = ClientSettings { quantity: 2, length: 3 };

/// A destination on one of the cores.
struct Site {
    core: usize,
    client: ClientId,
    keys: Keys,
    incoming: mpsc::Receiver<StreamHandle>,
}

/// Waits for an answer while the network runs.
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
    Site { core, client, keys, incoming }
}

fn connect(net: &mut Net, from: &Site, to: &Destination) -> Result<StreamHandle> {
    let (reply, answer) = oneshot::channel();
    let now = net.now;
    net.cores[from.core].1.connect_stream(from.client, to.clone(), reply, now);
    wait(net, 120, answer)
}

/// Writes as a well-behaved user: only with permits.
fn write(net: &mut Net, core: usize, stream: &StreamHandle, data: &[u8]) {
    for piece in data.chunks(20_000) {
        let mut sent = false;
        net.run(600, |net| {
            if let Ok(permits) = stream.permits.try_acquire_many(piece.len() as u32) {
                permits.forget();
                let now = net.now;
                net.cores[core].1.write(stream.client, stream.id, piece, now);
                sent = true;
            }
            sent
        });
        assert!(sent, "the window never opened");
    }
}

/// Reads until the end or until nothing has come for a while.
fn read(net: &mut Net, stream: &mut StreamHandle, seconds: u64) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    let mut ended = false;
    net.run(seconds, |_| {
        loop {
            match stream.incoming.try_recv() {
                Ok(piece) => {
                    stream.buffered.fetch_sub(piece.len(), Ordering::AcqRel);
                    data.extend(piece);
                }
                Err(mpsc::error::TryRecvError::Empty) => return false,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    ended = true;
                    return true;
                }
            }
        }
    });
    (data, ended)
}

#[test]
fn test_changed_introducers_reach_floodfills_even_when_caps_stay_the_same() {
    use i2p::core::Core;
    use i2p::data::{Address, Mapping, RouterInfo};
    use i2p::i2np::unpack_router;
    use i2p::netdb::NetDb;
    let mut net = Net::new(60, 0, 0);
    let keys = Keys::router();
    let describe = |tag: &str, now| {
        let options = Mapping::of(&[("caps", "MU"), ("netId", "2"), ("router.version", "0.9.71")]);
        let address = Address {
            cost: 11,
            style: "SSU2".to_owned(),
            options: Mapping::of(&[("itag0", tag), ("caps", "4"), ("v", "2")]),
        };
        RouterInfo::create(&keys, now, &[address], &options).unwrap()
    };
    let info = describe("123", net.now);
    let hash = info.hash();
    let mut db = NetDb::new(hash);
    for relay in net.relays.values() {
        db.add(relay.info.clone(), net.now);
    }
    net.cores.push((hash, Core::new(keys.clone(), info, db, net.now)));
    let stored = |net: &Net, expected: &str| {
        net.relays.values().any(|relay| {
            let Some(Entry::Router(raw)) = relay.stored.get(&hash) else { return false };
            let info = unpack_router(raw).unwrap();
            info.addresses()[0].options.get("itag0") == Some(expected)
        })
    };
    assert!(net.run(60, |net| stored(net, "123")));
    net.cores[0].1.set_info(describe("456", net.now));
    assert!(!net.run(15, |net| stored(net, "456")));
    net.cores[0].1.set_info(describe("789", net.now));
    assert!(net.run(75, |net| stored(net, "789")));
}

#[test]
fn test_our_router_info_reaches_the_floodfills_closest_to_it_and_they_confirm() {
    let mut net = Net::new(80, 1, 40);
    let hash = net.cores[0].0;
    // Where it belongs today: the floodfills closest to its routing key, which floodfills fill
    // among themselves only when a store asks for a reply.
    let target = i2p::netdb::routing_key(&hash, net.now);
    let mut floodfills: Vec<Hash> =
        net.relays.iter().filter(|(_, relay)| relay.info.is_floodfill()).map(|(hash, _)| *hash).collect();
    floodfills.sort_by_key(|floodfill| target.distance(floodfill));
    let closest = floodfills[..4].to_vec();
    let everywhere =
        |net: &mut Net| closest.iter().all(|floodfill| net.relays[floodfill].stored.contains_key(&hash));
    assert!(net.run(120, everywhere), "{:?}", net.cores[0].1.counters());
    net.run(5, |_| false); // The confirmations are still on their way.
    let counters = net.cores[0].1.counters();
    assert!(counters.info_stores_confirmed >= 4, "{counters:?}");
    assert!(counters.info_stores_sent <= 10, "{counters:?}");
}

#[test]
fn test_a_router_builds_tunnels_tests_them_and_learns_the_network() {
    let mut net = Net::new(80, 1, 40);
    assert!(net.run(20, |net| net.cores[0].1.ready()), "no tunnels");
    net.run(300, |_| false);
    // It knew about 20 of the 40 that are no floodfills, the kind that exploring brings. How soon
    // it finds more varies: one run in 200 needs more than these 300 rounds.
    let explored = |net: &mut Net| {
        let counters = net.cores[0].1.counters();
        counters.routers - counters.floodfills > 25
    };
    assert!(net.run(900, explored), "{:?}", net.cores[0].1.counters());
    let counters = net.cores[0].1.counters();
    assert!(counters.tunnels.inbound >= 2 && counters.tunnels.outbound >= 2, "{counters:?}");
    assert!(counters.tunnels.tests_passed > 10 && counters.tunnels.tests_failed == 0, "{counters:?}");
    // Past the lifetime of the first tunnels there are still some.
    for _ in 0..20 {
        net.run(60, |_| false);
        assert!(net.cores[0].1.ready(), "{:?}", net.cores[0].1.counters());
    }
}

#[test]
fn test_two_destinations_exchange_data_both_ways_and_close() {
    let mut net = Net::new(60, 2, 60);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let mut stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let mut other = bob.incoming.try_recv().unwrap();
    assert_eq!(other.peer, *alice.keys.public());
    let (up, down): (Vec<u8>, Vec<u8>) =
        ((0..50_000_u32).map(|at| at as u8).collect(), (0..700_000_u32).map(|at| (at / 3) as u8).collect());
    write(&mut net, 0, &stream, &up);
    let (got, ended) = read(&mut net, &mut other, 60);
    assert!(got == up && !ended);
    // More than fits in flight, so the reader and the writer take turns.
    let mut got = Vec::new();
    for piece in down.chunks(100_000) {
        write(&mut net, 1, &other, piece);
        got.extend(read(&mut net, &mut stream, 2).0);
    }
    let now = net.now;
    net.cores[1].1.close_stream(other.client, other.id, now);
    let (rest, ended) = read(&mut net, &mut stream, 300);
    got.extend(rest);
    assert!(got == down && ended, "{} of {}", got.len(), down.len());
    assert!(!stream.broken.load(Ordering::Acquire));
    let now = net.now;
    net.cores[0].1.close_stream(stream.client, stream.id, now);
    assert!(net.run(120, |net| net.cores.iter().all(|(_, core)| core.counters().streams == 0)));
}

#[test]
fn test_a_stream_survives_losses_and_the_end_of_its_tunnels() {
    let mut net = Net::new(60, 2, 60);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let mut stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let other = bob.incoming.try_recv().unwrap();
    net.loss = 5;
    // Longer than any tunnel lives.
    for round in 0..13_u8 {
        write(&mut net, 1, &other, &[round; 5000]);
        let (got, ended) = read(&mut net, &mut stream, 60);
        assert!(got == [round; 5000] && !ended, "round {round}: {} bytes", got.len());
    }
}

/// Seen on the live network: both ends wrote into tunnels that were long gone, because the lease
/// sets with the new ones travelled the same way.
#[test]
fn test_a_stream_survives_when_both_ends_lose_all_tunnels_at_once() {
    let mut net = Net::new(60, 2, 60);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let mut stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let mut other = bob.incoming.try_recv().unwrap();
    net.break_tunnels();
    write(&mut net, 0, &stream, &[1; 5000]);
    write(&mut net, 1, &other, &[2; 5000]);
    // Two failed tests of 20 s each, then new tunnels and lease sets: 92 s. The old leases would
    // last 600 s, and routers blamed for our own broken tunnels even longer.
    let start = net.now;
    let (mut up, mut down) = (Vec::new(), Vec::new());
    while up.len() < 5000 || down.len() < 5000 {
        up.extend(read(&mut net, &mut other, 1).0);
        down.extend(read(&mut net, &mut stream, 1).0);
        assert!(net.now - start < 120_000, "{} and {} bytes", up.len(), down.len());
    }
    assert!(up == [1; 5000] && down == [2; 5000]);
}

#[test]
fn test_a_destination_remembers_a_limited_number_of_peers() {
    let mut net = Net::new(60, 2, 60);
    let start = net.now;
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let mut other = bob.incoming.try_recv().unwrap();

    let path = |net: &Net| {
        let prefix = format!("S,{},{},", stream.client, stream.id);
        let trace = net.cores[0].1.trace();
        let line = trace.iter().find(|line| line.starts_with(&prefix)).unwrap();
        let fields: Vec<_> = line.split(',').collect();
        (fields[17].parse::<u32>().unwrap(), fields[18].parse::<u32>().unwrap())
    };
    let (tunnel, lease) = path(&net);
    assert!(tunnel != 0 && lease != 0);
    net.run(2, |_| false); // Make Bob older than all the cancelled dials.
    for batch in 1..=9 {
        for _ in 0..512 {
            let (reply, answer) = oneshot::channel();
            let to = Keys::destination().public().clone();
            net.cores[0].1.connect_stream(alice.client, to, reply, net.now);
            // The opening packet is queued. Cancel the dial before the next poll.
            drop(answer);
        }
        let trace = net.cores[0].1.trace();
        let line = trace.iter().find(|line| line.starts_with("D,")).unwrap();
        let peers = line.rsplit(',').next().unwrap().parse::<usize>().unwrap();
        assert_eq!(peers, (1 + batch * 512).min(4096));
        net.run(1, |_| false);
    }

    // Writing could recreate an evicted peer.
    assert_eq!(path(&net), (tunnel, lease));
    write(&mut net, 0, &stream, b"still here");
    assert_eq!(read(&mut net, &mut other, 30).0, b"still here");
    assert!(net.now - start < 600_000);
}

/// Speed is judged by these numbers, so they have to be right.
#[test]
fn test_a_trace_tells_what_streams_and_tunnels_do() {
    let mut net = Net::new(60, 2, 60);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let mut stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let other = bob.incoming.try_recv().unwrap();
    write(&mut net, 1, &other, &vec![7; 60_000]);
    assert_eq!(read(&mut net, &mut stream, 60).0.len(), 60_000);
    // Tunnels are tested every 45 s.
    net.run(100, |_| false);
    let lines = |net: &Net, core: usize, kind: &str| -> Vec<Vec<String>> {
        let lines = net.cores[core].1.trace();
        let split = lines.iter().map(|line| line.split(',').map(str::to_owned).collect::<Vec<_>>());
        split.filter(|fields| fields[0] == kind).collect()
    };
    let streams = lines(&net, 1, "S");
    assert_eq!(streams.len(), 1);
    let sender = &streams[0];
    assert_eq!((sender.len(), &*sender[3]), (20, &alice.keys.public().hash().b32()[..6]));
    let number = |at: usize| sender[at].parse::<f64>().unwrap();
    // Nothing is in flight or unsent, and everything was acknowledged after a round trip.
    assert!(number(6) == 0.0 && number(7) == 0.0 && number(8) > 0.0, "{sender:?}");
    assert!(number(11) >= 34.0 && number(16) >= 60_000.0, "{sender:?}");
    // It writes into a tunnel that the other router reads from, through one of its own.
    let (here, there) = (lines(&net, 1, "T"), lines(&net, 0, "T"));
    assert!(there.iter().any(|tunnel| tunnel[2] == "in" && tunnel[3] == sender[18]), "{sender:?} {there:?}");
    assert!(here.iter().any(|tunnel| tunnel[2] == "out" && tunnel[3] == sender[17]), "{sender:?} {here:?}");
    let tested = here.iter().filter(|tunnel| tunnel[4].parse::<u64>().is_ok_and(|delay| delay > 0));
    assert!(tested.count() > 3, "{here:?}");
    // Every message to it could be read.
    let messages = lines(&net, 1, "D");
    assert!(messages.len() == 1 && messages[0][2].parse::<u64>().unwrap() > 10, "{messages:?}");
    assert_eq!(messages[0][3], "0");
}

#[test]
fn test_names_resolve_and_unknown_ones_fail() {
    let mut net = Net::new(60, 2, 60);
    let bob = open(&mut net, 1);
    assert!(net.run(60, |net| net.cores[0].1.ready()));
    let ask = |net: &mut Net, key: Hash| {
        let (reply, answer) = oneshot::channel();
        let now = net.now;
        net.cores[0].1.resolve(key, reply, now);
        wait(net, 100, answer)
    };
    assert_eq!(ask(&mut net, bob.keys.public().hash()).unwrap(), *bob.keys.public());
    // The second time the answer is at hand.
    assert_eq!(ask(&mut net, bob.keys.public().hash()).unwrap(), *bob.keys.public());
    assert!(matches!(ask(&mut net, Hash([9; 32])), Err(Error::Network(_))));
    let alice = open(&mut net, 0);
    let nobody = Keys::destination();
    assert!(matches!(connect(&mut net, &alice, nobody.public()), Err(Error::Network(_))));
}

/// Seen on the live network: the first builds of a session got lost, and it did not try others for
/// 15 s. By then libtorrent had missed its tracker twice, and it waited another minute.
#[test]
fn test_a_session_opens_soon_although_its_first_builds_got_lost() {
    for _ in 0..10 {
        let mut net = Net::new(60, 1, 60);
        assert!(net.run(60, |net| net.cores[0].1.ready()));
        net.run(20, |_| false);
        let (inbound, _incoming) = mpsc::channel(8);
        let (ready, mut is_ready) = oneshot::channel();
        let now = net.now;
        net.loss = 1000;
        net.cores[0].1.open_client(Keys::destination(), SETTINGS, inbound, ready, now);
        net.run(2, |_| false);
        net.loss = 0;
        assert!(net.run(10, |_| is_ready.try_recv().is_ok()), "still waiting for lost builds");
    }
}

/// Seen on the live network: a session took 13 s to open because the first two floodfills did not
/// confirm its lease set.
#[test]
fn test_a_session_opens_soon_although_two_floodfills_keep_silent() {
    for _ in 0..10 {
        let mut net = Net::new(60, 1, 60);
        assert!(net.run(60, |net| net.cores[0].1.ready()));
        net.run(20, |_| false);
        net.lost_stores = 2;
        let start = net.now;
        open(&mut net, 0);
        assert_eq!(net.lost_stores, 0);
        assert!(net.now - start < 11_000, "{} ms", net.now - start);
    }
}

/// Seen on the live network: a client with 19 torrents asked their tracker about all of them at
/// once, and hardly any of the streams opened.
#[test]
fn test_many_streams_to_one_destination_open_at_once() {
    for _ in 0..5 {
        let mut net = Net::new(60, 2, 60);
        let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
        let start = net.now;
        let mut opening: Vec<_> = (0..40)
            .map(|_| {
                let (reply, answer) = oneshot::channel();
                net.cores[0].1.connect_stream(alice.client, bob.keys.public().clone(), reply, start);
                answer
            })
            .collect();
        let mut open = Vec::new();
        net.run(60, |_| {
            while bob.incoming.try_recv().is_ok() {}
            opening.retain_mut(|answer| match answer.try_recv() {
                Ok(stream) => {
                    open.push(stream.unwrap());
                    false
                }
                Err(_) => true,
            });
            opening.is_empty()
        });
        assert!(opening.is_empty(), "{} of 40 still wait", opening.len());
        assert!(net.now - start < 4_000, "{} ms", net.now - start);
    }
}

/// Seen on the live network: a client could not find its tracker for eight minutes, because the
/// floodfills that had missed one question were not asked again.
#[test]
fn test_a_name_is_found_soon_after_a_lookup_failed() {
    // Everything gets lost for a while, or only the floodfills that know the answer are busy.
    for all in [true, false] {
        let mut net = Net::new(60, 2, 60);
        let bob = open(&mut net, 1);
        assert!(net.run(60, |net| net.cores[0].1.ready()));
        let ask = |net: &mut Net| {
            let (reply, answer) = oneshot::channel();
            let now = net.now;
            net.cores[0].1.resolve(bob.keys.public().hash(), reply, now);
            wait(net, 100, answer)
        };
        let disturb = |net: &mut Net, on: bool| {
            if all {
                net.loss = if on { 1000 } else { 0 };
            } else {
                net.deafen(&bob.keys.public().hash(), on);
            }
        };
        disturb(&mut net, true);
        assert!(ask(&mut net).is_err());
        disturb(&mut net, false);
        net.run(45, |_| false);
        assert_eq!(ask(&mut net).unwrap(), *bob.keys.public(), "everything lost: {all}");
    }
}

/// Seen on the live network: libtorrent asks for one name at a time, and each peer that was gone
/// held up all others, the tracker included, for a minute.
#[test]
fn test_a_name_that_nobody_knows_does_not_hold_up_others_for_long() {
    let mut net = Net::new(60, 1, 60);
    assert!(net.run(60, |net| net.cores[0].1.ready()));
    let gone = Keys::destination().public().hash();
    net.deafen(&gone, true);
    let ask = |net: &mut Net| {
        let (reply, answer) = oneshot::channel();
        let start = net.now;
        net.cores[0].1.resolve(gone, reply, start);
        assert!(matches!(wait(net, 100, answer), Err(Error::Network(_))));
        net.now - start
    };
    let first = ask(&mut net);
    assert!(first <= 7_500, "{first} ms");
    // Several torrents often have the same peer, and ask for it one after the other.
    for (pause, limit) in [(0, 50), (20, 50), (120, 3_500), (0, 50)] {
        net.run(pause, |_| false);
        let again = ask(&mut net);
        assert!(again <= limit, "{again} ms, {pause} s later");
    }
}

/// A hash always stands for the same destination, so one answer is enough.
#[test]
fn test_a_name_stays_known_after_its_lease_set_ran_out() {
    let mut net = Net::new(60, 2, 60);
    let bob = open(&mut net, 1);
    assert!(net.run(60, |net| net.cores[0].1.ready()));
    let ask = |net: &mut Net, seconds: u64| {
        let (reply, answer) = oneshot::channel();
        let now = net.now;
        net.cores[0].1.resolve(bob.keys.public().hash(), reply, now);
        wait(net, seconds, answer)
    };
    assert_eq!(ask(&mut net, 100).unwrap(), *bob.keys.public());
    net.cores[1].1.close_client(bob.client);
    net.run(900, |_| false);
    assert_eq!(ask(&mut net, 1).unwrap(), *bob.keys.public());
}

#[test]
fn test_routers_that_refuse_or_ignore_us_are_avoided() {
    let mut net = Net::new(80, 1, 80);
    for (at, relay) in net.relays.values_mut().enumerate() {
        relay.code = if at % 4 == 0 { 30 } else { 0 };
        relay.deaf = at % 4 == 1;
    }
    let unreachable: Vec<Hash> = net.relays.keys().copied().take(10).collect();
    net.unreachable.extend(unreachable);
    assert!(net.run(200, |net| net.cores[0].1.ready()), "{:?}", net.cores[0].1.counters());
    net.run(600, |_| false);
    let early = net.cores[0].1.counters().tunnels;

    net.run(21_600, |_| false);
    let late = net.cores[0].1.counters().tunnels;
    let rate = |built: u64, asked: u64| built * 100 / asked.max(1);
    let (before, after) =
        (rate(early.built, early.asked), rate(late.built - early.built, late.asked - early.asked));
    // Half of all routers are useless here, so picking blindly would build one tunnel in five.
    assert!(after > 35 && late.refused > 0 && late.lost > 0, "{before}% then {after}%: {late:?}");
}

#[test]
fn test_lost_links_take_their_tunnels_along_and_are_replaced() {
    let mut net = Net::new(60, 1, 60);
    assert!(net.run(30, |net| net.cores[0].1.ready()));
    for router in net.linked(0) {
        net.cut(0, router);
    }
    assert!(!net.cores[0].1.ready());
    assert!(net.run(60, |net| net.cores[0].1.ready()));
}

#[test]
fn test_closing_a_destination_ends_its_streams_and_tunnels() {
    let mut net = Net::new(60, 2, 60);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let mut stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let _other = bob.incoming.try_recv().unwrap();
    net.cores[1].1.close_client(bob.client);
    assert_eq!(net.cores[1].1.counters().clients, 0);
    let (_, ended) = read(&mut net, &mut stream, 30);
    assert!(ended && stream.broken.load(Ordering::Acquire), "the reset reached the other side");
    net.cores[0].1.stop();
    assert!(net.cores[0].1.counters().clients == 0 && net.cores[0].1.counters().links == 0);
}

/// Seen on the live network: a new router could not find a destination that was online.
#[test]
fn test_a_router_that_knows_few_others_finds_what_only_four_floodfills_have() {
    let mut net = Net::new(1000, 1, 40);
    assert!(net.run(60, |net| net.cores[0].1.ready()));
    let mut answers = Vec::new();
    for _ in 0..12 {
        let keys = Keys::destination();
        let seconds = (net.now / 1000) as u32;
        let lease = Lease { gateway: Hash([1; 32]), tunnel: 1, expires: seconds + 600 };
        let set = LeaseSet::create(&keys, &[9; 32], &[lease], seconds).unwrap();
        net.publish(set.hash(), &Entry::LeaseSet(set.as_bytes().to_vec()));
        let (reply, answer) = oneshot::channel();
        let now = net.now;
        net.cores[0].1.resolve(set.hash(), reply, now);
        answers.push(answer);
    }
    net.run(30, |_| false);
    let found =
        answers.iter_mut().map(oneshot::Receiver::try_recv).filter(|got| matches!(got, Ok(Ok(_)))).count();
    assert_eq!(found, 12, "of 12 within 30 seconds");
}

#[test]
fn test_a_router_keeps_exploring_while_it_knows_fewer_than_3000_routers() {
    let mut net = Net::new(80, 1, 40);
    // 2000 routers that take part in no tunnel, so that tunnels go on through the relays.
    let now = net.now;
    for number in 0..2000 {
        let info = common::net::describe(&Keys::router(), 1000 + number, "LU");
        assert!(net.cores[0].1.netdb.add(info, now));
    }
    assert!(net.run(60, |net| net.cores[0].1.ready()));
    // Exploring, or looking for floodfills while it knows few, which takes some of its turns.
    let explored = |net: &Net| net.relays.values().map(|relay| relay.explored + relay.sought).sum::<usize>();
    let before = explored(&net);
    // In its first hour a router explores every 30 seconds whatever it knows, as Java I2P does.
    assert!(net.run(200, |net| explored(net) >= before + 4), "explored {}", explored(&net) - before);
}

#[test]
fn test_a_router_that_knows_few_floodfills_looks_for_more() {
    let mut net = Net::new(400, 1, 30);
    let floodfills = |net: &Net| net.cores[0].1.counters().floodfills;
    let at_first = floodfills(&net);
    assert!(net.run(60, |net| net.cores[0].1.ready()));
    net.run(540, |_| false);
    // Exploring brings routers that are no floodfills; looking for floodfills brings floodfills.
    assert!(floodfills(&net) >= at_first + 20, "{at_first} then {}", floodfills(&net));
}

#[test]
fn test_exploratory_tunnels_have_the_lengths_java_i2p_gives_them() {
    let mut net = Net::new(80, 1, 40);
    let (mut inbound, mut outbound) = (HashSet::new(), HashSet::new());
    for _ in 0..60 {
        net.run(30, |_| false);
        for line in net.cores[0].1.trace() {
            let fields: Vec<&str> = line.split(',').collect();
            if fields[0] == "T" && fields[1] == "-" {
                let hops: usize = fields[7].parse().unwrap();
                if fields[2] == "in" {
                    inbound.insert(hops)
                } else {
                    outbound.insert(hops)
                };
            }
        }
    }
    // Inbound two hops, sometimes three; outbound three.
    assert_eq!(inbound, HashSet::from([2, 3]));
    assert_eq!(outbound, HashSet::from([3]));
}

#[test]
fn test_a_link_a_transport_needs_stays_open_however_idle() {
    let mut net = Net::new(60, 1, 60);
    assert!(net.run(30, |net| net.cores[0].1.ready()));
    // A router that no tunnel goes through: an introducer, say.
    let linked = net.linked(0);
    let introducer = *net.relays.keys().find(|hash| !linked.contains(hash)).unwrap();
    let now = net.now;
    assert!(net.cores[0].1.want_link(introducer, now));
    net.cores[0].1.keep_links(HashSet::from([introducer]));
    assert!(net.run(5, |net| net.linked(0).contains(&introducer)));
    net.run(10 * 60, |_| false);
    assert!(net.linked(0).contains(&introducer), "kept");
    net.cores[0].1.keep_links(HashSet::new());
    assert!(net.run(10 * 60, |net| !net.linked(0).contains(&introducer)), "idle, and closed");
}

#[test]
fn test_a_datagram_client_can_reach_more_than_256_peers_over_time() {
    let mut net = Net::new(40, 1, 40);
    let site = open(&mut net, 0);
    let (tx, _rx) = mpsc::channel(1);
    net.cores[0].1.subscribe(site.client, tx);
    for i in 1..=260u32 {
        let now = net.now;
        net.cores[0].1.send_payload(site.client, Hash::of(&i.to_be_bytes()), vec![0], now).unwrap();
        if i % 20 == 0 {
            net.run(40, |_| false);
        }
    }
}

/// Whoever gets everything, as I2CP clients do, has one limit for all it sends.
#[test]
fn test_streaming_packets_of_an_external_client_count_as_waiting() {
    let mut net = Net::new(40, 1, 40);
    let site = open(&mut net, 0);
    let (sender, _unused) = mpsc::channel(1);
    net.cores[0].1.subscribe(site.client, sender);
    let packet = i2p::streaming::wrap(b"stream", 1, 2).unwrap();
    let now = net.now;
    let core = &mut net.cores[0].1;
    let sent = (0..200u32)
        .filter(|i| core.send_payload(site.client, Hash::of(&i.to_be_bytes()), packet.clone(), now).is_ok())
        .count();
    assert_eq!(sent, 64);
}

/// A torrent client asks many peers for streams, most of them offline, and its DHT many more.
#[test]
fn test_streams_and_datagrams_of_one_destination_do_not_hold_each_other_up() {
    let mut net = Net::new(60, 2, 60);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let (sender, _unused) = mpsc::channel(1);
    let (receiver, mut arrived) = mpsc::channel(32);
    net.cores[0].1.add_listener(alice.client, 0, Sink::Packets(18, sender)).unwrap();
    net.cores[1].1.add_listener(bob.client, 0, Sink::Packets(18, receiver)).unwrap();
    let stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let mut other = bob.incoming.try_recv().unwrap();
    let now = net.now;
    let mut offline = Vec::new();
    for _ in 0..100 {
        let (reply, answer) = oneshot::channel();
        net.cores[0].1.connect_stream(alice.client, Keys::destination().public().clone(), reply, now);
        offline.push(answer);
    }
    let mut packet = i2p::streaming::wrap(b"dht", 1, 2).unwrap();
    packet[9] = 18;
    // The hundred openings that wait for lease sets are no datagrams.
    net.cores[0].1.send_payload(alice.client, bob.keys.public().hash(), packet.clone(), now).unwrap();
    assert!(net.run(30, |_| !arrived.is_empty()));
    assert_eq!(arrived.try_recv().unwrap(), packet);
    for i in 1..=300u32 {
        let now = net.now;
        net.cores[0].1.send_payload(alice.client, Hash::of(&i.to_be_bytes()), packet.clone(), now).unwrap();
        if i % 20 == 0 {
            net.run(40, |_| false);
        }
    }
    write(&mut net, 0, &stream, b"still open");
    assert_eq!(read(&mut net, &mut other, 60).0, b"still open");
}

#[test]
fn test_builds_ask_hops_for_bandwidth_as_java_i2p_does() {
    let mut net = Net::new(60, 2, 60);
    let (alice, mut bob) = (open(&mut net, 0), open(&mut net, 1));
    let stream = connect(&mut net, &alice, bob.keys.public()).unwrap();
    let mut other = bob.incoming.try_recv().unwrap();
    let requests = |net: &Net| -> Vec<(u8, Mapping)> {
        net.relays.values().flat_map(|relay| relay.requests.iter().cloned()).collect()
    };
    let kbps = |options: &Mapping, key: &str| options.get(key).map(|value| value.parse::<u64>().unwrap());
    // Every inbound gateway gets a limit, at least 20 KB/s plus up to 40%, and no other hop does.
    let seen = requests(&net);
    assert!(seen.iter().any(|(flags, _)| *flags == 0x80));
    for (flags, options) in &seen {
        if *flags == 0x80 {
            assert!(kbps(options, "l").is_some_and(|limit| limit >= 20), "{options:?}");
        } else {
            assert_eq!(options.get("l"), None);
        }
    }
    // Quiet pools ask for no bandwidth.
    assert!(seen.iter().all(|(_, options)| options.get("m").is_none()), "{seen:?}");
    assert!(net.cores[0].1.counters().tunnels.granted > 0, "the hops' grants are counted");
    // A client that carries over 7000 B/s per tunnel asks for about that: a minimum and a
    // requested bandwidth on each hop, the minimum lower.
    // Builds of a client pool come when its tunnels near their end, ten minutes on.
    let data = vec![9; 400_000];
    let mut busy = Vec::new();
    let until = net.now + 25 * 60_000;
    while net.now < until {
        write(&mut net, 0, &stream, &data);
        read(&mut net, &mut other, 2);
        busy = requests(&net).into_iter().filter(|(_, options)| options.get("m").is_some()).collect();
        if !busy.is_empty() {
            break;
        }
    }
    assert!(!busy.is_empty(), "a busy pool never asked for bandwidth");
    for (_, options) in &busy {
        let (min, requested) = (kbps(options, "m").unwrap(), kbps(options, "r").unwrap());
        assert!(min >= 4 && min < requested, "{options:?}");
    }
}
