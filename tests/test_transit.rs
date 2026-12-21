// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Traffic for others: a core asked to be a hop of tunnels that the test builds, as a creator on
//! the live network would.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use common::net::{Net, describe};
use i2p::core::{Action, Core};
use i2p::crypto::random;
use i2p::data::Mapping;
use i2p::data::{Hash, Keys};
use i2p::garlic::open_tagged;
use i2p::i2np::{Body, Lookup, LookupKind, Message, seconds};
use i2p::tunnel::build::{Answer, Build, Direction, Hop};
use i2p::tunnel::gateway::{Assembler, Delivery, Packer};
use i2p::tunnel::layer::{Cell, peel};

/// A core whose own tunnels work, taken out of its network so that the test alone talks to it.
struct Lone {
    core: Core,
    now: u64,
    /// Routers it knows and has no link to. Its own traffic goes only over links it chose, so
    /// whatever it sends them is for others.
    others: Vec<Hash>,
}

impl Lone {
    fn new(share: u32) -> Self {
        Self::of(40, share)
    }

    /// A core among `relays` routers, all of which it knows.
    fn of(relays: usize, share: u32) -> Self {
        let mut net = Net::new(relays, 1, relays);
        assert!(net.run(120, |net| net.cores[0].1.ready()), "the core never got tunnels");
        let (_, mut core) = net.cores.pop().unwrap();
        let others: Vec<Hash> = net.relays.keys().filter(|relay| !core.is_linked(relay)).copied().collect();
        assert!(others.len() >= 10, "too few routers without a link");
        core.set_share(share);
        // Its own builds and lookups are of no interest here.
        core.take_actions();
        Self { core, now: net.now, others }
    }

    fn hop(&self) -> Hop {
        let info = self.core.router_info();
        Hop { router: info.hash(), key: *info.identity().x25519().unwrap() }
    }

    /// A hop for a router that the core knows.
    fn other(&self, at: usize) -> Hop {
        let info = self.core.netdb.get(&self.others[at]).unwrap();
        Hop { router: info.hash(), key: *info.identity().x25519().unwrap() }
    }

    /// Hands a message to the core, opens whatever links it dials, and returns what it sends to
    /// `to`.
    fn send(&mut self, message: Message, to: Hash) -> Vec<Message> {
        self.send_from(self.others[0], message, to)
    }

    /// The same, as if `from` had sent it.
    fn send_from(&mut self, from: Hash, message: Message, to: Hash) -> Vec<Message> {
        self.now += 10;
        self.core.receive(from, message, self.now);
        self.collect(to)
    }

    /// What the core sends to `to`, opening the links it dials.
    fn collect(&mut self, to: Hash) -> Vec<Message> {
        self.collect_all()
            .into_iter()
            .filter(|(router, _)| *router == to)
            .map(|(_, message)| message)
            .collect()
    }

    /// Everything the core sends, opening the links it dials.
    fn collect_all(&mut self) -> Vec<(Hash, Message)> {
        let mut sent = Vec::new();
        for _ in 0..3 {
            for action in self.core.take_actions() {
                match action {
                    Action::Dial(info) => self.core.link_up(info.hash(), self.now),
                    Action::Send(router, message, traffic) => {
                        self.core.transport_result(traffic, true);
                        sent.push((router, message));
                    }
                    Action::Close(_) => {}
                }
            }
        }
        sent
    }

    fn build(&self, hops: &[Hop], direction: Direction) -> Build {
        Build::new(hops, direction, seconds(self.now)).unwrap()
    }

    fn transit(&self) -> i2p::core::TransitStats {
        self.core.counters().transit
    }
}

/// The records a build message carries.
fn records(message: &Message) -> Vec<[u8; 218]> {
    match &message.body {
        Body::ShortBuild(records) => records.clone(),
        other => panic!("not a build: {other:?}"),
    }
}

/// Sends a build for a one-hop outbound tunnel through the core; returns the answers.
fn ask_endpoint(lone: &mut Lone) -> (Build, Option<Vec<bool>>, Hash) {
    let reply_gateway = lone.others[1];
    let direction = Direction::Outbound { reply_gateway, reply_tunnel: 77 };
    let build = lone.build(&[lone.hop()], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    let sent = lone.send(message, reply_gateway);
    let answers = sent.first().map(|reply| {
        let Body::TunnelGateway { tunnel, inner } = &reply.body else { panic!("{reply:?}") };
        assert_eq!(*tunnel, 77);
        let Body::Garlic(garlic) = Message::from_standard(inner).unwrap().body else { panic!("no garlic") };
        let (key, _) = build.reply_garlic.as_ref().unwrap();
        let payload = open_tagged(key, &garlic).unwrap();
        let reply = &payload.cloves[0].message;
        assert_eq!(reply.id, build.reply_id);
        let Body::BuildReply(records) = &reply.body else { panic!("{reply:?}") };
        build.read_replies(records).unwrap()
    });
    (build, answers, reply_gateway)
}

/// Asks the core to be the endpoint (or, with `gateway`, the inbound gateway) of a one-hop tunnel
/// with `options` in its record, as the `at`-th of several requests, each through different
/// routers so that none hits the per-router limit; returns its answer.
fn ask_with(lone: &mut Lone, at: usize, options: &[(&str, &str)], gateway: bool) -> Answer {
    let options = [Mapping::of(options)];
    let (from, to) = (lone.others[2 * at], lone.others[2 * at + 1]);
    let direction = if gateway {
        Direction::Inbound { us: to, tunnel: 9 }
    } else {
        Direction::Outbound { reply_gateway: to, reply_tunnel: 77 }
    };
    let build = Build::with_options(&[lone.hop()], direction, seconds(lone.now), &options).unwrap();
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    let sent = lone.send_from(from, message, to);
    let records = match &sent[0].body {
        Body::ShortBuild(records) => records.clone(),
        Body::TunnelGateway { inner, .. } => {
            let Body::Garlic(garlic) = Message::from_standard(inner).unwrap().body else {
                panic!("no garlic")
            };
            let (key, _) = build.reply_garlic.as_ref().unwrap();
            let reply = open_tagged(key, &garlic).unwrap().cloves.remove(0).message;
            let Body::BuildReply(records) = reply.body else { panic!("{reply:?}") };
            records
        }
        other => panic!("{other:?}"),
    };
    build.read_answers(&records).unwrap().remove(0)
}

/// One cell carrying `messages`, with the creator's layers taken off in advance.
fn cells(build: Build, messages: &[(Delivery, Message)]) -> (u32, Vec<Cell>) {
    let tunnel = build.first_tunnel;
    let mut packer = Packer::default();
    for (delivery, message) in messages {
        packer.push(*delivery, &message.to_standard()).unwrap();
    }
    let layers = build.into_layers();
    let mut cells = packer.finish();
    for cell in &mut cells {
        peel(&layers, cell);
    }
    (tunnel, cells)
}

#[test]
fn test_an_endpoint_answers_through_the_reply_tunnel_and_delivers_to_routers() {
    let mut lone = Lone::new(64);
    let (build, answers, _) = ask_endpoint(&mut lone);
    assert_eq!(answers, Some(vec![true]));
    assert_eq!((lone.transit().tunnels, lone.transit().accepted), (1, 1));
    assert!(lone.core.carries_transit());
    // A message for a router, and one for another tunnel, leave the endpoint as they came in.
    let (router, gateway) = (lone.others[2], lone.others[3]);
    let status = Message::new(lone.now + 60_000, Body::DeliveryStatus { id: 5, time: 6 });
    let messages =
        [(Delivery::Router(router), status.clone()), (Delivery::Tunnel(gateway, 99), status.clone())];
    let (tunnel, cells) = cells(build, &messages);
    assert_eq!(cells.len(), 1);
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new(cells[0]) });
    lone.core.receive(lone.others[0], data, lone.now);
    let sent = lone.collect_all();
    let to = |who: Hash| sent.iter().filter(move |(router, _)| *router == who).map(|(_, message)| message);
    let delivered: Vec<_> = to(router).collect();
    assert_eq!(delivered.len(), 1);
    assert_eq!((delivered[0].id, delivered[0].to_standard()), (status.id, status.to_standard()));
    let forwarded: Vec<_> = to(gateway).collect();
    let Body::TunnelGateway { tunnel: 99, inner } = &forwarded[0].body else { panic!("{forwarded:?}") };
    assert_eq!(*inner, status.to_standard());
    assert!(lone.transit().bytes > 0);
}

#[test]
fn test_a_middle_hop_adds_its_layer_and_passes_cells_on() {
    let mut lone = Lone::new(64);
    let next = lone.other(4);
    let direction = Direction::Outbound { reply_gateway: lone.others[5], reply_tunnel: 9 };
    let build = lone.build(&[lone.hop(), next], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    let onward = lone.send(message, next.router);
    assert_eq!(onward.len(), 1);
    // Our answer is in its place already; the next hop's record is untouched but for our layer.
    let forwarded = records(&onward[0]);
    assert_eq!(forwarded.len(), build.records.len());
    let tunnel = build.first_tunnel;
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new([7; 1024]) });
    let passed = lone.send(data, next.router);
    let Body::TunnelData { data, .. } = &passed[0].body else { panic!("{passed:?}") };
    // Exactly our layer, as the creator computed it.
    let mut expected: Cell = [7; 1024];
    build.into_layers()[0].encrypt(&mut expected);
    assert_eq!(**data, expected);
    assert_eq!(lone.transit().accepted, 1);
}

#[test]
fn test_an_inbound_gateway_cuts_messages_into_cells_for_the_next_hop() {
    let mut lone = Lone::new(64);
    let next = lone.other(6);
    let direction = Direction::Inbound { us: lone.others[7], tunnel: 31 };
    let build = lone.build(&[lone.hop(), next], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert_eq!(lone.send(message, next.router).len(), 1);
    let tunnel = build.first_tunnel;
    let layers = build.into_layers();
    let inner = Message::new(lone.now + 60_000, Body::Data(vec![3; 3000])).to_standard();
    let gateway = Message::new(lone.now + 60_000, Body::TunnelGateway { tunnel, inner: inner.clone() });
    let mut cells = lone.send(gateway, next.router);
    assert_eq!(cells.len(), 3, "full cells go at once");
    lone.now += 80;
    lone.core.tick(lone.now);
    cells.extend(lone.collect(next.router));
    assert_eq!(cells.len(), 4, "3000 bytes take four cells; the last waited for company");
    assert_eq!(lone.transit().active_total, 1);
    assert_eq!(lone.transit().builds_queued, 1);
    assert_eq!(lone.transit().forward_failures, 0);
    let mut assembler = Assembler::default();
    let mut whole = Vec::new();
    for message in cells {
        let Body::TunnelData { data, .. } = message.body else { panic!("not a cell") };
        let mut cell = *data;
        layers[0].decrypt(&mut cell);
        whole.extend(assembler.push(&cell, lone.now).unwrap());
    }
    assert_eq!(whole, vec![(Delivery::Local, inner)]);
}

#[test]
fn test_cells_for_a_gateway_or_an_unknown_tunnel_go_nowhere() {
    let mut lone = Lone::new(64);
    let next = lone.other(6);
    let build = lone.build(&[lone.hop(), next], Direction::Inbound { us: lone.others[7], tunnel: 31 });
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    lone.send(message, next.router);
    for tunnel in [build.first_tunnel, 12_345] {
        let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new([1; 1024]) });
        assert!(lone.send(data, next.router).is_empty());
    }
    let gateway = Message::new(lone.now + 60_000, Body::TunnelGateway { tunnel: 12_345, inner: vec![1; 40] });
    assert!(lone.send(gateway, next.router).is_empty());
    assert_eq!(lone.transit().bytes, 0);
}

#[test]
fn test_a_router_without_a_share_refuses_but_passes_the_build_on() {
    let mut lone = Lone::new(0);
    let (_, answers, _) = ask_endpoint(&mut lone);
    assert_eq!(answers, Some(vec![false]));
    assert_eq!((lone.transit().tunnels, lone.transit().refused), (0, 1));
    // With a share it joins.
    lone.core.set_share(12);
    assert_eq!(ask_endpoint(&mut lone).1, Some(vec![true]));
}

#[test]
fn test_a_replayed_build_gets_no_answer() {
    let mut lone = Lone::new(64);
    let direction = Direction::Outbound { reply_gateway: lone.others[1], reply_tunnel: 77 };
    let build = lone.build(&[lone.hop()], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert_eq!(lone.send(message.clone(), lone.others[1]).len(), 1);
    assert!(lone.send(message, lone.others[1]).is_empty());
    assert_eq!((lone.transit().accepted, lone.transit().refused), (1, 0));
}

#[test]
fn test_builds_that_are_not_for_us_or_broken_are_dropped() {
    let mut lone = Lone::new(64);
    let to = lone.others[1];
    let direction = Direction::Outbound { reply_gateway: to, reply_tunnel: 77 };
    // Not ours: no record starts with our hash.
    let build = lone.build(&[lone.other(2)], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert!(lone.send(message, to).is_empty());
    // Ours, but damaged.
    let mut damaged = lone.build(&[lone.hop()], direction).records;
    let ours = lone.core.router_info().hash();
    let slot = damaged.iter().position(|record| record[..16] == ours.0[..16]).unwrap();
    damaged[slot][100] ^= 1;
    assert!(lone.send(Message::new(lone.now + 60_000, Body::ShortBuild(damaged)), to).is_empty());
    assert_eq!(lone.transit().accepted + lone.transit().refused, 0);
}

#[test]
fn test_old_builds_and_loops_are_refused() {
    let mut lone = Lone::new(64);
    let to = lone.others[1];
    let direction = Direction::Outbound { reply_gateway: to, reply_tunnel: 77 };
    let old = Build::new(&[lone.hop()], direction, seconds(lone.now) - 20 * 60).unwrap();
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(old.records.clone()));
    let sent = lone.send(message, to);
    assert_eq!(sent.len(), 1, "a refusal goes back too");
    assert_eq!(lone.transit().refused, 1);
    // A tunnel whose next hop would be the core itself.
    let us = lone.core.router_info().hash();
    let build = lone.build(&[lone.hop()], Direction::Outbound { reply_gateway: us, reply_tunnel: 7 });
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    lone.send(message, us);
    assert_eq!(lone.transit().refused, 2);
}

#[test]
fn test_cells_beyond_the_share_are_dropped() {
    let mut lone = Lone::new(12);
    let (build, answers, _) = ask_endpoint(&mut lone);
    assert_eq!(answers, Some(vec![true]));
    let router = lone.others[2];
    let status = Message::new(lone.now + 60_000, Body::DeliveryStatus { id: 5, time: 6 });
    let (tunnel, cells) = cells(build, &[(Delivery::Router(router), status)]);
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new(cells[0]) });
    // 12 KiB/s saved up for two seconds at most: a burst of 60 cells cannot all pass.
    for _ in 0..60 {
        lone.core.receive(lone.others[0], data.clone(), lone.now);
    }
    lone.collect(router);
    let transit = lone.transit();
    assert!(transit.dropped > 0 && transit.bytes > 0, "{transit:?}");
}

#[test]
fn test_tunnels_of_others_end_after_ten_minutes() {
    let mut lone = Lone::new(64);
    let (build, ..) = ask_endpoint(&mut lone);
    assert_eq!(lone.transit().tunnels, 1);
    lone.now += 611_000;
    lone.core.tick(lone.now);
    assert_eq!(lone.transit().tunnels, 0);
    let (tunnel, cells) = cells(build, &[]);
    assert!(cells.is_empty());
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new([1; 1024]) });
    // Without its own tunnels the core may send its builds anywhere now: count instead.
    lone.send(data, lone.others[2]);
    assert_eq!(lone.transit().bytes, 0);
}

#[test]
fn test_a_next_hop_that_nobody_knows_is_looked_up_first() {
    let mut lone = Lone::new(64);
    let keys = Keys::router();
    let stranger = describe(&keys, 150, "NR");
    let hop = Hop { router: stranger.hash(), key: *stranger.identity().x25519().unwrap() };
    let direction = Direction::Outbound { reply_gateway: lone.others[1], reply_tunnel: 77 };
    let build = lone.build(&[lone.hop(), hop], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert!(lone.send(message, stranger.hash()).is_empty(), "nobody knows where it is yet");
    // The lookup finds it.
    lone.core.netdb.add(stranger.clone(), lone.now);
    lone.now += 1_500;
    lone.core.tick(lone.now);
    let sent = lone.collect(stranger.hash());
    assert!(sent.iter().any(|message| matches!(message.body, Body::ShortBuild(_))), "{sent:?}");
    // One that never turns up is given up on.
    let ghost = Hop { router: Hash(random()), key: random() };
    let build = lone.build(&[lone.hop(), ghost], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    lone.send(message, ghost.router);
    lone.now += 20_000;
    lone.core.tick(lone.now);
    assert!(lone.collect(ghost.router).is_empty());
    assert_eq!(lone.transit().builds_queued, 1);
    assert_eq!(lone.transit().forward_failures, 1);
    assert_eq!(lone.transit().active_total, 0);
}

#[test]
fn test_builds_are_accepted_one_after_another() {
    let mut lone = Lone::new(64);
    for round in 1..=5 {
        assert_eq!(ask_endpoint(&mut lone).1, Some(vec![true]), "build {round}");
        lone.others.rotate_left(1); // From another router each time: one gets only four.
    }
    assert_eq!((lone.transit().tunnels, lone.transit().refused), (5, 0));
}

#[test]
fn test_cells_that_come_again_or_from_another_router_are_dropped() {
    let mut lone = Lone::new(64);
    let (build, ..) = ask_endpoint(&mut lone);
    let router = lone.others[2];
    let status = Message::new(lone.now + 60_000, Body::DeliveryStatus { id: 5, time: 6 });
    let (tunnel, cells) = cells(build, &[(Delivery::Router(router), status)]);
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new(cells[0]) });
    // Only the router that sent the build may send its cells.
    assert!(lone.send_from(lone.others[9], data.clone(), router).is_empty());
    assert_eq!(lone.send(data.clone(), router).len(), 1);
    assert!(lone.send(data, router).is_empty(), "a replay");
    assert_eq!(lone.transit().dropped, 1);
}

#[test]
fn test_a_draining_router_refuses_new_tunnels_and_carries_the_old_ones() {
    let mut lone = Lone::new(64);
    let (build, ..) = ask_endpoint(&mut lone);
    lone.core.drain_transit();
    assert_eq!(ask_endpoint(&mut lone).1, Some(vec![false]));
    let router = lone.others[2];
    let status = Message::new(lone.now + 60_000, Body::DeliveryStatus { id: 5, time: 6 });
    let (tunnel, cells) = cells(build, &[(Delivery::Router(router), status)]);
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new(cells[0]) });
    assert_eq!(lone.send(data, router).len(), 1);
}

#[test]
fn test_refusals_go_on_to_unlinked_next_hops_until_96_percent_of_our_links_as_java_i2p() {
    // Sharing nothing, everything is refused; at least 120 links.
    let mut lone = Lone::of(200, 0);
    let targets = lone.others.clone();
    for (at, target) in targets.iter().enumerate() {
        let hop = lone.other(at);
        let direction = Direction::Outbound { reply_gateway: *target, reply_tunnel: 77 };
        let build = lone.build(&[lone.hop(), hop], direction);
        let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
        // Many routers, slowly enough that no limit of requests applies.
        lone.now += 40;
        let sender = targets[at % 10];
        lone.send_from(sender, message, *target);
    }
    assert_eq!(lone.transit().refused, targets.len() as u64);
    // Java I2P's BuildHandler passes a refusal on, dialing the next hop if need be, until
    // haveOutboundCapacity(96) fails; past that one to a router it has no link to is dropped. The
    // last 4% stay for what we carry and our own tunnels.
    let links = lone.core.counters().links;
    assert!((112..=116).contains(&links), "{links} links of 120");
    assert!(lone.transit().failures.no_room > 0, "no refusal was dropped");
}

#[test]
fn test_a_flood_of_requests_from_one_router_is_cut_short() {
    let mut lone = Lone::new(64);
    let to = lone.others[1];
    for _ in 0..20 {
        let direction = Direction::Outbound { reply_gateway: to, reply_tunnel: 77 };
        let build = lone.build(&[lone.hop()], direction);
        let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
        lone.core.receive(lone.others[0], message, lone.now);
    }
    // Eight a second from one router are read; four of those join, as one router gets no more of
    // our tunnels in 220 seconds, and the others are dropped.
    assert_eq!((lone.transit().accepted, lone.transit().refused), (4, 4));
}

#[test]
fn test_an_endpoint_takes_what_its_tunnel_brings_for_its_own_router() {
    let mut lone = Lone::new(64);
    let (endpoint, ..) = ask_endpoint(&mut lone);
    // A gateway tunnel of ours, asked for through the endpoint, as a creator hides who asks.
    let us = lone.core.router_info().hash();
    let next = lone.other(6);
    let gateway = lone.build(&[lone.hop(), next], Direction::Inbound { us: lone.others[7], tunnel: 31 });
    let request = Message::new(lone.now + 60_000, Body::ShortBuild(gateway.records.clone()));
    let status = Message::new(lone.now + 60_000, Body::DeliveryStatus { id: 5, time: 6 });
    let (tunnel, packed) = cells(endpoint, &[(Delivery::Router(us), request)]);
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new(packed[0]) });
    assert_eq!(lone.send(data, next.router).len(), 1, "the gateway's build goes on");
    assert_eq!(lone.transit().accepted, 2);
    // Then a message for that gateway tunnel, through the endpoint tunnel of another creator.
    let (endpoint, ..) = ask_endpoint(&mut lone);
    let (tunnel, packed) = cells(endpoint, &[(Delivery::Tunnel(us, gateway.first_tunnel), status)]);
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new(packed[0]) });
    assert!(lone.send(data, next.router).is_empty(), "a small message waits for company");
    lone.now += 80;
    lone.core.tick(lone.now);
    let sent = lone.collect(next.router);
    assert!(matches!(sent[..], [Message { body: Body::TunnelData { .. }, .. }]), "{sent:?}");
}

#[test]
fn test_build_failures_do_not_count_as_transport_admission() {
    use i2p::core::Traffic;
    let mut lone = Lone::new(64);
    for (index, dial_ok) in [(1, false), (2, true)] {
        let to = lone.others[index];
        let direction = Direction::Outbound { reply_gateway: to, reply_tunnel: 77 };
        let build = lone.build(&[lone.hop()], direction);
        let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records));
        lone.core.receive(lone.others[0], message, lone.now);
        assert!(
            lone.core.take_actions().iter().any(|a| matches!(a, Action::Dial(info) if info.hash() == to))
        );
        if dial_ok {
            lone.core.link_up(to, lone.now);
            let actions = lone.core.take_actions();
            let traffic = actions
                .into_iter()
                .find_map(|a| match a {
                    Action::Send(dest, _, traffic) if dest == to => Some(traffic),
                    _ => None,
                })
                .unwrap();
            assert_eq!(traffic, Traffic::Build);
            lone.core.transport_result(traffic, false);
        } else {
            lone.core.link_down(to, lone.now);
        }
    }
    lone.core.transport_result(Traffic::Own, false);
    assert_eq!(lone.transit().accepted, 2);
    assert_eq!(lone.transit().forward_failures, 2);
    assert_eq!(lone.transit().builds_queued, 0);
    assert_eq!(lone.transit().active_total, 0);
}

#[test]
fn test_admission_limit_preserves_existing_tunnels() {
    let mut lone = Lone::new(64);
    assert_eq!(lone.transit().limit, 512);
    lone.core.set_transit_limit(1);
    assert_eq!(ask_endpoint(&mut lone).1, Some(vec![true]));
    assert_eq!(ask_endpoint(&mut lone).1, Some(vec![false]));
    lone.core.set_transit_limit(0);
    assert_eq!(lone.transit().tunnels, 1);
    assert_eq!(lone.transit().limit, 0);
    assert_eq!(i2p::Config::new("unused").transit_budget(u32::MAX, 255).share, u32::MAX);
}

#[test]
fn test_the_congestion_letter_follows_how_full_transit_is_as_in_java_i2p() {
    use i2p::core::TransitStats;
    let load = |tunnels, limit| TransitStats { tunnels, limit, ..TransitStats::default() }.congestion();
    // Sharing nothing: E, which replaced G in Java I2P.
    assert_eq!(load(0, 0), Some('E'));
    assert_eq!(load(0, 512), None);
    assert_eq!(load(409, 512), None);
    // Over 80% of the limit: D. Over 90%: E.
    assert_eq!(load(410, 512), Some('D'));
    assert_eq!(load(461, 512), Some('E'));
    assert_eq!(load(600, 512), Some('E'));
    // A limit of 50 tunnels or fewer is always moderately congested.
    assert_eq!(load(0, 50), Some('D'));
    assert_eq!(load(46, 50), Some('E'));
}

#[test]
fn test_one_router_gets_only_a_few_of_our_tunnels_at_a_time_as_in_java_i2p() {
    let mut lone = Lone::new(64);
    let mut answers = Vec::new();
    for _ in 0..6 {
        lone.now += 1500;
        answers.push(ask_endpoint(&mut lone).1);
    }
    // With few tunnels, four requests in 220 seconds per previous hop. Beyond 9/8 of that (here
    // the fifth) the request is dropped without an answer, as in Java I2P.
    let yes = Some(vec![true]);
    assert_eq!(answers, vec![yes.clone(), yes.clone(), yes.clone(), yes.clone(), None, None]);
    lone.now += 220_000;
    assert_eq!(ask_endpoint(&mut lone).1, yes);
}

#[test]
fn test_a_build_whose_previous_hop_is_also_its_next_is_dropped() {
    let mut lone = Lone::new(64);
    let (from, next) = (lone.others[0], lone.other(0));
    let direction = Direction::Outbound { reply_gateway: lone.others[1], reply_tunnel: 77 };
    let build = lone.build(&[lone.hop(), next], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert!(lone.send_from(from, message, from).is_empty(), "no answer and nothing passed on");
    assert_eq!(lone.transit().accepted, 0);
}

#[test]
fn test_a_router_that_shares_more_takes_more_links_as_in_java_i2p() {
    // 300 KiB/s is class P: Java I2P allows 50 links per transport times 11.
    let mut lone = Lone::of(40, 300);
    let now = lone.now;
    let taken = (0..400).filter(|_| lone.core.link_offered(Hash(random()), now)).count();
    assert_eq!(taken, 400);
}

#[test]
fn test_when_links_from_others_are_all_in_use_the_idlest_makes_room() {
    // Sharing nothing: 120 links, of which others may open 90.
    let mut lone = Lone::of(40, 0);
    let mut offered = Vec::new();
    loop {
        let (router, now) = (Hash(random()), lone.now);
        if !lone.core.link_offered(router, now) {
            break;
        }
        lone.core.link_up(router, now);
        offered.push(router);
        lone.now += 10;
    }
    assert!(offered.len() >= 60, "{} links", offered.len());
    lone.core.take_actions();
    // Once the first has carried nothing for 30 seconds, a newcomer takes its place.
    lone.now += 30_000;
    let (newcomer, now) = (Hash(random()), lone.now);
    assert!(lone.core.link_offered(newcomer, now));
    let closed: Vec<Hash> = (lone.core.take_actions().into_iter())
        .filter_map(|action| if let Action::Close(router) = action { Some(router) } else { None })
        .collect();
    assert_eq!(closed, vec![offered[0]]);
}

/// A tunnel through the core, and a way to make distinct cells for it (the same cell twice is a
/// replay), for using up the share.
fn busy_tunnel(lone: &mut Lone) -> impl FnMut(u64) -> Message + use<> {
    let (build, answers, _) = ask_endpoint(lone);
    assert_eq!(answers, Some(vec![true]));
    let (router, tunnel, layers) = (lone.others[2], build.first_tunnel, build.into_layers());
    let mut id = 0;
    move |now| {
        id += 1;
        let status = Message::new(now + 60_000, Body::DeliveryStatus { id, time: 6 });
        let mut packer = Packer::default();
        packer.push(Delivery::Router(router), &status.to_standard()).unwrap();
        let mut cell = packer.finish()[0];
        peel(&layers, &mut cell);
        Message::new(now + 60_000, Body::TunnelData { tunnel, data: Box::new(cell) })
    }
}

#[test]
fn test_a_burst_that_empties_the_share_does_not_refuse_the_next_build() {
    let mut lone = Lone::new(12);
    let mut cell = busy_tunnel(&mut lone);
    for _ in 0..60 {
        let data = cell(lone.now);
        lone.core.receive(lone.others[0], data, lone.now);
    }
    lone.collect_all();
    assert!(lone.transit().dropped > 0, "the bucket is empty");
    // As in Java I2P, admission looks at the rate of the last 15 seconds and what our tunnels are
    // expected to carry, not at what the bucket holds this instant.
    lone.others.rotate_left(3);
    lone.now += 100;
    assert_eq!(ask_endpoint(&mut lone).1, Some(vec![true]));
}

#[test]
fn test_a_router_that_uses_its_whole_share_for_a_while_refuses_new_tunnels() {
    let mut lone = Lone::new(12);
    let mut cell = busy_tunnel(&mut lone);
    for _ in 0..200 {
        lone.now += 100;
        for _ in 0..2 {
            let data = cell(lone.now);
            lone.core.receive(lone.others[0], data, lone.now);
        }
        lone.collect_all();
    }
    lone.others.rotate_left(3);
    assert_eq!(ask_endpoint(&mut lone).1, Some(vec![false]));
}

#[test]
fn test_a_router_asked_directly_for_a_router_info_tells_only_of_itself() {
    let mut lone = Lone::new(64);
    let (us, asker, known) = (lone.core.router_info().hash(), lone.others[0], lone.others[1]);
    let expires = lone.now + 600_000;
    let ask = |key: Hash, reply_to: (Hash, Option<u32>), kind: LookupKind, encrypt| {
        let lookup = Lookup { key, reply_to, kind, excluded: Vec::new(), encrypt };
        Message::new(expires, Body::Lookup(lookup))
    };
    let stored = |message: &Message| match &message.body {
        Body::Store(store) => Some(store.key),
        _ => None,
    };
    // Our own router info, but nothing of routers that we know or have a link with: that would help
    // to find the router behind a destination.
    let answer = lone.send(ask(us, (asker, None), LookupKind::Router, None), asker);
    assert_eq!(answer.iter().map(stored).collect::<Vec<_>>(), [Some(us)]);
    let nothing = |answer: &[Message]| {
        matches!(answer, [Message { body: Body::SearchReply { peers, from, .. }, .. }]
            if peers.is_empty() && *from == us)
    };
    let unlinked = lone.send(ask(known, (asker, None), LookupKind::Router, None), asker);
    assert!(lone.core.want_link(known, lone.now));
    lone.collect_all();
    let linked = lone.send(ask(known, (asker, None), LookupKind::Router, None), asker);
    let unknown = lone.send(ask(Hash([9; 32]), (asker, None), LookupKind::Router, None), asker);
    assert!([unlinked, linked, unknown].iter().all(|answer| nothing(answer)));
    // Into the tunnel the asker named, encrypted with the key it gave.
    let (key, tag) = (random(), random());
    let answer = lone.send(ask(us, (asker, Some(77)), LookupKind::Router, Some((key, tag))), asker);
    let [Message { body: Body::TunnelGateway { tunnel: 77, inner }, .. }] = &answer[..] else {
        panic!("{answer:?}")
    };
    let Body::Garlic(data) = Message::from_standard(inner).unwrap().body else { panic!("not garlic") };
    let payload = open_tagged(&key, &data).unwrap();
    assert_eq!(payload.cloves.iter().map(|clove| stored(&clove.message)).collect::<Vec<_>>(), [Some(us)]);
    // Not being a floodfill, it does not explore for others.
    assert!(lone.send(ask(Hash([9; 32]), (asker, None), LookupKind::Explore, None), asker).is_empty());
    // Fourteen lookups in three minutes per asker, as Java I2P's LookupThrottler.
    let other = lone.others[2];
    let own = ask(us, (other, None), LookupKind::Router, None);
    let answered = (0..20).filter(|_| !lone.send_from(other, own.clone(), other).is_empty());
    assert_eq!(answered.count(), 14);
    // Naming another tunnel each time, or another router, does not get anybody more.
    let (sender, victim) = (lone.others[3], lone.others[4]);
    let answers = (1..=100u32).filter(|tunnel| {
        let lookup = ask(us, (victim, Some(*tunnel)), LookupKind::Router, None);
        !lone.send_from(sender, lookup, victim).is_empty()
    });
    assert_eq!(answers.count(), 14);
    // And the one that was named can still ask for itself.
    let lookup = ask(us, (victim, None), LookupKind::Router, None);
    assert!(!lone.send_from(victim, lookup, victim).is_empty());
}

#[test]
fn test_a_banned_router_gets_no_link() {
    let mut lone = Lone::new(64);
    let stranger = lone.others[3];
    lone.core.netdb.ban(stranger, lone.now + 60_000);
    assert!(!lone.core.link_offered(stranger, lone.now));
    assert!(lone.core.link_offered(lone.others[4], lone.now));
}

#[test]
fn test_an_inbound_gateway_waits_a_moment_to_fill_a_cell_as_java_i2p() {
    let mut lone = Lone::new(64);
    let next = lone.other(6);
    let build = lone.build(&[lone.hop(), next], Direction::Inbound { us: lone.others[7], tunnel: 31 });
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert_eq!(lone.send(message, next.router).len(), 1);
    let tunnel = build.first_tunnel;
    let layers = build.into_layers();
    let small = |byte: u8| Message::new(lone.now + 60_000, Body::Data(vec![byte; 100])).to_standard();
    let (first, second) = (small(1), small(2));
    for inner in [&first, &second] {
        let gateway = Message::new(lone.now + 60_000, Body::TunnelGateway { tunnel, inner: inner.clone() });
        assert!(lone.send(gateway, next.router).is_empty(), "it waits for more");
    }
    assert!(lone.core.busy(), "and asks for short ticks meanwhile");
    // Java I2P's router.batchFrequency: 75 ms. Both messages share one cell.
    lone.now += 80;
    lone.core.tick(lone.now);
    let cells = lone.collect(next.router);
    assert_eq!(cells.len(), 1);
    let Body::TunnelData { data, .. } = &cells[0].body else { panic!("not a cell") };
    let mut cell = **data;
    layers[0].decrypt(&mut cell);
    let whole = Assembler::default().push(&cell, lone.now).unwrap();
    assert_eq!(whole, vec![(Delivery::Local, first), (Delivery::Local, second)]);
    assert!(!lone.core.busy());
}

#[test]
fn test_tunnels_of_others_go_on_and_end_in_time_when_the_clock_turns_back() {
    let mut lone = Lone::new(64);
    let next = lone.other(6);
    let build = lone.build(&[lone.hop(), next], Direction::Inbound { us: lone.others[7], tunnel: 31 });
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert_eq!(lone.send(message, next.router).len(), 1);
    lone.now -= 2 * 3_600_000;
    lone.core.tick(lone.now);
    lone.collect_all();
    // A third of our share for two minutes: more than what may go out at once.
    let mut cells = 0;
    for _ in 0..240 {
        let inner = Message::new(lone.now + 60_000, Body::Data(vec![7; 10_000])).to_standard();
        let gateway =
            Message::new(lone.now + 60_000, Body::TunnelGateway { tunnel: build.first_tunnel, inner });
        cells += lone.send(gateway, next.router).len();
        lone.now += 500;
        lone.core.tick(lone.now);
        cells += lone.collect(next.router).len();
    }
    assert!(cells >= 240 * 10, "{cells} cells");
    assert_eq!(lone.core.counters().transit.tunnels, 1);
    lone.now += 9 * 60_000;
    lone.core.tick(lone.now);
    assert_eq!(lone.core.counters().transit.tunnels, 0);
}

#[test]
fn test_a_hop_grants_bandwidth_as_java_i2p_does_when_the_creator_asks_for_it() {
    // A share of 64 KiB/s: one tunnel gets at most a twentieth, 3276 B/s, so "b=3" (KB/s).
    let mut lone = Lone::of(60, 64);
    let mut at = 0;
    let mut ask = |lone: &mut Lone, options: &[(&str, &str)], gateway: bool| {
        at += 1;
        let answer = ask_with(lone, at, options, gateway);
        (answer.code, answer.options.get("b").map(str::to_owned))
    };
    let granted = |b: &str| (0, Some(b.to_owned()));
    // Asked for nothing, it says nothing, as before proposal 168.
    assert_eq!(ask(&mut lone, &[], false), (0, None));
    assert_eq!(ask(&mut lone, &[("r", "2")], false), granted("2"), "less than the most: what was asked");
    assert_eq!(ask(&mut lone, &[("r", "100")], false), granted("3"), "more: the most");
    assert_eq!(
        ask(&mut lone, &[("m", "1"), ("r", "16")], false),
        granted("3"),
        "r held to 4 m, then the most"
    );
    assert_eq!(ask(&mut lone, &[("m", "1"), ("r", "3")], false).0, 0);
    // A minimum over a twentieth of the share, or a value that is no number, is refused.
    assert_eq!(ask(&mut lone, &[("m", "4")], false), (30, None));
    assert_eq!(ask(&mut lone, &[("r", "fast")], false), (30, None));
    assert_eq!(ask(&mut lone, &[("m", "-1")], false), (30, None));
    // The limit counts only at an inbound gateway, the one hop that may throttle the tunnel.
    assert_eq!(ask(&mut lone, &[("l", "2")], true), granted("2"));
    assert_eq!(ask(&mut lone, &[("l", "2")], false), (0, None));
    assert_eq!(lone.transit().refused, 3);
}

#[test]
fn test_an_inbound_gateway_holds_a_tunnel_to_the_limit_its_creator_set() {
    let mut lone = Lone::new(64);
    // Two gateways of ours: one whose creator set "l=2" (2000 B/s, two seconds of it saved up at
    // most), one with no limit.
    let open = |lone: &mut Lone, at: usize, options: &[(&str, &str)]| {
        let next = lone.other(at);
        let direction = Direction::Inbound { us: lone.others[at + 1], tunnel: 31 };
        let options = [Mapping::of(options)];
        let build = Build::with_options(&[lone.hop(), next], direction, seconds(lone.now), &options).unwrap();
        let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
        assert_eq!(lone.send(message, next.router).len(), 1);
        (build.first_tunnel, next.router)
    };
    let limited = open(&mut lone, 2, &[("l", "2")]);
    let free = open(&mut lone, 4, &[]);
    let push = |lone: &mut Lone, (tunnel, next): (u32, Hash)| {
        let inner = Message::new(lone.now + 60_000, Body::Data(vec![7; 1500])).to_standard();
        lone.send(Message::new(lone.now + 60_000, Body::TunnelGateway { tunnel, inner }), next);
    };
    for _ in 0..3 {
        push(&mut lone, limited);
    }
    assert_eq!(lone.transit().dropped, 1, "4000 bytes pass, the third 1500 do not");
    lone.now += 1000;
    push(&mut lone, limited);
    assert_eq!(lone.transit().dropped, 1, "a second later, 2000 bytes more may pass");
    for _ in 0..6 {
        push(&mut lone, free);
    }
    assert_eq!(lone.transit().dropped, 1, "a tunnel without a limit is held only to the share");
}

#[test]
fn test_forwarding_failures_say_why_they_happened() {
    use i2p::core::Traffic;
    use i2p::data::{Address, RouterInfo};
    let mut lone = Lone::new(64);
    let ask = |lone: &mut Lone, next: Hop| {
        let direction = Direction::Outbound { reply_gateway: lone.others[1], reply_tunnel: 77 };
        let build = lone.build(&[lone.hop(), next], direction);
        let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records));
        lone.now += 10;
        lone.core.receive(lone.others[0], message, lone.now);
    };
    // A next hop that nobody can dial: firewalled, without introducers.
    let keys = Keys::router();
    let address =
        Address { cost: 14, style: "NTCP2".into(), options: Mapping::of(&[("s", "AAAA"), ("v", "2")]) };
    let options = Mapping::of(&[("caps", "LU"), ("netId", "2"), ("router.version", "0.9.71")]);
    let hidden = RouterInfo::create(&keys, lone.now, &[address], &options).unwrap();
    lone.core.netdb.add(hidden.clone(), lone.now);
    ask(&mut lone, Hop { router: hidden.hash(), key: *hidden.identity().x25519().unwrap() });
    // One that no lookup finds.
    let ghost = Hop { router: Hash(random()), key: random() };
    ask(&mut lone, ghost);
    lone.now += 20_000;
    lone.core.tick(lone.now);
    // One whose link cannot be opened, and one whose transport refuses the message.
    for (at, dial_ok) in [(2, false), (3, true)] {
        let next = lone.other(at);
        ask(&mut lone, next);
        if dial_ok {
            lone.core.link_up(next.router, lone.now);
        } else {
            lone.core.link_down(next.router, lone.now);
        }
    }
    for action in lone.core.take_actions() {
        if let Action::Send(_, _, traffic) = action {
            lone.core.transport_result(traffic, false);
        }
    }
    let stats = lone.transit();
    let why = stats.failures;
    assert_eq!(
        (why.unreachable, why.not_found, why.link_failed, why.queue_full, why.no_room, why.unknown),
        (1, 1, 1, 1, 0, 0),
        "{why:?}"
    );
    assert_eq!(why.builds, 4);
    assert_eq!(why.total(), stats.forward_failures);
    // Our own messages are none of these.
    lone.core.transport_result(Traffic::Own, false);
    assert_eq!(lone.transit().failures.total(), 4);
}

#[test]
fn test_a_router_near_its_link_limit_refuses_tunnels_to_routers_it_has_no_link_to_as_java_i2p() {
    // 64 KiB/s: 300 links. Others open as many as they may, three quarters.
    let mut lone = Lone::of(120, 64);
    loop {
        let router = Hash(random());
        if !lone.core.link_offered(router, lone.now) {
            break;
        }
        lone.core.link_up(router, lone.now);
    }
    lone.core.take_actions();
    let ask = |lone: &mut Lone, from: usize, to: usize| {
        let direction = Direction::Outbound { reply_gateway: lone.others[to], reply_tunnel: 77 };
        let build = lone.build(&[lone.hop()], direction);
        let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
        lone.now += 1_000;
        let sent = lone.send_from(lone.others[from], message, lone.others[to]);
        assert_eq!(sent.len(), 1, "the answer goes on either way");
    };
    // Tunnels to routers we have no link to, until one is refused: then over 81% of our links are
    // in use, and as Java I2P's BuildHandler does, we keep the rest for what we carry and the
    // answers we pass on.
    let (mut to, last) = (1, lone.others.len() - 1);
    while lone.transit().refused == 0 {
        // Each from another router, so that no limit of requests from one applies.
        ask(&mut lone, last - to, to);
        to += 1;
    }
    let links = lone.core.counters().links;
    assert!((243..250).contains(&links), "refused with {links} links of 300");
    // A next hop we have a link to costs no new link: taken.
    let accepted = lone.transit().accepted;
    ask(&mut lone, last - to, 1);
    assert_eq!(lone.transit().accepted, accepted + 1);
}

#[test]
fn test_a_tunnel_we_are_in_gets_a_link_before_one_that_carries_nothing() {
    // 64 KiB/s: 300 links.
    let mut lone = Lone::of(120, 64);
    let next = lone.other(4);
    let direction = Direction::Outbound { reply_gateway: lone.others[5], reply_tunnel: 9 };
    let build = lone.build(&[lone.hop(), next], direction);
    let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
    assert_eq!(lone.send(message, next.router).len(), 1);
    // The next hop's link goes; meanwhile links that carry nothing fill all the room there is.
    lone.core.link_down(next.router, lone.now);
    loop {
        let router = Hash(random());
        if !lone.core.link_offered(router, lone.now) {
            break;
        }
        lone.core.link_up(router, lone.now);
    }
    for at in 6..lone.others.len() {
        let router = lone.others[at];
        if lone.core.want_link(router, lone.now) {
            lone.core.link_up(router, lone.now);
        }
    }
    lone.core.take_actions();
    assert!(lone.core.counters().links >= 292, "{} links", lone.core.counters().links);
    // Once they have been idle a while, one of them makes way for the tunnel.
    lone.now += 31_000;
    let tunnel = build.first_tunnel;
    let data = Message::new(lone.now + 60_000, Body::TunnelData { tunnel, data: Box::new([7; 1024]) });
    let passed = lone.send(data, next.router);
    assert!(matches!(passed[..], [Message { body: Body::TunnelData { .. }, .. }]), "{:?}", lone.transit());
    assert_eq!(lone.transit().failures.no_room, 0);
}

#[test]
fn test_idle_links_stay_open_longer_with_room_and_close_sooner_near_the_limit_as_java_i2p() {
    // 64 KiB/s: 300 links.
    let mut lone = Lone::of(120, 64);
    let wait = |lone: &mut Lone, seconds: u64| {
        for _ in 0..seconds {
            lone.now += 1_000;
            lone.core.tick(lone.now);
        }
        lone.core.take_actions();
    };
    // Under a third of our links in use, an idle link stays up to 11 minutes, as Java's NTCP.
    let quiet = Hash(random());
    assert!(lone.core.link_offered(quiet, lone.now));
    lone.core.link_up(quiet, lone.now);
    wait(&mut lone, 10 * 60);
    assert!(lone.core.is_linked(&quiet), "closed within 10 idle minutes with room to spare");
    assert_eq!(lone.core.counters().link_idle, 11 * 60_000);
    wait(&mut lone, 2 * 60);
    assert!(!lone.core.is_linked(&quiet), "open after 12 idle minutes");
    // Past a third, the idle time shrinks by 3 s every 2 s, so links opened together and idle
    // since go once it falls below how long they have been idle: about 660 / 2.5 = 264 s later.
    let mut busy = Vec::new();
    loop {
        let router = Hash(random());
        if !lone.core.link_offered(router, lone.now) {
            break;
        }
        lone.core.link_up(router, lone.now);
        busy.push(router);
    }
    assert!(busy.len() >= 200);
    let mut seconds = 0;
    while busy.iter().all(|router| lone.core.is_linked(router)) {
        wait(&mut lone, 1);
        seconds += 1;
        assert!(seconds < 600, "none closed in 10 minutes");
    }
    assert!((255..=275).contains(&seconds), "closed after {seconds} s");
    // Never below 2 minutes.
    let mut more = Vec::new();
    for _ in 0..200 {
        let router = Hash(random());
        assert!(lone.core.link_offered(router, lone.now));
        lone.core.link_up(router, lone.now);
        more.push(router);
    }
    wait(&mut lone, 110);
    assert!(more.iter().all(|router| lone.core.is_linked(router)), "closed within 2 minutes");
    assert!(lone.core.counters().link_idle >= 120_000);
}

#[test]
fn test_a_link_that_only_brought_a_build_we_refused_closes_after_10_seconds_as_java_i2p() {
    // 64 KiB/s: 300 links.
    let mut lone = Lone::of(120, 64);
    let wait = |lone: &mut Lone, seconds: u64| {
        for _ in 0..seconds {
            lone.now += 1_000;
            lone.core.tick(lone.now);
        }
        lone.core.take_actions();
    };
    // A build whose previous and next hop are the same router, dropped as Java I2P drops it.
    let looped = |lone: &mut Lone, next: Hop| {
        let direction = Direction::Outbound { reply_gateway: lone.others[0], reply_tunnel: 7 };
        let build = lone.build(&[lone.hop(), next], direction);
        let message = Message::new(lone.now + 60_000, Body::ShortBuild(build.records.clone()));
        lone.send_from(next.router, message, next.router);
        assert_eq!(lone.transit().accepted, 0);
    };
    // Links we opened ourselves: those that brought nothing else go 10 s later, as Java's
    // mayDisconnect(); those that idle as long stay. Our own tunnel builds may pick any of them
    // as a hop meanwhile and keep it, hence "most".
    let dropped: Vec<usize> = (1..=8).collect();
    let quiet: Vec<usize> = (11..=18).collect();
    let busy: Vec<usize> = (21..=28).collect();
    for &at in dropped.iter().chain(&quiet).chain(&busy) {
        assert!(lone.core.want_link(lone.others[at], lone.now));
        lone.core.link_up(lone.others[at], lone.now);
    }
    // Links that carried more than a few messages are no strangers: they keep the usual idle
    // time.
    for &at in &busy {
        for _ in 0..3 {
            let message = Message::new(lone.now + 60_000, Body::DeliveryStatus { id: 4242, time: lone.now });
            lone.send_from(lone.others[at], message, lone.others[at]);
        }
    }
    for &at in dropped.iter().chain(&busy) {
        let next = lone.other(at);
        looped(&mut lone, next);
    }
    wait(&mut lone, 12);
    let open = |lone: &Lone, routers: &[usize]| {
        routers.iter().filter(|&&at| lone.core.is_linked(&lone.others[at])).count()
    };
    assert!(
        open(&lone, &dropped) <= 2,
        "{} of 8 links that only brought a dropped build are open",
        open(&lone, &dropped)
    );
    assert_eq!(open(&lone, &quiet), 8);
    assert_eq!(open(&lone, &busy), 8);
    // A link another router opened goes early only once a third of our links are in use. This
    // one is a router we do not know, so that nothing of ours uses it.
    let stranger = Hop { router: Hash(random()), key: random() };
    assert!(lone.core.link_offered(stranger.router, lone.now));
    lone.core.link_up(stranger.router, lone.now);
    looped(&mut lone, stranger);
    wait(&mut lone, 12);
    assert!(lone.core.is_linked(&stranger.router), "closed early with room to spare");
    loop {
        let router = Hash(random());
        if !lone.core.link_offered(router, lone.now) {
            break;
        }
        lone.core.link_up(router, lone.now);
    }
    wait(&mut lone, 1);
    assert!(!lone.core.is_linked(&stranger.router), "a stranger's link stayed open near the limit");
    assert_eq!(open(&lone, &quiet), 8, "a link we opened closed within 2 minutes");
}

#[test]
fn test_others_may_not_open_the_last_5_percent_of_our_links_as_java_i2p() {
    // 64 KiB/s: 300 links. We open 80 of them, others the rest up to 95%.
    let mut lone = Lone::of(120, 64);
    for at in 0..80 {
        if lone.core.want_link(lone.others[at], lone.now) {
            lone.core.link_up(lone.others[at], lone.now);
        }
    }
    while lone.core.counters().links < 285 {
        let router = Hash(random());
        assert!(lone.core.link_offered(router, lone.now), "refused below 95%");
        lone.core.link_up(router, lone.now);
    }
    lone.core.take_actions();
    // Java's transports turn away whoever dials past 95% of their limit, keeping the rest for
    // the links we open, even when an idle one could make room.
    lone.now += 60_000;
    assert!(!lone.core.link_offered(Hash(random()), lone.now), "a stranger got one of the last 15 links");
    let ours = lone.others[90];
    assert!(lone.core.want_link(ours, lone.now));
    lone.core.link_up(ours, lone.now);
    assert!(lone.core.is_linked(&ours));
}

#[test]
fn test_a_router_near_its_link_limit_publishes_d_as_java_i2p() {
    // 64 KiB/s: 300 links.
    let mut lone = Lone::of(120, 64);
    assert_eq!(lone.core.counters().transit.congestion(), None);
    for at in 0..80 {
        if lone.core.want_link(lone.others[at], lone.now) {
            lone.core.link_up(lone.others[at], lone.now);
        }
    }
    // Java I2P publishes D once its transports are past 93% of their limit, just before they
    // turn away whoever dials at 95%.
    while lone.core.counters().links < 278 {
        let router = Hash(random());
        assert!(lone.core.link_offered(router, lone.now));
        lone.core.link_up(router, lone.now);
    }
    assert_eq!(lone.core.counters().transit.congestion(), None, "D at 278 links of 300");
    let router = Hash(random());
    assert!(lone.core.link_offered(router, lone.now));
    lone.core.link_up(router, lone.now);
    assert_eq!(lone.core.counters().transit.congestion(), Some('D'), "no D at 279 links of 300");
}

#[test]
fn test_a_change_of_congestion_is_published_at_most_every_30_minutes_as_java_i2p() {
    // 64 KiB/s: 300 links.
    let mut lone = Lone::of(120, 64);
    // What the router info says at the start.
    assert_eq!(lone.core.congestion_to_publish(lone.now), Some(None));
    assert_eq!(lone.core.congestion_to_publish(lone.now), None, "nothing changed");
    for at in 0..80 {
        if lone.core.want_link(lone.others[at], lone.now) {
            lone.core.link_up(lone.others[at], lone.now);
        }
    }
    while lone.core.counters().links < 280 {
        let router = Hash(random());
        assert!(lone.core.link_offered(router, lone.now));
        lone.core.link_up(router, lone.now);
    }
    assert_eq!(lone.core.counters().transit.congestion(), Some('D'));
    // Java I2P looks at its caps when it republishes its router info, every 29 to 43 minutes; a
    // link count that crosses 93% back and forth must not republish ours every minute.
    lone.now += 29 * 60_000;
    assert_eq!(lone.core.congestion_to_publish(lone.now), None, "D published within 30 minutes");
    lone.now += 60_000;
    assert_eq!(lone.core.congestion_to_publish(lone.now), Some(Some('D')));
    assert_eq!(lone.core.congestion_to_publish(lone.now + 31 * 60_000), None, "nothing changed");
}
