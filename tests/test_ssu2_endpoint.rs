// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Two SSU2 endpoints that exchange datagrams in memory: dials with and without a token, lost
//! handshake packets, refusals, and sessions that end.

use std::net::SocketAddr;

use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Hash, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::i2np::{Body, Message};
use i2p::transport::ssu2::endpoint::{Endpoint, Output};
use i2p::transport::ssu2::handshake::Peer;

const NOW: u64 = 1_800_000_000_000;

fn at(n: u8) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, n], 9000 + u16::from(n)))
}

/// An endpoint and what it reported.
struct Node {
    endpoint: Endpoint,
    keys: KeyPair,
    intro: [u8; 32],
    info: RouterInfo,
    at: SocketAddr,
    hash: Hash,
    peer: Peer,
    got: Vec<Output>,
    /// Datagrams it sent.
    sent: usize,
    /// Its clock runs this far ahead, in ms.
    skew: u64,
}

impl Node {
    fn new(n: u8) -> Self {
        Self::with(at(n), &[], 0)
    }

    /// A node at an address, with more options in its SSU2 address, and `extra` NTCP2 addresses
    /// that make its router info bigger.
    fn with(at: SocketAddr, more: &[(&str, &str)], extra: usize) -> Self {
        let keys = KeyPair::generate();
        let intro: [u8; 32] = random();
        let (s, i) = (base64_encode(keys.public()), base64_encode(&intro));
        let (host, port) = (at.ip().to_string(), at.port().to_string());
        let mut options =
            vec![("host", host.as_str()), ("port", port.as_str()), ("s", &*s), ("i", &*i), ("v", "2")];
        options.extend_from_slice(more);
        let mut addresses = vec![Address { cost: 10, style: "SSU2".into(), options: Mapping::of(&options) }];
        let noise: Vec<String> = (0..extra).map(|_| base64_encode(&random::<96>())).collect();
        for junk in &noise {
            let options = [("host", "203.0.113.1"), ("port", "1"), ("x", junk.as_str())];
            addresses.push(Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) });
        }
        let ri = Mapping::of(&[("caps", "LR"), ("netId", "2"), ("router.version", "0.9.71")]);
        let info = RouterInfo::create(&Keys::router(), NOW, &addresses, &ri).unwrap();
        let peer = Peer { static_key: *keys.public(), intro_key: intro };
        let endpoint = Endpoint::new(keys.clone(), intro, info.clone());
        Self { hash: info.hash(), endpoint, keys, intro, info, at, peer, got: vec![], sent: 0, skew: 0 }
    }

    /// Starts again with the same keys, and forgets everything else, tokens included.
    fn restart(&mut self) {
        self.endpoint = Endpoint::new(self.keys.clone(), self.intro, self.info.clone());
        self.got.clear();
    }

    fn ups(&self) -> Vec<u64> {
        self.got.iter().filter_map(|o| if let Output::Up { id, .. } = o { Some(*id) } else { None }).collect()
    }

    fn accepted(&self) -> Vec<(u64, Hash)> {
        self.got
            .iter()
            .filter_map(
                |o| if let Output::Accepted { id, info } = o { Some((*id, info.hash())) } else { None },
            )
            .collect()
    }

    fn downs(&self) -> Vec<u64> {
        self.got
            .iter()
            .filter_map(|o| if let Output::Down { id, .. } = o { Some(*id) } else { None })
            .collect()
    }

    fn messages(&self) -> Vec<Vec<u8>> {
        self.got
            .iter()
            .filter_map(|o| match o {
                Output::Message(_, Message { body: Body::Data(data), .. }) => Some(data.clone()),
                _ => None,
            })
            .collect()
    }
}

/// Nodes and the wire between them. The others dial node 1.
struct Net {
    nodes: Vec<Node>,
    now: u64,
    /// Datagrams that crossed the wire, in order.
    count: usize,
}

impl Net {
    fn new() -> Self {
        Self::of(vec![Node::new(1), Node::new(2)])
    }

    fn of(nodes: Vec<Node>) -> Self {
        Self { nodes, now: NOW, count: 0 }
    }

    /// Runs for `ms`; `fate(n)` says whether the n-th datagram arrives.
    fn run(&mut self, ms: u64, mut fate: impl FnMut(usize) -> bool) {
        self.run_between(ms, |n, _, _| fate(n));
    }

    /// Runs for `ms`; `fate(n, from, to)` says whether the n-th datagram, from node `from` to node
    /// `to`, arrives.
    fn run_between(&mut self, ms: u64, mut fate: impl FnMut(usize, usize, usize) -> bool) {
        let end = self.now + ms;
        while self.now < end {
            let mut moved = false;
            for i in 0..self.nodes.len() {
                let node_now = self.now + self.nodes[i].skew;
                let outputs = self.nodes[i].endpoint.poll(node_now);
                for output in outputs {
                    let Output::Send(to, datagram) = output else {
                        self.nodes[i].got.push(output);
                        continue;
                    };
                    moved = true;
                    self.nodes[i].sent += 1;
                    self.count += 1;
                    let from = self.nodes[i].at;
                    if let Some(j) = self.nodes.iter().position(|node| node.at == to)
                        && fate(self.count, i, j)
                    {
                        let target_now = self.now + self.nodes[j].skew;
                        self.nodes[j].endpoint.receive(from, &datagram, target_now);
                    }
                }
            }
            if moved {
                self.now += 2;
            } else {
                let next =
                    self.nodes.iter().map(|n| n.endpoint.wakeup(self.now + n.skew) - n.skew).min().unwrap();
                self.now = next.clamp(self.now + 1, end);
            }
        }
    }

    fn dial(&mut self) -> u64 {
        self.dial_from(0)
    }

    /// Node `i` dials node 1.
    fn dial_from(&mut self, i: usize) -> u64 {
        let (hash, peer, at) = (self.nodes[1].hash, self.nodes[1].peer, self.nodes[1].at);
        let now = self.now + self.nodes[i].skew;
        self.nodes[i].endpoint.dial(hash, peer, at, None, now)
    }
}

fn data(n: usize, fill: u8) -> Message {
    Message::new(NOW + 600_000, Body::Data(vec![fill; n]))
}

#[test]
fn test_a_dial_opens_a_session_both_ways_and_the_next_needs_no_token_request() {
    let mut net = Net::new();
    let id = net.dial();
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[0].ups(), vec![id]);
    let accepted = net.nodes[1].accepted();
    assert_eq!(accepted.iter().map(|(_, hash)| *hash).collect::<Vec<_>>(), vec![net.nodes[0].hash]);
    let theirs = accepted[0].0;
    assert_eq!(net.nodes[1].sent, 3, "Retry, Session Created, an acknowledgement and a token");

    net.nodes[0].endpoint.send(id, &data(3000, 1), net.now);
    net.nodes[1].endpoint.send(theirs, &data(50, 2), net.now);
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[1].messages(), vec![vec![1; 3000]]);
    assert_eq!(net.nodes[0].messages(), vec![vec![2; 50]]);
    assert_eq!(net.nodes[0].endpoint.sessions(), 1);

    net.nodes[0].endpoint.close(id, net.now);
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[1].downs(), vec![theirs]);
    assert_eq!(net.nodes[1].endpoint.sessions(), 0);

    // The token from the first session saves the Token Request and the Retry.
    let before = net.nodes[1].sent;
    let again = net.dial();
    net.run(1_000, |_| true);
    assert!(net.nodes[0].ups().contains(&again));
    assert_eq!(net.nodes[1].sent - before, 2, "Session Created and an acknowledgement and token");
}

#[test]
fn test_lost_handshake_packets_are_sent_again() {
    for lost in 1..=5 {
        let mut net = Net::new();
        let id = net.dial();
        net.run(20_000, |n| n != lost);
        assert_eq!(net.nodes[0].ups(), vec![id], "packet {lost} lost");
        assert_eq!(net.nodes[1].accepted().len(), 1, "packet {lost} lost");
        net.nodes[0].endpoint.send(id, &data(100, 7), net.now);
        net.run(2_000, |_| true);
        assert_eq!(net.nodes[1].messages(), vec![vec![7; 100]], "packet {lost} lost");
    }
}

#[test]
fn test_a_dial_to_nobody_fails_in_time() {
    let mut net = Net::new();
    let id = net.dial();
    net.run(30_000, |_| false);
    assert_eq!(net.nodes[0].downs(), vec![id]);
    assert!(net.nodes[0].sent >= 4, "sent again before giving up: {}", net.nodes[0].sent);
}

#[test]
fn test_a_clock_far_off_is_refused() {
    let mut net = Net::new();
    net.nodes[1].skew = 10 * 60_000;
    let id = net.dial();
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
    assert!(net.nodes[0].ups().is_empty() && net.nodes[1].accepted().is_empty());
}

#[test]
fn test_garbage_is_ignored() {
    let mut net = Net::new();
    for len in [0, 39, 40, 64, 100, 1400, 1501] {
        let junk: Vec<u8> = (0..len).map(|_| random::<1>()[0]).collect();
        net.nodes[1].endpoint.receive(at(9), &junk, NOW);
    }
    assert!(net.nodes[1].endpoint.poll(NOW).is_empty(), "nothing answered");
    let id = net.dial();
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[0].ups(), vec![id]);
}

#[test]
fn test_an_idle_session_is_kept_and_a_silent_one_ends() {
    let mut net = Net::new();
    let id = net.dial();
    net.run(1_000, |_| true);
    net.run(10 * 60_000, |_| true);
    assert!(net.nodes[0].downs().is_empty(), "keepalives hold it");
    let sent = net.count;
    net.run(10 * 60_000, |n| n <= sent);
    assert_eq!(net.nodes[0].downs(), vec![id]);
    assert_eq!(net.nodes[1].downs().len(), 1);
}

#[test]
fn test_lost_answers_late_in_the_handshake_are_made_good() {
    // 4 and 5: Session Created and its copy, so that Alice sends Session Request again.
    // 5: Session Confirmed, which Alice sends again. 6: what Bob sends after it, so that Alice
    // sends Session Confirmed again and Bob acknowledges it again.
    for lost in [&[4, 5][..], &[5], &[6], &[6, 8]] {
        let mut net = Net::new();
        let id = net.dial();
        net.run(20_000, |n| !lost.contains(&n));
        assert_eq!(net.nodes[0].ups(), vec![id], "{lost:?}");
        assert_eq!(net.nodes[1].accepted().len(), 1, "{lost:?}");
        net.nodes[0].endpoint.send(id, &data(100, 7), net.now);
        net.run(3_000, |_| true);
        assert_eq!(net.nodes[1].messages(), vec![vec![7; 100]], "{lost:?}");
        assert!(net.nodes[0].downs().is_empty(), "{lost:?}");
    }
}

#[test]
fn test_a_token_that_bob_forgot_costs_a_retry() {
    let mut net = Net::new();
    net.dial();
    net.run(1_000, |_| true);
    // Alice has a token now; Bob starts again and knows nothing of it.
    net.nodes[1].restart();
    let sent = net.nodes[1].sent;
    let id = net.dial();
    net.run(1_000, |_| true);
    assert!(net.nodes[0].ups().contains(&id));
    assert_eq!(net.nodes[1].sent - sent, 3, "Retry, Session Created, acknowledgement and token");
}

#[test]
fn test_a_session_request_from_a_clock_far_off_is_refused() {
    let mut net = Net::new();
    net.dial();
    net.run(1_000, |_| true);
    // With a token Alice skips the Token Request, so Bob refuses the request itself.
    net.nodes[0].skew = 5 * 60_000;
    let id = net.dial();
    net.run(1_000, |_| true);
    assert!(net.nodes[0].downs().contains(&id));
    assert_eq!(net.nodes[1].accepted().len(), 1, "only the first");
}

#[test]
fn test_one_address_gets_four_handshakes_at_once_and_no_more() {
    let same = |port| SocketAddr::from(([198, 51, 100, 9], port));
    let mut nodes = vec![Node::new(3), Node::new(1)];
    nodes.extend((0..5).map(|n| Node::with(same(4000 + n), &[], 0)));
    let mut net = Net::of(nodes);
    // Each gets a token first, one after the other, and goes away again.
    for i in 2..7 {
        let id = net.dial_from(i);
        net.run(1_000, |_| true);
        net.nodes[i].endpoint.close(id, net.now);
        net.run(1_000, |_| true);
    }
    for node in &mut net.nodes {
        node.got.clear();
    }
    // All at once now. Bob hears only their Session Requests, so his handshakes stay open.
    for i in 2..7 {
        net.dial_from(i);
    }
    let mut heard = [0; 8];
    net.run_between(1_000, |_, from, to| {
        if to != 1 {
            return true;
        }
        heard[from] += 1;
        heard[from] == 1
    });
    let refused: Vec<usize> = (2..7).filter(|&i| !net.nodes[i].downs().is_empty()).collect();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(net.nodes[1].accepted().is_empty());
}

#[test]
fn test_a_big_router_info_goes_in_several_packets_and_a_small_mtu_is_kept() {
    let alice = Node::with(at(1), &[("mtu", "1280")], 30);
    assert!(alice.info.as_bytes().len() > 3000, "{}", alice.info.as_bytes().len());
    let mut net = Net::of(vec![alice, Node::new(2)]);
    let id = net.dial();
    net.run(2_000, |_| true);
    assert_eq!(net.nodes[0].ups(), vec![id]);
    let (theirs, hash) = net.nodes[1].accepted()[0];
    assert_eq!(hash, net.nodes[0].hash);
    // Bob sends packets that fit Alice's MTU.
    net.nodes[1].endpoint.send(theirs, &data(20_000, 3), net.now);
    let mut largest = 0;
    let (alice_at, bob_at) = (net.nodes[0].at, net.nodes[1].at);
    for _ in 0..200 {
        for output in net.nodes[1].endpoint.poll(net.now) {
            if let Output::Send(_, packet) = output {
                largest = largest.max(packet.len());
                net.nodes[0].endpoint.receive(bob_at, &packet, net.now);
            }
        }
        for output in net.nodes[0].endpoint.poll(net.now) {
            match output {
                Output::Send(_, packet) => net.nodes[1].endpoint.receive(alice_at, &packet, net.now),
                other => net.nodes[0].got.push(other),
            }
        }
        net.now += 10;
    }
    assert!(largest > 1000 && largest <= 1280 - 28, "{largest}");
    assert_eq!(net.nodes[0].messages(), vec![vec![3; 20_000]]);
}

#[test]
fn test_a_router_that_dials_itself_gets_nowhere() {
    let mut net = Net::of(vec![Node::new(5), Node::new(1)]);
    let (hash, peer, at) = (net.nodes[0].hash, net.nodes[0].peer, net.nodes[0].at);
    let id = net.nodes[0].endpoint.dial(hash, peer, at, None, NOW);
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
    assert!(net.nodes[0].accepted().is_empty());
}

#[test]
fn test_blocks_for_the_machinery_tokens_and_infos_are_passed_on() {
    use i2p::transport::ssu2::blocks::Block;
    let mut net = Net::new();
    let id = net.dial();
    net.run(1_000, |_| true);
    let theirs = net.nodes[1].accepted()[0].0;
    net.nodes[0].endpoint.send_control(id, Block::RelayTagRequest);
    net.nodes[0].endpoint.send_control(id, Block::RouterInfo { data: vec![1, 2, 3], flood: false });
    net.nodes[1].endpoint.send_control(theirs, Block::Address(at(7)));
    net.run(1_000, |_| true);
    assert!(net.nodes[1].got.iter().any(|o| matches!(o, Output::Block(_, Block::RelayTagRequest))));
    assert!(net.nodes[1].got.iter().any(|o| matches!(o, Output::Info(data) if data == &[1, 2, 3])));
    assert!(net.nodes[0].got.iter().any(|o| matches!(o, Output::Observed(seen) if *seen == at(7))));
    // Going away tells everybody.
    net.nodes[1].endpoint.close_all(net.now);
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
}
