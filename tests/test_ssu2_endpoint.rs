// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2 endpoints that exchange datagrams in memory: dials with and without a token, lost
//! handshake packets, refusals, sessions that end, and peer tests behind firewalls and NATs.

use std::cell::Cell;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use i2p::Reachability;
use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Hash, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::i2np::{Body, Message};
use i2p::transport::ssu2::blocks::{self, Block};
use i2p::transport::ssu2::endpoint::{Endpoint, Output};
use i2p::transport::ssu2::handshake::{Initiator, Peer, connection_id, open_long, seal_long};
use i2p::transport::ssu2::header::{self, Header, nonce_ids};
use i2p::transport::ssu2::peer_test::{Context, endpoint_bytes, parse, signed_part};
use i2p::transport::ssu2::relay::{Relays, parse_request};
use i2p::transport::ssu2::session::{Event, Session};
use i2p::transport::ssu2::sessions::{Links, Listed};

const NOW: u64 = 1_800_000_000_000;

fn at(n: u8) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, n], 9000 + u16::from(n)))
}

/// A public address, as peer tests want.
fn public(n: u8) -> SocketAddr {
    SocketAddr::from(([11, 0, 0, n], 9000 + u16::from(n)))
}

/// A public IPv6 address.
fn public6(n: u8) -> SocketAddr {
    SocketAddr::from(([0x2a00, 0, 0, 0, 0, 0, 0, u16::from(n)], 9000 + u16::from(n)))
}

/// An endpoint and what it reported.
struct Node {
    endpoint: Endpoint,
    identity: Keys,
    keys: KeyPair,
    intro: [u8; 32],
    info: RouterInfo,
    at: SocketAddr,
    hash: Hash,
    got: Vec<Output>,
    /// Datagrams it sent.
    sent: usize,
    /// The largest datagram it sent.
    largest: usize,
    /// Its clock runs this far ahead, in ms.
    skew: u64,
    /// Behind a firewall: only the addresses it sent to reach it.
    firewall: Option<HashSet<SocketAddr>>,
    /// Behind a symmetric NAT: each node sees it at another port, its own plus the node's number.
    symmetric: bool,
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
        let identity = Keys::router();
        let info = RouterInfo::create(&identity, NOW, &addresses, &ri).unwrap();
        let endpoint = Endpoint::new(identity.clone(), keys.clone(), intro, info.clone());
        let (got, firewall) = (vec![], None);
        Self {
            hash: info.hash(),
            endpoint,
            identity,
            keys,
            intro,
            info,
            at,
            got,
            sent: 0,
            largest: 0,
            skew: 0,
            firewall,
            symmetric: false,
        }
    }

    /// A node at a public address that helps with peer tests.
    fn helper(n: u8) -> Self {
        Self::with(public(n), &[("caps", "B")], 0)
    }

    /// Starts again with the same keys, and forgets everything else, tokens included.
    fn restart(&mut self) {
        self.endpoint =
            Endpoint::new(self.identity.clone(), self.keys.clone(), self.intro, self.info.clone());
        self.got.clear();
    }

    /// The peer tests of ours that ended.
    fn tested(&self) -> Vec<(Reachability, Option<SocketAddr>)> {
        self.got
            .iter()
            .filter_map(|o| {
                if let Output::Tested(outcome) = o { Some((outcome.result, outcome.seen)) } else { None }
            })
            .collect()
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
                    self.nodes[i].largest = self.nodes[i].largest.max(datagram.len());
                    self.count += 1;
                    if let Some(firewall) = &mut self.nodes[i].firewall {
                        firewall.insert(to);
                    }
                    let Some(j) = self
                        .nodes
                        .iter()
                        .position(|node| node.at == to || (node.symmetric && node.at.ip() == to.ip()))
                    else {
                        continue;
                    };
                    let mut from = self.nodes[i].at;
                    if self.nodes[i].symmetric {
                        from.set_port(from.port() + u16::try_from(j).unwrap() + 1);
                    }
                    let blocked =
                        self.nodes[j].firewall.as_ref().is_some_and(|firewall| !firewall.contains(&from));
                    if !blocked && fate(self.count, i, j) {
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
        self.dial_between(i, 1)
    }

    /// Node `i` dials node `j`.
    fn dial_between(&mut self, i: usize, j: usize) -> u64 {
        let (info, at) = (self.nodes[j].info.clone(), self.nodes[j].at);
        let now = self.now + self.nodes[i].skew;
        self.nodes[i].endpoint.dial(&info, at, now)
    }
}

fn data(n: usize, fill: u8) -> Message {
    Message::new(NOW + 600_000, Body::Data(vec![fill; n]))
}

#[test]
fn test_new_observers_can_replace_a_full_table_after_a_network_change() {
    use i2p::transport::ssu2::peer_test::Observations;
    let mut votes = Observations::default();
    for _ in 0..2 {
        votes.record(Hash([0; 32]), public(1));
    }
    assert_eq!(votes.candidate(), None);
    for id in 1..32 {
        votes.record(Hash([id; 32]), public(1));
    }
    assert_eq!(votes.candidate(), Some(public(1)));
    for id in 32..48 {
        votes.record(Hash([id; 32]), public(2));
    }
    assert_eq!(votes.candidate(), Some(public(2)), "newest wins a tie");
    for id in 48..80 {
        votes.record(Hash([id; 32]), public6(1));
    }
    assert_eq!(votes.candidate(), Some(public(2)));
}

#[test]
fn test_inconclusive_retests_preserve_the_verdict_only_for_the_same_socket() {
    use i2p::transport::ssu2::peer_test::{Outcome, Verdict};
    for tested in [public(1), public6(1)] {
        for result in [Reachability::Firewalled, Reachability::SymmetricNat, Reachability::Reachable] {
            let mut verdict = Verdict::default();
            let unknown = Outcome { result: Reachability::Unknown, tested, seen: None };
            verdict.record(unknown);
            assert_eq!(verdict.at(tested), Some(Reachability::Unknown));
            verdict.record(Outcome { result, ..unknown });
            verdict.record(unknown);
            assert_eq!(verdict.at(tested), Some(result));
            let changed = SocketAddr::new(tested.ip(), 9999);
            verdict.record(Outcome { tested: changed, ..unknown });
            assert_eq!(verdict.at(tested), None);
            assert_eq!(verdict.at(changed), Some(Reachability::Unknown));
        }
    }
}

#[test]
fn test_outbound_only_ignores_new_handshakes_but_can_still_dial() {
    let mut net = Net::new();
    net.nodes[1].endpoint.set_listening(false);
    net.dial();
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[1].sent, 0);
    assert!(net.nodes[1].accepted().is_empty());
    let id = net.dial_between(1, 0);
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[1].ups(), vec![id]);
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
    let id = net.dial_between(0, 0);
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
    assert!(net.nodes[0].accepted().is_empty());
}

#[test]
fn test_a_routers_own_info_and_addresses_are_passed_on() {
    let mut net = Net::new();
    let id = net.dial();
    net.run(1_000, |_| true);
    let theirs = net.nodes[1].accepted()[0].0;
    // What a router says about others stays here.
    let (own, other) = (net.nodes[0].info.as_bytes().to_vec(), Node::new(3).info.as_bytes().to_vec());
    for data in [vec![1, 2, 3], other, own.clone()] {
        net.nodes[0].endpoint.send_control(id, Block::RouterInfo { data, flood: false });
    }
    net.nodes[1].endpoint.send_control(theirs, Block::Address(at(7)));
    net.run(1_000, |_| true);
    let infos = net.nodes[1].got.iter().filter_map(|output| match output {
        Output::Info(data) => Some(data),
        _ => None,
    });
    assert_eq!(infos.collect::<Vec<_>>(), [&own]);
    assert!(net.nodes[0].got.iter().any(|o| matches!(o, Output::Observed(_, seen) if *seen == at(7))));
    // Going away tells everybody.
    net.nodes[1].endpoint.close_all(net.now);
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
}

/// Alice (node 0) and Charlie (node 2) have sessions with Bob (node 1); Alice tests her address.
fn peer_test(alice: Node, fate: impl FnMut(usize, usize, usize) -> bool) -> Net {
    let tested = alice.at;
    let mut net = Net::of(vec![alice, Node::helper(2), Node::helper(3)]);
    net.dial_between(0, 1);
    net.dial_between(2, 1);
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[1].endpoint.sessions(), 2);
    assert!(net.nodes[0].endpoint.peer_test(tested, net.now));
    assert!(!net.nodes[0].endpoint.peer_test(tested, net.now), "one test at a time");
    assert!(net.nodes[0].endpoint.testing());
    net.run_between(30_000, fate);
    assert!(!net.nodes[0].endpoint.testing());
    net
}

#[test]
fn test_a_router_that_others_reach_learns_so_from_a_peer_test() {
    let net = peer_test(Node::with(public(1), &[], 0), |_, _, _| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Reachable, Some(public(1)))]);
    assert!(net.nodes[1].tested().is_empty() && net.nodes[2].tested().is_empty());
}

#[test]
fn test_a_router_info_too_big_for_a_block_reaches_charlie_as_a_message() {
    // Bob passes Alice's router info on as a DatabaseStore message, which may come after the test.
    let net = peer_test(Node::with(public(1), &[], 12), |_, _, _| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Reachable, Some(public(1)))]);
}

#[test]
fn test_a_firewalled_router_learns_so_from_a_peer_test() {
    let mut alice = Node::with(public(1), &[], 0);
    alice.firewall = Some(HashSet::new());
    let net = peer_test(alice, |_, _, _| true);
    // Message 5 did not get through; Alice's message 6 opened the way for message 7.
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Firewalled, Some(public(1)))]);
}

#[test]
fn test_a_router_behind_a_symmetric_nat_learns_so_from_a_peer_test() {
    let mut alice = Node::with(public(1), &[], 0);
    alice.firewall = Some(HashSet::new());
    alice.symmetric = true;
    let net = peer_test(alice, |_, _, _| true);
    // Charlie saw Alice at another port than Bob did.
    let mut seen = public(1);
    seen.set_port(seen.port() + 3);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::SymmetricNat, Some(seen))]);
}

#[test]
fn test_a_firewalled_router_whose_message_6_is_lost_is_still_firewalled() {
    let mut alice = Node::with(public(1), &[], 0);
    alice.firewall = Some(HashSet::new());
    let net = peer_test(alice, |_, from, to| !(from == 0 && to == 2));
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Firewalled, None)]);
}

/// Three routers on IPv6: Alice, Bob and Charlie. Bob and Charlie help with tests, Charlie only
/// if he can send to IPv6 addresses.
fn ipv6_net(charlie_has_ipv6: bool) -> Net {
    let mut nodes: Vec<Node> = (1..=3)
        .map(|n| {
            let mut node = Node::with(public6(n), if n == 1 { &[] } else { &[("caps", "B")] }, 0);
            node.endpoint.set_ipv6(n != 3 || charlie_has_ipv6);
            node
        })
        .collect();
    nodes[0].endpoint.set_ipv6(true);
    let mut net = Net::of(nodes);
    net.dial_between(0, 1);
    net.dial_between(2, 1);
    net.run(1_000, |_| true);
    net
}

#[test]
fn test_a_peer_test_runs_over_ipv6_in_all_three_roles() {
    let mut net = ipv6_net(true);
    assert!(net.nodes[0].endpoint.peer_test(public6(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Reachable, Some(public6(1)))]);
    // The handshake and the test fit IPv6 datagrams.
    assert!(net.nodes.iter().all(|node| node.largest <= 1452));
}

#[test]
fn test_a_firewalled_router_learns_so_over_ipv6() {
    let mut net = ipv6_net(true);
    net.nodes[0].firewall = Some(HashSet::new());
    assert!(net.nodes[0].endpoint.peer_test(public6(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Firewalled, Some(public6(1)))]);
}

#[test]
fn test_a_charlie_without_ipv6_refuses_an_ipv6_test() {
    let mut net = ipv6_net(false);
    assert!(net.nodes[0].endpoint.peer_test(public6(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Unknown, None)]);
}

#[test]
fn test_an_address_is_tested_only_through_a_bob_of_its_family() {
    // Alice's only session is over IPv4: she cannot test an IPv6 address through it, and Bob has
    // no Charlie for IPv6 if asked.
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::helper(2), Node::helper(3)]);
    net.nodes[0].endpoint.set_ipv6(true);
    net.dial_between(0, 1);
    net.dial_between(2, 1);
    net.run(1_000, |_| true);
    assert!(!net.nodes[0].endpoint.peer_test(public6(1), net.now));
    assert!(net.nodes[0].endpoint.peer_test(public(1), net.now));
}

#[test]
fn test_big_messages_go_in_datagrams_that_fit_ipv6() {
    // The largest datagram that a 20 kB message needs, sent to an address of each family.
    let largest = |a: SocketAddr, b: SocketAddr| {
        let mut net = Net::of(vec![Node::with(a, &[], 0), Node::with(b, &[], 0)]);
        let id = net.dial_between(0, 1);
        net.run(1_000, |_| true);
        net.nodes[0].endpoint.send(id, &Message::new(NOW + 60_000, Body::Data(vec![7; 20_000])), net.now);
        net.run(5_000, |_| true);
        assert_eq!(net.nodes[1].messages(), vec![vec![7; 20_000]]);
        net.nodes[0].largest
    };
    let (v4, v6) = (largest(public(1), public(2)), largest(public6(1), public6(2)));
    assert!(v4 <= 1472 && v6 <= 1452 && v6 < v4, "{v4} {v6}");
}

#[test]
fn test_a_peer_test_without_charlie_tells_nothing() {
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::helper(2)]);
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    assert!(net.nodes[0].endpoint.peer_test(public(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Unknown, None)]);
}

#[test]
fn test_bob_refuses_to_test_an_address_that_is_not_alices() {
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::helper(2), Node::helper(3)]);
    net.dial_between(0, 1);
    net.dial_between(2, 1);
    net.run(1_000, |_| true);
    // Another IP, then one that is not public, then a privileged port.
    for tested in [public(9), at(1), SocketAddr::from(([11, 0, 0, 1], 80))] {
        net.nodes[0].got.clear();
        assert!(net.nodes[0].endpoint.peer_test(tested, net.now));
        net.run(30_000, |_| true);
        assert_eq!(net.nodes[0].tested(), vec![(Reachability::Unknown, None)], "{tested}");
    }
}

#[test]
fn test_charlie_refuses_alice_when_they_are_linked_already() {
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::helper(2), Node::helper(3)]);
    net.dial_between(0, 1);
    net.dial_between(2, 1);
    net.dial_between(0, 2);
    net.run(1_000, |_| true);
    assert!(net.nodes[0].endpoint.peer_test(public(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Unknown, None)]);
}

#[test]
fn test_only_routers_that_offer_to_help_are_asked_to_test() {
    // Node 1 publishes no B capability.
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::with(public(2), &[], 0)]);
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    assert!(!net.nodes[0].endpoint.peer_test(public(1), net.now));
    assert!(!net.nodes[0].endpoint.testing());
}

#[test]
fn test_a_peer_test_whose_answer_is_lost_ends_unknown() {
    // Everything from Bob to Alice is lost after the handshake: no message 4.
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::helper(2), Node::helper(3)]);
    net.dial_between(0, 1);
    net.dial_between(2, 1);
    net.run(1_000, |_| true);
    assert!(net.nodes[0].endpoint.peer_test(public(1), net.now));
    net.run_between(30_000, |_, from, to| to != 0 || from == 0);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Unknown, None)]);
}

#[test]
fn test_bob_refuses_a_request_that_alice_did_not_sign() {
    let mut alice = Node::with(public(1), &[], 0);
    // Her endpoint signs with other keys than those of her router info.
    alice.endpoint = Endpoint::new(Keys::router(), alice.keys.clone(), alice.intro, alice.info.clone());
    let mut net = Net::of(vec![alice, Node::helper(2), Node::helper(3)]);
    net.dial_between(0, 1);
    net.dial_between(2, 1);
    net.run(1_000, |_| true);
    assert!(net.nodes[0].endpoint.peer_test(public(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Unknown, None)]);
}

#[test]
fn test_peer_test_data_reads_back_and_refuses_what_is_malformed() {
    use i2p::transport::ssu2::peer_test::{parse, signed_part, ssu2_of, tests_others};
    for alice in [public(1), "[2001:db8::1]:9000".parse().unwrap()] {
        let data = signed_part(7, 1_800_000_000, alice);
        let parsed = parse(&data).unwrap();
        assert_eq!(
            (parsed.nonce, parsed.time, parsed.alice, parsed.signed),
            (7, 1_800_000_000, alice, data.len())
        );
        // Truncated anywhere.
        assert!((0..data.len()).all(|cut| parse(&data[..cut]).is_none()));
    }
    let mut data = signed_part(7, 1, public(1));
    data[0] = 1;
    assert!(parse(&data).is_none(), "SSU 1");
    data[0] = 2;
    data[9] = 10;
    assert!(parse(&data).is_none(), "an address of 8 bytes");
    let helper = Node::helper(2);
    assert!(tests_others(&helper.info, false) && !tests_others(&helper.info, true));
    assert_eq!(ssu2_of(&helper.info, false), Some((Some(public(2)), helper.intro)));
    assert_eq!(ssu2_of(&helper.info, true), Some((None, helper.intro)), "no IPv6 address");
    assert!(!tests_others(&Node::with(public(4), &[], 0).info, false));
}

/// Charlie's router info once he has introducers: no host, and their hashes and tags.
fn introduced(node: &Node, introducers: &[(Hash, u32)]) -> RouterInfo {
    let (s, i) = (base64_encode(node.keys.public()), base64_encode(&node.intro));
    let mut options: Vec<(String, String)> =
        vec![("caps".into(), "4".into()), ("s".into(), s), ("i".into(), i), ("v".into(), "2".into())];
    for (n, (router, tag)) in introducers.iter().enumerate() {
        options.push((format!("ih{n}"), base64_encode(&router.0)));
        options.push((format!("itag{n}"), tag.to_string()));
        options.push((format!("iexp{n}"), (NOW / 1000 + 3600).to_string()));
    }
    let options: Vec<(&str, &str)> = options.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let address = Address { cost: 11, style: "SSU2".into(), options: Mapping::of(&options) };
    let ri = Mapping::of(&[("caps", "LU"), ("netId", "2"), ("router.version", "0.9.71")]);
    RouterInfo::create(&node.identity, NOW, &[address], &ri).unwrap()
}

/// Alice (node 0), Bob (node 1), who introduces others, and Charlie (node 2) behind a firewall.
/// Charlie gets a tag from Bob; returns the net and Charlie's router info as he publishes it.
fn relay_net() -> (Net, RouterInfo) {
    let mut charlie = Node::with(public(3), &[], 0);
    charlie.firewall = Some(HashSet::new());
    let mut net =
        Net::of(vec![Node::with(public(1), &[], 0), Node::with(public(2), &[("caps", "BC")], 0), charlie]);
    net.nodes[0].endpoint.set_address(Some(public(1)));
    net.nodes[2].endpoint.set_address(Some(public(3)));
    let now = net.now;
    net.nodes[2].endpoint.want_introducers(true, now);
    net.dial_between(2, 1);
    net.run(2_000, |_| true);
    let introducers = net.nodes[2].endpoint.introducers();
    assert_eq!(introducers.len(), 1);
    assert_eq!(introducers[0].router, net.nodes[1].hash);
    assert!(net.nodes[2].got.iter().any(|o| matches!(o, Output::Introducers)));
    let info = introduced(&net.nodes[2], &[(introducers[0].router, introducers[0].tag)]);
    net.nodes[2].endpoint.set_info(info.clone());
    (net, info)
}

#[test]
fn test_a_router_behind_a_firewall_is_reached_through_its_introducer() {
    let (mut net, charlie) = relay_net();
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let known = [net.nodes[1].info.clone()];
    let (id, dial_first) = net.nodes[0].endpoint.introduce(&charlie, &known, net.now);
    assert!(dial_first.is_none(), "Alice has a session with Bob");
    net.run(5_000, |_| true);
    assert!(net.nodes[0].ups().contains(&id), "{:?}", net.nodes[0].downs());
    assert!(net.nodes[2].accepted().iter().any(|(_, hash)| *hash == net.nodes[0].hash));
    let message = data(3000, 7);
    net.nodes[0].endpoint.send(id, &message, net.now);
    net.run(1_000, |_| true);
    assert_eq!(net.nodes[2].messages(), vec![vec![7; 3000]]);
}

#[test]
fn test_alice_dials_the_introducer_first_when_she_has_no_session_with_it() {
    let (mut net, charlie) = relay_net();
    let known = [net.nodes[1].info.clone()];
    let (id, dial_first) = net.nodes[0].endpoint.introduce(&charlie, &known, net.now);
    assert_eq!(dial_first.map(|info| info.hash()), Some(net.nodes[1].hash));
    net.dial_between(0, 1);
    net.run(5_000, |_| true);
    assert!(net.nodes[0].ups().contains(&id));
}

#[test]
fn test_bobs_answer_is_enough_when_the_hole_punch_is_lost() {
    let (mut net, charlie) = relay_net();
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let known = [net.nodes[1].info.clone()];
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &known, net.now);
    // Charlie's first datagram to Alice, the Hole Punch, is lost.
    let mut punched = false;
    net.run_between(5_000, |_, from, to| {
        let lost = from == 2 && to == 0 && !punched;
        punched |= from == 2 && to == 0;
        !lost
    });
    assert!(net.nodes[0].ups().contains(&id));
}

#[test]
fn test_an_introduction_fails_without_a_usable_introducer() {
    let (mut net, charlie) = relay_net();
    // Alice knows no introducer and has no session with one.
    let (id, dial_first) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    assert!(dial_first.is_none());
    net.run(100, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
    // A router that names no introducer at all.
    let plain = net.nodes[1].info.clone();
    let (id, _) = net.nodes[0].endpoint.introduce(&plain, &[], net.now);
    net.run(100, |_| true);
    assert!(net.nodes[0].downs().contains(&id));
}

#[test]
fn test_bob_refuses_a_tag_he_did_not_give() {
    let (mut net, _) = relay_net();
    let charlie = introduced(&net.nodes[2], &[(net.nodes[1].hash, 12345)]);
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    net.run(5_000, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
    assert!(net.nodes[2].accepted().is_empty());
}

#[test]
fn test_bob_refuses_a_request_alice_did_not_sign() {
    let (mut net, charlie) = relay_net();
    let alice = &mut net.nodes[0];
    alice.endpoint = Endpoint::new(Keys::router(), alice.keys.clone(), alice.intro, alice.info.clone());
    alice.endpoint.set_address(Some(public(1)));
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    net.run(5_000, |_| true);
    assert_eq!(net.nodes[0].downs(), vec![id]);
}

#[test]
fn test_charlie_refuses_an_introduction_to_a_router_he_is_linked_to() {
    let (mut net, charlie) = relay_net();
    net.dial_between(0, 1);
    net.dial_between(2, 0);
    net.run(1_000, |_| true);
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    net.run(5_000, |_| true);
    assert!(net.nodes[0].downs().contains(&id));
}

#[test]
fn test_an_introduction_with_no_answer_ends() {
    let (mut net, charlie) = relay_net();
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    // Bob never hears from Alice again.
    net.run_between(40_000, |_, from, to| !(from == 0 && to == 1));
    assert!(net.nodes[0].downs().contains(&id));
}

#[test]
fn test_introducers_go_when_no_longer_wanted_or_when_their_session_ends() {
    let (mut net, _) = relay_net();
    let now = net.now;
    net.nodes[2].got.clear();
    net.nodes[2].endpoint.want_introducers(false, now);
    net.run(100, |_| true);
    assert!(net.nodes[2].endpoint.introducers().is_empty());
    assert!(net.nodes[2].got.iter().any(|o| matches!(o, Output::Introducers)));
    // Wanted again: the session with Bob is still there, so Bob is asked again.
    net.nodes[2].endpoint.want_introducers(true, now);
    net.run(2_000, |_| true);
    assert_eq!(net.nodes[2].endpoint.introducers().len(), 1);
    net.nodes[2].got.clear();
    let session = net.nodes[1].accepted()[0].0;
    net.nodes[1].endpoint.close(session, net.now);
    net.run(2_000, |_| true);
    assert!(net.nodes[2].endpoint.introducers().is_empty());
    assert!(net.nodes[2].got.iter().any(|o| matches!(o, Output::Introducers)));
}

#[test]
fn test_a_router_that_others_cannot_dial_gives_no_tags() {
    // Bob says he introduces others, but publishes no host himself.
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::with(at(2), &[("caps", "BC")], 0)]);
    let now = net.now;
    net.nodes[0].endpoint.want_introducers(true, now);
    net.dial_between(0, 1);
    net.run(20_000, |_| true);
    assert!(net.nodes[0].endpoint.introducers().is_empty());
}

#[test]
fn test_a_router_that_ignores_a_tag_request_is_not_asked_again_in_that_session() {
    use i2p::transport::ssu2::peer_test::Context;
    use i2p::transport::ssu2::relay::{Act, Relays};
    let (us, bob) = (Node::new(1), Node::with(public(2), &[("caps", "BC")], 0));
    let infos = std::collections::HashMap::from([(bob.hash, bob.info.clone())]);
    let mut relays = Relays::default();
    relays.want_introducers(true);
    let asks = |relays: &mut Relays, sessions: &Vec<(u64, Hash, SocketAddr)>, now: u64| {
        let context = Context {
            keys: &us.identity,
            us: us.hash,
            now,
            sessions,
            infos: &infos,
            address: None,
            reachable: false,
            ipv6: false,
            route: &|at| at,
        };
        relays.poll(&context).iter().filter(|act| matches!(act, Act::Session(..))).count()
    };
    let session = vec![(7, bob.hash, bob.at)];
    assert_eq!(asks(&mut relays, &session, NOW), 1);
    // Bob says nothing, for many minutes.
    let asked: usize = (1..=40).map(|i| asks(&mut relays, &session, NOW + i * 15_000)).sum();
    assert_eq!(asked, 0);
    // A new session with him may ask again.
    assert_eq!(asks(&mut relays, &vec![(8, bob.hash, bob.at)], NOW + 11 * 60_000), 1);
}

#[test]
fn test_relay_data_reads_back_and_refuses_what_is_malformed() {
    use i2p::transport::ssu2::peer_test::endpoint_bytes;
    use i2p::transport::ssu2::relay::{parse_request, parse_response};
    let mut request = [1u32, 2, 3].iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<u8>>();
    request.push(2);
    request.extend_from_slice(&endpoint_bytes(public(1)));
    let parsed = parse_request(&request).unwrap();
    assert_eq!(
        (parsed.nonce, parsed.tag, parsed.time, parsed.alice, parsed.signed),
        (1, 2, 3, public(1), 20)
    );
    assert!((0..request.len()).all(|cut| parse_request(&request[..cut]).is_none()));
    request[12] = 1;
    assert!(parse_request(&request).is_none(), "SSU 1");
    // A refusal may stop after the nonce; an agreement needs an address, a signature and a token.
    let refusal = parse_response(&7u32.to_be_bytes(), false).unwrap();
    assert_eq!((refusal.nonce, refusal.charlie, refusal.token), (7, None, None));
    let mut agreement = [7u32, 9].iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<u8>>();
    agreement.push(2);
    agreement.extend_from_slice(&endpoint_bytes(public(3)));
    assert!(parse_response(&agreement, true).is_none(), "no signature, no token");
    agreement.extend_from_slice(&5u64.to_be_bytes());
    assert!(parse_response(&agreement, true).is_none(), "a token, but no signature");
    agreement.truncate(agreement.len() - 8);
    agreement.extend_from_slice(&[0; 64]);
    agreement.extend_from_slice(&5u64.to_be_bytes());
    let parsed = parse_response(&agreement, true).unwrap();
    assert_eq!(
        (parsed.nonce, parsed.time, parsed.charlie, parsed.signed, parsed.token),
        (7, 9, Some(public(3)), 16, Some(5))
    );
    let mut silent = [7u32, 9].iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<u8>>();
    silent.extend_from_slice(&[2, 0]);
    assert!(parse_response(&silent, true).is_none(), "an agreement without Charlie's address");
    assert_eq!(parse_response(&silent, false).unwrap().signed, 10);
}

#[test]
fn test_charlie_waits_for_a_router_info_that_comes_as_a_message() {
    // Alice's router info is too big for a block: Bob sends it as a DatabaseStore message, in
    // fragments, which may come after his Relay Intro.
    let mut charlie = Node::with(public(3), &[], 0);
    charlie.firewall = Some(HashSet::new());
    let alice = Node::with(public(1), &[], 12);
    let mut net = Net::of(vec![alice, Node::with(public(2), &[("caps", "BC")], 0), charlie]);
    net.nodes[0].endpoint.set_address(Some(public(1)));
    net.nodes[2].endpoint.set_address(Some(public(3)));
    let now = net.now;
    net.nodes[2].endpoint.want_introducers(true, now);
    net.dial_between(2, 1);
    net.dial_between(0, 1);
    net.run(2_000, |_| true);
    let introducer = net.nodes[2].endpoint.introducers()[0];
    let charlie = introduced(&net.nodes[2], &[(introducer.router, introducer.tag)]);
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    net.run(5_000, |_| true);
    assert!(net.nodes[0].ups().contains(&id));
}

#[test]
fn test_charlie_refuses_an_address_he_cannot_reach_or_when_he_does_not_know_his_own() {
    for (alice_at, charlie_at) in [(at(1), Some(public(3))), (public(1), None)] {
        let (mut net, charlie) = relay_net();
        net.nodes[0].endpoint.set_address(Some(alice_at));
        net.nodes[2].endpoint.set_address(charlie_at);
        net.dial_between(0, 1);
        net.run(1_000, |_| true);
        let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
        net.run(5_000, |_| true);
        assert_eq!(net.nodes[0].downs(), vec![id], "{alice_at} {charlie_at:?}");
        assert!(net.nodes[2].accepted().is_empty(), "Charlie let Alice in");
    }
}

#[test]
fn test_a_tag_nobody_asked_for_is_ignored_and_bob_gives_none_unless_reachable() {
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::with(public(2), &[("caps", "BC")], 0)]);
    let id = net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let theirs = net.nodes[1].accepted()[0].0;
    net.nodes[1].endpoint.send_control(theirs, Block::RelayTag(9));
    net.run(1_000, |_| true);
    assert!(net.nodes[0].endpoint.introducers().is_empty());
    // Bob's own router info says nobody can dial him: he gives no tag, though others think so.
    let hidden = Node::with(at(2), &[], 0).info;
    net.nodes[1].endpoint.set_info(hidden);
    let now = net.now;
    net.nodes[0].endpoint.want_introducers(true, now);
    net.run(20_000, |_| true);
    assert!(net.nodes[0].endpoint.introducers().is_empty());
    assert!(net.nodes[0].ups().contains(&id));
}

#[test]
fn test_session_confirmed_is_never_taken_for_a_repeated_session_request() {
    // Unmasked with Bob's intro key, the type byte of Session Confirmed is random: one in 256
    // read as a Session Request, which Bob answered with Session Created again, dropping
    // Session Confirmed until Alice sent it again.
    for round in 0..2000 {
        let mut net = Net::new();
        let id = net.dial();
        net.run(1_000, |_| true);
        assert_eq!(net.nodes[0].ups(), vec![id], "round {round}");
        assert_eq!(net.nodes[1].accepted().len(), 1, "round {round}");
    }
}

#[test]
fn test_a_retry_is_never_taken_for_session_created() {
    // Unmasked with the key of Session Created, the type byte of a Retry is random: one in 256
    // read as Session Created, which failed to decrypt and ended the dial.
    for round in 0..2000 {
        let mut net = Net::new();
        net.dial();
        net.run(1_000, |_| true);
        // Bob forgets the token he gave, so the next dial gets a Retry.
        net.nodes[1].restart();
        let id = net.dial();
        net.run(1_000, |_| true);
        assert!(net.nodes[0].ups().contains(&id), "round {round}");
    }
}

#[test]
fn test_a_hole_punch_nobody_asked_for_does_nothing() {
    use i2p::transport::ssu2::blocks::write;
    use i2p::transport::ssu2::header::{HOLE_PUNCH, Header, nonce_ids};
    let (mut net, charlie) = relay_net();
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    let intro = net.nodes[0].intro;
    // Unknown nonces, a refusal, and no relay response at all.
    for (nonce, blocks) in [
        (5, vec![Block::RelayResponse { code: 0, data: 5u32.to_be_bytes().to_vec() }]),
        (6, vec![Block::RelayResponse { code: 64, data: 6u32.to_be_bytes().to_vec() }]),
        (7, vec![Block::DateTime(1), Block::Padding(10)]),
    ] {
        let (destination, source) = nonce_ids(nonce);
        let header = Header::long(HOLE_PUNCH, destination, 1, source, 1);
        let packet = seal_long(&header, &intro, &write(&blocks)).unwrap();
        net.nodes[0].endpoint.receive(public(9), &packet, net.now);
    }
    assert!(
        net.nodes[0]
            .endpoint
            .poll(net.now)
            .iter()
            .all(|o| !matches!(o, Output::Down { .. } | Output::Up { .. }))
    );
    // The real introduction still works.
    net.run(5_000, |_| true);
    assert!(net.nodes[0].ups().contains(&id));
}

/// The SSU2 keys of a node, as anyone reads them in its router info.
fn peer(node: &Node) -> Peer {
    Peer { static_key: *node.keys.public(), intro_key: node.intro }
}

fn secs(now: u64) -> u32 {
    u32::try_from(now / 1000).unwrap()
}

#[test]
fn test_strangers_cannot_use_up_the_tokens() {
    let mut net = Net::new();
    let bob = peer(&net.nodes[1]);
    for port in 10_000..15_000 {
        let (request, ..) = Initiator::token_request(&bob, secs(NOW)).unwrap();
        net.nodes[1].endpoint.receive(SocketAddr::from(([11, 9, 9, 9], port)), &request, NOW);
    }
    net.nodes[1].endpoint.poll(NOW);
    let id = net.dial();
    net.run(5_000, |_| true);
    assert_eq!(net.nodes[0].ups(), vec![id]);
}

/// Datagrams a node wants to send; everything else it reports is kept.
fn sends(node: &mut Node, now: u64) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut datagrams = Vec::new();
    for output in node.endpoint.poll(now) {
        match output {
            Output::Send(to, datagram) => datagrams.push((to, datagram)),
            other => node.got.push(other),
        }
    }
    datagrams
}

/// Alice dials Bob over a wire that takes `delay` ms each way, for 16 s. `before` runs before each
/// datagram reaches Bob. Returns whether her session came up.
fn dial_over(delay: u64, mut before: impl FnMut(&mut Node, u64)) -> bool {
    let (mut alice, mut bob) = (Node::new(1), Node::new(2));
    alice.endpoint.dial(&bob.info, bob.at, NOW);
    let mut wire: Vec<(u64, bool, Vec<u8>)> = Vec::new();
    for now in (NOW..NOW + 16_000).step_by(10) {
        wire.extend(sends(&mut alice, now).into_iter().map(|(_, it)| (now + delay, true, it)));
        wire.extend(sends(&mut bob, now).into_iter().map(|(_, it)| (now + delay, false, it)));
        let (due, later) = wire.into_iter().partition(|(at, ..)| *at <= now);
        wire = later;
        let due: Vec<(u64, bool, Vec<u8>)> = due;
        for (_, to_bob, datagram) in due {
            if to_bob {
                before(&mut bob, now);
                bob.endpoint.receive(alice.at, &datagram, now);
            } else {
                alice.endpoint.receive(bob.at, &datagram, now);
            }
        }
    }
    alice.ups().len() == 1 && bob.accepted().len() == 1
}

#[test]
fn test_a_spoofed_token_request_does_not_spoil_the_token_of_a_handshake() {
    let alice = at(1);
    assert!(dial_over(20, |bob, now| {
        let (request, ..) = Initiator::token_request(&peer(bob), secs(now)).unwrap();
        bob.endpoint.receive(alice, &request, now);
    }));
}

#[test]
fn test_a_dial_over_a_path_slower_than_the_first_retransmission_succeeds() {
    // The Token Request goes out twice before the first Retry is back, so two Retries come.
    for round_trip in [1_200, 1_300, 1_800] {
        assert!(dial_over(round_trip / 2, |_, _| {}), "round trip {round_trip}");
    }
}

/// A session that a test drives itself: `me` dialed `to`, whose endpoint is a real one.
fn raw_session(me: &Node, to: &mut Node, now: u64) -> Session {
    let (request, ours, theirs) = Initiator::token_request(&peer(to), secs(now)).unwrap();
    to.endpoint.receive(me.at, &request, now);
    let mut packet = sends(to, now).remove(0).1;
    assert_eq!(connection_id(&mut packet, &to.intro).unwrap(), ours);
    let (retry, _) = open_long(&mut packet, &to.intro).unwrap();
    let ids = Some((ours, theirs));
    let mut dial = Initiator::new(&me.keys, &me.intro, &peer(to), retry.token, ids, secs(now), &[]).unwrap();
    to.endpoint.receive(me.at, &dial.request, now);
    let mut packet = sends(to, now).remove(0).1;
    assert_eq!(connection_id(&mut packet, &to.intro).unwrap(), ours);
    dial.read_created(&mut packet).unwrap();
    let (packets, keys) = dial.confirm(&me.info, &[], 1472).unwrap();
    for packet in packets {
        to.endpoint.receive(me.at, &packet, now);
    }
    let mut session = Session::new(keys, theirs, to.at, now);
    session.skip_first();
    session
}

/// Lets `me`, over its own session, talk with `to`, and `to` with the others, for `ms`. Returns
/// what the session brought.
fn talk(
    (me, session): (&Node, &mut Session),
    to: &mut Node,
    others: &mut [Node],
    now: &mut u64,
    ms: u64,
) -> Vec<Event> {
    let mut events = Vec::new();
    for _ in 0..ms / 10 {
        *now += 10;
        for (_, packet) in session.poll(*now) {
            to.endpoint.receive(me.at, &packet, *now);
        }
        for (at, mut packet) in sends(to, *now) {
            if at == me.at {
                if connection_id(&mut packet, &me.intro).is_ok()
                    && let Ok(got) = session.receive(&mut packet, to.at, *now)
                {
                    events.extend(got);
                }
            } else if let Some(other) = others.iter_mut().find(|other| other.at == at) {
                other.endpoint.receive(to.at, &packet, *now);
            }
        }
        for other in others.iter_mut() {
            for (at, packet) in sends(other, *now) {
                if at == to.at {
                    to.endpoint.receive(other.at, &packet, *now);
                }
            }
        }
    }
    events
}

#[test]
fn test_a_session_ends_once_whatever_follows_its_termination() {
    let me = Node::with(public(1), &[], 0);
    let mut bob = Node::new(2);
    let mut session = raw_session(&me, &mut bob, NOW);
    let termination = Block::Termination { received: 0, reason: 0 };
    session.send_once(termination.clone());
    session.send_once(termination);
    session.send_once(Block::I2np(data(4, 7).to_short()));
    let packets = session.poll(NOW);
    assert_eq!(packets.len(), 1);
    bob.endpoint.receive(me.at, &packets[0].1, NOW);
    sends(&mut bob, NOW);
    assert_eq!(bob.downs().len(), 1);
    assert!(bob.messages().is_empty(), "a message after the termination");
}

#[test]
fn test_answers_waiting_for_a_peer_have_a_limit() {
    let me = Node::with(public(1), &[], 0);
    let mut bob = Node::with(public(2), &[("caps", "BC")], 0);
    let mut now = NOW;
    let mut session = raw_session(&me, &mut bob, now);
    // It asks for a tag thousands of times, faster than Bob can answer.
    for _ in 0..20 {
        for _ in 0..470 {
            session.send_once(Block::RelayTagRequest);
        }
        for (_, packet) in session.poll(now) {
            bob.endpoint.receive(me.at, &packet, now);
        }
    }
    let events = talk((&me, &mut session), &mut bob, &mut [], &mut now, 5_000);
    let tags = events.iter().filter(|event| matches!(event, Event::Block(Block::RelayTag(_)))).count();
    assert!((1..=256).contains(&tags), "{tags} answers were kept");
}

#[test]
fn test_an_introduction_keeps_its_id_when_charlies_token_is_of_no_use() {
    let bob = Node::with(public(2), &[("caps", "BC")], 0);
    let mut alice = Node::with(public(1), &[], 0);
    let charlie = Node::with(public(3), &[], 0);
    alice.endpoint.set_address(Some(alice.at));
    let mut now = NOW;
    let mut session = raw_session(&bob, &mut alice, now);
    let info = introduced(&charlie, &[(bob.hash, 77)]);
    let (id, _) = alice.endpoint.introduce(&info, &[], now);
    let events = talk((&bob, &mut session), &mut alice, &mut [], &mut now, 500);
    let request = events
        .iter()
        .find_map(|event| match event {
            Event::Block(Block::RelayRequest(data)) => parse_request(data),
            _ => None,
        })
        .unwrap();
    // Charlie agrees, with a good signature, and token 0, which is no token.
    let mut data = request.nonce.to_be_bytes().to_vec();
    data.extend_from_slice(&secs(now).to_be_bytes());
    data.push(2);
    data.extend_from_slice(&endpoint_bytes(charlie.at));
    let signature = charlie.identity.sign(&[b"RelayAgreementOK".as_slice(), &bob.hash.0, &data].concat());
    data.extend_from_slice(&signature);
    data.extend_from_slice(&[0; 8]);
    session.send_control(Block::RelayResponse { code: 0, data });
    talk((&bob, &mut session), &mut alice, &mut [charlie], &mut now, 5_000);
    assert_eq!(alice.ups(), vec![id], "the driver waits for this ID");
}

#[test]
fn test_a_router_info_that_only_fits_a_block_zipped_still_reaches_charlie() {
    // Long options that say little: about 1700 bytes, 450 of them zipped.
    let pad = "x".repeat(200);
    let options = ["p0", "p1", "p2", "p3", "p4"].map(|name| (name, pad.as_str()));
    let net = peer_test(Node::with(public(1), &options, 0), |_, _, _| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Reachable, Some(public(1)))]);
}

#[test]
fn test_router_infos_of_linked_routers_are_not_forgotten() {
    let mut net = Net::of(vec![
        Node::with(public(1), &[], 0),
        Node::helper(2),
        Node::helper(3),
        Node::with(public(4), &[], 0),
    ]);
    for i in [0, 2, 3] {
        net.dial_between(i, 1);
    }
    net.run(1_000, |_| true);
    // One router tells Bob about thousands of others.
    let id = net.nodes[3].ups()[0];
    let options = Mapping::of(&[("caps", "LR"), ("netId", "2"), ("router.version", "0.9.71")]);
    for n in 0..5_000 {
        let info = RouterInfo::create(&Keys::router(), NOW, &[], &options).unwrap();
        let block = Block::RouterInfo { data: info.as_bytes().to_vec(), flood: false };
        net.nodes[3].endpoint.send_control(id, block);
        if n % 20 == 0 {
            net.run(10, |_| true);
        }
    }
    net.run(1_000, |_| true);
    // He still knows Alice, whose signature he has to check, and Charlie, who offers to help.
    assert!(net.nodes[0].endpoint.peer_test(public(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Reachable, Some(public(1)))]);
}

#[test]
fn test_an_older_router_info_does_not_replace_a_newer_one() {
    let mut net = Net::of(vec![Node::with(public(1), &[], 0), Node::helper(2), Node::helper(3)]);
    net.dial_between(0, 1);
    let id = net.dial_between(2, 1);
    net.run(1_000, |_| true);
    // Charlie tells Bob what he once published: that he helps nobody.
    let old = Node::with(public(3), &[], 0).info;
    let old = RouterInfo::create(&net.nodes[2].identity, NOW - 60_000, old.addresses(), old.options());
    let block = Block::RouterInfo { data: old.unwrap().as_bytes().to_vec(), flood: false };
    net.nodes[2].endpoint.send_control(id, block);
    net.run(1_000, |_| true);
    assert!(net.nodes[0].endpoint.peer_test(public(1), net.now));
    net.run(30_000, |_| true);
    assert_eq!(net.nodes[0].tested(), vec![(Reachability::Reachable, Some(public(1)))]);
}

#[test]
fn test_a_closed_introduction_opens_nothing() {
    let (mut net, charlie) = relay_net();
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let (id, _) = net.nodes[0].endpoint.introduce(&charlie, &[], net.now);
    let now = net.now;
    net.nodes[0].endpoint.close(id, now);
    net.run(5_000, |_| true);
    assert!(!net.nodes[0].ups().contains(&id));
    assert_eq!(net.nodes[0].endpoint.sessions(), 1, "only the one with Bob");
}

/// Alice's peer test through a Bob that the test plays.
struct Forged {
    alice: Node,
    bob: Node,
    session: Session,
    now: u64,
    nonce: u32,
}

impl Forged {
    fn new() -> Self {
        let (mut alice, bob) = (Node::with(public(1), &[], 0), Node::helper(2));
        let mut now = NOW;
        let mut session = raw_session(&bob, &mut alice, now);
        assert!(alice.endpoint.peer_test(public(1), now));
        let events = talk((&bob, &mut session), &mut alice, &mut [], &mut now, 200);
        let nonce = events
            .iter()
            .find_map(|event| match event {
                Event::Block(Block::PeerTest { number: 1, data, .. }) => parse(data).map(|it| it.nonce),
                _ => None,
            })
            .unwrap();
        Self { alice, bob, session, now, nonce }
    }

    /// Message 5 from an address, made at `time`.
    fn five(&mut self, from: SocketAddr, time: u64) {
        let (destination, source) = nonce_ids(self.nonce);
        let header = Header::long(header::PEER_TEST, destination, 1, source, 1);
        let data = signed_part(self.nonce, secs(time), public(1));
        let test = Block::PeerTest { number: 5, code: 0, hash: None, data };
        let payload = blocks::write(&[Block::DateTime(secs(time)), test]);
        let packet = seal_long(&header, &self.alice.intro, &payload).unwrap();
        self.alice.endpoint.receive(from, &packet, self.now);
    }

    /// Message 4: Charlie accepts, signed by him, or by `signer`.
    fn four(&mut self, charlie: &Node, signer: &Keys) {
        let mut data = signed_part(self.nonce, secs(self.now), public(1));
        let (bob, alice) = (self.bob.hash, self.alice.hash);
        let signature = signer.sign(&[b"PeerTestValidate".as_slice(), &bob.0, &alice.0, &data].concat());
        data.extend_from_slice(&signature);
        self.session.send_control(Block::PeerTest { number: 4, code: 0, hash: Some(charlie.hash), data });
    }

    /// Charlie's router info.
    fn info(&mut self, charlie: &Node) {
        let data = charlie.info.as_bytes().to_vec();
        self.session.send_control(Block::RouterInfo { data, flood: false });
    }

    fn run(&mut self, ms: u64) {
        talk((&self.bob, &mut self.session), &mut self.alice, &mut [], &mut self.now, ms);
    }

    /// What Alice makes of it.
    fn result(mut self) -> Reachability {
        self.run(25_000);
        self.alice.tested()[0].0
    }
}

#[test]
fn test_bob_cannot_play_charlie_in_a_peer_test() {
    // Bob knows the nonce, and his address passes Alice's firewall: he sends message 5 himself.
    let mut test = Forged::new();
    test.five(public(2), test.now);
    assert_eq!(test.result(), Reachability::Unknown);
    // So does a Charlie who lives where Bob does, whatever his port.
    let neighbour = Node::with(SocketAddr::new(public(2).ip(), 7777), &[("caps", "B")], 0);
    let mut test = Forged::new();
    test.info(&neighbour);
    test.four(&neighbour, &neighbour.identity);
    test.run(100);
    test.five(neighbour.at, test.now);
    assert_eq!(test.result(), Reachability::Unknown);
    // Message 5 before message 4 counts only if it came from the Charlie that message 4 names.
    let charlie = Node::helper(3);
    for (from, result) in [(3, Reachability::Reachable), (4, Reachability::Firewalled)] {
        let mut test = Forged::new();
        test.five(public(from), test.now);
        test.info(&charlie);
        test.four(&charlie, &charlie.identity);
        assert_eq!(test.result(), result);
    }
}

#[test]
fn test_a_peer_test_in_which_charlie_was_never_asked_tells_nothing() {
    // Bob says that Charlie accepts, but not who he is: message 6 has nowhere to go.
    let charlie = Node::helper(3);
    let mut test = Forged::new();
    test.four(&charlie, &charlie.identity);
    assert_eq!(test.result(), Reachability::Unknown);
}

#[test]
fn test_charlies_signature_counts_even_if_his_router_info_comes_later() {
    let charlie = Node::helper(3);
    let mut test = Forged::new();
    test.four(&charlie, &Keys::router());
    test.run(200);
    test.info(&charlie);
    assert_eq!(test.result(), Reachability::Unknown);
}

#[test]
fn test_old_peer_test_messages_are_refused() {
    // Message 5, sent again an hour later.
    let charlie = Node::helper(3);
    let mut test = Forged::new();
    test.info(&charlie);
    test.four(&charlie, &charlie.identity);
    test.run(100);
    test.five(charlie.at, test.now - 3_600_000);
    assert_eq!(test.result(), Reachability::Firewalled);
    // Message 2, with what Alice signed an hour ago: Charlie sends her nothing.
    let (alice, bob, mut charlie) = (Node::with(public(1), &[], 0), Node::helper(2), Node::helper(3));
    for (age, sent) in [(3_600_000, false), (0, true)] {
        let mut now = NOW;
        let mut session = raw_session(&bob, &mut charlie, now);
        let data = alice.info.as_bytes().to_vec();
        session.send_control(Block::RouterInfo { data, flood: false });
        let data = peer_test_data(&alice, &bob, 9, NOW - age);
        session.send_control(Block::PeerTest { number: 2, code: 0, hash: Some(alice.hash), data });
        for _ in 0..10 {
            now += 10;
            for (_, packet) in session.poll(now) {
                charlie.endpoint.receive(bob.at, &packet, now);
            }
        }
        assert_eq!(sends(&mut charlie, now).iter().any(|(to, _)| *to == alice.at), sent, "{age}");
    }
}

#[test]
fn test_polling_the_relays_stays_cheap_with_many_sessions_and_tags() {
    struct Counted {
        sessions: Vec<Listed>,
        lookups: Cell<usize>,
        scans: Cell<usize>,
    }

    impl Links for Counted {
        fn link(&self, id: u64) -> Option<(Hash, SocketAddr)> {
            self.lookups.set(self.lookups.get() + 1);
            self.sessions.link(id)
        }

        fn links(&self) -> Box<dyn Iterator<Item = Listed> + '_> {
            self.scans.set(self.scans.get() + 1);
            self.sessions.links()
        }
    }

    let node = Node::helper(1);
    let links = Counted {
        sessions: (0..1_100).map(|id| (id, Hash(random()), at(1))).collect(),
        lookups: Cell::new(0),
        scans: Cell::new(0),
    };
    let infos = std::collections::HashMap::new();
    let context = |now| Context {
        keys: &node.identity,
        us: node.hash,
        now,
        sessions: &links,
        infos: &infos,
        address: None,
        reachable: true,
        ipv6: false,
        route: &|at| at,
    };
    let mut relays = Relays::default();
    for (id, ..) in links.sessions.iter().rev().take(256) {
        assert!(!relays.in_session(&context(NOW), *id, Block::RelayTagRequest).is_empty());
    }
    // One second of a busy driver should cost one sweep and no per-tag lookups.
    links.scans.set(0);
    links.lookups.set(0);
    for n in 0..1_000 {
        for _ in 0..30 {
            relays.poll(&context(NOW + n));
        }
    }
    assert_eq!(links.scans.get(), 1);
    assert_eq!(links.lookups.get(), 0);
}

#[test]
fn test_idle_sessions_cost_next_to_nothing_while_one_is_busy() {
    fn round(endpoint: &mut Endpoint, now: u64) -> Duration {
        let started = Instant::now();
        for _ in 0..2_000 {
            assert!(endpoint.wakeup(now) > now);
            assert!(endpoint.poll(now).is_empty());
        }
        started.elapsed()
    }

    const IDLE: u8 = 200;
    let mut net = Net::of((1..=IDLE).map(Node::new).collect());
    for other in 1..usize::from(IDLE) {
        net.dial_between(0, other);
        if other % 50 == 0 {
            net.run(200, |_| true);
        }
    }
    net.run(3_000, |_| true);
    assert_eq!(net.nodes[0].endpoint.sessions(), usize::from(IDLE) - 1);
    assert_eq!(net.nodes[1].endpoint.sessions(), 1);
    // Alternate short rounds and take the best of each to discount scheduler interruptions.
    let (mut hub, mut peer) = (Duration::MAX, Duration::MAX);
    for _ in 0..15 {
        hub = hub.min(round(&mut net.nodes[0].endpoint, net.now));
        peer = peer.min(round(&mut net.nodes[1].endpoint, net.now));
    }
    assert!(hub < 3 * peer, "hub {hub:?}, peer {peer:?}");
}

#[test]
fn test_a_dial_that_gets_a_retry_still_asks_for_a_relay_tag() {
    let mut net = Net::of(vec![
        Node::with(public(1), &[], 0),
        Node::with(public(2), &[("caps", "BC")], 0),
        Node::with(public(3), &[("caps", "BC")], 0),
        Node::with(public(4), &[("caps", "BC")], 0),
    ]);
    // Sessions that leave a token of each, for the next dials.
    for i in 1..4 {
        let id = net.dial_between(0, i);
        net.run(1_000, |_| true);
        let now = net.now;
        net.nodes[0].endpoint.close(id, now);
        net.run(1_000, |_| true);
    }
    let now = net.now;
    net.nodes[0].endpoint.want_introducers(true, now);
    // Two of them no longer answer, and the first forgot its token, so it sends a Retry.
    net.nodes[1].restart();
    for i in [2, 3, 1] {
        net.dial_between(0, i);
    }
    net.run_between(5_000, |_, _, to| to < 2);
    let introducers = net.nodes[0].endpoint.introducers();
    assert_eq!(introducers.iter().map(|it| it.router).collect::<Vec<_>>(), vec![net.nodes[1].hash]);
}

fn relay_request(alice: &Node, bob: &Node, charlie: &Node, tag: u32, nonce: u32) -> Block {
    let mut data = [nonce, tag, secs(NOW)].into_iter().flat_map(u32::to_be_bytes).collect::<Vec<_>>();
    data.push(2);
    data.extend_from_slice(&endpoint_bytes(alice.at));
    let signed = [b"RelayRequestData".as_slice(), &bob.hash.0, &charlie.hash.0, &data].concat();
    data.extend_from_slice(&alice.identity.sign(&signed));
    Block::RelayRequest(data)
}

fn replies(events: Vec<Event>) -> Vec<u8> {
    events
        .into_iter()
        .filter_map(|event| match event {
            Event::Block(Block::RelayResponse { code, .. } | Block::PeerTest { code, .. }) => Some(code),
            _ => None,
        })
        .collect()
}

#[test]
fn test_helper_rejects_self_introductions_and_still_reaches_charlie() {
    let (mut net, _) = relay_net();
    let now = &mut net.now;
    let [alice, bob, charlie] = net.nodes.as_mut_slice() else { unreachable!() };
    let other = Node::helper(4);
    let mut session = raw_session(&other, bob, *now);
    session.send_control(Block::RelayTagRequest);
    let tag = talk((&other, &mut session), bob, &mut [], now, 200)
        .into_iter()
        .find_map(|event| match event {
            Event::Block(Block::RelayTag(tag)) => Some(tag),
            _ => None,
        })
        .unwrap();
    let mut refused = Vec::new();
    for nonce in 1..=64 {
        session.send_control(relay_request(&other, bob, &other, tag, nonce));
        refused.extend(replies(talk((&other, &mut session), bob, &mut [], now, 100)));
    }
    let mut session = raw_session(alice, bob, *now);
    let tag = charlie.endpoint.introducers()[0].tag;
    session.send_control(relay_request(alice, bob, charlie, tag, 65));
    assert_eq!(replies(talk((alice, &mut session), bob, std::slice::from_mut(charlie), now, 500)), [0]);
    assert_eq!(refused, [3; 64]);
}

#[test]
fn test_helper_bob_counts_unanswered_introductions_across_sessions() {
    let (mut net, _) = relay_net();
    let now = &mut net.now;
    let [alice, bob, charlie] = net.nodes.as_mut_slice() else { unreachable!() };
    let tag = charlie.endpoint.introducers()[0].tag;
    let mut session = raw_session(alice, bob, *now);
    for nonce in 1..=16 {
        session.send_control(relay_request(alice, bob, charlie, tag, nonce));
        assert!(replies(talk((alice, &mut session), bob, &mut [], now, 100)).is_empty());
    }
    let mut session = raw_session(alice, bob, *now);
    session.send_control(relay_request(alice, bob, charlie, tag, 17));
    assert_eq!(replies(talk((alice, &mut session), bob, &mut [], now, 500)), [3]);
}

#[test]
fn test_helper_charlie_limits_introductions_by_alice_and_bob() {
    let (mut net, _) = relay_net();
    let now = &mut net.now;
    let [_, bob, charlie] = net.nodes.as_mut_slice() else { unreachable!() };
    let tag = charlie.endpoint.introducers()[0].tag;
    // The first Alice gets four agreements. Three more Alices can each get four through Bob.
    let mut codes = Vec::new();
    for (i, nonces) in (4..).zip([1..=64, 65..=68, 69..=72, 73..=76, 77..=77]) {
        let alice = &Node::helper(i);
        let mut session = raw_session(alice, bob, *now);
        for nonce in nonces {
            session.send_control(relay_request(alice, bob, charlie, tag, nonce));
            codes.extend(replies(talk((alice, &mut session), bob, std::slice::from_mut(charlie), now, 100)));
        }
    }
    assert_eq!(codes, [[0; 4].as_slice(), &[66; 60], &[0; 12], &[66]].concat());
}

fn peer_test_data(alice: &Node, bob: &Node, nonce: u32, now: u64) -> Vec<u8> {
    let mut data = signed_part(nonce, secs(now), alice.at);
    let signed = [b"PeerTestValidate".as_slice(), &bob.hash.0, &data].concat();
    data.extend_from_slice(&alice.identity.sign(&signed));
    data
}

#[test]
fn test_helper_bob_counts_unanswered_peer_tests_across_sessions() {
    const BOB_LIMIT: u8 = 3;
    let mut net = Net::of(vec![Node::helper(3), Node::helper(2)]);
    net.dial_between(0, 1);
    net.run(1_000, |_| true);
    let [charlie, bob] = net.nodes.as_mut_slice() else { unreachable!() };
    let now = &mut net.now;
    let alice = Node::with(public(1), &[], 0);
    let mut ask = |who: &Node, nonces: std::ops::RangeInclusive<u32>, peers: &mut [Node]| {
        let mut session = raw_session(who, bob, *now);
        let mut codes = Vec::new();
        for nonce in nonces {
            let data = peer_test_data(who, bob, nonce, *now);
            session.send_control(Block::PeerTest { number: 1, code: 0, hash: None, data });
            codes.extend(replies(talk((who, &mut session), bob, peers, now, 200)));
        }
        codes
    };
    // Keep Charlie silent until the other Alice asks.
    assert!(ask(&alice, 1..=8, &mut []).is_empty());
    assert_eq!(ask(&alice, 9..=9, &mut []), [BOB_LIMIT]);
    assert_eq!(ask(&Node::helper(4), 10..=10, std::slice::from_mut(charlie)), [0]);
}

#[test]
fn test_helper_peer_tests_leave_room_for_another_bob() {
    let mut charlie = Node::helper(3);
    let mut now = NOW;
    let mut codes = Vec::new();
    for (bob, nonces) in [(Node::helper(2), 1..=32), (Node::helper(4), 33..=33)] {
        let mut session = raw_session(&bob, &mut charlie, now);
        for nonce in nonces {
            let alice = Node::helper(10 + nonce);
            session.send_control(Block::RouterInfo { data: alice.info.as_bytes().to_vec(), flood: false });
            let data = peer_test_data(&alice, &bob, u32::from(nonce), now);
            session.send_control(Block::PeerTest { number: 2, code: 0, hash: Some(alice.hash), data });
            codes.extend(replies(talk((&bob, &mut session), &mut charlie, &mut [], &mut now, 200)));
        }
    }
    assert_eq!(codes.pop(), Some(0));
    assert_eq!(codes, [[0; 8].as_slice(), &[66; 24]].concat());
}

#[test]
fn test_helper_waiting_lists_silently_drop_excess_requests() {
    let (alice, bob, mut charlie) = (Node::helper(1), Node::helper(2), Node::helper(3));
    let mut now = NOW;
    let mut session = raw_session(&bob, &mut charlie, now);
    // Withhold Alice's router info. Only queued requests get UNKNOWN after three seconds.
    for nonce in 1..=17 {
        let Block::RelayRequest(data) = relay_request(&alice, &bob, &charlie, 7, nonce) else {
            unreachable!()
        };
        session.send_control(Block::RelayIntro { alice: alice.hash, data });
        let data = signed_part(nonce, secs(now), alice.at);
        session.send_control(Block::PeerTest { number: 2, code: 0, hash: Some(alice.hash), data });
    }
    let events = talk((&bob, &mut session), &mut charlie, &mut [], &mut now, 5_000);
    assert_eq!(events.iter().filter(|e| matches!(e, Event::Block(Block::RelayResponse { .. }))).count(), 16);
    assert_eq!(replies(events), [70; 16 + 8]);
}
