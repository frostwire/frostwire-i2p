// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2 without sockets: headers, blocks, the handshake from both sides, and the data phase.

use std::net::SocketAddr;

use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::i2np::{Body, Message};
use i2p::transport::ssu2::blocks::{self, Block};
use i2p::transport::ssu2::handshake::{
    self, DataKeys, Initiator, Peer, Responder, connection_id, open_long, unmask_request,
};
use i2p::transport::ssu2::header::{self, Header};
use i2p::transport::ssu2::session::{Event, Session};

const NOW: u32 = 1_800_000_000;

/// A router with SSU2 keys and a signed router info that publishes them.
struct Side {
    keys: KeyPair,
    intro: [u8; 32],
    info: RouterInfo,
}

impl Side {
    fn new(host: Option<&str>) -> Self {
        let keys = KeyPair::generate();
        let intro: [u8; 32] = random();
        let (s, i) = (base64_encode(keys.public()), base64_encode(&intro));
        let mut options = vec![("s", s.as_str()), ("i", i.as_str()), ("v", "2")];
        if let Some(host) = host {
            options.extend([("host", host), ("port", "9999")]);
        }
        let address = Address { cost: 10, style: "SSU2".into(), options: Mapping::of(&options) };
        let ri_options = Mapping::of(&[("caps", "LR"), ("netId", "2"), ("router.version", "0.9.71")]);
        let info =
            RouterInfo::create(&Keys::router(), u64::from(NOW) * 1000, &[address], &ri_options).unwrap();
        Self { keys, intro, info }
    }

    fn peer(&self) -> Peer {
        Peer { static_key: *self.keys.public(), intro_key: self.intro }
    }
}

fn alice_at() -> SocketAddr {
    "203.0.113.7:4321".parse().unwrap()
}

fn bob_at() -> SocketAddr {
    "198.51.100.1:9999".parse().unwrap()
}

/// What a handshake gave both sides.
struct Done {
    alice: DataKeys,
    bob: DataKeys,
    /// Alice's and Bob's connection IDs.
    ids: (u64, u64),
}

/// Runs a whole handshake, from a Token Request to Session Confirmed, and returns both sides' keys.
fn handshake(alice: &Side, bob: &Side, extra: &[Block]) -> (DataKeys, DataKeys, Vec<Block>, RouterInfo) {
    let (done, blocks, info) = handshake_ids(alice, bob, extra);
    (done.alice, done.bob, blocks, info)
}

fn handshake_ids(alice: &Side, bob: &Side, extra: &[Block]) -> (Done, Vec<Block>, RouterInfo) {
    // No token yet: Token Request, Retry.
    let (mut request, ours, theirs) = Initiator::token_request(&bob.peer(), NOW).unwrap();
    assert_eq!(connection_id(&mut request, &bob.intro).unwrap(), theirs);
    let (asked, got) = open_long(&mut request, &bob.intro).unwrap();
    assert_eq!((asked.kind, asked.source, asked.token), (header::TOKEN_REQUEST, ours, 0));
    assert_eq!(handshake::date_time(&got), Some(NOW));
    let mut retry = handshake::retry(&asked, &bob.intro, 0xfeed, alice_at(), NOW, None).unwrap();
    assert_eq!(connection_id(&mut retry, &bob.intro).unwrap(), ours);
    let (retried, got) = open_long(&mut retry, &bob.intro).unwrap();
    assert_eq!((retried.kind, retried.token), (header::RETRY, 0xfeed));
    assert!(got.contains(&Block::Address(alice_at())));

    // Session Request with the token, Session Created.
    let mut alice_side =
        Initiator::new(&alice.keys, &alice.intro, &bob.peer(), 0xfeed, Some((ours, theirs)), NOW, &[])
            .unwrap();
    let mut packet = alice_side.request.clone();
    assert_eq!(connection_id(&mut packet, &bob.intro).unwrap(), theirs);
    let header = unmask_request(&mut packet, &bob.intro).unwrap();
    assert_eq!((header.kind, header.token), (header::SESSION_REQUEST, 0xfeed));
    let (mut bob_side, got) = Responder::accept(&bob.keys, &bob.intro, &packet).unwrap();
    assert_eq!(handshake::date_time(&got), Some(NOW));
    let mut created = bob_side.create(alice_at(), NOW, &[Block::RelayTag(42)]).unwrap();
    assert_eq!(bob_side.reply, created, "kept for retransmission");
    assert_eq!(connection_id(&mut created, &bob.intro).unwrap(), ours);
    assert!(alice_side.is_created(&created));
    let got = alice_side.read_created(&mut created).unwrap();
    assert!(got.contains(&Block::Address(alice_at())) && got.contains(&Block::RelayTag(42)));

    // Session Confirmed, in as many packets as it takes.
    let (packets, alice_keys) = alice_side.confirm(&alice.info, extra, handshake::MAX_PACKET).unwrap();
    let mut complete = false;
    for mut packet in packets.into_iter().rev() {
        assert!(packet.len() <= handshake::MAX_PACKET);
        assert_eq!(connection_id(&mut packet, &bob.intro).unwrap(), theirs);
        complete = bob_side.add_fragment(&mut packet).unwrap();
    }
    assert!(complete);
    let (info, got, bob_keys) = bob_side.confirm().unwrap();
    (Done { alice: alice_keys, bob: bob_keys, ids: (ours, theirs) }, got, info)
}

#[test]
fn test_a_handshake_gives_both_sides_matching_keys() {
    let (alice, bob) = (Side::new(None), Side::new(Some("198.51.100.1")));
    let (a, b, got, info) = handshake(&alice, &bob, &[Block::RelayTagRequest]);
    assert_eq!(info.hash(), alice.info.hash());
    let got: Vec<_> = got.into_iter().filter(|block| !matches!(block, Block::Padding(_))).collect();
    assert_eq!(got, vec![Block::RelayTagRequest]);
    assert_eq!((*a.send.key, *a.send.k2, a.send.k1), (*b.receive.key, *b.receive.k2, bob.intro));
    assert_eq!((*a.receive.key, *a.receive.k2, a.receive.k1), (*b.send.key, *b.send.k2, alice.intro));
    assert_eq!(b.send.k1, alice.intro);
    assert_ne!(*a.send.key, *a.receive.key);
}

#[test]
fn test_a_router_info_too_big_for_one_packet_goes_in_fragments() {
    let alice = {
        let mut side = Side::new(None);
        // Many addresses make a router info that no packet holds, even zipped.
        let keys = Keys::router();
        let (s, i) = (base64_encode(side.keys.public()), base64_encode(&side.intro));
        let mut addresses = vec![Address {
            cost: 10,
            style: "SSU2".into(),
            options: Mapping::of(&[("s", s.as_str()), ("i", i.as_str()), ("v", "2")]),
        }];
        for n in 0..20 {
            let noise = base64_encode(&random::<96>());
            let host = format!("198.51.100.{n}");
            let options = [("host", host.as_str()), ("port", "9999"), ("x", noise.as_str())];
            addresses.push(Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) });
        }
        let options = Mapping::of(&[("caps", "LR"), ("netId", "2")]);
        side.info = RouterInfo::create(&keys, u64::from(NOW) * 1000, &addresses, &options).unwrap();
        assert!(side.info.as_bytes().len() > 2 * handshake::MAX_PACKET, "three packets at least");
        side
    };
    let bob = Side::new(Some("198.51.100.1"));
    let (a, b, _, info) = handshake(&alice, &bob, &[]);
    assert_eq!(info.hash(), alice.info.hash());
    assert_eq!(*a.send.key, *b.receive.key);
}

#[test]
fn test_a_router_info_without_the_static_key_used_is_refused() {
    let (alice, bob) = (Side::new(None), Side::new(Some("198.51.100.1")));
    let impostor = Side { keys: KeyPair::generate(), intro: alice.intro, info: alice.info.clone() };
    let mut alice_side =
        Initiator::new(&impostor.keys, &impostor.intro, &bob.peer(), 0, None, NOW, &[]).unwrap();
    let mut packet = alice_side.request.clone();
    connection_id(&mut packet, &bob.intro).unwrap();
    unmask_request(&mut packet, &bob.intro).unwrap();
    let (mut bob_side, _) = Responder::accept(&bob.keys, &bob.intro, &packet).unwrap();
    let mut created = bob_side.create(alice_at(), NOW, &[]).unwrap();
    connection_id(&mut created, &bob.intro).unwrap();
    alice_side.read_created(&mut created).unwrap();
    let (packets, _) = alice_side.confirm(&impostor.info, &[], 1280).unwrap();
    for mut packet in packets {
        connection_id(&mut packet, &bob.intro).unwrap();
        bob_side.add_fragment(&mut packet).unwrap();
    }
    assert!(bob_side.confirm().is_err());
}

#[test]
fn test_strays_do_not_break_a_handshake() {
    let (alice, bob) = (Side::new(None), Side::new(Some("198.51.100.1")));
    let mut alice_side = Initiator::new(&alice.keys, &alice.intro, &bob.peer(), 0, None, NOW, &[]).unwrap();
    let mut packet = alice_side.request.clone();
    connection_id(&mut packet, &bob.intro).unwrap();
    unmask_request(&mut packet, &bob.intro).unwrap();
    let (mut bob_side, _) = Responder::accept(&bob.keys, &bob.intro, &packet).unwrap();
    let mut created = bob_side.create(alice_at(), NOW, &[]).unwrap();
    connection_id(&mut created, &bob.intro).unwrap();
    // A packet of random bytes is no Session Created; the real one still works.
    let stray = random::<120>();
    assert!(!alice_side.is_created(&stray));
    assert!(alice_side.is_created(&created));
    alice_side.read_created(&mut created).unwrap();
}

#[test]
fn test_a_retry_can_refuse() {
    let bob = Side::new(Some("198.51.100.1"));
    let (mut request, ..) = Initiator::token_request(&bob.peer(), NOW).unwrap();
    connection_id(&mut request, &bob.intro).unwrap();
    let (asked, _) = open_long(&mut request, &bob.intro).unwrap();
    let mut retry = handshake::retry(&asked, &bob.intro, 0, alice_at(), NOW, Some(19)).unwrap();
    connection_id(&mut retry, &bob.intro).unwrap();
    let (header, got) = open_long(&mut retry, &bob.intro).unwrap();
    assert_eq!(header.token, 0);
    assert!(got.contains(&Block::Termination { received: 0, reason: 19 }));
}

#[test]
fn test_headers_mask_and_unmask() {
    let header = Header::long(header::PEER_TEST, 1, 2, 3, 4);
    let mut packet = header.long_bytes().to_vec();
    packet.extend_from_slice(&[7; 40]);
    let plain = packet.clone();
    let (k1, k2) = (random::<32>(), random::<32>());
    header::mask_short(&mut packet, &k1, &k2).unwrap();
    header::mask_long(&mut packet, &k2, false).unwrap();
    assert_ne!(packet[..32], plain[..32]);
    assert_eq!(packet[32..], plain[32..], "only the header changes");
    header::mask_short(&mut packet, &k1, &k2).unwrap();
    header::mask_long(&mut packet, &k2, false).unwrap();
    assert_eq!(packet, plain);
    assert_eq!(Header::read_long(&packet).unwrap(), header);
    assert!(header::mask_short(&mut [0; 39], &k1, &k2).is_err(), "too short");
    assert_eq!(header::nonce_ids(0x0102_0304), (0x0102_0304_0102_0304, !0x0102_0304_0102_0304));
}

#[test]
fn test_blocks_read_back_as_written() {
    let at: SocketAddr = "[2001:db8::1]:7".parse().unwrap();
    let all = vec![
        Block::DateTime(NOW),
        Block::I2np(vec![1; 20]),
        Block::FirstFragment { id: 9, data: [vec![1, 0, 0, 0, 9], vec![2; 30]].concat() },
        Block::FollowOn { id: 9, number: 3, last: true, data: vec![4; 10] },
        Block::RelayRequest(vec![5; 70]),
        Block::RelayResponse { code: 64, data: vec![6; 60] },
        Block::RelayIntro { alice: i2p::data::Hash([8; 32]), data: vec![7; 70] },
        Block::PeerTest { number: 2, code: 0, hash: Some(i2p::data::Hash([9; 32])), data: vec![1; 30] },
        Block::PeerTest { number: 1, code: 0, hash: None, data: vec![1; 30] },
        Block::Ack { through: 100, count: 3, ranges: vec![(1, 2), (0, 255)] },
        Block::Address(at),
        Block::Address(alice_at()),
        Block::RelayTagRequest,
        Block::RelayTag(77),
        Block::NewToken { expires: NOW + 60, token: 5 },
        Block::PathChallenge(vec![1, 2, 3]),
        Block::PathResponse(vec![1, 2, 3]),
        Block::FirstPacketNumber(12),
        Block::Congestion(1),
        Block::RouterInfo { data: vec![b'a'; 2000], flood: true },
        Block::Termination { received: 33, reason: 3 },
        Block::Padding(9),
    ];
    let written = blocks::write(&all);
    assert_eq!(blocks::read(&written).unwrap(), all);
    // Unknown types are skipped; truncated or bad blocks are errors.
    assert_eq!(blocks::read(&[200, 0, 2, 1, 2, 0, 0, 4, 0, 0, 0, 5]).unwrap(), vec![Block::DateTime(5)]);
    assert!(blocks::read(&[0, 0, 4, 1]).is_err());
    assert!(blocks::read(&[13, 0, 3, 1, 2, 3]).is_err(), "an address of three bytes");
    assert!(blocks::read(&[5, 0, 6, 0, 0, 0, 0, 1, 9]).is_err(), "follow-on number 0");
    assert!(blocks::read(&[10, 0, 3, 8, 0, 0]).is_err(), "peer test message 8");
    assert!(blocks::read(&[2, 0, 3, 0, 2, 1]).is_err(), "a router info in fragments");
    assert!(!Block::Ack { through: 1, count: 0, ranges: vec![] }.elicits_ack());
    assert!(Block::I2np(vec![]).elicits_ack());
}

/// Two sessions joined by a link that may lose, reorder or repeat packets.
struct Link {
    alice: Session,
    bob: Session,
    intros: ([u8; 32], [u8; 32]),
    now: u64,
    /// What each side received.
    got: (Vec<Event>, Vec<Event>),
    /// Packets sent each way.
    sent: (usize, usize),
    /// Whether the packets that one side sends at once arrive in reverse order.
    reverse: bool,
}

const START: u64 = NOW as u64 * 1000;

impl Link {
    fn new() -> Self {
        let (alice, bob) = (Side::new(None), Side::new(Some("198.51.100.1")));
        let (done, ..) = handshake_ids(&alice, &bob, &[]);
        let mut a = Session::new(done.alice, done.ids.1, bob_at(), START);
        a.skip_first();
        let mut b = Session::new(done.bob, done.ids.0, alice_at(), START);
        b.confirmed(START);
        Self {
            alice: a,
            bob: b,
            intros: (alice.intro, bob.intro),
            now: START,
            got: (vec![], vec![]),
            sent: (0, 0),
            reverse: false,
        }
    }

    /// Moves packets both ways until nothing is left to do or `until` ms pass. `fate` says what
    /// happens to the n-th packet: 0 lost, 1 delivered, 2 delivered twice.
    fn run(&mut self, until: u64, mut fate: impl FnMut(usize) -> u8) {
        let end = self.now + until;
        let mut n = 0;
        while self.now < end {
            let mut moved = false;
            for (from_alice, at) in [(true, alice_at()), (false, bob_at())] {
                let (from, to, intro, got) = if from_alice {
                    (&mut self.alice, &mut self.bob, self.intros.1, &mut self.got.1)
                } else {
                    (&mut self.bob, &mut self.alice, self.intros.0, &mut self.got.0)
                };
                let mut batch = from.poll(self.now);
                if self.reverse {
                    batch.reverse();
                }
                for (_, packet) in batch {
                    moved = true;
                    if from_alice {
                        self.sent.0 += 1;
                    } else {
                        self.sent.1 += 1;
                    }
                    n += 1;
                    let times = fate(n);
                    for _ in 0..times {
                        let mut copy = packet.clone();
                        connection_id(&mut copy, &intro).unwrap();
                        if let Ok(events) = to.receive(&mut copy, at, self.now) {
                            got.extend(events);
                        }
                    }
                }
            }
            if moved {
                self.now += 5;
            } else {
                let next = self.alice.wakeup().min(self.bob.wakeup()).max(self.now + 1);
                self.now = next.min(end);
            }
        }
    }

    fn messages(events: &[Event]) -> Vec<Vec<u8>> {
        events
            .iter()
            .filter_map(|event| match event {
                Event::Message(Message { body: Body::Data(data), .. }) => Some(data.clone()),
                _ => None,
            })
            .collect()
    }
}

fn data(n: usize, fill: u8) -> Message {
    Message::new(START + 60_000, Body::Data(vec![fill; n]))
}

#[test]
fn test_messages_small_and_large_arrive_and_are_acknowledged() {
    let mut link = Link::new();
    let sizes = [10, 1000, 1500, 5000, 40_000];
    for (i, size) in (0u8..).zip(sizes) {
        link.alice.send(&data(size, i), link.now);
    }
    link.bob.send(&data(300, 99), link.now);
    link.run(2_000, |_| 1);
    let got = Link::messages(&link.got.1);
    assert_eq!(got.iter().map(Vec::len).collect::<Vec<_>>(), sizes);
    assert_eq!(Link::messages(&link.got.0), vec![vec![99; 300]]);
    assert_eq!((link.alice.backlog(), link.bob.backlog()), (0, 0), "everything acknowledged");
}

#[test]
fn test_lost_packets_are_sent_again_in_new_ones() {
    let mut link = Link::new();
    for i in 0..30 {
        link.alice.send(&data(3000, i), link.now);
    }
    // Every third packet is lost, both ways, acknowledgements too.
    link.run(30_000, |n| u8::from(n % 3 != 0));
    let got = Link::messages(&link.got.1);
    assert_eq!(got.len(), 30);
    for i in 0..30u8 {
        assert!(got.contains(&vec![i; 3000]), "message {i}");
    }
    assert_eq!(link.alice.backlog(), 0);
}

#[test]
fn test_repeated_packets_deliver_once() {
    let mut link = Link::new();
    for i in 0..5 {
        link.alice.send(&data(2000, i), link.now);
    }
    link.run(2_000, |_| 2);
    assert_eq!(Link::messages(&link.got.1).len(), 5);
}

#[test]
fn test_a_long_outage_kills_the_session() {
    let mut link = Link::new();
    link.alice.send(&data(100, 1), link.now);
    link.run(10 * 60_000, |_| 0);
    assert!(link.alice.is_dead(link.now) && link.bob.is_dead(link.now));
}

#[test]
fn test_an_idle_session_keeps_the_nat_open_and_stays_alive() {
    let mut link = Link::new();
    link.run(10 * 60_000, |_| 1);
    assert!(!link.alice.is_dead(link.now) && !link.bob.is_dead(link.now));
    assert!(link.sent.0 >= 25 && link.sent.0 <= 40, "about one keepalive in 20 s: {}", link.sent.0);
}

#[test]
fn test_a_quiet_session_pings_a_peer_that_speaks_only_when_spoken_to() {
    // Bob answers only pings: his own keepalives, and his answers to Alice's keepalives, are lost.
    // A plain keepalive is a header, a DateTime block, padding to 8 bytes and a tag.
    const KEEPALIVE: usize = 16 + 8 + 3 + 16;
    let mut link = Link::new();
    let end = link.now + 10 * 60_000;
    let (mut pings, mut last) = (0, link.now);
    while link.now < end {
        for (_, mut packet) in link.alice.poll(link.now) {
            // Acknowledgements of Bob's answers follow at once; a ping comes after a pause.
            let ping = packet.len() > KEEPALIVE && link.now - last >= 1_000;
            last = link.now;
            pings += usize::from(ping);
            connection_id(&mut packet, &link.intros.1).unwrap();
            link.bob.receive(&mut packet, alice_at(), link.now).unwrap();
            let answers = link.bob.poll(link.now);
            for (_, mut answer) in answers.into_iter().filter(|_| ping) {
                connection_id(&mut answer, &link.intros.0).unwrap();
                link.alice.receive(&mut answer, bob_at(), link.now).unwrap();
            }
        }
        link.now = link.alice.wakeup().max(link.now + 1).min(end);
    }
    assert!(!link.alice.is_dead(link.now), "the answers to pings keep the session alive");
    assert!((8..=10).contains(&pings), "one ping a minute: {pings}");
}

#[test]
fn test_closing_is_answered() {
    let mut link = Link::new();
    let packet = link.alice.close(3, link.now).unwrap();
    let mut copy = packet.clone();
    connection_id(&mut copy, &link.intros.1).unwrap();
    let events = link.bob.receive(&mut copy, alice_at(), link.now).unwrap();
    assert!(matches!(events[..], [Event::Closed(3)]), "{events:?}");
    let (_, answer) = link.bob.poll(link.now).pop().unwrap();
    let mut copy = answer;
    connection_id(&mut copy, &link.intros.0).unwrap();
    let events = link.alice.receive(&mut copy, bob_at(), link.now).unwrap();
    assert!(matches!(events[..], [Event::Closed(1)]), "{events:?}");
    assert!(link.alice.poll(link.now).iter().all(|(_, p)| p.len() < 100), "no answer to an answer");
}

#[test]
fn test_a_peer_that_moves_must_answer_a_challenge_first() {
    let mut link = Link::new();
    let moved: SocketAddr = "203.0.113.99:5555".parse().unwrap();
    link.alice.send(&data(100, 1), link.now);
    let (_, packet) = link.alice.poll(link.now).pop().unwrap();
    let mut copy = packet;
    connection_id(&mut copy, &link.intros.1).unwrap();
    link.bob.receive(&mut copy, moved, link.now).unwrap();
    assert_eq!(link.bob.peer, alice_at(), "not yet");
    let out = link.bob.poll(link.now);
    let challenge =
        out.iter().find(|(to, _)| *to == moved).expect("a challenge to the new address").1.clone();
    let mut copy = challenge;
    connection_id(&mut copy, &link.intros.0).unwrap();
    link.alice.receive(&mut copy, bob_at(), link.now).unwrap();
    let mut moved_ok = false;
    for (_, packet) in link.alice.poll(link.now) {
        let mut copy = packet;
        connection_id(&mut copy, &link.intros.1).unwrap();
        let events = link.bob.receive(&mut copy, moved, link.now).unwrap();
        moved_ok |= events.iter().any(|event| matches!(event, Event::Moved(at) if *at == moved));
    }
    assert!(moved_ok);
    assert_eq!(link.bob.peer, moved);
}

#[test]
fn test_garbage_and_old_packets_are_refused() {
    let mut link = Link::new();
    link.alice.send(&data(100, 1), link.now);
    let (_, packet) = link.alice.poll(link.now).pop().unwrap();
    let mut first = packet.clone();
    connection_id(&mut first, &link.intros.1).unwrap();
    link.bob.receive(&mut first.clone(), alice_at(), link.now).unwrap();
    assert!(link.bob.receive(&mut first, alice_at(), link.now).is_err(), "a duplicate");
    let mut garbage = random::<200>().to_vec();
    assert!(link.bob.receive(&mut garbage, alice_at(), link.now).is_err());
    assert!(link.bob.receive(&mut [0; 10], alice_at(), link.now).is_err());
}

#[test]
fn test_an_unanswered_challenge_goes_out_once_a_second_then_stops() {
    let mut link = Link::new();
    let moved: SocketAddr = "203.0.113.99:5555".parse().unwrap();
    link.alice.send(&data(100, 1), link.now);
    let (_, mut packet) = link.alice.poll(link.now).pop().unwrap();
    connection_id(&mut packet, &link.intros.1).unwrap();
    link.bob.receive(&mut packet, moved, link.now).unwrap();
    let mut challenges = 0;
    for ms in (0..8_000).step_by(100) {
        challenges += link.bob.poll(link.now + ms).iter().filter(|(to, _)| *to == moved).count();
    }
    assert_eq!(challenges, 5, "one a second for five seconds");
    assert_eq!(link.bob.peer, alice_at());
}

#[test]
fn test_block_sizes_are_known_without_writing() {
    let blocks = [
        Block::DateTime(NOW),
        Block::I2np(vec![1; 20]),
        Block::FirstFragment { id: 9, data: vec![2; 30] },
        Block::FollowOn { id: 9, number: 3, last: true, data: vec![4; 10] },
        Block::RelayRequest(vec![5; 70]),
        Block::RelayResponse { code: 64, data: vec![6; 60] },
        Block::RelayIntro { alice: i2p::data::Hash([8; 32]), data: vec![7; 70] },
        Block::PeerTest { number: 2, code: 0, hash: Some(i2p::data::Hash([9; 32])), data: vec![1; 30] },
        Block::PeerTest { number: 1, code: 0, hash: None, data: vec![1; 30] },
        Block::Ack { through: 100, count: 3, ranges: vec![(1, 2), (0, 255)] },
        Block::Address("[2001:db8::1]:7".parse().unwrap()),
        Block::Address(alice_at()),
        Block::RelayTagRequest,
        Block::RelayTag(77),
        Block::NewToken { expires: NOW + 60, token: 5 },
        Block::PathChallenge(vec![1, 2, 3]),
        Block::PathResponse(vec![1, 2, 3]),
        Block::FirstPacketNumber(12),
        Block::Congestion(1),
        Block::Termination { received: 33, reason: 3 },
        Block::Padding(9),
    ];
    for block in &blocks {
        assert_eq!(block.size(), blocks::write(std::slice::from_ref(block)).len(), "{block:?}");
    }
    // A router info is zipped when that helps: its size is the most it takes.
    let info = Block::RouterInfo { data: vec![b'a'; 2000], flood: false };
    assert!(info.size() > blocks::write(std::slice::from_ref(&info)).len());
}

#[test]
fn test_handshake_messages_that_break_the_rules_are_refused() {
    let (alice, bob) = (Side::new(None), Side::new(Some("198.51.100.1")));
    // A Token Request of another network.
    let mut header = Header::long(header::TOKEN_REQUEST, 1, 2, 3, 0);
    header.flags[1] = 3;
    let payload = handshake::with_padding(blocks::write(&[Block::DateTime(NOW)]), 64);
    let mut packet = handshake::seal_long(&header, &bob.intro, &payload).unwrap();
    connection_id(&mut packet, &bob.intro).unwrap();
    assert!(open_long(&mut packet, &bob.intro).is_err());
    // A Token Request where Bob expects a Session Request; one of the usual size is too short.
    let (mut request, ..) = Initiator::token_request(&bob.peer(), NOW).unwrap();
    connection_id(&mut request, &bob.intro).unwrap();
    assert!(unmask_request(&mut request, &bob.intro).is_err());
    let header = Header::long(header::TOKEN_REQUEST, 1, 2, 3, 0);
    let mut request = handshake::seal_long(&header, &bob.intro, &[0; 100]).unwrap();
    connection_id(&mut request, &bob.intro).unwrap();
    unmask_request(&mut request, &bob.intro).unwrap();
    assert!(Responder::accept(&bob.keys, &bob.intro, &request).is_err());

    let mut alice_side = Initiator::new(&alice.keys, &alice.intro, &bob.peer(), 0, None, NOW, &[]).unwrap();
    let mut packet = alice_side.request.clone();
    connection_id(&mut packet, &bob.intro).unwrap();
    unmask_request(&mut packet, &bob.intro).unwrap();
    let (mut bob_side, _) = Responder::accept(&bob.keys, &bob.intro, &packet).unwrap();
    // Session Confirmed before Session Created is nothing Bob can read.
    assert!(bob_side.add_fragment(&mut packet.clone()).is_err());
    let mut created = bob_side.create(alice_at(), NOW, &[]).unwrap();
    connection_id(&mut created, &bob.intro).unwrap();
    alice_side.read_created(&mut created.clone()).unwrap();
    // Once is enough.
    assert!(alice_side.read_created(&mut created).is_err());
    let (packets, _) = alice_side.confirm(&alice.info, &[], 1280).unwrap();
    let mut first = packets[0].clone();
    connection_id(&mut first, &bob.intro).unwrap();
    // A Session Request where Session Confirmed belongs.
    assert!(bob_side.add_fragment(&mut packet.clone()).is_err());
    assert!(bob_side.add_fragment(&mut first).unwrap());
    bob_side.confirm().unwrap();
}

#[test]
fn test_a_router_info_too_big_for_fifteen_packets_is_refused() {
    let (alice, bob) = (Side::new(None), Side::new(Some("198.51.100.1")));
    let mut alice_side = Initiator::new(&alice.keys, &alice.intro, &bob.peer(), 0, None, NOW, &[]).unwrap();
    let mut packet = alice_side.request.clone();
    connection_id(&mut packet, &bob.intro).unwrap();
    unmask_request(&mut packet, &bob.intro).unwrap();
    let (mut bob_side, _) = Responder::accept(&bob.keys, &bob.intro, &packet).unwrap();
    let mut created = bob_side.create(alice_at(), NOW, &[]).unwrap();
    connection_id(&mut created, &bob.intro).unwrap();
    alice_side.read_created(&mut created).unwrap();
    // Random bytes do not zip: 8 addresses of 16 options of about 200 characters each.
    let keys: Vec<String> = (0..16).map(|n| format!("x{n}")).collect();
    let addresses: Vec<Address> = (0..8)
        .map(|_| {
            let values: Vec<String> = (0..16).map(|_| base64_encode(&random::<150>())).collect();
            let options: Vec<(&str, &str)> =
                keys.iter().map(String::as_str).zip(values.iter().map(String::as_str)).collect();
            Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) }
        })
        .collect();
    let options = Mapping::of(&[("caps", "LR"), ("netId", "2")]);
    let huge = RouterInfo::create(&Keys::router(), u64::from(NOW) * 1000, &addresses, &options).unwrap();
    assert!(huge.as_bytes().len() > 15 * 1280);
    assert!(alice_side.confirm(&huge, &[], 1280).is_err());
}

#[test]
fn test_the_last_fragment_of_session_confirmed_is_never_tiny() {
    // Router infos whose Session Confirmed would end in a fragment of fewer than 24 bytes, found
    // by trying sizes; those must be padded.
    let bob = Side::new(Some("198.51.100.1"));
    let room = 1280 - header::SHORT;
    let mut tried = 0;
    for filler in 600..1100 {
        let alice = Side::new(None);
        let (s, i) = (base64_encode(alice.keys.public()), base64_encode(&alice.intro));
        let address = Address {
            cost: 10,
            style: "SSU2".into(),
            options: Mapping::of(&[("s", s.as_str()), ("i", i.as_str()), ("v", "2")]),
        };
        // `filler` random bytes in options of at most 150 bytes, which do not zip.
        let values: Vec<String> = (0..=filler / 150)
            .map(|n| (filler - 150 * n).min(150))
            .map(|len| base64_encode(&(0..len).map(|_| random::<1>()[0]).collect::<Vec<u8>>()))
            .collect();
        let keys: Vec<String> = (0..values.len()).map(|n| format!("x{n}")).collect();
        let options: Vec<(&str, &str)> =
            keys.iter().map(String::as_str).zip(values.iter().map(String::as_str)).collect();
        let other = Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) };
        let options = Mapping::of(&[("caps", "LR"), ("netId", "2")]);
        let info =
            RouterInfo::create(&Keys::router(), u64::from(NOW) * 1000, &[address, other], &options).unwrap();
        // What Session Confirmed would hold before any padding: keys, tags, the block.
        let payload =
            blocks::write(&[Block::RouterInfo { data: info.as_bytes().to_vec(), flood: false }]).len();
        let total = payload + 64;
        if total <= room || total.is_multiple_of(room) || total % room >= 24 {
            continue;
        }
        tried += 1;
        let mut alice_side =
            Initiator::new(&alice.keys, &alice.intro, &bob.peer(), 0, None, NOW, &[]).unwrap();
        let mut packet = alice_side.request.clone();
        connection_id(&mut packet, &bob.intro).unwrap();
        unmask_request(&mut packet, &bob.intro).unwrap();
        let (mut bob_side, _) = Responder::accept(&bob.keys, &bob.intro, &packet).unwrap();
        let mut created = bob_side.create(alice_at(), NOW, &[]).unwrap();
        connection_id(&mut created, &bob.intro).unwrap();
        alice_side.read_created(&mut created).unwrap();
        let (packets, _) = alice_side.confirm(&info, &[], 1280).unwrap();
        let last = packets.last().unwrap().len() - header::SHORT;
        assert!(last >= 24, "{filler}: {last}");
        let mut complete = false;
        for mut packet in packets {
            connection_id(&mut packet, &bob.intro).unwrap();
            complete = bob_side.add_fragment(&mut packet).unwrap();
        }
        assert!(complete);
        assert_eq!(bob_side.confirm().unwrap().0.hash(), info.hash());
        if tried == 3 {
            return;
        }
    }
    panic!("only {tried} sizes left a small last fragment");
}

#[test]
fn test_small_helpers_hold_their_promises() {
    assert_eq!(handshake::date_time(&[Block::Padding(1), Block::DateTime(5)]), Some(5));
    assert_eq!(handshake::date_time(&[Block::Padding(1)]), None);
    // No room for padding: the payload stays as it is.
    assert_eq!(handshake::with_padding(vec![1; 20], 10), vec![1; 20]);
    for _ in 0..100 {
        let padded = handshake::with_padding(vec![], 100);
        assert!(padded.len() >= 8 && padded.len() <= 100, "{padded:?}");
        let padded = handshake::with_padding(vec![], 0);
        assert!(padded.len() >= 8, "too short is worse than too long: {padded:?}");
        let full = handshake::with_padding(vec![1; 20], 22);
        assert_eq!(full, vec![1; 20], "no room for a block");
        assert!(handshake::with_padding(vec![1; 20], 60).len() <= 60);
    }
    assert!(blocks::read(&[3, 0, 4, 1, 2, 3, 4]).is_err(), "an I2NP block shorter than its header");
    assert!(blocks::read(&[4, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9]).is_err(), "a first fragment of no data");
    let key = random::<32>();
    assert!(header::mask_long(&mut [0; 87], &key, true).is_err(), "too short for a key");
    assert!(header::mask_long(&mut [0; 88], &key, true).is_ok());
}

#[test]
fn test_packets_that_arrive_out_of_order_are_all_taken_and_acknowledged() {
    let mut link = Link::new();
    link.reverse = true;
    for i in 0..40 {
        link.alice.send(&data(2500, i), link.now);
    }
    link.run(20_000, |n| u8::from(n % 7 != 0));
    let got = Link::messages(&link.got.1);
    assert_eq!(got.len(), 40);
    assert_eq!(link.alice.backlog(), 0, "all acknowledged, ranges and all");
}

#[test]
fn test_an_outage_both_ways_heals_once_packets_flow_again() {
    let mut link = Link::new();
    for i in 0..700u32 {
        // IDs of their own: two random ones among 700 are the same in about one run of 9,000, and the
        // second is then dropped as a message that came twice.
        let message = Message { id: i + 1, ..data(20, (i % 250) as u8) };
        link.alice.send(&message, link.now);
    }
    // After the first packets, twenty in a row are lost, acknowledgements included.
    link.run(120_000, |n| u8::from(n <= 3 || n > 23));
    assert_eq!(Link::messages(&link.got.1).len(), 700);
    assert_eq!(link.alice.backlog(), 0);
    assert!(!link.alice.is_dead(link.now));
}

#[test]
fn test_more_messages_than_are_remembered_still_arrive_once() {
    let mut link = Link::new();
    for round in 0..3u32 {
        for i in 0..1000u32 {
            let number = round * 1000 + i;
            let body = Body::Data(number.to_be_bytes().to_vec());
            // IDs of their own: two random ones among 3000 are the same in about one run of 300,
            // and the second is then dropped as a message that came twice.
            let message = Message { id: number + 1, ..Message::new(START + 600_000, body) };
            link.alice.send(&message, link.now);
        }
        link.run(5_000, |_| 1);
    }
    let got = Link::messages(&link.got.1);
    assert_eq!(got.len(), 3000);
    let unique: std::collections::HashSet<_> = got.iter().collect();
    assert_eq!(unique.len(), 3000);
}

#[test]
fn test_the_queue_has_limits() {
    let mut link = Link::new();
    // Too big for any message.
    assert!(!link.alice.send(&data(70_000, 1), link.now));
    assert_eq!(link.alice.backlog(), 0);
    // 512 KiB waits at most; the rest is dropped as a congested link would.
    let queued = (0..30).filter(|&i| link.alice.send(&data(40_000, i), link.now)).count();
    assert_eq!(link.alice.backlog(), queued);
    assert!(link.alice.backlog() < 30 && link.alice.backlog() >= 12, "{}", link.alice.backlog());
}

#[test]
fn test_lost_control_blocks_are_sent_again() {
    let mut link = Link::new();
    link.alice.send_control(Block::RelayTagRequest);
    link.alice.send_control(Block::PeerTest { number: 1, code: 0, hash: None, data: vec![9; 40] });
    link.run(5_000, |n| u8::from(n != 1));
    let blocks: Vec<&Event> = link.got.1.iter().filter(|event| matches!(event, Event::Block(_))).collect();
    assert_eq!(blocks.len(), 2, "{blocks:?}");
}

#[test]
fn test_only_packet_number_0_can_be_session_confirmed_as_java_i2p() {
    let (alice, bob) = (Side::new(None), Side::new(Some("198.51.100.1")));
    let mut alice_side = Initiator::new(&alice.keys, &alice.intro, &bob.peer(), 0, None, NOW, &[]).unwrap();
    let mut packet = alice_side.request.clone();
    connection_id(&mut packet, &bob.intro).unwrap();
    unmask_request(&mut packet, &bob.intro).unwrap();
    let (mut bob_side, _) = Responder::accept(&bob.keys, &bob.intro, &packet).unwrap();
    let mut created = bob_side.create(alice_at(), NOW, &[]).unwrap();
    connection_id(&mut created, &bob.intro).unwrap();
    alice_side.read_created(&mut created).unwrap();
    // What Bob makes of anything else for his connection ID, such as a Session Request Alice sent
    // again: the rest of its header, unmasked with the wrong key, reads as random bytes. Its type
    // says Session Confirmed once in 256; Java I2P also wants packet number 0, as every Session
    // Confirmed fragment carries.
    for _ in 0..5000 {
        let mut other = random::<120>();
        other[..8].copy_from_slice(&bob_side.ours_id.to_be_bytes());
        assert!(bob_side.add_fragment(&mut other).is_err(), "taken for Session Confirmed");
    }
    let (packets, _) = alice_side.confirm(&alice.info, &[], 1280).unwrap();
    let mut first = packets[0].clone();
    connection_id(&mut first, &bob.intro).unwrap();
    assert!(bob_side.add_fragment(&mut first).unwrap());
    bob_side.confirm().unwrap();
}

#[test]
fn test_a_session_recovers_soon_after_an_outage() {
    let mut link = Link::new();
    link.run(500, |_| 1);
    // For a second nothing arrives, while Alice sends a message every 100 ms.
    for n in 0..10 {
        link.alice.send(&data(1_300, n), link.now);
        link.run(100, |_| 0);
    }
    // The next retransmission comes 2 s after the first, and brings everything with it.
    link.run(3_000, |_| 1);
    assert_eq!(Link::messages(&link.got.1).len(), 10);
}

#[test]
fn test_a_message_that_takes_too_long_to_arrive_is_forgotten() {
    for (wait, delivered) in [(10_000, 1), (25_000, 0)] {
        let mut link = Link::new();
        link.alice.send(&data(2_000, 1), link.now);
        let mut packets: Vec<Vec<u8>> = link.alice.poll(link.now).into_iter().map(|it| it.1).collect();
        assert_eq!(packets.len(), 2);
        for packet in &mut packets {
            connection_id(packet, &link.intros.1).unwrap();
            link.bob.poll(link.now);
            link.got.1.extend(link.bob.receive(packet, alice_at(), link.now).unwrap());
            link.now += wait;
        }
        assert_eq!(Link::messages(&link.got.1).len(), delivered, "after {wait} ms");
    }
}

#[test]
fn test_a_session_says_when_what_it_holds_expires() {
    let mut link = Link::new();
    // Nobody answers Alice. Her driver polls her only when she says so.
    let expires = START + 5_000;
    assert!(link.alice.send(&Message::new(expires, Body::Data(vec![1; 5_000])), START));
    let mut now = START;
    while link.alice.backlog() > 0 {
        link.alice.poll(now);
        now = link.alice.wakeup().max(now + 1);
        assert!(now <= expires || link.alice.backlog() == 0, "still held at {}", now - START);
    }
    // Bob gets only the first part of a message, late enough for his keepalive to be due after it.
    let mut link = Link::new();
    let came = START + 10_000;
    assert!(link.alice.send(&Message::new(START + 600_000, Body::Data(vec![1; 5_000])), came));
    let (_, mut first) = link.alice.poll(came).remove(0);
    connection_id(&mut first, &link.intros.1).unwrap();
    link.bob.receive(&mut first, alice_at(), came).unwrap();
    link.bob.poll(came + 1_000);
    assert_eq!(link.bob.wakeup(), came + 20_000);
}

#[test]
fn test_a_big_message_whose_first_fragments_come_twice_arrives() {
    let mut link = Link::new();
    link.run(500, |_| 1);
    link.alice.send(&data(60_000, 1), link.now);
    // The first flight arrives, but Bob's acknowledgement of it is lost: Alice sends it again.
    for (_, mut packet) in link.alice.poll(link.now) {
        connection_id(&mut packet, &link.intros.1).unwrap();
        link.got.1.extend(link.bob.receive(&mut packet, alice_at(), link.now).unwrap());
    }
    link.bob.poll(link.now);
    link.now += 1;
    link.run(20_000, |_| 1);
    assert_eq!(Link::messages(&link.got.1).len(), 1);
    assert_eq!(link.alice.backlog(), 0);
}

#[test]
fn test_an_acknowledgement_of_packets_never_sent_is_ignored() {
    let mut link = Link::new();
    link.run(500, |_| 1);
    link.bob.send(&data(1_000, 1), link.now);
    assert_eq!(link.bob.poll(link.now).len(), 1);
    // As expensive as a block gets: a hundred thousand numbers.
    let ranges = vec![(0, 255); 512];
    link.alice.send_once(Block::Ack { through: u32::MAX, count: 255, ranges });
    for (_, mut packet) in link.alice.poll(link.now) {
        connection_id(&mut packet, &link.intros.1).unwrap();
        link.bob.receive(&mut packet, alice_at(), link.now).unwrap();
    }
    // Believed, it would mean that Bob's packet was lost long ago, and send it again.
    assert!(link.bob.poll(link.now).is_empty());
}

/// The packets of Alice's flight that follows two others: one in which those in `lost` went
/// missing, and one that arrived whole.
fn flight_after_losing(lost: &[usize]) -> usize {
    let mut link = Link::new();
    link.run(500, |_| 1);
    for n in 0..60 {
        link.alice.send(&data(1_300, n), link.now);
    }
    let mut sizes = Vec::new();
    for lost in [&[], lost, &[], &[]] {
        let flight = link.alice.poll(link.now);
        sizes.push(flight.len());
        link.now += 20;
        for (n, (_, mut packet)) in flight.into_iter().enumerate() {
            if lost.contains(&n) {
                continue;
            }
            // Bob acknowledges each packet at once.
            connection_id(&mut packet, &link.intros.1).unwrap();
            link.bob.receive(&mut packet, alice_at(), link.now).unwrap();
            link.bob.confirmed(link.now);
            for (_, mut packet) in link.bob.poll(link.now) {
                connection_id(&mut packet, &link.intros.0).unwrap();
                link.alice.receive(&mut packet, bob_at(), link.now).unwrap();
            }
        }
    }
    sizes[3]
}

#[test]
fn test_two_losses_in_one_flight_halve_the_window_once() {
    // That the second last packet of a flight is lost shows only once the next flight arrives.
    let (one, two) = (flight_after_losing(&[0]), flight_after_losing(&[0, 16]));
    assert!(two * 4 > one * 3, "{one} packets after one loss, {two} after two");
}
