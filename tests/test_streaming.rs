// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The streaming protocol: packets, and streams over a link that loses and reorders them.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::collections::{BTreeMap, BTreeSet};

use i2p::data::{Hash, Keys};
use i2p::streaming::packet::{CLOSE, NO_ACK, Packet, RESET, SYN};
use i2p::streaming::stream::Stream;
use i2p::streaming::{PROTOCOL, unwrap, wrap};

const NOW: u32 = 1_797_336_000;

#[test]
fn test_packet_survives_a_round_trip_and_its_signature_holds() {
    let keys = Keys::destination();
    let packet = Packet {
        to: 1,
        from: 2,
        seq: 3,
        ack_through: 9,
        nacks: vec![5, 6],
        flags: SYN | NO_ACK,
        delay: Some(100),
        sender: Some(keys.public().clone()),
        max_size: Some(1730),
        payload: b"data".to_vec(),
        signature: None,
    };
    let raw = packet.encode(Some(&keys));
    let read = Packet::decode(&raw, NOW).unwrap();
    assert_eq!((read.to, read.from, read.seq, read.ack_through), (1, 2, 3, 9));
    assert_eq!((read.nacks.as_slice(), read.flags, read.delay), (&[5, 6][..], SYN | NO_ACK, Some(100)));
    assert_eq!((read.max_size, read.payload.as_slice()), (Some(1730), &b"data"[..]));
    read.verify(keys.public(), None).unwrap();
    assert!(read.verify(Keys::destination().public(), None).is_err());
    for at in [4, 30, raw.len() - 1] {
        let mut broken = raw.clone();
        broken[at] ^= 1;
        assert!(!Packet::decode(&broken, NOW).is_ok_and(|read| read.verify(keys.public(), None).is_ok()));
    }
    for len in 0..raw.len() - 4 {
        assert!(Packet::decode(&raw[..len], NOW).is_err(), "{len} bytes");
    }
    assert!(Packet::default().verify(keys.public(), None).is_err());
}

/// An opening packet of a destination whose own key is offline, built by hand from the
/// specification, signed with `transient`, which `owner` vouches for until `expires`.
fn offline_syn(owner: &Keys, transient: &Keys, expires: u32) -> Vec<u8> {
    let mut vouched = expires.to_be_bytes().to_vec();
    vouched.extend(7_u16.to_be_bytes());
    vouched.extend(transient.public().signing_key());
    let mut options = owner.public().as_bytes().to_vec();
    options.extend(&vouched);
    options.extend(owner.sign(&vouched));
    options.extend([0; 64]);
    let mut raw = vec![0; 17];
    raw[7] = 5; // The sender's stream number.
    raw.push(0);
    raw.extend((0x001_u16 | 0x008 | 0x020 | 0x800).to_be_bytes());
    raw.extend((options.len() as u16).to_be_bytes());
    raw.extend(&options);
    let signature = transient.sign(&raw);
    let start = raw.len() - 64;
    raw[start..].copy_from_slice(&signature);
    raw
}

/// Regression: pages of destinations with offline keys never ended, because the last packet is
/// signed with the transient key but does not carry it again.
#[test]
fn test_offline_keys_come_with_the_first_packet_and_sign_the_last() {
    let (owner, transient) = (Keys::destination(), Keys::destination());
    let syn = Packet::decode(&offline_syn(&owner, &transient, NOW + 1), NOW).unwrap();
    syn.verify(owner.public(), None).unwrap();
    let known = syn.transient().unwrap();
    let close = Packet { seq: 4, flags: CLOSE, ..Packet::default() }.encode(Some(&transient));
    let close = Packet::decode(&close, NOW).unwrap();
    close.verify(owner.public(), Some(known)).unwrap();
    assert!(close.verify(owner.public(), None).is_err());
    // An expired key, and one the owner did not vouch for.
    assert!(Packet::decode(&offline_syn(&owner, &transient, NOW - 1), NOW).is_err());
    let mut forged = offline_syn(&owner, &transient, NOW + 1);
    let key_at = 22 + owner.public().as_bytes().len() + 6;
    forged[key_at] ^= 1;
    assert!(Packet::decode(&forged, NOW).is_err());
}

#[test]
fn test_data_messages_carry_protocol_and_ports() {
    let wrapped = wrap(&[7; 5000], 12, 34).unwrap();
    assert!(wrapped.len() < 200);
    assert_eq!(unwrap(&wrapped).unwrap(), (PROTOCOL, 12, 34, vec![7; 5000]));
    assert!(unwrap(&wrapped[..9]).is_err());
    assert!(unwrap(&wrap(&vec![0; 70_000], 0, 0).unwrap()).is_err(), "a decompression bomb");
}

/// Two ends of a stream and the packets between them.
struct Wire {
    ends: [Stream; 2],
    /// Packets on their way: when they arrive, to which end, and their bytes.
    flying: Vec<(u64, usize, Vec<u8>)>,
    heard: [Vec<u8>; 2],
    finished: [bool; 2],
    /// Out of 100 packets, how many get lost.
    loss: u64,
    /// The shortest way from end to end, in milliseconds.
    delay: u64,
    /// How much longer a packet may take, in milliseconds.
    jitter: u64,
    /// How often the link holds everything back, and for how long, in milliseconds.
    stalls: Option<(u64, u64)>,
    /// Whether the path from each end swallows everything, until that end asks for another.
    dead: [bool; 2],
    /// A packet of the second end that never arrives before some time, whatever else does.
    unlucky: Option<(u32, u64)>,
    /// How many packets the first end keeps beyond a missing one. It drops others and says stop,
    /// as Java I2P does.
    keeps: Option<usize>,
    /// Until when the first end's reader takes nothing, so that its buffer is full.
    reads_from: u64,
    /// What the first end needs next, what it got beyond that, and how many it dropped.
    needs: (u32, BTreeSet<u32>, u32),
    now: u64,
    /// State of the link's own random numbers, so that every run is the same.
    seed: u64,
}

impl Wire {
    fn new(loss: u64) -> Self {
        let (alice, bob) = (Keys::destination(), Keys::destination());
        let now = u64::from(NOW) * 1000;
        let ends = [
            Stream::connect(alice.clone(), bob.public().clone(), now),
            Stream::accept(bob, alice.public().clone(), now),
        ];
        Self {
            ends,
            flying: Vec::new(),
            heard: [vec![], vec![]],
            finished: [false; 2],
            loss,
            delay: 300,
            jitter: 200,
            stalls: None,
            dead: [false; 2],
            unlucky: None,
            keeps: None,
            reads_from: 0,
            needs: (1, BTreeSet::new(), 0),
            now,
            seed: 88_172_645_463_325_252,
        }
    }

    /// A number below `bound` (xorshift64).
    const fn below(&mut self, bound: u64) -> u64 {
        self.seed ^= self.seed << 13;
        self.seed ^= self.seed >> 7;
        self.seed ^= self.seed << 17;
        self.seed % bound
    }

    /// Lets 50 ms pass.
    fn step(&mut self) {
        self.now += 50;
        let (here, flying) =
            std::mem::take(&mut self.flying).into_iter().partition(|(at, ..)| *at <= self.now);
        self.flying = flying;
        let here: Vec<(u64, usize, Vec<u8>)> = here;
        for (_, to, raw) in here {
            let packet = Packet::decode(&raw, NOW).unwrap();
            if packet.flags & (SYN | CLOSE | RESET) != 0 {
                packet.verify(&self.ends[to].peer, None).unwrap();
            }
            if let Some(keeps) = self.keeps
                && to == 0
                && packet.seq >= self.needs.0
            {
                let (next, beyond, dropped) = &mut self.needs;
                let full = packet.seq > *next && beyond.len() >= keeps && !beyond.contains(&packet.seq);
                let stopped = self.now < self.reads_from;
                if stopped {
                    self.ends[0].choke(false, self.now); // It answers each packet with a stop.
                }
                self.ends[0].choke(full || stopped, self.now);
                if full || stopped {
                    *dropped += 1;
                    continue;
                }
                beyond.insert(packet.seq);
                while beyond.remove(next) {
                    *next += 1;
                }
            }
            let heard = self.ends[to].receive(packet, self.now);
            self.heard[to].extend(heard.data.concat());
            self.finished[to] |= heard.finished;
        }
        for from in 0..2 {
            // Bob does not exist before the first packet reaches him.
            if from == 1 && self.ends[1].peer_id() == 0 {
                continue;
            }
            let packets = self.ends[from].poll(self.now);
            if std::mem::take(&mut self.ends[from].stuck) {
                self.dead[from] = false;
            }
            for raw in packets {
                let seq = Packet::decode(&raw, NOW).unwrap().seq;
                let swallowed =
                    from == 1 && self.unlucky.is_some_and(|(which, until)| seq == which && self.now < until);
                if self.below(100) >= self.loss && !self.dead[from] && !swallowed {
                    let mut at = self.now + self.delay + self.below(self.jitter);
                    if let Some((every, len)) = self.stalls
                        && at % every < len
                    {
                        at = at - at % every + len;
                    }
                    self.flying.push((at, 1 - from, raw));
                }
            }
        }
    }

    /// Runs until both ends are over; returns how many seconds that took.
    fn finish(&mut self) -> u64 {
        let start = self.now;
        while !(self.ends[0].is_over(self.now) && self.ends[1].is_over(self.now)) {
            self.step();
            assert!(
                self.now - start < 1_200_000,
                "stuck at {} and {}",
                self.heard[0].len(),
                self.heard[1].len()
            );
        }
        (self.now - start) / 1000
    }
}

/// Bytes that show reordering.
fn data(len: usize) -> Vec<u8> {
    (0..len).map(|at| (at / 7) as u8 ^ (at >> 9) as u8).collect()
}

#[test]
fn test_both_directions_arrive_complete_whatever_the_link_loses() {
    for loss in [0, 5, 20] {
        let mut wire = Wire::new(loss);
        let (up, down) = (data(3_000), data(400_000));
        wire.ends[0].write(&up);
        wire.ends[0].close(wire.now);
        wire.ends[1].write(&down);
        wire.ends[1].close(wire.now);
        let took = wire.finish();
        assert!(wire.heard[1] == up && wire.heard[0] == down, "{loss}% loss");
        assert_eq!(wire.finished, [true, true]);
        assert!(!wire.ends[0].is_dead() && !wire.ends[1].is_dead());
        if loss == 0 {
            assert!(took < 30, "{took} s without loss");
            assert!(wire.ends[1].retransmitted < 12, "{} for nothing", wire.ends[1].retransmitted);
            let rtt = wire.ends[1].round_trip().unwrap();
            assert!((500.0..1500.0).contains(&rtt), "{rtt}");
        }
    }
}

#[test]
fn test_a_reader_that_stops_stops_the_writer() {
    let mut wire = Wire::new(0);
    wire.ends[1].write(&data(2_000_000));
    for _ in 0..60 {
        wire.step();
    }
    wire.ends[0].choke(true, wire.now);
    for _ in 0..40 {
        wire.step();
    }
    let stopped_at = wire.heard[0].len();
    for _ in 0..200 {
        wire.step();
    }
    assert!(wire.heard[0].len() < stopped_at + 1000, "{stopped_at} and {}", wire.heard[0].len());
    wire.ends[0].choke(false, wire.now);
    for _ in 0..60 {
        wire.step();
    }
    assert!(wire.heard[0].len() > stopped_at + 30_000, "{stopped_at} and {}", wire.heard[0].len());
}

#[test]
fn test_silence_kills_a_stream_and_a_reset_ends_it_at_once() {
    let mut alone = Wire::new(100);
    while !alone.ends[0].is_dead() {
        alone.step();
        assert!(alone.now < u64::from(NOW) * 1000 + 600_000);
    }
    let mut wire = Wire::new(0);
    for _ in 0..60 {
        wire.step();
    }
    let reset = Packet::decode(&wire.ends[0].reset(), NOW).unwrap();
    reset.verify(&wire.ends[1].peer, None).unwrap();
    wire.ends[1].receive(reset, wire.now);
    assert!(wire.ends[1].is_dead() && wire.ends[1].is_over(wire.now));
    assert!(wire.ends[1].poll(wire.now).is_empty());
}

#[test]
fn test_opening_packets_name_their_receiver() {
    let nacks = Packet::receiver_nacks(&Hash([1; 32]));
    assert_eq!(nacks, [0x0101_0101; 8]);
}

/// Sends 4 MB over a link with a round trip of 1.1 s, as measured on the live network; returns
/// KiB/s and how many packets went out again.
fn rate(change: impl FnOnce(&mut Wire)) -> (u64, u64) {
    let mut wire = Wire::new(0);
    wire.delay = 450;
    change(&mut wire);
    let down = data(4_000_000);
    wire.ends[1].write(&down);
    wire.ends[1].close(wire.now);
    wire.ends[0].close(wire.now);
    let took = wire.finish();
    assert!(wire.heard[0] == down);
    (4_000_000 / 1024 / took, wire.ends[1].retransmitted)
}

#[test]
fn test_speed_survives_what_tunnels_do() {
    let calm = rate(|_| {});
    // Every 20 s nothing arrives for 2.5 s, and then everything does. Nothing is lost.
    let stalls = rate(|wire| wire.stalls = Some((20_000, 2_500)));
    let lossy = rate(|wire| wire.loss = 1);
    // The window allows 170. Taking delays for losses once left 32, 16 and 17.
    assert!(calm.0 > 120 && stalls.0 > 100 && lossy.0 > 95, "{calm:?} {stalls:?} {lossy:?}");
    assert!(calm.1 < 100 && stalls.1 < 120, "{calm:?} {stalls:?}");
}

/// Found with Java I2P's `LocalClientManager`: a measurement for each packet of a large window left no
/// deviation, so packets that others overtook were taken for lost.
#[test]
fn test_packets_overtake_each_other_and_none_is_sent_twice() {
    for (delay, jitter) in [(50, 100), (100, 100), (450, 200)] {
        let (_, again) = rate(|wire| (wire.delay, wire.jitter) = (delay, jitter));
        assert!(again == 0, "{again} of 2,200 packets for nothing, {delay} + {jitter} ms");
    }
}

/// Two slow tunnels can make a round trip take a minute. With a timeout below that, every packet goes
/// out again and nothing can be measured.
#[test]
fn test_a_round_trip_of_a_minute_is_no_loss() {
    let mut wire = Wire::new(0);
    (wire.delay, wire.jitter) = (30_000, 1);
    let down = data(200_000);
    wire.ends[1].write(&down);
    wire.ends[1].close(wire.now);
    wire.ends[0].close(wire.now);
    let took = wire.finish();
    assert!(wire.heard[0] == down);
    let again = wire.ends[1].retransmitted;
    // Only what went out before the first measurement, and that not often.
    assert!(again < 20 && took < 500, "{again} again, {took} s");
}

/// Found with Java I2P's `LocalClientManager`: the peer reports a missing packet with everything it
/// sends, so on a fast path all retries were used up in a second.
#[test]
fn test_a_packet_that_stays_missing_gets_more_than_a_second() {
    for (len, seconds) in [(4_000_000, 20), (100_000, 20), (4_000_000, 1)] {
        let mut wire = Wire::new(0);
        (wire.delay, wire.jitter) = (50, 1);
        wire.unlucky = Some((40, wire.now + seconds * 1000));
        let down = data(len);
        wire.ends[1].write(&down);
        wire.ends[1].close(wire.now);
        wire.ends[0].close(wire.now);
        let took = wire.finish();
        assert!(!wire.ends[1].is_dead(), "{len} bytes, {seconds} s: gave up after {took} s");
        assert!(wire.heard[0] == down);
    }
}

/// A receiver has to keep whatever follows a lost packet. Java I2P has room for 130, drops the rest,
/// and tells us to stop. After that we have to know better.
#[test]
fn test_a_lost_packet_does_not_let_us_flood_the_receiver() {
    let down = data(4_000_000);
    let mut dropped = 0;
    for part in [1, 3, 5, 7, 9] {
        let mut wire = Wire::new(1);
        wire.seed /= part;
        wire.keeps = Some(130);
        wire.ends[1].write(&down);
        wire.ends[1].close(wire.now);
        wire.ends[0].close(wire.now);
        wire.finish();
        assert!(wire.heard[0] == down);
        dropped += wire.needs.2;
    }
    // Of 12,000 packets. It was 981 before we knew better.
    assert!((1..300).contains(&dropped), "{dropped} packets dropped");
}

/// Regression: Java I2P drops what its full buffer can't take and answers "stop". We sent those
/// packets again until the tries were used up, and ended the stream after a minute. Java goes on only
/// when a packet arrives that it can take, so we have to keep asking, but seldom.
#[test]
fn test_a_reader_that_stops_for_minutes_costs_neither_the_stream_nor_many_packets() {
    let mut wire = Wire::new(0);
    let down = data(1_000_000);
    wire.keeps = Some(130);
    wire.ends[1].write(&down);
    wire.ends[1].close(wire.now);
    wire.ends[0].close(wire.now);
    while wire.heard[0].len() < 300_000 {
        wire.step();
    }
    let (had, before) = (wire.heard[0].len(), wire.needs.2);
    wire.reads_from = wire.now + 240_000;
    while wire.now < wire.reads_from {
        wire.step();
        assert!(!wire.ends[1].is_dead(), "after {} s", 240 - (wire.reads_from - wire.now) / 1000);
    }
    assert_eq!(wire.heard[0].len(), had);
    let dropped = wire.needs.2 - before;
    assert!(dropped < 200, "{dropped} packets dropped");
    let from = wire.now;
    while wire.heard[0].len() < had + 100_000 {
        wire.step();
        assert!(
            wire.now - from < 60_000,
            "stuck: {:?}",
            wire.ends.each_ref().map(|end| (end.is_dead(), end.trace()))
        );
    }
    assert!(wire.now - from < 10_000, "{} ms until it went on", wire.now - from);
    wire.finish();
    assert!(wire.heard[0] == down);
}

/// Java I2P takes a packet for lost, and halves its speed, once three acknowledgements call it
/// missing. Tunnels make some packets half a second late, which is no loss.
#[test]
fn test_a_late_packet_is_not_called_missing_three_times() {
    let mut wire = Wire::new(0);
    wire.ends[1].write(&data(400_000));
    while wire.heard[0].len() < 150_000 {
        wire.step();
    }
    // From here on the packets arrive 20 ms apart, and the second one after the others.
    let mut packets: Vec<_> = wire.flying.iter().filter(|(_, to, _)| *to == 0).collect();
    packets.sort_by_key(|(at, ..)| *at);
    let mut packets: Vec<_> = packets.iter().map(|(.., raw)| Packet::decode(raw, NOW).unwrap()).collect();
    packets.sort_by_key(|packet| packet.seq);
    packets.dedup_by_key(|packet| packet.seq);
    assert!(packets.len() >= 25, "{}", packets.len());
    let late = packets.remove(1);
    let (seq, mut called_missing) = (late.seq, 0);
    for packet in packets.into_iter().take(24).chain([late]) {
        wire.now += 20;
        wire.ends[0].receive(packet, wire.now);
        let sent = wire.ends[0].poll(wire.now);
        let answers = sent.iter().map(|raw| Packet::decode(raw, NOW).unwrap());
        called_missing += answers.filter(|answer| answer.nacks.contains(&seq)).count();
    }
    assert!((1..3).contains(&called_missing), "{called_missing} times");
    // Once it is there, we say so at once.
    assert!(wire.ends[0].poll(wire.now + 1).is_empty());
}

/// Regression: Java I2P asks for an answer without delay in most packets of a large transfer. We
/// answered every fourth packet and every closed gap at once, so when tunnels shuffled the packets a
/// little it heard three times that one was missing, and sent up to a quarter again for nothing.
#[test]
fn test_one_acknowledgement_answers_several_packets_of_java() {
    let mut wire = Wire::new(0);
    (wire.delay, wire.jitter) = (500, 1);
    for _ in 0..60 {
        wire.step();
    }
    let (to, from) = (wire.ends[0].id, wire.ends[1].id);
    // Sent 5 ms apart, and each takes up to 50 ms longer than the fastest.
    let mut arrivals: Vec<_> = (1..=120)
        .map(|seq| {
            let packet =
                Packet { to, from, seq, delay: Some(0), payload: vec![0; 1000], ..Packet::default() };
            (u64::from(seq) * 5 + wire.below(50), packet)
        })
        .collect();
    arrivals.sort_by_key(|(at, _)| *at);
    let (start, mut arrivals) = (wire.now + 1000, arrivals.into_iter().peekable());
    let (mut answers, mut reports, mut waited, mut since) = (0, BTreeMap::new(), 0, None);
    for at in 0..2000 {
        while let Some((_, packet)) = arrivals.next_if(|(due, _)| *due == at) {
            wire.ends[0].receive(packet, start + at);
            since.get_or_insert(at);
        }
        for raw in wire.ends[0].poll(start + at) {
            answers += 1;
            waited = waited.max(at - since.take().unwrap());
            for seq in Packet::decode(&raw, NOW).unwrap().nacks {
                *reports.entry(seq).or_insert(0) += 1;
            }
        }
    }
    assert!(reports.values().all(|times| *times < 3), "{reports:?}");
    assert!((8..20).contains(&answers), "{answers} answers");
    assert!((40..=60).contains(&waited), "waited {waited} ms");
}

/// Our own streams ask for an answer without delay only for a moment, after a "stop". From then on a
/// packet that is late must not be called missing in a hurry again.
#[test]
fn test_a_peer_that_no_longer_asks_is_not_hurried() {
    let mut wire = Wire::new(0);
    (wire.delay, wire.jitter) = (100, 1);
    for _ in 0..60 {
        wire.step();
    }
    let (to, from) = (wire.ends[0].id, wire.ends[1].id);
    let packet = |seq, delay| Packet { to, from, seq, delay, payload: vec![0; 1000], ..Packet::default() };
    let mut now = wire.now + 1000;
    for (seq, delay) in [(1, Some(0))].into_iter().chain((2..=40).map(|seq| (seq, None))) {
        wire.ends[0].receive(packet(seq, delay), now);
        now += 20;
        wire.ends[0].poll(now);
    }
    now += 1000;
    wire.ends[0].poll(now);
    // The first of these four comes last, 45 ms late.
    let mut reports = 0;
    for step in 0..60 {
        if let Some(seq) = [(0, 42), (15, 43), (30, 44), (45, 41)].iter().find(|(at, _)| *at == step) {
            wire.ends[0].receive(packet(seq.1, None), now + step);
        }
        for raw in wire.ends[0].poll(now + step) {
            reports += usize::from(Packet::decode(&raw, NOW).unwrap().nacks.contains(&41));
        }
    }
    assert_eq!(reports, 0);
}

/// After a burst of losses nothing new comes, so nothing to acknowledge. Java I2P still waits for
/// the third report; without it each packet takes a timeout of up to 45 s.
#[test]
fn test_a_gap_that_stays_is_reported_until_it_closes() {
    let mut wire = Wire::new(0);
    wire.ends[1].write(&data(400_000));
    while wire.heard[0].len() < 150_000 {
        wire.step();
    }
    let mut packets: Vec<_> = wire
        .flying
        .iter()
        .filter(|(_, to, _)| *to == 0)
        .map(|(.., raw)| Packet::decode(raw, NOW).unwrap())
        .collect();
    packets.sort_by_key(|packet| packet.seq);
    packets.dedup_by_key(|packet| packet.seq);
    let lost = packets.remove(1);
    for packet in packets {
        wire.ends[0].receive(packet, wire.now);
    }
    let mut reports = |seconds: u64| {
        let mut count = 0;
        for _ in 0..seconds * 20 {
            wire.now += 50;
            let sent = wire.ends[0].poll(wire.now);
            let answers = sent.iter().map(|raw| Packet::decode(raw, NOW).unwrap());
            count += answers.filter(|answer| answer.nacks.contains(&lost.seq)).count();
        }
        count
    };
    // Three soon, and then ever fewer.
    let (soon, later) = (reports(5), reports(120));
    assert!((3..8).contains(&soon) && (3..20).contains(&later), "{soon} and {later}");
    wire.ends[0].receive(lost.clone(), wire.now);
    wire.now += 500;
    assert!(wire.ends[0].poll(wire.now).iter().all(|raw| Packet::decode(raw, NOW).unwrap().nacks.is_empty()));
    wire.now += 30_000;
    assert!(wire.ends[0].poll(wire.now).is_empty());
}

#[test]
fn test_a_dead_way_back_is_left_by_whoever_uses_it() {
    let mut wire = Wire::new(0);
    wire.ends[1].write(&data(400_000));
    while wire.heard[0].len() < 100_000 {
        wire.step();
    }
    // The acknowledgements vanish from now on. Only their sender can choose another way.
    wire.dead[0] = true;
    let start = wire.now;
    while wire.heard[0].len() < 400_000 {
        wire.step();
        assert!(wire.now - start < 30_000, "{} bytes", wire.heard[0].len());
    }
}

/// Regression: 100 bytes on the wire became 64 KiB in memory, for each of the 256 early packets of
/// each stream.
#[test]
fn test_packets_far_larger_than_we_asked_for_are_refused() {
    let packet = |len| Packet { seq: 2, payload: vec![0; len], ..Packet::default() }.encode(None);
    assert!(Packet::decode(&packet(1812), NOW).is_ok());
    assert!(Packet::decode(&packet(60_000), NOW).is_err());
}

/// A peer that does not stop when it is told to must not fill our memory. What we refuse is no loss:
/// it comes again when there is room.
#[test]
fn test_a_full_reader_takes_nothing_and_later_everything() {
    let mut wire = Wire::new(0);
    let down = data(600_000);
    wire.ends[1].write(&down);
    wire.ends[1].close(wire.now);
    while wire.heard[0].len() < 100_000 {
        wire.step();
    }
    wire.ends[0].full = true;
    let had = wire.heard[0].len();
    for _ in 0..200 {
        wire.step();
    }
    assert_eq!(wire.heard[0].len(), had);
    wire.ends[0].full = false;
    wire.ends[0].close(wire.now);
    wire.finish();
    assert!(wire.heard[0] == down);
}

/// "Go on" can get lost like anything else, and some routers wait for it for ever.
#[test]
fn test_stop_is_repeated_while_it_holds_and_go_on_a_few_times() {
    let mut wire = Wire::new(0);
    for _ in 0..60 {
        wire.step();
    }
    let signals = |wire: &mut Wire, stop: bool| {
        let mut count = 0;
        wire.ends[0].choke(stop, wire.now);
        for _ in 0..50 * 20 {
            wire.now += 50;
            let sent = wire.ends[0].poll(wire.now);
            let packets = sent.iter().map(|raw| Packet::decode(raw, NOW).unwrap());
            let said = if stop { u16::MAX } else { 0 };
            count += packets.filter(|packet| packet.delay == Some(said)).count();
        }
        count
    };
    assert_eq!((signals(&mut wire, true), signals(&mut wire, false)), (10, 3));
}

/// Regression: Java I2P goes on only when a packet carries a short delay. We just left the "stop" out,
/// so a stream from Java never moved again. If the path is down while we say it, later packets have to
/// say it too, until data comes.
#[test]
fn test_every_packet_says_go_on_until_data_comes() {
    let mut wire = Wire::new(0);
    for _ in 0..60 {
        wire.step();
    }
    wire.ends[0].choke(true, wire.now);
    wire.ends[0].poll(wire.now);
    wire.ends[0].choke(false, wire.now);
    // All that is said in the first 30 seconds gets lost.
    for _ in 0..600 {
        wire.now += 50;
        wire.ends[0].poll(wire.now);
    }
    let said = |wire: &mut Wire| {
        wire.ends[0].write(b"anything");
        let sent = wire.ends[0].poll(wire.now);
        Packet::decode(sent.last().unwrap(), NOW).unwrap().delay
    };
    assert_eq!(said(&mut wire), Some(0));
    wire.ends[1].write(b"data");
    for _ in 0..60 {
        wire.step();
    }
    assert_eq!(said(&mut wire), None);
}

/// Regression: a packet that brought a transient key was checked with that key, whoever it was from.
#[test]
fn test_a_transient_key_signs_only_for_the_destination_that_vouched_for_it() {
    let (mallory, transient, victim) = (Keys::destination(), Keys::destination(), Keys::destination());
    let packet = Packet::decode(&offline_syn(&mallory, &transient, NOW + 1), NOW).unwrap();
    packet.verify(mallory.public(), None).unwrap();
    assert!(packet.verify(victim.public(), None).is_err());
}
