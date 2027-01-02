// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Garlic payloads, one-way messages to routers, tagged answers, and sessions between destinations.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

// Start at the key-number boundary without running thousands of handshakes.
#[path = "../src/garlic/ratchet/keys.rs"]
mod keys;

use i2p::crypto;
use i2p::crypto::{KeyPair, random};
use i2p::data::Hash;
use i2p::garlic::ratchet::{PeerKey, Received, Sessions};
use i2p::garlic::{
    Clove, NextKey, Payload, Target, open_as_router, open_tagged, seal_tagged, seal_to_router,
};
use i2p::i2np::{Body, Message};

const NOW: u64 = 1_797_336_000_000;

fn says(text: &str) -> Vec<Clove> {
    vec![Clove::local(Message::new(NOW + 60_000, Body::Data(text.as_bytes().to_vec())))]
}

fn heard(received: &Received) -> String {
    let Some(Clove { message: Message { body: Body::Data(data), .. }, .. }) = received.payload.cloves.first()
    else {
        return String::new();
    };
    String::from_utf8(data.clone()).unwrap()
}

/// Two destinations that talk to each other.
struct Pair {
    alice: Sessions,
    bob: Sessions,
    now: u64,
}

impl Pair {
    fn new() -> Self {
        Self { alice: Sessions::new(KeyPair::generate()), bob: Sessions::new(KeyPair::generate()), now: NOW }
    }

    fn keys(&self) -> (PeerKey, PeerKey) {
        (*self.alice.public(), *self.bob.public())
    }

    /// Alice says something and Bob hears it.
    fn ask(&mut self, text: &str) -> usize {
        let (alice, bob) = self.keys();
        let sealed = self.alice.encrypt(&bob, &says(text), self.now).unwrap();
        let received = self.bob.decrypt(&sealed, self.now).unwrap();
        assert_eq!((received.peer, heard(&received).as_str()), (Some(alice), text));
        sealed.len()
    }

    /// Bob says something and Alice hears it.
    fn answer(&mut self, text: &str) -> usize {
        let (alice, bob) = self.keys();
        let sealed = self.bob.encrypt(&alice, &says(text), self.now).unwrap();
        let received = self.alice.decrypt(&sealed, self.now).unwrap();
        assert_eq!((received.peer, heard(&received).as_str()), (Some(bob), text));
        sealed.len()
    }
}

#[test]
fn test_payload_blocks_survive_a_round_trip() {
    let targets = [
        Target::Local,
        Target::Destination(Hash([1; 32])),
        Target::Router(Hash([2; 32])),
        Target::Tunnel(Hash([3; 32]), 99),
    ];
    let message = Message::new(NOW, Body::Data(b"hi".to_vec()));
    let payload = Payload {
        time: Some(77),
        cloves: targets.map(|target| Clove { target, message: message.clone() }).to_vec(),
        next_keys: vec![
            NextKey { id: 3, key: Some([9; 32]), reverse: false, wants_reverse: true },
            NextKey { id: 4, key: None, reverse: true, wants_reverse: false },
        ],
        acks: vec![(0, 1), (2, 3)],
        ack_requested: true,
        terminated: false,
    };
    let read = Payload::decode(&payload.encode()).unwrap();
    assert_eq!(read.time, payload.time);
    assert_eq!(read.next_keys, payload.next_keys);
    assert_eq!(read.acks, payload.acks);
    assert!(read.ack_requested && !read.terminated);
    let got: Vec<_> = read.cloves.iter().map(|clove| clove.target).collect();
    assert_eq!(got, targets);
}

#[test]
fn test_payload_skips_unknown_blocks_and_broken_cloves() {
    let mut data = vec![99, 0, 2, 1, 2, 11, 0, 1, 0x80, 4, 0, 1, 0];
    data.extend(Payload::of(&says("kept")).encode());
    let read = Payload::decode(&data).unwrap();
    assert_eq!(read.cloves.len(), 1);
    assert!(read.terminated);
    assert!(Payload::decode(&[11, 0, 9, 1]).is_err());
}

#[test]
fn test_messages_to_routers_open_only_with_the_routers_key() {
    let router = KeyPair::generate();
    let sealed = seal_to_router(router.public(), &says("build"), 5).unwrap();
    let payload = open_as_router(&router, &sealed).unwrap();
    assert_eq!((payload.time, payload.cloves.len()), (Some(5), 1));
    assert!(open_as_router(&KeyPair::generate(), &sealed).is_err());
    assert!(open_as_router(&router, &sealed[..40]).is_err());
}

#[test]
fn test_tagged_answers_need_the_right_key() {
    let (key, tag) = (random(), random());
    let sealed = seal_tagged(&key, &tag, &says("found"));
    assert_eq!(sealed[..8], tag);
    assert_eq!(open_tagged(&key, &sealed).unwrap().cloves.len(), 1);
    assert!(open_tagged(&random(), &sealed).is_err());
}

#[test]
fn test_session_goes_from_handshake_to_cheap_messages() {
    let mut pair = Pair::new();
    let (alice, bob) = pair.keys();
    let first = pair.ask("one");
    pair.ask("two, before any reply");
    assert!(!pair.alice.established(&bob));
    pair.answer("reply");
    assert!(pair.alice.established(&bob));
    assert!(!pair.bob.established(&alice), "Bob waits until Alice uses the session");
    let later = pair.ask("three");
    assert!(pair.bob.established(&alice));
    assert!(later + 60 < first, "{later} against {first}");
    for round in 0..600 {
        pair.ask(&format!("ping {round}"));
        pair.answer(&format!("pong {round}"));
    }
    assert_eq!((pair.alice.len(), pair.bob.len()), (1, 1));
}

#[test]
fn test_several_replies_before_the_first_answer_all_arrive() {
    let mut pair = Pair::new();
    pair.ask("hello");
    for at in 0..5 {
        pair.answer(&format!("part {at}"));
    }
    pair.ask("thanks");
    pair.answer("welcome");
}

#[test]
fn test_lost_and_reordered_messages_do_not_break_a_session() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    pair.ask("hello");
    pair.answer("hi");
    pair.ask("go");
    let mut sealed: Vec<_> =
        (0..100).map(|at| pair.alice.encrypt(&bob, &says(&at.to_string()), NOW).unwrap()).collect();
    sealed.reverse();
    for (at, message) in sealed.iter().enumerate().filter(|(at, _)| at % 3 != 0) {
        let received = pair.bob.decrypt(message, NOW).unwrap();
        assert_eq!(heard(&received), (99 - at).to_string());
    }
    assert!(pair.bob.decrypt(&sealed[1], NOW).is_err(), "a tag works once");
    // Losing one message in three forever must not stall the window.
    for at in 0..3000 {
        let message = pair.alice.encrypt(&bob, &says("x"), NOW).unwrap();
        if at % 3 != 0 {
            pair.bob.decrypt(&message, NOW).unwrap();
        }
    }
}

#[test]
fn test_new_diffie_hellman_keys_are_agreed_while_messages_flow() {
    let mut pair = Pair::new();
    pair.ask("hello");
    pair.answer("hi");
    // Enough for several ratchets: more messages than one tag set can number.
    for round in 0..90_000_u32 {
        pair.ask("m");
        if round % 50 == 0 {
            pair.answer("ok");
        }
    }
    assert!(pair.alice.established(pair.bob.public()));
}

/// Hold back Alice's first key announcement.
fn pending_announcement() -> (Pair, Vec<u8>) {
    let mut pair = Pair::new();
    pair.ask("hello");
    pair.answer("hi");
    for _ in 0..16_384 {
        pair.ask("m");
    }
    let sealed = pair.alice.encrypt(pair.bob.public(), &says("change"), pair.now).unwrap();
    (pair, sealed)
}

#[test]
fn test_a_late_message_of_an_old_session_does_not_change_the_new_one() {
    let (mut pair, late) = pending_announcement();
    pair.now += 61_000;
    pair.ask("start over");
    pair.answer("hi");
    pair.ask("go");

    let received = pair.bob.decrypt(&late, pair.now).unwrap();
    assert_eq!(heard(&received), "change");
    assert_eq!(received.payload.next_keys.len(), 1);

    pair.now += 181_000;
    pair.bob.expire(pair.now);
    pair.ask("still here");
    assert!(pair.bob.owed(pair.now).is_empty());
}

#[test]
fn test_a_repeated_announcement_gets_another_answer() {
    let (mut pair, first) = pending_announcement();
    let (alice, _) = pair.keys();
    pair.bob.decrypt(&first, pair.now).unwrap();
    pair.bob.encrypt(&alice, &says("lost"), pair.now).unwrap();
    pair.ask("again");
    let reply = pair.bob.encrypt(&alice, &says("retry"), pair.now).unwrap();
    let received = pair.alice.decrypt(&reply, pair.now).unwrap();
    assert!(matches!(received.payload.next_keys.as_slice(), [NextKey { reverse: true, .. }]));

    // Only the new set can open this message.
    pair.now += 181_000;
    pair.bob.expire(pair.now);
    pair.ask("new keys");
}

#[test]
fn test_replays_and_stale_handshakes_are_refused() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    let sealed = pair.alice.encrypt(&bob, &says("once"), NOW).unwrap();
    pair.bob.decrypt(&sealed, NOW).unwrap();
    assert!(pair.bob.decrypt(&sealed, NOW).is_err());
    let late = pair.alice.encrypt(&bob, &says("late"), NOW).unwrap();
    assert!(pair.bob.decrypt(&late, NOW + 400_000).is_err());
    let early = pair.alice.encrypt(&bob, &says("early"), NOW + 400_000).unwrap();
    assert!(pair.bob.decrypt(&early, NOW).is_err());
    assert!(pair.bob.decrypt(&[0; 200], NOW).is_err());
    assert!(pair.bob.decrypt(&[0; 7], NOW).is_err());
}

#[test]
fn test_opening_session_messages_costs_about_as_much_as_making_them() {
    use std::time::{Duration, Instant};

    // With only every fourth message delivered, the 512-message window behind fills with gaps.
    // Compare with making the whole batch, since Bob derives keys even for lost messages.
    for (stride, percent) in [(1, 150), (4, 120)] {
        let mut made = Duration::MAX;
        let mut opened = Duration::MAX;
        for _ in 0..5 {
            let mut pair = Pair::new();
            pair.ask("hello");
            pair.answer("hi");
            pair.ask("picked");
            let (_, bob) = pair.keys();
            let start = Instant::now();
            let messages: Vec<_> = (0..4096).map(|_| pair.alice.encrypt(&bob, &[], NOW).unwrap()).collect();
            made = made.min(start.elapsed());

            let start = Instant::now();
            for message in messages.iter().skip(stride - 1).step_by(stride) {
                pair.bob.decrypt(message, NOW).unwrap();
            }
            opened = opened.min(start.elapsed());
        }
        assert!(opened * 100 < made * percent, "stride {stride}: {opened:?} to open, {made:?} to make");
    }
}

/// Seen on the live network: a transfer that had lost 256 messages, one here and one there, stood
/// still, as the tags of these had taken every place that the next ones needed.
#[test]
fn test_messages_lost_over_time_do_not_use_up_the_window() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    pair.ask("hello");
    pair.answer("hi");
    pair.ask("picked");
    let send = |pair: &mut Pair| pair.alice.encrypt(&bob, &says("x"), pair.now).unwrap();
    // Three of five arrive, and those that come late still count.
    let mut late = Vec::new();
    for at in 0..2_000 {
        let message = send(&mut pair);
        match at % 5 {
            0 => {}
            1 => late.push((at, message)),
            _ => assert!(pair.bob.decrypt(&message, pair.now).is_ok(), "message {at}"),
        }
        if late.first().is_some_and(|(sent, _)| at - sent >= 200) {
            let (number, message) = late.remove(0);
            assert!(pair.bob.decrypt(&message, pair.now).is_ok(), "message {number}, late");
        }
    }
    // After such losses a whole window may get lost, too.
    for _ in 0..200 {
        send(&mut pair);
    }
    let message = send(&mut pair);
    assert!(pair.bob.decrypt(&message, pair.now).is_ok());
}

#[test]
fn test_a_peer_that_lost_the_session_gets_a_new_one() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    pair.ask("hello");
    pair.answer("hi");
    pair.ask("go");
    pair.bob.forget(pair.alice.public());
    assert!(pair.bob.is_empty());
    for _ in 0..10 {
        pair.now += 10_000;
        let sealed = pair.alice.encrypt(&bob, &says("anyone?"), pair.now).unwrap();
        if pair.bob.decrypt(&sealed, pair.now).is_ok() {
            pair.answer("back again");
            pair.ask("good");
            return;
        }
    }
    panic!("the session was never replaced");
}

/// Seen on the live network: 19 torrents asked their tracker at once after some quiet minutes. The
/// eighth message took the quiet for a lost session and threw it away.
#[test]
fn test_a_burst_does_not_break_a_new_or_idle_session() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    pair.ask("hello");
    pair.answer("hi");
    for quiet in [0, 120_000] {
        pair.now += quiet;
        let messages: Vec<_> =
            (0..40).map(|_| pair.alice.encrypt(&bob, &says("x"), pair.now).unwrap()).collect();
        assert!(pair.alice.established(&bob), "after {quiet} ms");
        for message in messages {
            assert!(message.len() < 100, "a session message, not a handshake");
            pair.bob.decrypt(&message, pair.now).unwrap();
        }
        pair.answer("all here");
    }
}

#[test]
fn test_handshakes_under_way_are_few() {
    let mut pair = Pair::new();
    let (alice, bob) = pair.keys();
    assert!(!pair.alice.must_wait(&bob, NOW));
    pair.ask("one");
    assert!(!pair.alice.must_wait(&bob, NOW), "one may get lost");
    pair.ask("two");
    assert!(pair.alice.must_wait(&bob, NOW));
    assert!(!pair.alice.must_wait(&bob, NOW + 3_000), "both seem to be lost");
    // The same for answers, until the peer picks one.
    pair.answer("one");
    pair.answer("two");
    assert!(pair.bob.must_wait(&alice, NOW) && !pair.alice.must_wait(&bob, NOW));
    pair.ask("picked");
    assert!(!pair.bob.must_wait(&alice, NOW));
}

#[test]
fn test_a_clock_that_turns_back_does_not_hold_up_handshakes() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    pair.ask("one");
    pair.ask("two");
    assert!(pair.alice.must_wait(&bob, NOW));
    let now = NOW - 30 * 60_000;
    pair.alice.clock_moved(now);
    assert!(!pair.alice.must_wait(&bob, now + 3_000));
    // And they are forgotten in time.
    pair.alice.expire(now + 200_000);
    pair.now = now + 200_000;
    assert!(!pair.alice.must_wait(&bob, pair.now));
    pair.ask("three");
    assert!(!pair.alice.must_wait(&bob, pair.now), "the only one under way");
}

#[test]
fn test_a_handshake_cannot_be_repeated_after_the_clock_turned_back() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    let handshake = pair.alice.encrypt(&bob, &says("hello"), pair.now).unwrap();
    pair.bob.decrypt(&handshake, pair.now).unwrap();
    // Wrongly: the date in the handshake is right again half an hour later.
    let wrong = NOW - 30 * 60_000;
    pair.bob.clock_moved(wrong);
    for now in (wrong..=NOW).step_by(10_000) {
        pair.bob.expire(now);
        assert!(pair.bob.decrypt(&handshake, now).is_err(), "after {} s", (now - wrong) / 1000);
    }
}

#[test]
fn test_a_lost_session_is_noticed_after_the_clock_turned_back() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    pair.ask("hello");
    pair.answer("hi");
    pair.ask("picked");
    pair.now -= 30 * 60_000;
    pair.alice.clock_moved(pair.now);
    // Bob says nothing any more. Long before the clock is where it was, Alice starts over.
    for _ in 0..300 {
        pair.now += 1_000;
        pair.alice.encrypt(&bob, &says("still there?"), pair.now).unwrap();
        if !pair.alice.established(&bob) {
            return;
        }
    }
    panic!("the session was never replaced");
}

/// Seen on the live network: the answers of a slow peer took 34 s. By then we had forgotten the
/// handshakes that they belonged to, because we had made so many more, and so on for minutes.
#[test]
fn test_a_peer_whose_answers_take_long_gets_a_session() {
    for delay in [1_000, 34_000, 90_000, 170_000] {
        let mut pair = Pair::new();
        let (alice, bob) = pair.keys();
        let mut answers = std::collections::VecDeque::new();
        let mut asked = 0;
        // There is always something to say.
        while !pair.alice.established(&bob) {
            assert!(pair.now - NOW <= delay + 1_000, "{delay} ms: {asked} handshakes and no session");
            if !pair.alice.must_wait(&bob, pair.now) {
                pair.ask("anybody there?");
                asked += 1;
                let answer = pair.bob.encrypt(&alice, &says("yes"), pair.now).unwrap();
                answers.push_back((pair.now + delay, answer));
            }
            pair.now += 100;
            pair.alice.expire(pair.now);
            while answers.front().is_some_and(|(at, _)| *at <= pair.now) {
                let (_, answer) = answers.pop_front().unwrap();
                assert!(pair.alice.decrypt(&answer, pair.now).is_ok(), "{delay} ms: forgotten");
            }
        }
        pair.ask("good");
    }
}

#[test]
fn test_the_first_session_offered_survives_many_more() {
    let mut pair = Pair::new();
    let (alice, _) = pair.keys();
    pair.ask("hello");
    pair.answer("the one Alice takes");
    for _ in 0..40 {
        pair.bob.encrypt(&alice, &says("lost"), pair.now).unwrap();
    }
    pair.ask("still works");
}

#[test]
fn test_idle_sessions_and_old_handshakes_expire() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    for _ in 0..20 {
        pair.alice.encrypt(&bob, &says("unanswered"), NOW).unwrap();
    }
    pair.alice.expire(NOW + 200_000);
    assert_eq!(pair.alice.len(), 1);
    pair.alice.expire(NOW + 700_000);
    assert!(pair.alice.is_empty());
}

#[test]
fn test_an_acknowledgement_is_owed_until_something_is_sent() {
    let mut pair = Pair::new();
    let (alice, _) = pair.keys();
    pair.ask("hello");
    pair.answer("hi");
    pair.ask("go");
    assert!(pair.bob.owed(NOW + 5_000).is_empty());
    for _ in 0..4 {
        pair.ask("nothing to say?");
    }
    pair.now += 40_000;
    pair.ask("did you get this?");
    let asked = pair.now;
    assert!(pair.bob.owed(asked).is_empty());
    assert_eq!(pair.bob.owed(asked + 1_000), [alice]);
    let sealed = pair.bob.encrypt(&alice, &[], asked + 1_000).unwrap();
    assert_eq!(pair.alice.decrypt(&sealed, asked).unwrap().payload.acks.len(), 1);
    assert!(pair.bob.owed(asked + 9_000).is_empty());
}

/// Regression: two bits of the key on the wire are random and mean nothing. With one of them changed,
/// a handshake was new to us, and we answered it instead of using the session.
#[test]
fn test_a_replay_with_other_random_bits_is_refused() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    let first = pair.alice.encrypt(&bob, &says("once"), NOW).unwrap();
    pair.bob.decrypt(&first, NOW).unwrap();
    pair.answer("hi");
    pair.ask("in the session");
    for bits in [0x40, 0x80, 0xc0] {
        let mut again = first.clone();
        again[31] ^= bits;
        assert!(pair.bob.decrypt(&again, NOW + 60_000).is_err(), "{bits:#x}");
    }
    assert!(pair.answer("still in the session") < 100);
}

/// Regression: a handshake that came after the session stood was answered for three minutes, each time
/// with another handshake, although the peer went on using the session.
#[test]
fn test_a_late_handshake_does_not_replace_a_session_in_use() {
    let mut pair = Pair::new();
    let (_, bob) = pair.keys();
    pair.ask("one");
    let late = pair.alice.encrypt(&bob, &says("two"), NOW).unwrap();
    pair.answer("hi");
    pair.ask("in the session");
    pair.bob.decrypt(&late, NOW).unwrap();
    let mut handshakes = 0;
    for _ in 0..100 {
        pair.now += 1_000;
        pair.ask("still in the session");
        handshakes += u32::from(pair.answer("me too") > 100);
    }
    assert!(handshakes <= 6, "{handshakes} handshakes");
}

/// The specification wants every handshake answered, within about a second, with or without something
/// to say. Strangers can make as many handshakes as they like, so a few at a time have to do.
#[test]
fn test_a_handshake_is_owed_an_answer_but_not_all_at_once() {
    let mut pair = Pair::new();
    let (alice, bob) = pair.keys();
    pair.ask("anybody there?");
    assert!(pair.bob.owed(NOW + 500).is_empty());
    assert_eq!(pair.bob.owed(NOW + 1_000), [alice]);
    let sealed = pair.bob.encrypt(&alice, &[], NOW + 1_000).unwrap();
    assert!(pair.bob.owed(NOW + 9_000).is_empty(), "once is enough");
    pair.alice.decrypt(&sealed, NOW + 1_000).unwrap();
    assert!(pair.alice.established(&bob));
    for _ in 0..100 {
        let mut stranger = Sessions::new(KeyPair::generate());
        pair.bob.decrypt(&stranger.encrypt(&bob, &[], NOW).unwrap(), NOW).unwrap();
    }
    assert!((1..=8).contains(&pair.bob.owed(NOW + 1_000).len()));
    assert!(pair.bob.owed(NOW + 60_000).is_empty(), "nobody waits for these any more");
}

/// One that only sends hears nothing for long. It asks before it takes the session for lost.
#[test]
fn test_a_peer_with_nothing_to_say_keeps_its_session() {
    let mut pair = Pair::new();
    let (alice, bob) = pair.keys();
    pair.ask("hello");
    pair.answer("hi");
    let mut acknowledged = 0;
    for _ in 0..300 {
        pair.now += 1_000;
        assert!(pair.ask("one more") < 100, "a session message, not a handshake");
        for peer in pair.bob.owed(pair.now) {
            assert_eq!(peer, alice);
            let sealed = pair.bob.encrypt(&alice, &[], pair.now).unwrap();
            acknowledged += pair.alice.decrypt(&sealed, pair.now).unwrap().payload.acks.len();
        }
    }
    assert!((5..25).contains(&acknowledged), "{acknowledged}");
    assert!(pair.alice.established(&bob));
}

/// Regression: whoever had made 2048 keys and a handshake with each kept everybody else out for ten
/// minutes.
#[test]
fn test_strangers_do_not_keep_newcomers_out() {
    let mut pair = Pair::new();
    pair.ask("hello");
    pair.answer("hi");
    pair.ask("the first of all, but in a session");
    let stranger = |bob: &mut Sessions, now| {
        let mut mallory = Sessions::new(KeyPair::generate());
        let sealed = mallory.encrypt(&{ *bob.public() }, &says("me"), now).unwrap();
        bob.decrypt(&sealed, now)
    };
    for at in 0..2_100 {
        assert!(stranger(&mut pair.bob, NOW + at).is_ok(), "number {at}");
    }
    assert_eq!(pair.bob.len(), 2048);
    assert!(pair.bob.established(pair.alice.public()));
    pair.ask("still there");
}

/// Regression: forgetting a peer looked at every tag of all of them. When a thousand fell silent
/// together, the router stood still for half a second.
#[test]
fn test_forgetting_many_peers_is_cheap() {
    let mut bob = Sessions::new(KeyPair::generate());
    let key = *bob.public();
    let start = std::time::Instant::now();
    for _ in 0..800 {
        let mut peer = Sessions::new(KeyPair::generate());
        let name = *peer.public();
        bob.decrypt(&peer.encrypt(&key, &[], NOW).unwrap(), NOW).unwrap();
        peer.decrypt(&bob.encrypt(&name, &[], NOW).unwrap(), NOW).unwrap();
        bob.decrypt(&peer.encrypt(&key, &[], NOW).unwrap(), NOW).unwrap();
    }
    let made = start.elapsed();
    let start = std::time::Instant::now();
    bob.expire(NOW + 700_000);
    let forgot = start.elapsed();
    assert!(bob.is_empty());
    // Compared with the handshakes, so that a slow computer does not matter.
    assert!(forgot * 6 < made, "{forgot:?} to forget what took {made:?} to make");
}

#[test]
fn test_ratchet_does_not_reuse_key_zero_after_the_last_key() {
    let mut ratchet = keys::Ratchet {
        ours: Some((u16::MAX - 1, KeyPair::generate())),
        theirs: Some((0, *KeyPair::generate().public())),
    };
    assert_eq!(ratchet.agree().unwrap().1, u16::MAX);
    ratchet.advance().unwrap();
    assert!(ratchet.agree().is_none());
    assert!(ratchet.advance().is_none());
    assert_eq!(ratchet.ours.unwrap().0, u16::MAX);
}
