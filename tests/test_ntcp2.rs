// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! NTCP2 against a responder written from the specification, over loopback sockets.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use common::bob::{Bob, Fault, respond};
use common::net::describe;
use i2p::crypto::{KeyPair, random, sha256};
use i2p::data::{Address, Hash, Keys, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::i2np::{Body, Message};
use i2p::transport::link::{Door, LinkReader, LinkWriter, dial};
use i2p::transport::ntcp2::{Block, Initiator, Peer, Responder, read_blocks};
use i2p::write_link;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const NOW: u32 = common::NOW;

type Dialed = i2p::Result<(LinkReader, LinkWriter, i64)>;

/// Dials a responder with a fault; returns both sides.
async fn meet(fault: Fault) -> (Dialed, Option<Bob>, RouterInfo, KeyPair) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at: SocketAddr = listener.local_addr().unwrap();
    let bob_keys = KeyPair::generate();
    let peer = Peer { hash: Hash(sha256(&[b"bob"])), static_key: *bob_keys.public(), iv: random() };
    let (copy, ours) = (peer.clone(), KeyPair::generate());
    let bob = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        respond(socket, &bob_keys, &copy, fault, NOW).await
    });
    let info = describe(&Keys::router(), 1, "LU");
    let dialed = dial(at, &peer, &ours, &info, || NOW).await;
    if dialed.is_err() {
        bob.abort();
        return (dialed, None, info, ours);
    }
    (dialed, bob.await.unwrap(), info, ours)
}

#[tokio::test]
async fn test_messages_cross_a_link_both_ways() {
    let (dialed, bob, info, ours) = meet(Fault::None).await;
    let (mut reader, mut writer, skew) = dialed.unwrap();
    let mut bob = bob.unwrap();
    assert_eq!((skew, bob.alice.0, bob.alice.1.hash()), (2, *ours.public(), info.hash()));
    for size in [1, 1000, 60_000] {
        let message = Message::new(u64::from(NOW) * 1000, Body::Data(vec![7; size]));
        let frame = writer.sealer.message(&message.to_short()).unwrap();
        writer.send(&frame).await.unwrap();
        let mut len = [0; 2];
        bob.socket.read_exact(&mut len).await.unwrap();
        let mut frame = vec![0; bob.opener.length(len).unwrap()];
        bob.socket.read_exact(&mut frame).await.unwrap();
        let blocks = bob.opener.open(&frame).unwrap();
        assert!(matches!(&blocks[..], [Block::I2np(got)] if got.to_short() == message.to_short()));
        bob.socket.write_all(&bob.sealer.message(&message.to_short()).unwrap()).await.unwrap();
        let (blocks, _) = reader.next().await.unwrap();
        assert!(matches!(&blocks[..], [Block::I2np(got)] if got.to_short() == message.to_short()));
    }
    let frames = [
        bob.sealer.keepalive(NOW).unwrap(),
        bob.sealer.router_info(&info).unwrap(),
        bob.sealer.termination(3, 1).unwrap(),
    ];
    bob.socket.write_all(&frames.concat()).await.unwrap();
    assert!(matches!(reader.next().await.unwrap().0[..], [Block::DateTime(NOW)]));
    assert!(
        matches!(&reader.next().await.unwrap().0[..], [Block::RouterInfo(raw)] if raw == info.as_bytes())
    );
    assert!(matches!(reader.next().await.unwrap().0[..], [Block::Termination(1)]));
    assert_eq!(reader.received(), 6);
    // Whoever tampers with a frame ends the link.
    let mut frame = bob.sealer.keepalive(NOW).unwrap();
    *frame.last_mut().unwrap() ^= 1;
    bob.socket.write_all(&frame).await.unwrap();
    assert!(reader.next().await.is_err());
    writer.shutdown().await;
    assert_eq!(bob.socket.read(&mut [0; 8]).await.unwrap(), 0);
}

#[tokio::test]
async fn test_a_responder_that_misbehaves_is_an_error() {
    for fault in [Fault::Garbage, Fault::BigPadding, Fault::WrongClock, Fault::Silent] {
        assert!(meet(fault).await.0.is_err());
    }
}

#[tokio::test]
async fn test_a_responder_whose_clock_is_off_tells_by_how_much() {
    // It says it is an hour behind: our clock can learn from that even though the link fails.
    assert!(matches!(meet(Fault::WrongClock).await.0, Err(i2p::Error::Skew(-3600))));
}

#[test]
fn test_blocks_that_lie_about_their_length_are_errors() {
    assert!(read_blocks(&[3, 0, 9, 1]).is_err());
    assert!(read_blocks(&[0, 0, 2, 1, 1]).is_err());
    // A broken message inside is left out, unknown blocks are skipped.
    assert_eq!(read_blocks(&[3, 0, 1, 1, 77, 0, 1, 0]).unwrap().len(), 0);
}

/// A door, and what others must know to come in.
fn door() -> (Arc<Door>, Peer) {
    let (keys, us, iv) = (KeyPair::generate(), Hash(sha256(&[b"us"])), random());
    let peer = Peer { hash: us, static_key: *keys.public(), iv };
    (Arc::new(Door::new(keys, us, iv)), peer)
}

/// A router info that publishes the transport key of a router nobody can dial.
fn firewalled(keys: &Keys, transport: &KeyPair, network: &str) -> RouterInfo {
    let options = Mapping::of(&[("s", &base64_encode(transport.public())), ("v", "2")]);
    let address = Address { cost: 14, style: "NTCP2".into(), options };
    let options = Mapping::of(&[("caps", "LU"), ("netId", network), ("router.version", "0.9.71")]);
    RouterInfo::create(keys, u64::from(NOW) * 1000, &[address], &options).unwrap()
}

/// Lets `door` answer one connection.
async fn open(
    door: &Arc<Door>,
) -> (SocketAddr, JoinHandle<i2p::Result<(RouterInfo, LinkReader, LinkWriter)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (at, door) = (listener.local_addr().unwrap(), door.clone());
    (at, tokio::spawn(async move { door.answer(listener.accept().await.unwrap().0, || NOW).await }))
}

#[tokio::test]
async fn test_we_answer_a_router_that_dials_us() {
    let (door, peer) = door();
    let (keys, transport) = (Keys::router(), KeyPair::generate());
    let info = firewalled(&keys, &transport, "2");
    // Several times, as the padding is random.
    for _ in 0..20 {
        let (at, answering) = open(&door).await;
        let (mut reader, mut writer, skew) = dial(at, &peer, &transport, &info, || NOW).await.unwrap();
        let (who, mut our_reader, mut our_writer) = answering.await.unwrap().unwrap();
        assert_eq!((who.hash(), skew), (info.hash(), 0));
        let message = Message::new(u64::from(NOW) * 1000, Body::Data(vec![7; 20_000]));
        let frame = writer.sealer.message(&message.to_short()).unwrap();
        writer.send(&frame).await.unwrap();
        let (blocks, _) = our_reader.next().await.unwrap();
        assert!(matches!(&blocks[..], [Block::I2np(got)] if got.to_short() == message.to_short()));
        let frame = our_writer.sealer.message(&message.to_short()).unwrap();
        our_writer.send(&frame).await.unwrap();
        let (blocks, _) = reader.next().await.unwrap();
        assert!(matches!(&blocks[..], [Block::I2np(got)] if got.to_short() == message.to_short()));
    }
}

#[tokio::test]
async fn test_a_router_that_never_reads_does_not_hold_a_link() {
    let (keys, transport) = (Keys::router(), KeyPair::generate());
    let info = firewalled(&keys, &transport, "2");
    let ms = Duration::from_millis;
    // Whether we still want the link, or have closed it: neither may last.
    for (wanted, patience) in [(true, (ms(300), ms(60_000))), (false, (ms(60_000), ms(300)))] {
        let (door, peer) = door();
        let (at, answering) = open(&door).await;
        let _deaf = dial(at, &peer, &transport, &info, || NOW).await.unwrap();
        let (_, _reader, writer) = answering.await.unwrap().unwrap();
        let (queue, outgoing) = mpsc::channel(1024);
        for _ in 0..1000 {
            let message = Message::new(u64::from(NOW) * 1000, Body::Data(vec![7; 30_000]));
            queue.try_send(message).unwrap();
        }
        let queue = wanted.then_some(queue);
        let sent = AtomicU64::new(0);
        let writing = write_link(writer, outgoing, &sent, patience);
        tokio::time::timeout(ms(5_000), writing).await.expect("the task ends");
        assert!(sent.into_inner() < 30_000_000, "it cannot have accepted all");
        drop(queue);
    }
}

#[tokio::test]
async fn test_nobody_comes_in_under_a_false_name() {
    let (door, peer) = door();
    let (keys, transport, other) = (Keys::router(), KeyPair::generate(), KeyPair::generate());
    // Somebody else's router info, another network, and no NTCP2 address at all.
    let infos = [
        firewalled(&keys, &other, "2"),
        firewalled(&keys, &transport, "3"),
        RouterInfo::create(&keys, u64::from(NOW) * 1000, &[], &Mapping::of(&[("netId", "2")])).unwrap(),
    ];
    for info in infos {
        let (at, answering) = open(&door).await;
        // The dialer cannot tell yet.
        dial(at, &peer, &transport, &info, || NOW).await.unwrap();
        assert!(matches!(answering.await.unwrap(), Err(i2p::Error::Crypto(_))));
    }
}

#[tokio::test]
async fn test_strangers_and_replays_get_no_answer() {
    let (door, peer) = door();
    let transport = KeyPair::generate();
    let info = firewalled(&Keys::router(), &transport, "2");
    let first = |now: u32, peer: &Peer| Initiator::new(&transport, &info, peer, now).unwrap().1;
    let good = first(NOW, &peer);
    for message in [&good, &first(NOW + 59, &peer)] {
        let (at, answering) = open(&door).await;
        let mut socket = TcpStream::connect(at).await.unwrap();
        socket.write_all(message).await.unwrap();
        socket.read_exact(&mut [0; 64]).await.unwrap();
        drop(socket);
        assert!(answering.await.unwrap().is_err());
    }
    let wrong = Peer { static_key: *KeyPair::generate().public(), ..peer.clone() };
    let cases = [
        good, // Recorded, and sent once more.
        random::<64>().to_vec(),
        first(NOW, &wrong),
        first(NOW - 61, &peer),
        first(NOW + 61, &peer),
    ];
    // All at once, as each is kept waiting for seconds.
    let mut waiting = Vec::new();
    for message in cases {
        let (at, answering) = open(&door).await;
        let mut socket = TcpStream::connect(at).await.unwrap();
        socket.write_all(&message).await.unwrap();
        waiting.push((socket, answering, tokio::time::Instant::now()));
    }
    for (number, (mut socket, answering, since)) in waiting.into_iter().enumerate() {
        let mut reply = Vec::new();
        // It may end with a reset if we left something unread.
        let _ = socket.read_to_end(&mut reply).await;
        assert!(reply.is_empty() && since.elapsed().as_millis() >= 900, "case {number}: {reply:?}");
        assert!(answering.await.unwrap().is_err());
    }
}

#[tokio::test]
async fn test_a_dialer_that_breaks_the_handshake_is_an_error() {
    let (door, peer) = door();
    let transport = KeyPair::generate();
    let info = firewalled(&Keys::router(), &transport, "2");
    let begin = || {
        let (dialer, message) = Initiator::new(&transport, &info, &peer, NOW).unwrap();
        let (fixed, padding) = message.split_first_chunk::<64>().unwrap();
        let state = Responder::new(&door.keys, &door.us, &door.iv, fixed, NOW).unwrap();
        assert_eq!(state.padding(), padding.len());
        (dialer, state, padding.to_vec())
    };
    let (_, mut state, padding) = begin();
    assert!(state.reply(&[padding.as_slice(), &[0]].concat(), NOW).is_err());
    let (_, state, _) = begin();
    let len = state.message3_len();
    assert!(state.finish(&vec![0; len]).is_err(), "message 3 before message 2");
    for damage in [0, 47, 48, 200] {
        let (mut dialer, mut state, padding) = begin();
        let reply = state.reply(&padding, NOW).unwrap();
        let (fixed, padding) = reply.split_first_chunk::<64>().unwrap();
        assert_eq!(dialer.read_reply(fixed).unwrap(), (NOW, padding.len()));
        let (mut message, ..) = dialer.finish(padding).unwrap();
        assert_eq!(message.len(), state.message3_len());
        message[damage] ^= 1;
        assert!(state.finish(&message).is_err());
    }
}
