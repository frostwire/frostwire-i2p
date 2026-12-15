// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! NTCP2 against a responder written from the specification, over loopback sockets.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::net::SocketAddr;

use common::net::describe;
use i2p::crypto::{AesCbc, KeyPair, Noise, random, sha256};
use i2p::data::{Hash, Keys, RouterInfo};
use i2p::i2np::{Body, Message};
use i2p::transport::link::{LinkReader, LinkWriter, dial};
use i2p::transport::ntcp2::{Block, Opener, Peer, Sealer, read_blocks, split};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

const NOW: u32 = common::NOW;

/// How the responder misbehaves.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Garbage,
    BigPadding,
    WrongClock,
    Silent,
}

/// The responder's side of an accepted link.
struct Bob {
    socket: TcpStream,
    sealer: Sealer,
    opener: Opener,
    /// Alice's static key and router info.
    alice: ([u8; 32], RouterInfo),
}

async fn respond(mut socket: TcpStream, keys: KeyPair, peer: Peer, fault: Fault) -> Option<Bob> {
    let cipher = AesCbc::new(&peer.hash.0);
    let mut message1 = [0; 64];
    socket.read_exact(&mut message1).await.ok()?;
    let mut iv: [u8; 16] = message1[16..32].try_into().unwrap();
    let mut theirs: [u8; 32] = message1[..32].try_into().unwrap();
    cipher.decrypt(&peer.iv, &mut theirs);
    let mut noise = Noise::new("Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256", keys.public());
    noise.mix_hash(&theirs);
    let key = noise.mix_key(&keys.dh(&theirs).unwrap());
    let options = noise.open(&key, 0, &message1[32..]).expect("message 1");
    assert_eq!(options[..2], [2, 2], "network and version");
    let padding = usize::from(u16::from_be_bytes([options[2], options[3]]));
    let message3_len = usize::from(u16::from_be_bytes([options[4], options[5]]));
    assert_eq!(u32::from_be_bytes(options[8..12].try_into().unwrap()), NOW);
    let mut pad = vec![0; padding];
    socket.read_exact(&mut pad).await.ok()?;
    if padding > 0 {
        noise.mix_hash(&pad);
    }
    if fault == Fault::Garbage {
        socket.write_all(&random::<64>()).await.ok()?;
    }
    if fault == Fault::Silent || fault == Fault::Garbage {
        return None;
    }
    let ephemeral = KeyPair::generate();
    noise.mix_hash(ephemeral.public());
    let key = noise.mix_key(&ephemeral.dh(&theirs).unwrap());
    let pad: [u8; 20] = random();
    let mut options = [0; 16];
    let announced: u16 = if fault == Fault::BigPadding { 60_000 } else { 20 };
    options[2..4].copy_from_slice(&announced.to_be_bytes());
    let clock = if fault == Fault::WrongClock { NOW - 3600 } else { NOW + 2 };
    options[8..12].copy_from_slice(&clock.to_be_bytes());
    let mut hidden = *ephemeral.public();
    cipher.encrypt(&iv, &mut hidden);
    iv.copy_from_slice(&hidden[16..]);
    let mut message2 = hidden.to_vec();
    message2.extend(noise.seal(&key, 0, &options));
    message2.extend(pad);
    noise.mix_hash(&pad);
    socket.write_all(&message2).await.ok()?;
    let mut sealed_key = [0; 48];
    socket.read_exact(&mut sealed_key).await.ok()?;
    let alice: [u8; 32] = noise.open(&key, 1, &sealed_key).expect("message 3").try_into().unwrap();
    let key = noise.mix_key(&ephemeral.dh(&alice).unwrap());
    let mut rest = vec![0; message3_len];
    socket.read_exact(&mut rest).await.ok()?;
    let blocks = read_blocks(&noise.open(&key, 0, &rest).expect("message 3, part 2")).unwrap();
    let [Block::RouterInfo(info)] = &blocks[..] else { panic!("{blocks:?}") };
    let info = RouterInfo::parse(info).unwrap();
    let (ab, ba) = split(&noise);
    Some(Bob { socket, sealer: Sealer(ba), opener: Opener(ab), alice: (alice, info) })
}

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
        respond(socket, bob_keys, copy, fault).await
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

#[test]
fn test_blocks_that_lie_about_their_length_are_errors() {
    assert!(read_blocks(&[3, 0, 9, 1]).is_err());
    assert!(read_blocks(&[0, 0, 2, 1, 1]).is_err());
    // A broken message inside is left out, unknown blocks are skipped.
    assert_eq!(read_blocks(&[3, 0, 1, 1, 77, 0, 1, 0]).unwrap().len(), 0);
}
