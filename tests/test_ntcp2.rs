// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! NTCP2 against a responder written from the specification, over loopback sockets.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::net::SocketAddr;

use common::bob::{Bob, Fault, respond};
use common::net::describe;
use i2p::crypto::{KeyPair, random, sha256};
use i2p::data::{Hash, Keys, RouterInfo};
use i2p::i2np::{Body, Message};
use i2p::transport::link::{LinkReader, LinkWriter, dial};
use i2p::transport::ntcp2::{Block, Peer, read_blocks};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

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

#[test]
fn test_blocks_that_lie_about_their_length_are_errors() {
    assert!(read_blocks(&[3, 0, 9, 1]).is_err());
    assert!(read_blocks(&[0, 0, 2, 1, 1]).is_err());
    // A broken message inside is left out, unknown blocks are skipped.
    assert_eq!(read_blocks(&[3, 0, 1, 1, 77, 0, 1, 0]).unwrap().len(), 0);
}
