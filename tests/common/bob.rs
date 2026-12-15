// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The answering side of NTCP2, written from the specification.

use i2p::crypto::{AesCbc, KeyPair, Noise, random};
use i2p::data::RouterInfo;
use i2p::transport::ntcp2::{Block, Opener, Peer, Sealer, read_blocks, split};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// How the responder misbehaves.
#[derive(Clone, Copy, PartialEq)]
pub enum Fault {
    None,
    Garbage,
    BigPadding,
    WrongClock,
    Silent,
}

/// The responder's side of an accepted link.
pub struct Bob {
    pub socket: TcpStream,
    pub sealer: Sealer,
    pub opener: Opener,
    /// Alice's static key and router info.
    pub alice: ([u8; 32], RouterInfo),
}

/// Answers a handshake. `now` is the clock in seconds.
pub async fn respond(
    mut socket: TcpStream,
    keys: &KeyPair,
    peer: &Peer,
    fault: Fault,
    now: u32,
) -> Option<Bob> {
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
    assert!(u32::from_be_bytes(options[8..12].try_into().unwrap()).abs_diff(now) < 10);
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
    let clock = if fault == Fault::WrongClock { now - 3600 } else { now + 2 };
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

impl Bob {
    /// Reads one frame; `None` when the link is gone.
    pub async fn next(&mut self) -> Option<Vec<Block>> {
        let mut len = [0; 2];
        self.socket.read_exact(&mut len).await.ok()?;
        let mut frame = vec![0; self.opener.length(len).ok()?];
        self.socket.read_exact(&mut frame).await.ok()?;
        self.opener.open(&frame).ok()
    }
}
