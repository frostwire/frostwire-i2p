// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Shared by the tests: a cooperating set of routers without sockets.
#![allow(dead_code, clippy::unwrap_used)]

pub mod bob;
pub mod igd;
pub mod net;

use i2p::crypto::{KeyPair, Noise, chacha20_xor, open, seal};
use i2p::data::{Hash, Mapping};
use i2p::i2np::ShortRecord;
use i2p::tunnel::build::RecordKeys;
use i2p::tunnel::layer::LayerKeys;
use i2p::wire::Reader;

/// 2026-12-15T12:00:00Z.
pub const NOW: u32 = 1_797_336_000;

/// What a hop learns from its build record.
pub struct Joined {
    pub receive_tunnel: u32,
    pub next_tunnel: u32,
    pub next_router: Hash,
    pub flags: u8,
    pub minutes: u32,
    pub next_message: u32,
    pub layer: LayerKeys,
    pub garlic: Option<(i2p::crypto::Key, [u8; 8])>,
    /// The creator's options for this hop.
    pub options: Mapping,
}

/// The hop's side of a tunnel build, written from the specification: finds its record, answers
/// with `code`, and encrypts the other records. Asked for bandwidth (proposal 168), it grants 5
/// KB/s, as a Java router would answer "b".
pub fn join(router: Hash, keys: &KeyPair, records: &mut [ShortRecord], code: u8) -> Joined {
    let slot = records.iter().position(|record| record[..16] == router.0[..16]).expect("a record for us");
    let mut noise = Noise::new("Noise_N_25519_ChaChaPoly_SHA256", keys.public());
    let ephemeral: [u8; 32] = records[slot][16..48].try_into().unwrap();
    noise.mix_hash(&ephemeral);
    let key = noise.mix_key(&keys.dh(&ephemeral).unwrap());
    let plain = noise.open(&key, 0, &records[slot][48..]).expect("a record sealed to us");
    let mut reader = Reader::new(&plain);
    let (receive_tunnel, next_tunnel) = (reader.u32().unwrap(), reader.u32().unwrap());
    let next_router = Hash(reader.array().unwrap());
    let flags = reader.u8().unwrap();
    reader.bytes(3).unwrap();
    let minutes = reader.u32().unwrap();
    assert_eq!(reader.u32().unwrap(), 600);
    let next_message = reader.u32().unwrap();
    let options = Mapping::read(&mut reader).unwrap();
    let derived = RecordKeys::derive(noise.chaining_key(), flags & 0x40 != 0);
    let mut answer = Vec::new();
    let asked = ["m", "r", "l"].iter().any(|key| options.get(key).is_some());
    if asked && code == 0 { Mapping::of(&[("b", "5")]) } else { Mapping::default() }.write(&mut answer);
    answer.resize(202, 0);
    answer[201] = code;
    let sealed = seal(&derived.reply, slot as u64, noise.hash(), &answer);
    assert!(open(&derived.reply, slot as u64, noise.hash(), &sealed).is_ok());
    records[slot].copy_from_slice(&sealed);
    for (at, record) in records.iter_mut().enumerate() {
        if at != slot {
            chacha20_xor(&derived.reply, at as u64, record);
        }
    }
    Joined {
        receive_tunnel,
        next_tunnel,
        next_router,
        flags,
        minutes,
        next_message,
        layer: LayerKeys::new(&derived.layer, &derived.iv),
        garlic: derived.garlic,
        options,
    }
}
