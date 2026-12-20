// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The other side of a build: a router asked to be a hop of somebody else's tunnel.
//!
//! See <https://i2p.net/en/docs/specs/tunnel-creation-ecies/>. The hop finds the record that starts
//! with its hash, opens it with its encryption key, seals its answer into the same place, and adds
//! a ChaCha20 layer to every other record.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use super::build::{NOISE_N, RecordKeys};
use crate::crypto::{KeyPair, Noise, chacha20_xor, random_fill, seal};
use crate::data::{Hash, Mapping};
use crate::error::{Error, Result};
use crate::i2np::{SHORT_RECORD_LEN, ShortRecord};
use crate::wire::Reader;

/// Length of an answer before it is sealed.
const ANSWER_LEN: usize = 202;
/// Flag: the hop takes messages from anyone.
const FLAG_GATEWAY: u8 = 0x80;
/// Flag: the hop delivers messages to anyone.
const FLAG_ENDPOINT: u8 = 0x40;

/// The hop's place in the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The first hop of an inbound tunnel: takes whole messages from anyone and cuts them into
    /// cells.
    Gateway,
    /// In the middle: adds its layer and passes cells on.
    Participant,
    /// The last hop of an outbound tunnel: puts messages together and delivers them.
    Endpoint,
}

/// What a hop learns from its record.
pub struct Request {
    /// Where the record is among the others; the answer goes there.
    pub slot: usize,
    /// The ephemeral key of the record. A second request with it is a replay.
    pub ephemeral: [u8; 32],
    /// The tunnel ID under which cells reach us.
    pub receive_tunnel: u32,
    /// The tunnel ID at the next router.
    pub next_tunnel: u32,
    /// Where cells, or the build message, go next.
    pub next_router: Hash,
    /// Our role.
    pub role: Role,
    /// When the creator asked, in minutes since the epoch.
    pub minutes: u32,
    /// How long the tunnel lives, in seconds.
    pub lifetime: u32,
    /// The message ID under which the build goes on.
    pub next_message: u32,
    /// Keys for the answer, the cells and, at an endpoint, the reply.
    pub keys: RecordKeys,
    /// The creator's options for this hop, such as the bandwidth of proposal 168.
    pub options: Mapping,
    /// The transcript hash after the record: associated data of the answer.
    hash: [u8; 32],
}

/// Finds the record for `us` and opens it with our encryption key.
pub fn open_request(us: &Hash, keys: &KeyPair, records: &[ShortRecord]) -> Result<Request> {
    let prefix = us.0.get(..16).ok_or(Error::Truncated)?;
    let slot = records
        .iter()
        .position(|record| record.get(..16) == Some(prefix))
        .ok_or(Error::Invalid("no build record for us"))?;
    let record = records.get(slot).ok_or(Error::Truncated)?;
    let mut reader = Reader::new(record);
    reader.bytes(16)?;
    let ephemeral: [u8; 32] = reader.array()?;
    let mut noise = Noise::new(NOISE_N, keys.public());
    noise.mix_hash(&ephemeral);
    let key = noise.mix_key(&*keys.dh(&ephemeral)?);
    let plain = zeroize::Zeroizing::new(noise.open(&key, 0, reader.take_rest())?);
    let mut reader = Reader::new(&plain);
    let receive_tunnel = reader.u32()?;
    let next_tunnel = reader.u32()?;
    let next_router = Hash(reader.array()?);
    let flags = reader.u8()?;
    reader.bytes(2)?; // Flags nobody defines yet.
    if reader.u8()? != 0 {
        return Err(Error::Unsupported("tunnel layer encryption other than AES"));
    }
    let minutes = reader.u32()?;
    let lifetime = reader.u32()?;
    let next_message = reader.u32()?;
    let options = Mapping::read(&mut reader)?;
    let role = match flags & (FLAG_GATEWAY | FLAG_ENDPOINT) {
        0 => Role::Participant,
        FLAG_GATEWAY => Role::Gateway,
        FLAG_ENDPOINT => Role::Endpoint,
        _ => return Err(Error::Invalid("a hop cannot be gateway and endpoint")),
    };
    let keys = RecordKeys::derive(noise.chaining_key(), role == Role::Endpoint);
    Ok(Request {
        slot,
        ephemeral,
        receive_tunnel,
        next_tunnel,
        next_router,
        role,
        minutes,
        lifetime,
        next_message,
        keys,
        options,
        hash: *noise.hash(),
    })
}

/// Seals our answer into our record and adds our layer to the others. `code` 0 accepts; others
/// refuse.
pub fn answer(request: &Request, records: &mut [ShortRecord], code: u8) {
    answer_with(request, records, code, &Mapping::default());
}

/// The same, with `options` for the creator, such as `b`, the bandwidth we grant in KB/s (proposal
/// 168). Options too long for the answer are left out.
pub fn answer_with(request: &Request, records: &mut [ShortRecord], code: u8, options: &Mapping) {
    let mut plain = [0; ANSWER_LEN];
    // The mapping of options, random padding, and the code in the last byte.
    let mut written = Vec::new();
    options.write(&mut written);
    if written.len() >= ANSWER_LEN {
        written.clear();
        Mapping::default().write(&mut written);
    }
    let start = written.len();
    if let Some(head) = plain.get_mut(..start) {
        head.copy_from_slice(&written);
    }
    if let Some(padding) = plain.get_mut(start..ANSWER_LEN - 1) {
        random_fill(padding);
    }
    if let Some(last) = plain.last_mut() {
        *last = code;
    }
    let sealed = seal(&request.keys.reply, request.slot as u64, &request.hash, &plain);
    for (at, record) in records.iter_mut().enumerate() {
        if at == request.slot {
            if sealed.len() == SHORT_RECORD_LEN {
                record.copy_from_slice(&sealed);
            }
        } else {
            chacha20_xor(&request.keys.reply, at as u64, record);
        }
    }
}

/// Accept a bounded duration, or the Unix build deadline sent by Emissary 0.4.0.
/// Its deadline is ten seconds after creation, whose exact second we do not know.
/// The core still checks freshness and caps the installed lifetime at ten minutes.
pub fn valid_duration(minutes: u32, field: u32) -> bool {
    let offset = u64::from(field).checked_sub(u64::from(minutes) * 60);
    (1..=super::build::LIFETIME).contains(&field) || matches!(offset, Some(10..=69))
}
