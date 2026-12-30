// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Garlic messages: bundles of cloves, encrypted to a router or a destination.
//!
//! Three kinds of encryption share one payload format. Messages to routers use one-way Noise N
//! ([`seal_to_router`]). Answers to our lookups, builds and tunnel tests use a key and a tag that
//! we chose ([`seal_tagged`]). Destinations keep [`ratchet`] sessions.

pub mod ratchet;

use crate::crypto::{KeyPair, Noise, open, random_below, seal};
use crate::data::Hash;
use crate::error::{Error, Result};
use crate::i2np::Message;
use crate::tunnel::build::NOISE_N;
use crate::wire::{Put, Reader};

/// Block type: the sender's clock.
const DATE_TIME: u8 = 0;
/// Block type: end of the session.
const TERMINATION: u8 = 4;
/// Block type: a new Diffie-Hellman key.
const NEXT_KEY: u8 = 7;
/// Block type: acknowledgements.
const ACK: u8 = 8;
/// Block type: asks for an acknowledgement.
const ACK_REQUEST: u8 = 9;
/// Block type: a clove.
const CLOVE: u8 = 11;
/// Block type: padding.
const PADDING: u8 = 254;
/// The most cloves we take from one message.
const MAX_CLOVES: usize = 64;

/// Who a clove is for, once decrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Whoever decrypts it.
    Local,
    /// A destination; in practice the one that decrypts it.
    Destination(Hash),
    /// A router.
    Router(Hash),
    /// A tunnel: its gateway and its ID there.
    Tunnel(Hash, u32),
}

/// One message inside a garlic message.
#[derive(Debug, Clone)]
pub struct Clove {
    /// Who it is for.
    pub target: Target,
    /// What it says.
    pub message: Message,
}

impl Clove {
    /// A clove for whoever decrypts it.
    pub const fn local(message: Message) -> Self {
        Self { target: Target::Local, message }
    }
}

/// A key announcement of the Diffie-Hellman ratchet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextKey {
    /// The key's number.
    pub id: u16,
    /// The key itself, unless the receiver already has it.
    pub key: Option<[u8; 32]>,
    /// Whether this answers a forward key.
    pub reverse: bool,
    /// Whether the receiver should answer with a new key of its own.
    pub wants_reverse: bool,
}

/// A decrypted garlic message.
#[derive(Debug, Default)]
pub struct Payload {
    /// The sender's clock, in seconds since the epoch.
    pub time: Option<u32>,
    /// The messages inside.
    pub cloves: Vec<Clove>,
    /// Ratchet keys.
    pub next_keys: Vec<NextKey>,
    /// Acknowledged messages: tag set and number.
    pub acks: Vec<(u16, u16)>,
    /// Whether the sender wants this message acknowledged.
    pub ack_requested: bool,
    /// Whether the sender ended the session.
    pub terminated: bool,
}

impl Payload {
    /// A payload of cloves only.
    pub fn of(cloves: &[Clove]) -> Self {
        Self { cloves: cloves.to_vec(), ..Self::default() }
    }

    /// Writes the blocks and up to 15 bytes of padding.
    #[expect(clippy::indexing_slicing, reason = "Padding is at most 15 bytes.")]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut block = |kind: u8, body: &[u8]| {
            out.put_u8(kind);
            out.put_len16(body.len());
            out.put(body);
        };
        if let Some(time) = self.time {
            block(DATE_TIME, &time.to_be_bytes());
        }
        for next in &self.next_keys {
            let flags = u8::from(next.key.is_some())
                | u8::from(next.reverse) << 1
                | u8::from(next.wants_reverse && !next.reverse) << 2;
            let mut body = vec![flags];
            body.put_u16(next.id);
            body.put(next.key.as_ref().map_or(&[][..], |key| key));
            block(NEXT_KEY, &body);
        }
        for clove in &self.cloves {
            block(CLOVE, &encode_clove(clove));
        }
        if self.ack_requested {
            block(ACK_REQUEST, &[0]);
        }
        if !self.acks.is_empty() {
            let mut body = Vec::new();
            for (set, number) in &self.acks {
                body.put_u16(*set);
                body.put_u16(*number);
            }
            block(ACK, &body);
        }
        block(PADDING, &[0; 15][..random_below(16)]);
        out
    }

    /// Reads the blocks. Unknown ones are skipped.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let mut payload = Self::default();
        while !reader.is_empty() {
            let kind = reader.u8()?;
            let len = usize::from(reader.u16()?);
            let mut body = Reader::new(reader.bytes(len)?);
            match kind {
                DATE_TIME => payload.time = Some(body.u32()?),
                TERMINATION => payload.terminated = true,
                NEXT_KEY if payload.next_keys.len() < 2 => {
                    let flags = body.u8()?;
                    let id = body.u16()?;
                    let key = if flags & 1 != 0 { Some(body.array()?) } else { None };
                    let (reverse, wants_reverse) = (flags & 2 != 0, flags & 4 != 0);
                    payload.next_keys.push(NextKey { id, key, reverse, wants_reverse });
                }
                ACK => {
                    while !body.is_empty() {
                        payload.acks.push((body.u16()?, body.u16()?));
                    }
                }
                ACK_REQUEST => payload.ack_requested = true,
                // A clove that does not parse is dropped alone: its neighbours may be fine.
                CLOVE if payload.cloves.len() < MAX_CLOVES => payload.cloves.extend(decode_clove(body).ok()),
                PADDING => break,
                _ => {}
            }
        }
        Ok(payload)
    }
}

/// Writes a clove's delivery instructions and its message with the short header.
fn encode_clove(clove: &Clove) -> Vec<u8> {
    let mut out = Vec::new();
    match clove.target {
        Target::Local => out.put_u8(0),
        Target::Destination(to) => {
            out.put_u8(0x20);
            out.put(&to.0);
        }
        Target::Router(to) => {
            out.put_u8(0x40);
            out.put(&to.0);
        }
        Target::Tunnel(gateway, tunnel) => {
            out.put_u8(0x60);
            out.put(&gateway.0);
            out.put_u32(tunnel);
        }
    }
    out.put(&clove.message.to_short());
    out
}

/// Reads what [`encode_clove`] writes.
fn decode_clove(mut body: Reader<'_>) -> Result<Clove> {
    let flags = body.u8()?;
    if flags & 0x80 != 0 {
        return Err(Error::Unsupported("encrypted delivery instructions"));
    }
    let target = match (flags >> 5) & 3 {
        0 => Target::Local,
        1 => Target::Destination(Hash(body.array()?)),
        2 => Target::Router(Hash(body.array()?)),
        _ => {
            let gateway = Hash(body.array()?);
            Target::Tunnel(gateway, body.u32()?)
        }
    };
    if flags & 0x10 != 0 {
        body.u32()?;
    }
    Ok(Clove { target, message: Message::from_short(body.take_rest())? })
}

/// Encrypts cloves to a router, anonymously. `now` is in seconds since the epoch.
pub fn seal_to_router(key: &[u8; 32], cloves: &[Clove], now: u32) -> Result<Vec<u8>> {
    let mut noise = Noise::new(NOISE_N, key);
    let ephemeral = KeyPair::generate();
    noise.mix_hash(ephemeral.public());
    let secret = noise.mix_key(&*ephemeral.dh(key)?);
    let payload = Payload { time: Some(now), ..Payload::of(cloves) };
    let mut out = ephemeral.public().to_vec();
    out.put(&noise.seal(&secret, 0, &payload.encode()));
    Ok(out)
}

/// Decrypts what [`seal_to_router`] made for us.
pub fn open_as_router(keys: &KeyPair, data: &[u8]) -> Result<Payload> {
    let mut reader = Reader::new(data);
    let ephemeral = reader.array()?;
    let mut noise = Noise::new(NOISE_N, keys.public());
    noise.mix_hash(&ephemeral);
    let secret = noise.mix_key(&*keys.dh(&ephemeral)?);
    Payload::decode(&noise.open(&secret, 0, reader.take_rest())?)
}

/// Encrypts cloves with a one-time key under a one-time tag.
pub fn seal_tagged(key: &[u8; 32], tag: &[u8; 8], cloves: &[Clove]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.put(&seal(key, 0, tag, &Payload::of(cloves).encode()));
    out
}

/// Decrypts what [`seal_tagged`] made; `data` starts with the tag.
pub fn open_tagged(key: &[u8; 32], data: &[u8]) -> Result<Payload> {
    let mut reader = Reader::new(data);
    let tag: [u8; 8] = reader.array()?;
    Payload::decode(&open(key, 0, &tag, reader.take_rest())?)
}
