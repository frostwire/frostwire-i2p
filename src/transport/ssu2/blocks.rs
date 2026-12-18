// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The blocks inside an SSU2 payload: type, two-byte length, data.
//!
//! [`read`] takes a decrypted payload apart; [`Block::write`] puts one block together. Unknown
//! blocks are skipped. Relay and peer test blocks keep the part that their signer signed as it
//! came, so that it can be passed on unchanged.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::data::Hash;
use crate::error::{Error, Result};
use crate::wire::{Put, Reader};

/// Block type: the sender's clock.
pub const DATE_TIME: u8 = 0;
/// Block type: padding and delay options.
pub const OPTIONS: u8 = 1;
/// Block type: a router info.
pub const ROUTER_INFO: u8 = 2;
/// Block type: a whole I2NP message.
pub const I2NP: u8 = 3;
/// Block type: the first part of an I2NP message.
pub const FIRST_FRAGMENT: u8 = 4;
/// Block type: a later part of an I2NP message.
pub const FOLLOW_ON: u8 = 5;
/// Block type: goodbye.
pub const TERMINATION: u8 = 6;
/// Block type: Alice asks Bob to introduce her.
pub const RELAY_REQUEST: u8 = 7;
/// Block type: the answer to an introduction.
pub const RELAY_RESPONSE: u8 = 8;
/// Block type: Bob introduces Alice to Charlie.
pub const RELAY_INTRO: u8 = 9;
/// Block type: a step of a peer test.
pub const PEER_TEST: u8 = 10;
/// Block type: acknowledgements.
pub const ACK: u8 = 12;
/// Block type: an IP address and port.
pub const ADDRESS: u8 = 13;
/// Block type: asks for a relay tag.
pub const RELAY_TAG_REQUEST: u8 = 15;
/// Block type: a relay tag.
pub const RELAY_TAG: u8 = 16;
/// Block type: a token for the next connection.
pub const NEW_TOKEN: u8 = 17;
/// Block type: a ping with data.
pub const PATH_CHALLENGE: u8 = 18;
/// Block type: the pong.
pub const PATH_RESPONSE: u8 = 19;
/// Block type: the first packet number.
pub const FIRST_PACKET_NUMBER: u8 = 20;
/// Block type: congestion flags.
pub const CONGESTION: u8 = 21;
/// Block type: padding.
pub const PADDING: u8 = 254;

/// The largest router info we take apart after gunzip.
pub const MAX_ROUTER_INFO: u64 = 16 * 1024;
/// The most acknowledgement ranges we read from one block.
const MAX_RANGES: usize = 512;
/// The longest path challenge we answer, against amplification.
pub const MAX_CHALLENGE: usize = 128;

/// One block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// The sender's clock, in seconds since the epoch.
    DateTime(u32),
    /// A router info, unzipped, and whether the sender asks us to flood it.
    RouterInfo {
        /// The router info.
        data: Vec<u8>,
        /// Whether it should be flooded.
        flood: bool,
    },
    /// A whole I2NP message: type, ID, expiration in seconds, body (the NTCP2 short form).
    I2np(Vec<u8>),
    /// The first part of a message: the 9-byte short header, then the start of the body.
    FirstFragment {
        /// The message ID.
        id: u32,
        /// Header and first part.
        data: Vec<u8>,
    },
    /// A later part of a message.
    FollowOn {
        /// The message ID.
        id: u32,
        /// Which part, 1 to 127.
        number: u8,
        /// Whether it is the last part.
        last: bool,
        /// The part.
        data: Vec<u8>,
    },
    /// The sender closes the session.
    Termination {
        /// Data packets it received.
        received: u64,
        /// Why.
        reason: u8,
    },
    /// A relay request; the signed part, from the nonce to the signature.
    RelayRequest(Vec<u8>),
    /// A relay response: its code, then the signed part, and a token at the end if accepted.
    RelayResponse {
        /// 0 accepts; other values refuse.
        code: u8,
        /// From the nonce on.
        data: Vec<u8>,
    },
    /// A relay introduction: Alice's hash, then the part that Alice signed.
    RelayIntro {
        /// Alice.
        alice: Hash,
        /// From the nonce on.
        data: Vec<u8>,
    },
    /// A step of a peer test.
    PeerTest {
        /// Message number, 1 to 7.
        number: u8,
        /// 0 accepts; other values refuse.
        code: u8,
        /// Alice's hash in message 2, Charlie's in message 4.
        hash: Option<Hash>,
        /// From the version on, with the signature.
        data: Vec<u8>,
    },
    /// Acknowledgements: the highest packet number acknowledged, how many below it too, and then
    /// pairs of (not received, received) counts going down.
    Ack {
        /// The highest packet number acknowledged.
        through: u32,
        /// How many directly below it are acknowledged too.
        count: u8,
        /// Then, going down: how many are missing, how many were received.
        ranges: Vec<(u8, u8)>,
    },
    /// An address and port as the sender sees it.
    Address(SocketAddr),
    /// Asks for a relay tag.
    RelayTagRequest,
    /// A relay tag for us.
    RelayTag(u32),
    /// A token for the next session.
    NewToken {
        /// When it expires, in seconds since the epoch.
        expires: u32,
        /// The token.
        token: u64,
    },
    /// A ping.
    PathChallenge(Vec<u8>),
    /// A pong.
    PathResponse(Vec<u8>),
    /// The first packet number the sender uses.
    FirstPacketNumber(u32),
    /// Congestion flags.
    Congestion(u8),
    /// Padding of this many bytes.
    Padding(usize),
}

/// Reads the blocks of a payload. A block that does not parse is an error, as the spec asks; a
/// block of an unknown type is skipped.
///
/// # Errors
/// If a block runs past the payload or does not parse.
pub fn read(payload: &[u8]) -> Result<Vec<Block>> {
    let mut reader = Reader::new(payload);
    let mut blocks = Vec::new();
    while !reader.is_empty() {
        let kind = reader.u8()?;
        let len = usize::from(reader.u16()?);
        let data = reader.bytes(len)?;
        if let Some(block) = read_one(kind, data)? {
            blocks.push(block);
        }
    }
    Ok(blocks)
}

/// Reads one block of type `kind` from its data.
fn read_one(kind: u8, data: &[u8]) -> Result<Option<Block>> {
    let mut body = Reader::new(data);
    let block = match kind {
        DATE_TIME => Block::DateTime(body.u32()?),
        ROUTER_INFO => {
            let flag = body.u8()?;
            let fragment = body.u8()?;
            // Only one fragment of one is in use.
            if fragment != 1 {
                return Err(Error::Invalid("fragmented router info block"));
            }
            let raw = body.take_rest();
            let data = if flag & 2 != 0 { crate::i2np::gunzip(raw, MAX_ROUTER_INFO)? } else { raw.to_vec() };
            Block::RouterInfo { data, flood: flag & 1 != 0 }
        }
        I2NP => {
            if data.len() < 9 {
                return Err(Error::Truncated);
            }
            Block::I2np(data.to_vec())
        }
        FIRST_FRAGMENT => {
            if data.len() <= 9 {
                return Err(Error::Truncated);
            }
            body.u8()?;
            Block::FirstFragment { id: body.u32()?, data: data.to_vec() }
        }
        FOLLOW_ON => {
            let info = body.u8()?;
            let id = body.u32()?;
            let part = body.take_rest();
            let number = info >> 1;
            if number == 0 || part.is_empty() {
                return Err(Error::Invalid("follow-on fragment"));
            }
            Block::FollowOn { id, number, last: info & 1 != 0, data: part.to_vec() }
        }
        TERMINATION => Block::Termination { received: body.u64()?, reason: body.u8()? },
        RELAY_REQUEST => {
            body.u8()?;
            Block::RelayRequest(body.take_rest().to_vec())
        }
        RELAY_RESPONSE => {
            body.u8()?;
            let code = body.u8()?;
            Block::RelayResponse { code, data: body.take_rest().to_vec() }
        }
        RELAY_INTRO => {
            body.u8()?;
            let alice = Hash(body.array()?);
            Block::RelayIntro { alice, data: body.take_rest().to_vec() }
        }
        PEER_TEST => {
            let number = body.u8()?;
            let code = body.u8()?;
            body.u8()?;
            if !(1..=7).contains(&number) {
                return Err(Error::Invalid("peer test message number"));
            }
            let hash = if matches!(number, 2 | 4) { Some(Hash(body.array()?)) } else { None };
            Block::PeerTest { number, code, hash, data: body.take_rest().to_vec() }
        }
        ACK => {
            let through = body.u32()?;
            let count = body.u8()?;
            let mut ranges = Vec::new();
            while !body.is_empty() && ranges.len() < MAX_RANGES {
                ranges.push((body.u8()?, body.u8()?));
            }
            Block::Ack { through, count, ranges }
        }
        ADDRESS => {
            let port = body.u16()?;
            let ip = match body.remaining() {
                4 => IpAddr::V4(Ipv4Addr::from(body.array::<4>()?)),
                16 => IpAddr::V6(Ipv6Addr::from(body.array::<16>()?)),
                _ => return Err(Error::Invalid("address block")),
            };
            Block::Address(SocketAddr::new(ip, port))
        }
        RELAY_TAG_REQUEST => Block::RelayTagRequest,
        RELAY_TAG => Block::RelayTag(body.u32()?),
        NEW_TOKEN => Block::NewToken { expires: body.u32()?, token: body.u64()? },
        PATH_CHALLENGE => Block::PathChallenge(data.to_vec()),
        PATH_RESPONSE => Block::PathResponse(data.to_vec()),
        FIRST_PACKET_NUMBER => Block::FirstPacketNumber(body.u32()?),
        CONGESTION => Block::Congestion(body.u8()?),
        PADDING => Block::Padding(data.len()),
        _ => return Ok(None),
    };
    Ok(Some(block))
}

/// Appends a block's type and length, then its data.
fn put_block(out: &mut Vec<u8>, kind: u8, parts: &[&[u8]]) {
    out.put_u8(kind);
    out.put_len16(parts.iter().map(|part| part.len()).fold(0, usize::saturating_add));
    for part in parts {
        out.put(part);
    }
}

impl Block {
    /// Its size when written, its 3-byte header included. A router info counts as unzipped, which
    /// is the most it takes.
    pub fn size(&self) -> usize {
        let body = match self {
            Self::DateTime(_) | Self::RelayTag(_) | Self::FirstPacketNumber(_) => 4,
            Self::RouterInfo { data, .. } | Self::RelayResponse { data, .. } => data.len().saturating_add(2),
            Self::I2np(data)
            | Self::FirstFragment { data, .. }
            | Self::PathChallenge(data)
            | Self::PathResponse(data) => data.len(),
            Self::FollowOn { data, .. } => data.len().saturating_add(5),
            Self::Termination { .. } => 9,
            Self::RelayRequest(data) => data.len().saturating_add(1),
            Self::RelayIntro { data, .. } => data.len().saturating_add(33),
            Self::PeerTest { hash, data, .. } => {
                data.len().saturating_add(if hash.is_some() { 35 } else { 3 })
            }
            Self::Ack { ranges, .. } => ranges.len().saturating_mul(2).saturating_add(5),
            Self::Address(at) => {
                if at.is_ipv4() {
                    6
                } else {
                    18
                }
            }
            Self::RelayTagRequest => 0,
            Self::NewToken { .. } => 12,
            Self::Congestion(_) => 1,
            Self::Padding(len) => *len,
        };
        body.saturating_add(3)
    }

    /// Appends the block.
    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::DateTime(time) => put_block(out, DATE_TIME, &[&time.to_be_bytes()]),
            Self::RouterInfo { data, flood } => {
                // Compressed when that helps, as a router info must fit a packet or two.
                let zipped = crate::i2np::gzip(data).ok().filter(|zipped| zipped.len() < data.len());
                let flag = u8::from(*flood) | if zipped.is_some() { 2 } else { 0 };
                put_block(out, ROUTER_INFO, &[&[flag, 1], zipped.as_deref().unwrap_or(data)]);
            }
            Self::I2np(data) => put_block(out, I2NP, &[data]),
            Self::FirstFragment { data, .. } => put_block(out, FIRST_FRAGMENT, &[data]),
            Self::FollowOn { id, number, last, data } => {
                let info = (number << 1) | u8::from(*last);
                put_block(out, FOLLOW_ON, &[&[info], &id.to_be_bytes(), data]);
            }
            Self::Termination { received, reason } => {
                put_block(out, TERMINATION, &[&received.to_be_bytes(), &[*reason]]);
            }
            Self::RelayRequest(data) => put_block(out, RELAY_REQUEST, &[&[0], data]),
            Self::RelayResponse { code, data } => put_block(out, RELAY_RESPONSE, &[&[0, *code], data]),
            Self::RelayIntro { alice, data } => put_block(out, RELAY_INTRO, &[&[0], &alice.0, data]),
            Self::PeerTest { number, code, hash, data } => {
                let hash = hash.as_ref().map_or(&[][..], |hash| &hash.0[..]);
                put_block(out, PEER_TEST, &[&[*number, *code, 0], hash, data]);
            }
            Self::Ack { through, count, ranges } => {
                let flat: Vec<u8> = ranges.iter().flat_map(|&(missing, got)| [missing, got]).collect();
                put_block(out, ACK, &[&through.to_be_bytes(), &[*count], &flat]);
            }
            Self::Address(at) => {
                let ip = match at.ip() {
                    IpAddr::V4(ip) => ip.octets().to_vec(),
                    IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                put_block(out, ADDRESS, &[&at.port().to_be_bytes(), &ip]);
            }
            Self::RelayTagRequest => put_block(out, RELAY_TAG_REQUEST, &[]),
            Self::RelayTag(tag) => put_block(out, RELAY_TAG, &[&tag.to_be_bytes()]),
            Self::NewToken { expires, token } => {
                put_block(out, NEW_TOKEN, &[&expires.to_be_bytes(), &token.to_be_bytes()]);
            }
            Self::PathChallenge(data) => put_block(out, PATH_CHALLENGE, &[data]),
            Self::PathResponse(data) => put_block(out, PATH_RESPONSE, &[data]),
            Self::FirstPacketNumber(number) => put_block(out, FIRST_PACKET_NUMBER, &[&number.to_be_bytes()]),
            Self::Congestion(flags) => put_block(out, CONGESTION, &[&[*flags]]),
            Self::Padding(len) => {
                let mut padding = vec![0; *len];
                crate::crypto::random_fill(&mut padding);
                put_block(out, PADDING, &[&padding]);
            }
        }
    }

    /// Whether a packet with this block must be acknowledged.
    pub const fn elicits_ack(&self) -> bool {
        !matches!(
            self,
            Self::Ack { .. }
                | Self::Address(_)
                | Self::DateTime(_)
                | Self::Padding(_)
                | Self::Termination { .. }
        )
    }
}

/// Writes blocks one after the other.
pub fn write(blocks: &[Block]) -> Vec<u8> {
    let mut out = Vec::new();
    for block in blocks {
        block.write(&mut out);
    }
    out
}
