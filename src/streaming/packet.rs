// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Streaming packets on the wire.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use crate::crypto::sign::SigType;
use crate::data::{Destination, Hash, Keys, read_offline};
use crate::error::{Error, Result};
use crate::wire::{Put, Reader};

/// Flag: opens a stream.
pub const SYN: u16 = 0x001;
/// Flag: the sender has no more data.
pub const CLOSE: u16 = 0x002;
/// Flag: the stream is gone.
pub const RESET: u16 = 0x004;
/// Flag: signed.
const SIGNED: u16 = 0x008;
/// Flag: names the sender.
const FROM: u16 = 0x020;
/// Flag: carries a delay.
const DELAY: u16 = 0x040;
/// Flag: carries the largest payload the sender takes.
const MAX_SIZE: u16 = 0x080;
/// Flag: a ping or its answer.
pub const ECHO: u16 = 0x200;
/// Flag: the acknowledgement fields mean nothing.
pub const NO_ACK: u16 = 0x400;
/// Flag: signed with a transient key that comes along.
const OFFLINE: u16 = 0x800;
/// Length of our signatures; we only make Ed25519 destinations.
const OUR_SIGNATURE: usize = 64;

/// The largest payload we read. We ask for 1812 bytes at most, and other routers send no more either;
/// compressed, a few bytes could become many times that in memory.
const MAX_READ: usize = 4096;

/// One packet.
#[derive(Debug, Clone, Default)]
pub struct Packet {
    /// The stream's number at the receiver; 0 while unknown.
    pub to: u32,
    /// The stream's number at the sender.
    pub from: u32,
    /// Sequence number; 0 for the first packet and for mere acknowledgements.
    pub seq: u32,
    /// The highest sequence number received.
    pub ack_through: u32,
    /// Those below it that are missing.
    pub nacks: Vec<u32>,
    /// `SYN`, `CLOSE`, `RESET`, `ECHO` and `NO_ACK`; the others follow from the fields.
    pub flags: u16,
    /// How long to wait, in milliseconds; above 60,000: stop sending.
    pub delay: Option<u16>,
    /// The sender.
    pub sender: Option<Destination>,
    /// The largest payload the sender takes.
    pub max_size: Option<u16>,
    /// The data.
    pub payload: Vec<u8>,
    /// A received packet's signature.
    pub signature: Option<Signature>,
}

/// A received signature.
#[derive(Debug, Clone)]
pub struct Signature {
    /// The packet with zeros in place of the signature: what was signed.
    signed: Vec<u8>,
    /// The signature.
    bytes: Vec<u8>,
    /// The transient key, if the destination's own key is offline.
    transient: Option<TransientKey>,
}

/// A key that a destination with an offline identity signs with.
pub type TransientKey = (SigType, Vec<u8>);

impl Packet {
    /// Whether all of some flags are set.
    pub const fn has(&self, flags: u16) -> bool {
        self.flags & flags == flags
    }

    /// Encodes the packet, signed if `keys` are given.
    pub fn encode(&self, keys: Option<&Keys>) -> Vec<u8> {
        let mut options = Vec::new();
        let mut flags = self.flags;
        if let Some(delay) = self.delay {
            flags |= DELAY;
            options.put_u16(delay);
        }
        if let Some(sender) = &self.sender {
            flags |= FROM;
            options.put(sender.as_bytes());
        }
        if let Some(size) = self.max_size {
            flags |= MAX_SIZE;
            options.put_u16(size);
        }
        if keys.is_some() {
            flags |= SIGNED;
            options.put(&[0; OUR_SIGNATURE]);
        }
        let mut out = Vec::new();
        out.put_u32(self.to);
        out.put_u32(self.from);
        out.put_u32(self.seq);
        out.put_u32(self.ack_through);
        let nacks = self.nacks.get(..255).unwrap_or(&self.nacks);
        out.put_u8(u8::try_from(nacks.len()).unwrap_or(u8::MAX));
        for nack in nacks {
            out.put_u32(*nack);
        }
        out.put_u8(0); // Resend delay, unused.
        out.put_u16(flags);
        out.put_len16(options.len());
        out.put(&options);
        let end = out.len();
        out.put(&self.payload);
        if let Some(keys) = keys {
            let signature = keys.sign(&out);
            if let Some(place) = end.checked_sub(OUR_SIGNATURE).and_then(|start| out.get_mut(start..end)) {
                place.copy_from_slice(&signature);
            }
        }
        out
    }

    /// Parses a packet. `now`, in seconds since the epoch, decides about offline keys.
    pub fn decode(data: &[u8], now: u32) -> Result<Self> {
        let mut reader = Reader::new(data);
        let (to, from, seq, ack_through) = (reader.u32()?, reader.u32()?, reader.u32()?, reader.u32()?);
        let count = reader.u8()?;
        let nacks = (0..count).map(|_| reader.u32()).collect::<Result<_>>()?;
        reader.u8()?;
        let flags = reader.u16()?;
        let len = usize::from(reader.u16()?);
        let mut options = Reader::new(reader.bytes(len)?);
        let payload = reader.take_rest();
        if payload.len() > MAX_READ {
            return Err(Error::Invalid("streaming payload is too large"));
        }
        let payload = payload.to_vec();
        let delay = if flags & DELAY != 0 { Some(options.u16()?) } else { None };
        let sender = if flags & FROM != 0 { Some(Destination::read(&mut options)?) } else { None };
        let max_size = if flags & MAX_SIZE != 0 { Some(options.u16()?) } else { None };
        let transient = match &sender {
            _ if flags & OFFLINE == 0 => None,
            Some(sender) => Some(read_offline(&mut options, sender, now)?),
            None => return Err(Error::Unsupported("offline key without a sender")),
        };
        let signature = if flags & SIGNED != 0 {
            let len = match (&transient, &sender) {
                (Some((kind, _)), _) => kind.signature_len(),
                (None, Some(sender)) => sender.sig_type().signature_len(),
                (None, None) => options.remaining(),
            };
            // From the end: payload, then whatever options follow the signature.
            let start = data.len().saturating_sub(payload.len()).saturating_sub(options.remaining());
            let bytes = options.bytes(len)?.to_vec();
            let mut signed = data.to_vec();
            signed.get_mut(start..start.saturating_add(len)).ok_or(Error::Truncated)?.fill(0);
            Some(Signature { signed, bytes, transient })
        } else {
            None
        };
        let flags = flags & (SYN | CLOSE | RESET | ECHO | NO_ACK);
        Ok(Self { to, from, seq, ack_through, nacks, flags, delay, sender, max_size, payload, signature })
    }

    /// Checks that `sender` signed this packet: with the transient key that came along, else with
    /// the one `known` from the packet that opened the stream, else with its own key. A packet that
    /// names another sender fails: its transient key is only vouched for by the one it names.
    pub fn verify(&self, sender: &Destination, known: Option<&TransientKey>) -> Result<()> {
        if self.sender.as_ref().is_some_and(|named| named != sender) {
            return Err(Error::Crypto("packet is from somebody else"));
        }
        let signature = self.signature.as_ref().ok_or(Error::Crypto("packet is not signed"))?;
        match signature.transient.as_ref().or(known) {
            Some((kind, key)) => kind.verify(key, &signature.signed, &signature.bytes),
            None => sender.verify(&signature.signed, &signature.bytes),
        }
    }

    /// The transient key that came along. Trust it only after [`Packet::verify`].
    pub fn transient(&self) -> Option<&TransientKey> {
        self.signature.as_ref()?.transient.as_ref()
    }

    /// The hash of the receiver as NACKs, which opening packets carry so that they cannot be
    /// replayed to somebody else.
    pub fn receiver_nacks(receiver: &Hash) -> Vec<u32> {
        receiver.0.as_chunks().0.iter().map(|word| u32::from_be_bytes(*word)).collect()
    }
}
