// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Cutting I2NP messages into tunnel cells at the gateway, and putting them together at the end.
//!
//! See <https://i2p.net/en/docs/specs/tunnel-message/>.

use std::collections::HashMap;

use super::layer::Cell;
use crate::crypto::{random_fill, random_id, sha256};
use crate::data::Hash;
use crate::error::{Error, Result};
use crate::i2np::TUNNEL_DATA_LEN;
use crate::wire::{Put, Reader};

/// What a cell can carry: everything but the IV, the checksum and the zero byte before the data.
const CAPACITY: usize = TUNNEL_DATA_LEN - 16 - 4 - 1;
/// A cell this full goes without waiting for more, as Java I2P's `FULL_ENOUGH_SIZE`.
const FULL_ENOUGH: usize = CAPACITY * 80 / 100;
/// Length of the instructions before a follow-on fragment.
const FOLLOW_ON_LEN: usize = 7;
/// Do not start a fragmented message in less room than this; begin a new cell instead.
const MIN_FIRST_FRAGMENT: usize = 64;
/// The most fragments of one message after the first.
const MAX_FOLLOW_ON: usize = 63;
/// The most half-assembled messages an endpoint keeps.
const MAX_PARTIAL: usize = 64;
/// How long a half-assembled message may wait for its other fragments, in milliseconds.
const PARTIAL_LIFETIME: u64 = 45_000;
/// The largest message a tunnel carries.
pub const MAX_MESSAGE: usize = 61_000;

/// Where the end of a tunnel takes a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// The end of the tunnel itself. Only inbound tunnels can do this.
    Local,
    /// Another tunnel: its gateway and its ID there.
    Tunnel(Hash, u32),
    /// A router.
    Router(Hash),
}

/// Packs messages into as few cells as possible.
#[derive(Default)]
pub struct Packer {
    /// Finished cells, as plaintext.
    cells: Vec<Cell>,
    /// The contents of the cell being filled.
    current: Vec<u8>,
}

impl Packer {
    /// Adds a message with its 16-byte header.
    pub fn push(&mut self, delivery: Delivery, message: &[u8]) -> Result<()> {
        if message.is_empty() || message.len() > MAX_MESSAGE {
            return Err(Error::Invalid("message length for a tunnel"));
        }
        let mut target = Vec::with_capacity(37);
        let kind: u8 = match delivery {
            Delivery::Local => 0,
            Delivery::Tunnel(gateway, tunnel) => {
                target.put_u32(tunnel);
                target.put(&gateway.0);
                0x20
            }
            Delivery::Router(router) => {
                target.put(&router.0);
                0x40
            }
        };
        let invalid = || Error::Invalid("message length for a tunnel");
        let header = target.len().checked_add(3).ok_or_else(invalid)?;
        let whole = header.checked_add(message.len()).ok_or_else(invalid)?;
        let room = CAPACITY.checked_sub(self.current.len()).ok_or_else(invalid)?;
        if whole <= room {
            self.current.put_u8(kind);
            self.current.put(&target);
            self.current.put_len16(message.len());
            self.current.put(message);
            return Ok(());
        }
        // A fragmented message also needs a four-byte ID.
        let space = room.saturating_sub(header).saturating_sub(4);
        if whole <= CAPACITY || space < MIN_FIRST_FRAGMENT {
            self.close();
            return self.push(delivery, message);
        }
        let id = random_id();
        let (first, mut rest) = message.split_at_checked(space).ok_or_else(invalid)?;
        self.current.put_u8(kind | 0x08);
        self.current.put(&target);
        self.current.put_u32(id);
        self.current.put_len16(first.len());
        self.current.put(first);
        self.close();
        for number in 1..=MAX_FOLLOW_ON {
            let (piece, after) = rest.split_at(rest.len().min(CAPACITY - FOLLOW_ON_LEN));
            let last = after.is_empty();
            let number = u8::try_from(number).unwrap_or(0);
            self.current.put_u8(0x80 | (number << 1) | u8::from(last));
            self.current.put_u32(id);
            self.current.put_len16(piece.len());
            self.current.put(piece);
            if last {
                return Ok(());
            }
            self.close();
            rest = after;
        }
        Err(Error::Invalid("message length for a tunnel"))
    }

    /// Finishes the cell being filled.
    fn close(&mut self) {
        if self.current.is_empty() {
            return;
        }
        let mut cell = [0; TUNNEL_DATA_LEN];
        let Some(start) = TUNNEL_DATA_LEN.checked_sub(self.current.len()) else { return };
        let Some((prefix, data)) = cell.split_at_mut_checked(start) else { return };
        random_fill(prefix);
        let Some((marker, padding)) = prefix.get_mut(20..).and_then(<[_]>::split_last_mut) else { return };
        // The padding must not contain zeros: the first zero marks the start of the data.
        for byte in padding {
            *byte = (*byte).max(1);
        }
        *marker = 0;
        data.copy_from_slice(&self.current);
        let checksum = sha256(&[&self.current, &cell[..16]]);
        cell[16..20].copy_from_slice(&checksum[..4]);
        self.cells.push(cell);
        self.current.clear();
    }

    /// Takes the cells ready to go, still without any layer: the full ones, and the one being
    /// filled if it is 80% full, as Java I2P's `BatchedPreprocessor` sends one that is "full
    /// enough". The rest stays for messages to come.
    ///
    /// ```
    /// use i2p::tunnel::gateway::{Delivery, Packer};
    ///
    /// let mut packer = Packer::default();
    /// packer.push(Delivery::Local, &[1; 100]).unwrap();
    /// assert!(packer.take_ready().is_empty() && packer.waiting());
    /// packer.push(Delivery::Local, &[2; 2000]).unwrap();
    /// assert_eq!(packer.take_ready().len(), 2);
    /// ```
    pub fn take_ready(&mut self) -> Vec<Cell> {
        if self.current.len() >= FULL_ENOUGH {
            self.close();
        }
        std::mem::take(&mut self.cells)
    }

    /// Whether a cell is being filled.
    pub fn waiting(&self) -> bool {
        !self.current.is_empty()
    }

    /// Takes all cells, still without any layer.
    pub fn finish(mut self) -> Vec<Cell> {
        self.close();
        self.cells
    }
}

/// A message some of whose fragments have arrived.
struct Partial {
    /// When the first of them came, in milliseconds.
    since: u64,
    /// Where the message goes; known once the first fragment is here.
    delivery: Option<Delivery>,
    /// The pieces by number.
    pieces: HashMap<u8, Vec<u8>>,
    /// The number of the last piece, once known.
    last: Option<u8>,
}

/// Puts the messages of one tunnel back together.
#[derive(Default)]
pub struct Assembler {
    /// Half-assembled messages by fragment ID.
    partial: HashMap<u32, Partial>,
}

impl Assembler {
    /// Forgets messages whose missing pieces have not come in time. `now` is in milliseconds.
    pub fn expire(&mut self, now: u64) {
        self.partial.retain(|_, partial| now.saturating_sub(partial.since) < PARTIAL_LIFETIME);
    }

    /// Takes a cell without layers; returns the messages it completes. `now` is in milliseconds.
    pub fn push(&mut self, cell: &Cell, now: u64) -> Result<Vec<(Delivery, Vec<u8>)>> {
        let mut reader = Reader::new(cell);
        let iv: [u8; 16] = reader.array()?;
        let checksum: [u8; 4] = reader.array()?;
        while reader.u8()? != 0 {}
        let body = reader.clone().take_rest();
        if sha256(&[body, &iv])[..4] != checksum {
            return Err(Error::Crypto("tunnel cell checksum"));
        }
        self.expire(now);
        let mut complete = Vec::new();
        while !reader.is_empty() {
            let flag = reader.u8()?;
            if flag & 0x80 != 0 {
                let id = reader.u32()?;
                let len = usize::from(reader.u16()?);
                let piece = reader.bytes(len)?;
                let number = (flag >> 1) & 0x3f;
                if number == 0 {
                    return Err(Error::Invalid("fragment number"));
                }
                let last = (flag & 1 != 0).then_some(number);
                complete.extend(self.add(id, number, piece, None, last, now));
                continue;
            }
            let delivery = match (flag >> 5) & 3 {
                0 => Delivery::Local,
                1 => {
                    let tunnel = reader.u32()?;
                    Delivery::Tunnel(Hash(reader.array()?), tunnel)
                }
                2 => Delivery::Router(Hash(reader.array()?)),
                _ => return Err(Error::Invalid("tunnel delivery type")),
            };
            if flag & 0x10 != 0 {
                reader.u8()?; // A delay nobody implements.
            }
            let id = if flag & 0x08 != 0 { Some(reader.u32()?) } else { None };
            if flag & 0x04 != 0 {
                let len = usize::from(reader.u8()?);
                reader.bytes(len)?; // Extended options nobody defines.
            }
            let len = usize::from(reader.u16()?);
            let piece = reader.bytes(len)?;
            match id {
                None => complete.push((delivery, piece.to_vec())),
                Some(id) => complete.extend(self.add(id, 0, piece, Some(delivery), None, now)),
            }
        }
        Ok(complete)
    }

    /// Files one fragment and returns the message if it was the last missing one.
    fn add(
        &mut self,
        id: u32,
        number: u8,
        piece: &[u8],
        delivery: Option<Delivery>,
        last: Option<u8>,
        now: u64,
    ) -> Option<(Delivery, Vec<u8>)> {
        if !self.partial.contains_key(&id) && self.partial.len() >= MAX_PARTIAL {
            let oldest = self.partial.iter().min_by_key(|(_, partial)| partial.since).map(|(id, _)| *id);
            oldest.and_then(|id| self.partial.remove(&id));
        }
        let partial = self.partial.entry(id).or_insert_with(|| Partial {
            since: now,
            delivery: None,
            pieces: HashMap::new(),
            last: None,
        });
        partial.delivery = partial.delivery.or(delivery);
        partial.last = partial.last.or(last);
        partial.pieces.entry(number).or_insert_with(|| piece.to_vec());
        let (last, delivery) = (partial.last?, partial.delivery?);
        if partial.pieces.len() <= usize::from(last) {
            return None;
        }
        let partial = self.partial.remove(&id)?;
        let message: Option<Vec<&[u8]>> =
            (0..=last).map(|number| partial.pieces.get(&number).map(Vec::as_slice)).collect();
        Some((delivery, message?.concat()))
    }
}
