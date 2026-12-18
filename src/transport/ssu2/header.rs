// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2 packet headers and their protection.
//!
//! Every packet starts with a 16-byte short header or a 32-byte long one. Bytes 0-7 (the
//! destination connection ID) are masked with ChaCha20 under `k1` and the 12 bytes before the last
//! 12 of the packet as IV; bytes 8-15 under `k2` and the last 12 bytes. Long headers then have
//! bytes 16-31, and for Session Request and Created the ephemeral key after them, encrypted under
//! `k2` with a zero IV. Masking and unmasking are the same operation, as the IVs come from the end
//! of the packet, which they never touch.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use crate::crypto::chacha20_iv_xor;
use crate::error::{Error, Result};

/// Length of a short header.
pub const SHORT: usize = 16;
/// Length of a long header.
pub const LONG: usize = 32;
/// The smallest packet: every packet ends with a 16-byte MAC and carries at least 8 bytes of payload,
/// so that the last 24 bytes can serve as IVs.
pub const MIN_PACKET: usize = 40;
/// The protocol version in long headers.
pub const VERSION: u8 = 2;
/// The network ID of the public I2P network.
pub const NETWORK_ID: u8 = 2;

/// Message type: Session Request.
pub const SESSION_REQUEST: u8 = 0;
/// Message type: Session Created.
pub const SESSION_CREATED: u8 = 1;
/// Message type: Session Confirmed.
pub const SESSION_CONFIRMED: u8 = 2;
/// Message type: Data.
pub const DATA: u8 = 6;
/// Message type: Peer Test, out of session.
pub const PEER_TEST: u8 = 7;
/// Message type: Retry.
pub const RETRY: u8 = 9;
/// Message type: Token Request.
pub const TOKEN_REQUEST: u8 = 10;
/// Message type: Hole Punch.
pub const HOLE_PUNCH: u8 = 11;

/// Whether a message type has a long header.
pub const fn is_long(kind: u8) -> bool {
    matches!(kind, SESSION_REQUEST | SESSION_CREATED | PEER_TEST | RETRY | TOKEN_REQUEST | HOLE_PUNCH)
}

/// The two IVs of a packet: the 12 bytes before the last 12, and the last 12.
fn ivs(packet: &[u8]) -> Result<([u8; 12], [u8; 12])> {
    let len = packet.len();
    if len < MIN_PACKET {
        return Err(Error::Truncated);
    }
    let first = packet.get(len.saturating_sub(24)..len.saturating_sub(12)).ok_or(Error::Truncated)?;
    let second = packet.get(len.saturating_sub(12)..).ok_or(Error::Truncated)?;
    Ok((first.try_into().map_err(|_| Error::Truncated)?, second.try_into().map_err(|_| Error::Truncated)?))
}

/// Masks or unmasks bytes 0-7, the destination connection ID.
///
/// # Errors
/// If the packet is shorter than [`MIN_PACKET`].
pub fn mask_id(packet: &mut [u8], k1: &[u8; 32]) -> Result<()> {
    let (first, _) = ivs(packet)?;
    chacha20_iv_xor(k1, &first, packet.get_mut(..8).ok_or(Error::Truncated)?);
    Ok(())
}

/// Masks or unmasks bytes 8-15: packet number, type and flags.
///
/// # Errors
/// If the packet is shorter than [`MIN_PACKET`].
pub fn mask_rest(packet: &mut [u8], k2: &[u8; 32]) -> Result<()> {
    let (_, second) = ivs(packet)?;
    chacha20_iv_xor(k2, &second, packet.get_mut(8..SHORT).ok_or(Error::Truncated)?);
    Ok(())
}

/// Masks or unmasks a short header: [`mask_id`] then [`mask_rest`].
///
/// # Errors
/// If the packet is shorter than [`MIN_PACKET`].
pub fn mask_short(packet: &mut [u8], k1: &[u8; 32], k2: &[u8; 32]) -> Result<()> {
    mask_id(packet, k1)?;
    mask_rest(packet, k2)
}

/// Encrypts or decrypts bytes 16-31 of a long header, and the ephemeral key after it if `with_key`.
///
/// # Errors
/// If the packet is too short.
pub fn mask_long(packet: &mut [u8], k2: &[u8; 32], with_key: bool) -> Result<()> {
    let end = if with_key { LONG + 32 } else { LONG };
    if packet.len() < end.saturating_add(24) {
        return Err(Error::Truncated);
    }
    chacha20_iv_xor(k2, &[0; 12], packet.get_mut(SHORT..end).ok_or(Error::Truncated)?);
    Ok(())
}

/// The fields of a header, unmasked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The receiver's connection ID.
    pub destination: u64,
    /// The packet number, or a random number in messages where it is ignored.
    pub number: u32,
    /// The message type.
    pub kind: u8,
    /// Bytes 13-15: version, network ID and flag in long headers; flags in short ones.
    pub flags: [u8; 3],
    /// The sender's connection ID, in long headers.
    pub source: u64,
    /// The token, in long headers.
    pub token: u64,
}

impl Header {
    /// A long header for message type `kind`.
    pub const fn long(kind: u8, destination: u64, number: u32, source: u64, token: u64) -> Self {
        Self { destination, number, kind, flags: [VERSION, NETWORK_ID, 0], source, token }
    }

    /// A short header for message type `kind`.
    pub const fn short(kind: u8, destination: u64, number: u32, flags: [u8; 3]) -> Self {
        Self { destination, number, kind, flags, source: 0, token: 0 }
    }

    /// The first 16 bytes.
    pub fn short_bytes(&self) -> [u8; SHORT] {
        let mut out = [0; SHORT];
        let (id, rest) = out.split_at_mut(8);
        id.copy_from_slice(&self.destination.to_be_bytes());
        let (number, rest) = rest.split_at_mut(4);
        number.copy_from_slice(&self.number.to_be_bytes());
        let (kind, flags) = rest.split_at_mut(1);
        kind.copy_from_slice(&[self.kind]);
        flags.copy_from_slice(&self.flags);
        out
    }

    /// All 32 bytes of a long header.
    pub fn long_bytes(&self) -> [u8; LONG] {
        let mut out = [0; LONG];
        let (short, rest) = out.split_at_mut(SHORT);
        short.copy_from_slice(&self.short_bytes());
        let (source, token) = rest.split_at_mut(8);
        source.copy_from_slice(&self.source.to_be_bytes());
        token.copy_from_slice(&self.token.to_be_bytes());
        out
    }

    /// Reads the first 16 bytes, unmasked.
    ///
    /// # Errors
    /// If there are fewer than 16 bytes.
    pub fn read_short(data: &[u8]) -> Result<Self> {
        let bytes: &[u8; SHORT] =
            data.get(..SHORT).and_then(|it| it.try_into().ok()).ok_or(Error::Truncated)?;
        let [d0, d1, d2, d3, d4, d5, d6, d7, n0, n1, n2, n3, kind, f0, f1, f2] = *bytes;
        Ok(Self {
            destination: u64::from_be_bytes([d0, d1, d2, d3, d4, d5, d6, d7]),
            number: u32::from_be_bytes([n0, n1, n2, n3]),
            kind,
            flags: [f0, f1, f2],
            source: 0,
            token: 0,
        })
    }

    /// Reads all 32 bytes of a long header, unmasked.
    ///
    /// # Errors
    /// If there are fewer than 32 bytes.
    pub fn read_long(data: &[u8]) -> Result<Self> {
        let mut header = Self::read_short(data)?;
        let rest: &[u8; 16] =
            data.get(SHORT..LONG).and_then(|it| it.try_into().ok()).ok_or(Error::Truncated)?;
        let (source, token) = rest.split_at(8);
        header.source = u64::from_be_bytes(source.try_into().map_err(|_| Error::Truncated)?);
        header.token = u64::from_be_bytes(token.try_into().map_err(|_| Error::Truncated)?);
        Ok(header)
    }

    /// Whether a long header names SSU2 on our network.
    pub const fn is_ours(&self) -> bool {
        self.flags[0] == VERSION && self.flags[1] == NETWORK_ID
    }
}

/// The connection IDs that a peer test or relay nonce stands for: the nonce twice, and its
/// complement. The sender of messages 5 and 7, and of a hole punch, uses the first as the
/// destination.
pub const fn nonce_ids(nonce: u32) -> (u64, u64) {
    let id = ((nonce as u64) << 32) | nonce as u64;
    (id, !id)
}
