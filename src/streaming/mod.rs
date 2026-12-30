// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The streaming protocol: reliable byte streams between destinations, like TCP over I2P.
//!
//! See <https://i2p.net/en/docs/specs/streaming/>. [`packet`] is the wire format and [`stream`] the
//! state of one stream, without clocks or channels.

pub mod packet;
pub mod stream;

use crate::error::{Error, Result};
use crate::i2np::{gunzip, gzip};

/// Protocol number of streaming in a data message.
pub const PROTOCOL: u8 = 6;
/// The largest data message after decompression.
const MAX_DATA: u64 = 64 * 1024;

/// Wraps a packet for a destination: gzip, with the ports and the protocol in unused header fields.
pub fn wrap(packet: &[u8], from_port: u16, to_port: u16) -> Result<Vec<u8>> {
    let mut out = gzip(packet)?;
    let header = out.first_chunk_mut::<10>().ok_or(Error::Truncated)?;
    header[4..6].copy_from_slice(&from_port.to_be_bytes());
    header[6..8].copy_from_slice(&to_port.to_be_bytes());
    header[9] = PROTOCOL;
    Ok(out)
}

/// Unwraps a data message: protocol, sender's port, receiver's port, and contents.
pub fn unwrap(data: &[u8]) -> Result<(u8, u16, u16, Vec<u8>)> {
    let (protocol, from, to) = header(data).ok_or(Error::Truncated)?;
    Ok((protocol, from, to, gunzip(data, MAX_DATA)?))
}

/// What a data message says without unpacking it: protocol, sender's port and receiver's port.
#[expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Both ports fit in the ten-byte header."
)]
pub fn header(data: &[u8]) -> Option<(u8, u16, u16)> {
    let header = data.first_chunk::<10>()?;
    let port = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    Some((header[9], port(4), port(6)))
}
