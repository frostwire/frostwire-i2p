// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Text forms of binary data: I2P's base64 and base32.
//!
//! I2P writes keys and destinations in base64 and short host names in base32. Its base64 uses `-`
//! and `~` where the standard has `+` and `/`, so an ordinary base64 library cannot read it. Its
//! base32 is the one of RFC 4648, in lower case and without padding.
//!
//! You rarely need this module: [`Destination`](crate::data::Destination),
//! [`Keys`](crate::data::Keys) and [`Hash`](crate::data::Hash) read and write their own text forms.
//! Use it for other values that I2P programs exchange.
//!
//! ```
//! use i2p::encoding::{base32_encode, base64_decode, base64_encode};
//!
//! let secret = [0xfb, 0xff, 0x00, 0x01];
//! let text = base64_encode(&secret);
//! assert_eq!(text, "-~8AAQ==");
//! assert_eq!(base64_decode(&text)?, secret);
//! // Padding is optional when reading, and the standard alphabet is an error.
//! assert_eq!(base64_decode("-~8AAQ")?, secret);
//! assert!(base64_decode("+/8AAQ==").is_err());
//!
//! // 32 bytes make the 52 letters of a `.b32.i2p` name.
//! assert_eq!(base32_encode(&[7; 32]).len(), 52);
//! # Ok::<(), i2p::Error>(())
//! ```
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use crate::error::{Error, Result};

/// The 64 symbols of I2P base64, in value order.
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-~";
/// The 32 symbols of base32, in value order.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Splits `data` into groups of `bits` bits, most significant first, and maps each to a symbol.
fn encode(data: &[u8], bits: u32, alphabet: &[u8], out: &mut String) {
    let mask = 1_u32.checked_shl(bits).unwrap_or(0).saturating_sub(1);
    let mut acc = 0_u32;
    let mut held = 0_u32;
    let symbol = |value: u32| {
        let index = usize::try_from(value & mask).unwrap_or(0);
        char::from(alphabet.get(index).copied().unwrap_or(b'A'))
    };
    for byte in data {
        acc = (acc << 8) | u32::from(*byte);
        held = held.saturating_add(8);
        while held >= bits {
            held = held.saturating_sub(bits);
            out.push(symbol(acc >> held));
        }
    }
    if held > 0 {
        out.push(symbol(acc << bits.saturating_sub(held)));
    }
}

/// The inverse of [`encode`]: rejects foreign symbols and nonzero leftover bits.
fn decode(text: &str, bits: u32, value_of: impl Fn(u8) -> Option<u8>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut acc = 0_u32;
    let mut held = 0_u32;
    for symbol in text.bytes() {
        let value = value_of(symbol).ok_or(Error::Invalid("character outside the alphabet"))?;
        acc = (acc << bits) | u32::from(value);
        held = held.saturating_add(bits);
        if held >= 8 {
            held = held.saturating_sub(8);
            out.push(u8::try_from((acc >> held) & 0xff).unwrap_or(0));
        }
    }
    let leftover = 1_u32.checked_shl(held).unwrap_or(0).saturating_sub(1);
    if held >= bits || acc & leftover != 0 {
        return Err(Error::Invalid("trailing bits in encoded text"));
    }
    Ok(out)
}

/// Encodes bytes as I2P base64, with `=` padding.
///
/// ```
/// assert_eq!(i2p::encoding::base64_encode(&[0xfb, 0xff]), "-~8=");
/// ```
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    encode(data, 6, BASE64, &mut out);
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Decodes I2P base64; padding is optional.
///
/// ```
/// assert_eq!(i2p::encoding::base64_decode("-~8=").unwrap(), [0xfb, 0xff]);
/// ```
pub fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let bare = text.trim_end_matches('=');
    if text.len().saturating_sub(bare.len()) > 2 {
        return Err(Error::Invalid("too much base64 padding"));
    }
    decode(bare, 6, |symbol| match symbol {
        b'A'..=b'Z' => symbol.checked_sub(b'A'),
        b'a'..=b'z' => symbol.checked_sub(b'a')?.checked_add(26),
        b'0'..=b'9' => symbol.checked_sub(b'0')?.checked_add(52),
        b'-' => Some(62),
        b'~' => Some(63),
        _ => None,
    })
}

/// Encodes bytes as lower-case base32 without padding.
///
/// ```
/// assert_eq!(i2p::encoding::base32_encode(b"i2p"), "nezha");
/// ```
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().saturating_mul(8).div_ceil(5));
    encode(data, 5, BASE32, &mut out);
    out
}

/// Decodes base32 in either case.
///
/// ```
/// assert_eq!(i2p::encoding::base32_decode("NEZHA").unwrap(), b"i2p");
/// ```
pub fn base32_decode(text: &str) -> Result<Vec<u8>> {
    decode(text, 5, |symbol| match symbol.to_ascii_lowercase() {
        lower @ b'a'..=b'z' => lower.checked_sub(b'a'),
        digit @ b'2'..=b'7' => digit.checked_sub(b'2')?.checked_add(26),
        _ => None,
    })
}
