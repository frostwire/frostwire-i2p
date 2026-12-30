// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Destinations, their keys and their names.
//!
//! A [`Destination`] is the public address of an endpoint in I2P, and [`Keys`] are the private half
//! that lets you be that endpoint. Make them once, store the private text somewhere safe, and the
//! address stays yours. The [`Hash`](struct@Hash) of a destination gives its short `.b32.i2p` name.
//!
//! The module works without a running [`Router`](crate::Router). Its values meet the router at the
//! SAM bridge: `SESSION CREATE` takes the text of [`Keys::to_base64`], and `STREAM CONNECT` takes
//! that of [`Destination::to_base64`](Identity::to_base64) or a `.b32.i2p` name.
//!
//! ```
//! use i2p::data::{Destination, Hash, Keys};
//!
//! // Make an address, and keep its private text like a password.
//! let keys = Keys::destination();
//! let private = keys.to_base64();
//! let open = format!("SESSION CREATE STYLE=STREAM ID=mine DESTINATION={private}");
//! # assert!(open.len() > 900);
//!
//! // Later, the same text gives the same address.
//! let mine = Keys::from_base64(&private)?;
//! assert_eq!(mine.public(), keys.public());
//!
//! // Tell others the short name, or the whole destination.
//! let name = mine.public().hash().b32();
//! let whole = mine.public().to_base64();
//! assert_eq!(Hash::from_b32(&name)?, Destination::from_base64(&whole)?.hash());
//! # Ok::<(), i2p::Error>(())
//! ```

mod identity;
mod lease_set;
mod router_info;

pub use identity::{Destination, Identity, Keys};
pub(crate) use lease_set::{LS2, read_offline};
pub use lease_set::{Lease, LeaseSet, LeaseSetKeys};
pub(crate) use router_info::is_public;
pub use router_info::{Address, RouterInfo};

use std::fmt;

use crate::encoding::{base32_encode, base64_encode};
use crate::error::{Error, Result};
use crate::wire::{Put, Reader};

/// A SHA-256 hash: the name of a router, a destination or a NetDB key.
///
/// ```
/// let hash = i2p::data::Hash([0; 32]);
/// assert_eq!(hash.b32(), format!("{}.b32.i2p", "a".repeat(52)));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    /// The hash of some bytes.
    ///
    /// ```
    /// assert_eq!(i2p::data::Hash::of(b"").0[0], 0xe3);
    /// ```
    pub fn of(data: &[u8]) -> Self {
        Self(crate::crypto::sha256(&[data]))
    }

    /// The hash as a `.b32.i2p` host name.
    ///
    /// ```
    /// assert!(i2p::data::Hash::of(b"x").b32().ends_with(".b32.i2p"));
    /// ```
    pub fn b32(&self) -> String {
        format!("{}.b32.i2p", base32_encode(&self.0))
    }

    /// Parses a `.b32.i2p` host name. The longer names of encrypted lease sets are not supported.
    ///
    /// ```
    /// use i2p::data::Hash;
    /// let hash = Hash::of(b"x");
    /// assert_eq!(Hash::from_b32(&hash.b32()).unwrap(), hash);
    /// ```
    pub fn from_b32(name: &str) -> Result<Self> {
        let label = name.len().checked_sub(8).and_then(|at| name.split_at_checked(at));
        match label {
            Some((label, suffix)) if suffix.eq_ignore_ascii_case(".b32.i2p") => {
                if label.len() > 52 {
                    return Err(Error::Unsupported("encrypted lease set names"));
                }
                let bytes = crate::encoding::base32_decode(label)?;
                Ok(Self(bytes.try_into().map_err(|_| Error::Invalid("b32 name length"))?))
            }
            _ => Err(Error::Invalid("not a .b32.i2p name")),
        }
    }

    /// The XOR distance to another hash, for Kademlia ordering.
    #[doc(hidden)]
    #[expect(clippy::indexing_slicing, reason = "Both hashes have the output length.")]
    pub fn distance(&self, other: &Self) -> [u8; 32] {
        std::array::from_fn(|at| self.0[at] ^ other.0[at])
    }
}

impl fmt::Display for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&base64_encode(&self.0))
    }
}

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(base64_encode(&self.0).get(..6).unwrap_or_default())
    }
}

/// I2P's `Mapping`: key and value strings, as router and lease set options use.
#[doc(hidden)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mapping(pub Vec<(String, String)>);

impl Mapping {
    /// Reads a mapping with its two-byte length.
    #[doc(hidden)]
    pub fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let len = usize::from(reader.u16()?);
        let mut body = Reader::new(reader.bytes(len)?);
        let mut pairs = Vec::new();
        while !body.is_empty() {
            let key = body.string()?;
            if body.u8()? != b'=' {
                return Err(Error::Invalid("mapping without ="));
            }
            let value = body.string()?;
            if body.u8()? != b';' {
                return Err(Error::Invalid("mapping without ;"));
            }
            pairs.push((key.to_owned(), value.to_owned()));
        }
        Ok(Self(pairs))
    }

    /// Writes the mapping, sorted by key as signed structures require.
    #[doc(hidden)]
    pub fn write(&self, out: &mut Vec<u8>) {
        let mut pairs: Vec<_> = self.0.iter().collect();
        pairs.sort();
        let mut body = Vec::new();
        for (key, value) in pairs {
            body.put_string(key);
            body.put_u8(b'=');
            body.put_string(value);
            body.put_u8(b';');
        }
        out.put_len16(body.len());
        out.put(&body);
    }

    /// The value of a key.
    #[doc(hidden)]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().find(|(name, _)| name == key).map(|(_, value)| value.as_str())
    }

    /// Builds a mapping from literal pairs.
    #[doc(hidden)]
    pub fn of(pairs: &[(&str, &str)]) -> Self {
        Self(pairs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())).collect())
    }
}
