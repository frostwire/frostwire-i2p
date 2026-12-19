// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Lease sets: how to reach a destination.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use super::{Destination, Hash, Keys, Mapping};
use crate::crypto::KeyPair;
use crate::crypto::sign::SigType;
use crate::error::{Error, Result};
use crate::wire::{Put, Reader};

/// NetDB type of a LeaseSet2; its signature covers this byte too.
pub(crate) const LS2: u8 = 3;
/// The most leases and the most keys a lease set may hold.
const MAX_ENTRIES: u8 = 16;
/// Encryption type number of ECIES-X25519.
const X25519: u16 = 4;
/// Flag: signed by a transient key that the destination key vouches for.
const OFFLINE_KEYS: u16 = 1;

/// One way in: a tunnel of the destination, entered at its gateway.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    /// The router to send to.
    pub gateway: Hash,
    /// The tunnel at that router.
    pub tunnel: u32,
    /// When the tunnel ends, in seconds since the epoch.
    pub expires: u32,
}

/// The encryption keys of one of our own lease sets.
#[doc(hidden)]
pub type LeaseSetKeys = KeyPair;

/// A signed LeaseSet2.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct LeaseSet {
    /// Do not send this lease set to floodfills (LS2 flag bit 1 or local client policy).
    pub(crate) unpublished: bool,
    /// The exact signed bytes.
    raw: Vec<u8>,
    /// Whose lease set it is.
    pub destination: Destination,
    /// When it was published, in seconds since the epoch.
    pub published: u32,
    /// When it ends, in seconds since the epoch.
    pub expires: u32,
    /// The destination's X25519 key, when it publishes one.
    pub x25519: Option<[u8; 32]>,
    /// The ways in.
    pub leases: Vec<Lease>,
}

impl LeaseSet {
    /// Parses a LeaseSet2 and checks its signatures. `now` is in seconds since the epoch and
    /// decides whether an offline key is still valid.
    pub fn parse(data: &[u8], now: u32) -> Result<Self> {
        let mut reader = Reader::new(data);
        let destination = Destination::read(&mut reader)?;
        let published = reader.u32()?;
        let expires = published.saturating_add(u32::from(reader.u16()?));
        let flags = reader.u16()?;
        let transient = if flags & OFFLINE_KEYS != 0 {
            Some(read_offline(&mut reader, &destination, now)?)
        } else {
            None
        };
        Mapping::read(&mut reader)?;
        let mut x25519 = None;
        let keys = reader.u8()?;
        if keys == 0 || keys > MAX_ENTRIES {
            return Err(Error::Invalid("number of lease set keys"));
        }
        for _ in 0..keys {
            let kind = reader.u16()?;
            let len = usize::from(reader.u16()?);
            let key = reader.bytes(len)?;
            if kind == X25519 && x25519.is_none() {
                x25519 = Some(key.try_into().map_err(|_| Error::Invalid("X25519 key length"))?);
            }
        }
        let count = reader.u8()?;
        if count > MAX_ENTRIES {
            return Err(Error::Invalid("number of leases"));
        }
        let mut leases = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            leases.push(Lease {
                gateway: Hash(reader.array()?),
                tunnel: reader.u32()?,
                expires: reader.u32()?,
            });
        }
        let signed_len = data.len().saturating_sub(reader.remaining());
        let signed = [&[LS2], data.get(..signed_len).ok_or(Error::Truncated)?].concat();
        match &transient {
            Some((kind, key)) => kind.verify(key, &signed, reader.bytes(kind.signature_len())?)?,
            None => destination.verify(&signed, reader.bytes(destination.sig_type().signature_len())?)?,
        }
        if !reader.is_empty() {
            return Err(Error::Invalid("bytes after the lease set"));
        }
        Ok(Self {
            unpublished: flags & 2 != 0,
            raw: data.to_vec(),
            destination,
            published,
            expires,
            x25519,
            leases,
        })
    }

    /// Signs a lease set for one of our own destinations. It ends with its last lease.
    pub fn create(keys: &Keys, encryption: &[u8; 32], leases: &[Lease], now: u32) -> Result<Self> {
        let last = leases.iter().map(|lease| lease.expires).max().unwrap_or(now);
        let lifetime =
            u16::try_from(last.saturating_sub(now)).map_err(|_| Error::Invalid("lease lifetime"))?;
        let count = u8::try_from(leases.len()).map_err(|_| Error::Invalid("number of leases"))?;
        let mut raw = vec![LS2];
        raw.put(keys.public().as_bytes());
        raw.put_u32(now);
        raw.put_u16(lifetime);
        raw.put_u16(0);
        raw.put_u16(0);
        raw.put_u8(1);
        raw.put_u16(X25519);
        raw.put_u16(32);
        raw.put(encryption);
        raw.put_u8(count);
        for lease in leases {
            raw.put(&lease.gateway.0);
            raw.put_u32(lease.tunnel);
            raw.put_u32(lease.expires);
        }
        let signature = keys.sign(&raw);
        raw.put(&signature);
        Self::parse(raw.get(1..).ok_or(Error::Truncated)?, now)
    }

    /// The exact signed bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// The hash of the destination, under which the lease set is stored.
    pub fn hash(&self) -> Hash {
        self.destination.hash()
    }
}

/// Reads an offline signature block and checks that the destination signed the transient key.
pub(crate) fn read_offline(
    reader: &mut Reader<'_>,
    destination: &Destination,
    now: u32,
) -> Result<(SigType, Vec<u8>)> {
    let mut signed = reader.clone();
    let expires = reader.u32()?;
    let kind = SigType::from_code(reader.u16()?)?;
    let key = reader.bytes(kind.public_len())?.to_vec();
    let signed = signed.bytes(key.len().saturating_add(6))?;
    let signature = reader.bytes(destination.sig_type().signature_len())?;
    if expires < now {
        return Err(Error::Crypto("offline key has expired"));
    }
    destination.verify(signed, signature)?;
    Ok((kind, key))
}
