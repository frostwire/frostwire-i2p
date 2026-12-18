// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! I2NP: the messages routers exchange, inside transports, tunnels and garlic.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::io::Read as _;

use crate::crypto::sha256;
use crate::data::{Hash, RouterInfo};
use crate::error::{Error, Result};
use crate::wire::{Put, Reader};

/// Length of the payload of a tunnel data message: IV and encrypted data.
pub const TUNNEL_DATA_LEN: usize = 1024;
/// Length of a short build record.
pub const SHORT_RECORD_LEN: usize = 218;
/// The most build records a message may carry.
const MAX_RECORDS: u8 = 8;
/// The most peers a lookup may exclude and a search reply may name.
const MAX_EXCLUDED: u16 = 512;
/// The largest RouterInfo we accept after decompression. Real ones stay under 4 KiB.
const MAX_ROUTER_INFO: u64 = 16 * 1024;
/// gzip header that hides who compressed (no time, OS 255), as the Java router writes it.
const GZIP_OS_UNKNOWN: u8 = 255;

/// Type number of a DatabaseStore message.
const STORE: u8 = 1;
/// Type number of a DatabaseLookup message.
const LOOKUP: u8 = 2;
/// Type number of a DatabaseSearchReply message.
const SEARCH_REPLY: u8 = 3;
/// Type number of a DeliveryStatus message.
const DELIVERY_STATUS: u8 = 10;
/// Type number of a Garlic message.
const GARLIC: u8 = 11;
/// Type number of a TunnelData message.
const TUNNEL_DATA: u8 = 18;
/// Type number of a TunnelGateway message.
const TUNNEL_GATEWAY: u8 = 19;
/// Type number of a Data message.
const DATA: u8 = 20;
/// Type number of a ShortTunnelBuild message.
const SHORT_BUILD: u8 = 25;
/// Type number of an OutboundTunnelBuildReply message.
const BUILD_REPLY: u8 = 26;

/// One encrypted build record.
pub type ShortRecord = [u8; SHORT_RECORD_LEN];

/// An I2NP message with its header.
#[derive(Debug, Clone)]
pub struct Message {
    /// Random identifier; builds and acknowledgements match on it.
    pub id: u32,
    /// When to drop it, in milliseconds since the epoch.
    pub expires: u64,
    /// What it says.
    pub body: Body,
}

/// The message types this router understands.
#[derive(Debug, Clone)]
pub enum Body {
    /// A NetDB entry: an answer, or something to keep.
    Store(Store),
    /// A question to a floodfill.
    Lookup(Lookup),
    /// "Not here, ask these".
    SearchReply {
        /// What was looked up.
        key: Hash,
        /// Who may know.
        peers: Vec<Hash>,
        /// Who answered. Not authenticated.
        from: Hash,
    },
    /// An acknowledgement.
    DeliveryStatus {
        /// The identifier being acknowledged.
        id: u32,
        /// When, in milliseconds since the epoch.
        time: u64,
    },
    /// End-to-end encrypted cloves.
    Garlic(Vec<u8>),
    /// One fixed-size cell moving through a tunnel.
    TunnelData {
        /// The tunnel at the receiver.
        tunnel: u32,
        /// IV and encrypted data.
        data: Box<[u8; TUNNEL_DATA_LEN]>,
    },
    /// A message for the gateway of a tunnel to send down it.
    TunnelGateway {
        /// The tunnel at the receiver.
        tunnel: u32,
        /// A whole I2NP message with its standard header.
        inner: Vec<u8>,
    },
    /// Application data for a destination.
    Data(Vec<u8>),
    /// A request to build a tunnel.
    ShortBuild(Vec<ShortRecord>),
    /// The answers of the hops of an outbound tunnel.
    BuildReply(Vec<ShortRecord>),
    /// A type we do not handle, by number.
    Other(u8),
    /// A message passed on for others without being read: its type number and payload.
    Opaque(u8, Vec<u8>),
}

/// The payload of a [`Store`].
#[derive(Debug, Clone)]
pub enum Entry {
    /// A router info, still compressed.
    Router(Vec<u8>),
    /// A LeaseSet2, unparsed.
    LeaseSet(Vec<u8>),
    /// Another kind of entry (old, encrypted or meta lease sets), by type.
    Other(u8),
}

/// A DatabaseStore message.
#[derive(Debug, Clone)]
pub struct Store {
    /// The hash of the router or destination.
    pub key: Hash,
    /// When set, the receiver acknowledges with this ID, through this tunnel at this gateway.
    pub reply: Option<(u32, u32, Hash)>,
    /// What to store.
    pub entry: Entry,
}

/// What a lookup is after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupKind {
    /// Anything under the key. Deprecated.
    Any,
    /// A lease set.
    LeaseSet,
    /// A router info.
    Router,
    /// Routers near the key, to learn more of the network.
    Explore,
}

/// A DatabaseLookup message.
#[derive(Debug, Clone)]
pub struct Lookup {
    /// What to find.
    pub key: Hash,
    /// Where the answer goes: a router, and a tunnel there unless it goes to the router itself.
    pub reply_to: (Hash, Option<u32>),
    /// What kind of entry.
    pub kind: LookupKind,
    /// Peers already asked.
    pub excluded: Vec<Hash>,
    /// Key and tag to encrypt the answer with.
    pub encrypt: Option<([u8; 32], [u8; 8])>,
}

impl Message {
    /// A message with a random ID.
    pub fn new(expires: u64, body: Body) -> Self {
        Self { id: crate::crypto::random_id(), expires, body }
    }

    /// Encodes with the 16-byte header that tunnels use.
    pub fn to_standard(&self) -> Vec<u8> {
        let (kind, payload) = self.body.encode();
        let mut out = Vec::with_capacity(payload.len().saturating_add(16));
        out.put_u8(kind);
        out.put_u32(self.id);
        out.put_u64(self.expires);
        out.put_len16(payload.len());
        out.put_u8(checksum(&payload));
        out.put(&payload);
        out
    }

    /// Encodes with the 9-byte header that NTCP2 and garlic cloves use.
    pub fn to_short(&self) -> Vec<u8> {
        let (kind, payload) = self.body.encode();
        let mut out = Vec::with_capacity(payload.len().saturating_add(9));
        out.put_u8(kind);
        out.put_u32(self.id);
        out.put_u32(seconds(self.expires));
        out.put(&payload);
        out
    }

    /// Parses a message with the 16-byte header.
    pub fn from_standard(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let kind = reader.u8()?;
        let id = reader.u32()?;
        let expires = reader.u64()?;
        let len = usize::from(reader.u16()?);
        let check = reader.u8()?;
        let payload = reader.bytes(len)?;
        if checksum(payload) != check {
            return Err(Error::Invalid("I2NP checksum"));
        }
        Ok(Self { id, expires, body: Body::decode(kind, payload)? })
    }

    /// Checks a message with the 16-byte header without reading its payload, which is kept as it
    /// is ([`Body::Opaque`]). For messages that we pass on to others.
    pub fn opaque_from_standard(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let kind = reader.u8()?;
        let id = reader.u32()?;
        let expires = reader.u64()?;
        let len = usize::from(reader.u16()?);
        let check = reader.u8()?;
        let payload = reader.bytes(len)?;
        if checksum(payload) != check {
            return Err(Error::Invalid("I2NP checksum"));
        }
        Ok(Self { id, expires, body: Body::Opaque(kind, payload.to_vec()) })
    }

    /// Parses a message with the 9-byte header.
    pub fn from_short(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let kind = reader.u8()?;
        let id = reader.u32()?;
        let expires = u64::from(reader.u32()?).saturating_mul(1000);
        Ok(Self { id, expires, body: Body::decode(kind, reader.take_rest())? })
    }
}

/// First byte of SHA-256, the header's checksum.
fn checksum(payload: &[u8]) -> u8 {
    let [first, ..] = sha256(&[payload]);
    first
}

/// Milliseconds to whole seconds, for 32-bit timestamps.
pub fn seconds(ms: u64) -> u32 {
    u32::try_from(ms / 1000).unwrap_or(u32::MAX)
}

impl Body {
    /// The type number and the payload.
    fn encode(&self) -> (u8, Vec<u8>) {
        let mut out = Vec::new();
        let kind = match self {
            Self::Store(store) => {
                store.write(&mut out);
                STORE
            }
            Self::Lookup(lookup) => {
                lookup.write(&mut out);
                LOOKUP
            }
            Self::SearchReply { key, peers, from } => {
                out.put(&key.0);
                let peers = peers.get(..255).unwrap_or(peers);
                out.put_u8(u8::try_from(peers.len()).unwrap_or(u8::MAX));
                for peer in peers {
                    out.put(&peer.0);
                }
                out.put(&from.0);
                SEARCH_REPLY
            }
            Self::DeliveryStatus { id, time } => {
                out.put_u32(*id);
                out.put_u64(*time);
                DELIVERY_STATUS
            }
            Self::Garlic(data) => {
                put_with_len32(&mut out, data);
                GARLIC
            }
            Self::TunnelData { tunnel, data } => {
                out.put_u32(*tunnel);
                out.put(data.as_slice());
                TUNNEL_DATA
            }
            Self::TunnelGateway { tunnel, inner } => {
                out.put_u32(*tunnel);
                out.put_len16(inner.len());
                out.put(inner);
                TUNNEL_GATEWAY
            }
            Self::Data(data) => {
                put_with_len32(&mut out, data);
                DATA
            }
            Self::ShortBuild(records) => {
                write_records(&mut out, records);
                SHORT_BUILD
            }
            Self::BuildReply(records) => {
                write_records(&mut out, records);
                BUILD_REPLY
            }
            Self::Other(kind) => *kind,
            Self::Opaque(kind, payload) => {
                out.put(payload);
                *kind
            }
        };
        (kind, out)
    }

    /// Parses a payload of a known type number.
    fn decode(kind: u8, payload: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(payload);
        Ok(match kind {
            STORE => Self::Store(Store::read(&mut reader)?),
            LOOKUP => Self::Lookup(Lookup::read(&mut reader)?),
            SEARCH_REPLY => {
                let key = Hash(reader.array()?);
                let count = reader.u8()?;
                let peers = (0..count).map(|_| reader.array().map(Hash)).collect::<Result<_>>()?;
                Self::SearchReply { key, peers, from: Hash(reader.array()?) }
            }
            DELIVERY_STATUS => Self::DeliveryStatus { id: reader.u32()?, time: reader.u64()? },
            GARLIC => Self::Garlic(read_with_len32(&mut reader)?),
            TUNNEL_DATA => Self::TunnelData { tunnel: reader.u32()?, data: Box::new(reader.array()?) },
            TUNNEL_GATEWAY => {
                let tunnel = reader.u32()?;
                let len = usize::from(reader.u16()?);
                Self::TunnelGateway { tunnel, inner: reader.bytes(len)?.to_vec() }
            }
            DATA => Self::Data(read_with_len32(&mut reader)?),
            SHORT_BUILD => Self::ShortBuild(read_records(&mut reader)?),
            BUILD_REPLY => Self::BuildReply(read_records(&mut reader)?),
            other => Self::Other(other),
        })
    }
}

/// Writes a four-byte length and the data.
fn put_with_len32(out: &mut Vec<u8>, data: &[u8]) {
    out.put_u32(u32::try_from(data.len()).unwrap_or(u32::MAX));
    out.put(data);
}

/// Reads a four-byte length and that much data. The copy is bounded by the message itself.
fn read_with_len32(reader: &mut Reader<'_>) -> Result<Vec<u8>> {
    let len = usize::try_from(reader.u32()?).map_err(|_| Error::Truncated)?;
    Ok(reader.bytes(len)?.to_vec())
}

/// Writes a record count and the records.
fn write_records(out: &mut Vec<u8>, records: &[ShortRecord]) {
    out.put_u8(u8::try_from(records.len()).unwrap_or(u8::MAX));
    for record in records {
        out.put(record);
    }
}

/// Reads a record count and the records.
fn read_records(reader: &mut Reader<'_>) -> Result<Vec<ShortRecord>> {
    let count = reader.u8()?;
    if count == 0 || count > MAX_RECORDS {
        return Err(Error::Invalid("number of build records"));
    }
    (0..count).map(|_| reader.array()).collect()
}

impl Store {
    /// Compresses a router info into a store message.
    pub fn router(info: &RouterInfo, reply: Option<(u32, u32, Hash)>) -> Result<Self> {
        let packed = gzip(info.as_bytes())?;
        Ok(Self { key: info.hash(), reply, entry: Entry::Router(packed) })
    }

    /// Writes the payload.
    fn write(&self, out: &mut Vec<u8>) {
        out.put(&self.key.0);
        out.put_u8(match &self.entry {
            Entry::Router(_) => 0,
            Entry::LeaseSet(_) => crate::data::LS2,
            Entry::Other(kind) => *kind,
        });
        match self.reply {
            Some((token, tunnel, gateway)) => {
                out.put_u32(token);
                out.put_u32(tunnel);
                out.put(&gateway.0);
            }
            None => out.put_u32(0),
        }
        match &self.entry {
            Entry::Router(packed) => {
                out.put_len16(packed.len());
                out.put(packed);
            }
            Entry::LeaseSet(raw) => out.put(raw),
            Entry::Other(_) => {}
        }
    }

    /// Reads the payload.
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let key = Hash(reader.array()?);
        let kind = reader.u8()? & 0x0f;
        let token = reader.u32()?;
        let reply = if token == 0 { None } else { Some((token, reader.u32()?, Hash(reader.array()?))) };
        let entry = match kind {
            0 => {
                let len = usize::from(reader.u16()?);
                Entry::Router(reader.bytes(len)?.to_vec())
            }
            crate::data::LS2 => Entry::LeaseSet(reader.take_rest().to_vec()),
            other => Entry::Other(other),
        };
        Ok(Self { key, reply, entry })
    }
}

/// Compresses the way the Java router does, so that the header does not tell routers apart.
pub fn gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder =
        flate2::GzBuilder::new().operating_system(GZIP_OS_UNKNOWN).read(data, flate2::Compression::best());
    let mut out = Vec::new();
    encoder.read_to_end(&mut out)?;
    Ok(out)
}

/// Decompresses at most `limit` bytes; anything longer is an error, not a truncation.
pub fn gunzip(data: &[u8], limit: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(data)
        .take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| Error::Invalid("gzip data"))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > limit {
        return Err(Error::Invalid("compressed data is too large"));
    }
    Ok(out)
}

/// Decompresses, parses and verifies the router info of a store message.
pub fn unpack_router(packed: &[u8]) -> Result<RouterInfo> {
    RouterInfo::parse(&gunzip(packed, MAX_ROUTER_INFO)?)
}

impl Lookup {
    /// Writes the payload.
    fn write(&self, out: &mut Vec<u8>) {
        out.put(&self.key.0);
        let (to, tunnel) = self.reply_to;
        out.put(&to.0);
        let kind = match self.kind {
            LookupKind::Any => 0,
            LookupKind::LeaseSet => 0x04,
            LookupKind::Router => 0x08,
            LookupKind::Explore => 0x0c,
        };
        let encrypted = if self.encrypt.is_some() { 0x10 } else { 0 };
        out.put_u8(kind | encrypted | u8::from(tunnel.is_some()));
        if let Some(tunnel) = tunnel {
            out.put_u32(tunnel);
        }
        out.put_len16(self.excluded.len());
        for peer in &self.excluded {
            out.put(&peer.0);
        }
        if let Some((key, tag)) = &self.encrypt {
            out.put(key);
            out.put_u8(1);
            out.put(tag);
        }
    }

    /// Reads the payload. A floodfill needs this; we only use it to test what we send.
    fn read(reader: &mut Reader<'_>) -> Result<Self> {
        let key = Hash(reader.array()?);
        let to = Hash(reader.array()?);
        let flags = reader.u8()?;
        let tunnel = if flags & 1 != 0 { Some(reader.u32()?) } else { None };
        let count = reader.u16()?;
        if count > MAX_EXCLUDED {
            return Err(Error::Invalid("too many excluded peers"));
        }
        let excluded = (0..count).map(|_| reader.array().map(Hash)).collect::<Result<_>>()?;
        let encrypt = match flags & 0x12 {
            0 => None,
            0x10 => {
                let key = reader.array()?;
                if reader.u8()? != 1 {
                    return Err(Error::Invalid("number of reply tags"));
                }
                Some((key, reader.array()?))
            }
            _ => return Err(Error::Unsupported("reply encryption")),
        };
        let kind = match flags & 0x0c {
            0 => LookupKind::Any,
            0x04 => LookupKind::LeaseSet,
            0x08 => LookupKind::Router,
            _ => LookupKind::Explore,
        };
        Ok(Self { key, reply_to: (to, tunnel), kind, excluded, encrypt })
    }
}
