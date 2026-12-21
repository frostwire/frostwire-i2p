// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The SSU2 handshake without sockets, and the messages outside sessions.
//!
//! Alice, the [`Initiator`], sends Session Request (after a Token Request and Retry if she has no
//! token), reads Session Created, and sends Session Confirmed, cut into several packets when her
//! router info does not fit one. Bob, the [`Responder`], answers. Both end with the [`DataKeys`]
//! of the data phase. See <https://i2p.net/en/docs/specs/ssu2/>.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use zeroize::Zeroizing;

use super::blocks::{self, Block};
use super::header::{
    self, Header, LONG, SESSION_CONFIRMED, SESSION_CREATED, SESSION_REQUEST, SHORT, mask_id, mask_long,
    mask_rest, mask_short,
};
use crate::crypto::{Key, KeyPair, Noise, TAG_LEN, hkdf1, hkdf2, open, random, seal};
use crate::data::{Address, RouterInfo};
use crate::error::{Error, Result};

/// The Noise protocol name.
const PROTOCOL: &str = "Noise_XKchaobfse+hs1+hs2+hs3_25519_ChaChaPoly_SHA256";
/// How far apart two clocks may be, in seconds.
pub const MAX_SKEW: u32 = 120;
/// The largest UDP payload we send over IPv4 with a 1500-byte MTU.
pub const MAX_PACKET: usize = 1472;

/// The largest UDP payload we send over IPv6 with a 1500-byte MTU: its header is 20 bytes longer.
pub const MAX_PACKET_V6: usize = 1452;

/// The largest UDP payload for an address: what its MTU leaves after the IP and UDP headers, if
/// it publishes one, and never more than a 1500-byte MTU allows.
pub fn max_packet(at: std::net::SocketAddr, mtu: Option<usize>) -> usize {
    let (most, headers) = if at.is_ipv4() { (MAX_PACKET, 28) } else { (MAX_PACKET_V6, 48) };
    mtu.map_or(most, |mtu| mtu.saturating_sub(headers).min(most))
}
/// The most fragments of a Session Confirmed.
const MAX_FRAGMENTS: usize = 15;
/// The most padding in a handshake message.
const MAX_PADDING: usize = 16;

/// The keys of one direction of the data phase.
#[derive(Clone)]
pub struct DirectionKeys {
    /// Encrypts the payload.
    pub key: Key,
    /// Masks the connection ID: the receiver's intro key.
    pub k1: [u8; 32],
    /// Masks the rest of the header.
    pub k2: Key,
}

/// The keys of the data phase, ours to send and ours to receive.
#[derive(Clone)]
pub struct DataKeys {
    /// To send.
    pub send: DirectionKeys,
    /// To receive.
    pub receive: DirectionKeys,
}

/// What we must know of a router to dial it over SSU2.
#[derive(Clone, Copy, Debug)]
pub struct Peer {
    /// Its static key.
    pub static_key: [u8; 32],
    /// Its intro key.
    pub intro_key: [u8; 32],
}

impl Peer {
    /// The SSU2 keys of a router address, if it has them.
    pub fn of(address: &Address) -> Option<Self> {
        Some(Self { static_key: address.static_key()?, intro_key: address.intro_key()? })
    }
}

/// The data-phase keys from the chaining key at the end of the handshake.
fn split(noise: &Noise, alice: bool, ours: &[u8; 32], theirs: &[u8; 32]) -> DataKeys {
    let (ab, ba) = hkdf2(noise.chaining_key(), &[], "");
    let derive = |key: &Key, k1: &[u8; 32]| {
        let (key, k2) = hkdf2(key, &[], "HKDFSSU2DataKeys");
        DirectionKeys { key, k1: *k1, k2 }
    };
    let (ab, ba) =
        (derive(&ab, if alice { theirs } else { ours }), derive(&ba, if alice { ours } else { theirs }));
    if alice { DataKeys { send: ab, receive: ba } } else { DataKeys { send: ba, receive: ab } }
}

/// A random connection ID.
pub fn random_id() -> u64 {
    u64::from_be_bytes(random())
}

/// A payload with at least 8 bytes, the least a packet carries, and some random padding within
/// `room` bytes in all. A payload too short gets padding whatever the room.
pub fn with_padding(mut payload: Vec<u8>, room: usize) -> Vec<u8> {
    use crate::crypto::random_below;
    let free = room.saturating_sub(payload.len());
    let short = 8usize.saturating_sub(payload.len());
    if short == 0 {
        // Padding is optional: some of the time, and only where a block fits.
        if free < 3 || random_below(2) == 0 {
            return payload;
        }
        let most = free.saturating_sub(3).min(MAX_PADDING);
        Block::Padding(random_below(most.saturating_add(1))).write(&mut payload);
        return payload;
    }
    let least = short.saturating_sub(3);
    let most = free.saturating_sub(3).min(MAX_PADDING).max(least);
    let len = least.saturating_add(random_below(most.saturating_sub(least).saturating_add(1)));
    Block::Padding(len).write(&mut payload);
    payload
}

/// Seals a message outside the Noise handshake under `key` (an intro key) with the long header as
/// associated data and the packet number as nonce, then masks the header. Token Request, Retry,
/// Peer Test and Hole Punch are made so.
pub fn seal_long(header: &Header, key: &[u8; 32], payload: &[u8]) -> Result<Vec<u8>> {
    let bytes = header.long_bytes();
    let mut packet = bytes.to_vec();
    packet.extend_from_slice(&seal(key, u64::from(header.number), &bytes, payload));
    mask_short(&mut packet, key, key)?;
    mask_long(&mut packet, key, false)?;
    Ok(packet)
}

/// Opens what [`seal_long`] made. The connection ID must already be unmasked with `key`.
///
/// # Errors
/// If the packet is short, not of this network, or fails to decrypt.
pub fn open_long(packet: &mut [u8], key: &[u8; 32]) -> Result<(Header, Vec<Block>)> {
    mask_rest(packet, key)?;
    mask_long(packet, key, false)?;
    let header = Header::read_long(packet)?;
    if !header.is_ours() {
        return Err(Error::Invalid("SSU2 version or network"));
    }
    let (bytes, sealed) = packet.split_at_checked(LONG).ok_or(Error::Truncated)?;
    let payload = open(key, u64::from(header.number), bytes, sealed)?;
    Ok((header, blocks::read(&payload)?))
}

/// The time in a list of blocks, if any.
pub fn date_time(blocks: &[Block]) -> Option<u32> {
    blocks.iter().find_map(|block| match block {
        Block::DateTime(time) => Some(*time),
        _ => None,
    })
}

/// Whether a time is close enough to ours.
pub const fn fresh(theirs: u32, now: u32) -> bool {
    theirs.abs_diff(now) <= MAX_SKEW
}

/// Alice: the side that dials.
pub struct Initiator {
    /// Transcript and chaining key.
    noise: Noise,
    /// Our static key.
    ours: KeyPair,
    /// Our intro key.
    our_intro: [u8; 32],
    /// The router we dial.
    peer: Peer,
    /// Our connection ID: what Bob sends to.
    pub ours_id: u64,
    /// Bob's connection ID: what we send to.
    pub theirs_id: u64,
    /// Session Request as sent, for retransmission.
    pub request: Vec<u8>,
    /// Our ephemeral key, until Session Created is read.
    ephemeral: Option<KeyPair>,
    /// After Session Created: its key, and Bob's ephemeral key.
    created: Option<(Key, [u8; 32])>,
}

impl Initiator {
    /// A Token Request, to get a token from a router we have none of. Returns it with our and
    /// their connection IDs, to be kept for the Session Request.
    ///
    /// # Errors
    /// Never in practice: the packet is long enough.
    pub fn token_request(peer: &Peer, now: u32) -> Result<(Vec<u8>, u64, u64)> {
        let ours = random_id();
        Self::token_request_as(peer, ours, now).map(|(packet, theirs)| (packet, ours, theirs))
    }

    /// [`Initiator::token_request`] with the connection ID `ours`. Returns it with theirs.
    ///
    /// # Errors
    /// Never in practice: the packet is long enough.
    pub fn token_request_as(peer: &Peer, ours: u64, now: u32) -> Result<(Vec<u8>, u64)> {
        let theirs = random_id();
        let header = Header::long(header::TOKEN_REQUEST, theirs, u32::from_be_bytes(random()), ours, 0);
        let payload = with_padding(blocks::write(&[Block::DateTime(now)]), 64);
        Ok((seal_long(&header, &peer.intro_key, &payload)?, theirs))
    }

    /// Starts a handshake with `token` (0 without) and makes the Session Request to send. `ids`
    /// are the connection IDs (ours, theirs) of an earlier Token Request, if any. `extra` are
    /// blocks to send with it, such as a relay tag request.
    ///
    /// # Errors
    /// If the router's static key is no valid point.
    pub fn new(
        ours: &KeyPair,
        our_intro: &[u8; 32],
        peer: &Peer,
        token: u64,
        ids: Option<(u64, u64)>,
        now: u32,
        extra: &[Block],
    ) -> Result<Self> {
        let (ours_id, theirs_id) = ids.unwrap_or_else(|| (random_id(), random_id()));
        let header = Header::long(SESSION_REQUEST, theirs_id, u32::from_be_bytes(random()), ours_id, token);
        let mut plain = vec![Block::DateTime(now)];
        plain.extend_from_slice(extra);
        let payload = with_padding(blocks::write(&plain), 1100);

        let mut noise = Noise::new(PROTOCOL, &peer.static_key);
        let ephemeral = KeyPair::generate();
        let bytes = header.long_bytes();
        noise.mix_hash(&bytes);
        noise.mix_hash(ephemeral.public());
        let key = noise.mix_key(&*ephemeral.dh(&peer.static_key)?);
        let mut packet = bytes.to_vec();
        packet.extend_from_slice(ephemeral.public());
        packet.extend_from_slice(&noise.seal(&key, 0, &payload));
        mask_short(&mut packet, &peer.intro_key, &peer.intro_key)?;
        mask_long(&mut packet, &peer.intro_key, true)?;
        Ok(Self {
            noise,
            ours: ours.clone(),
            our_intro: *our_intro,
            peer: *peer,
            ours_id,
            theirs_id,
            request: packet,
            ephemeral: Some(ephemeral),
            created: None,
        })
    }

    /// Whether this packet, its connection ID unmasked with the router's intro key, looks like
    /// the Session Created of this handshake. Nothing is changed: a stray packet must not break
    /// the transcript.
    pub fn is_created(&self, packet: &[u8]) -> bool {
        let k2 = hkdf1(self.noise.chaining_key(), &[], "SessCreateHeader");
        let mut copy = packet.to_vec();
        // A Retry, masked with another key, reads here as a random type: the version and network
        // must match too.
        mask_rest(&mut copy, &k2).is_ok()
            && Header::read_short(&copy).is_ok_and(|header| {
                header.kind == SESSION_CREATED && header.is_ours() && header.destination == self.ours_id
            })
    }

    /// Reads Session Created, whose connection ID is already unmasked with the router's intro key,
    /// after [`Initiator::is_created`]. Returns its blocks: Bob's clock, our address as he sees it,
    /// perhaps a relay tag.
    ///
    /// # Errors
    /// If it fails to decrypt; then the handshake is over.
    pub fn read_created(&mut self, packet: &mut [u8]) -> Result<Vec<Block>> {
        let ephemeral = self.ephemeral.take().ok_or(Error::Invalid("unexpected Session Created"))?;
        let k2 = hkdf1(self.noise.chaining_key(), &[], "SessCreateHeader");
        mask_rest(packet, &k2)?;
        mask_long(packet, &k2, true)?;
        let header = Header::read_long(packet)?;
        if header.kind != SESSION_CREATED || !header.is_ours() || header.source != self.theirs_id {
            return Err(Error::Invalid("Session Created header"));
        }
        let theirs: [u8; 32] =
            packet.get(LONG..LONG + 32).and_then(|it| it.try_into().ok()).ok_or(Error::Truncated)?;
        let sealed = packet.get(LONG + 32..).ok_or(Error::Truncated)?;
        self.noise.mix_hash(packet.get(..LONG).ok_or(Error::Truncated)?);
        self.noise.mix_hash(&theirs);
        let key = self.noise.mix_key(&*ephemeral.dh(&theirs)?);
        let payload = self.noise.open(&key, 0, sealed)?;
        self.created = Some((key, theirs));
        blocks::read(&payload)
    }

    /// Makes Session Confirmed with our router info and `extra` blocks, cut into as many packets
    /// of at most `max_packet` bytes as it needs, and the keys of the data phase.
    ///
    /// # Errors
    /// Before Session Created, or if the router info needs more than 15 packets.
    pub fn confirm(
        mut self,
        info: &RouterInfo,
        extra: &[Block],
        max_packet: usize,
    ) -> Result<(Vec<Vec<u8>>, DataKeys)> {
        let (key, theirs) = self.created.take().ok_or(Error::Invalid("Session Created is missing"))?;
        let k2 = hkdf1(self.noise.chaining_key(), &[], "SessionConfirmed");
        let mut plain = vec![Block::RouterInfo { data: info.as_bytes().to_vec(), flood: false }];
        plain.extend_from_slice(extra);
        let mut payload = blocks::write(&plain);
        let room = max_packet.clamp(super::session::MIN_PACKET, MAX_PACKET).saturating_sub(SHORT);
        let sealed_len = |payload: usize| payload.saturating_add(32 + 2 * TAG_LEN);
        let total = sealed_len(payload.len());
        let count = total.div_ceil(room);
        let last = total.saturating_sub(count.saturating_sub(1).saturating_mul(room));
        if count > 1 && last < 24 {
            // The last fragment must hold at least 24 bytes.
            Block::Padding(24usize.saturating_sub(last)).write(&mut payload);
        } else if count == 1 {
            payload = with_padding(payload, room.saturating_sub(64));
        }
        let count = sealed_len(payload.len()).div_ceil(room);
        if count > MAX_FRAGMENTS {
            return Err(Error::Invalid("router info too large for Session Confirmed"));
        }
        let fragments = u8::try_from(count).map_err(|_| Error::Invalid("fragments"))?;
        let first = Header::short(SESSION_CONFIRMED, self.theirs_id, 0, [fragments, 0, 0]);
        self.noise.mix_hash(&first.short_bytes());
        let mut jumbo = self.noise.seal(&key, 1, self.ours.public());
        let key = self.noise.mix_key(&*self.ours.dh(&theirs)?);
        jumbo.extend_from_slice(&self.noise.seal(&key, 0, &payload));
        let mut packets = Vec::with_capacity(count);
        for (number, chunk) in (0u8..).zip(jumbo.chunks(room)) {
            let header =
                Header::short(SESSION_CONFIRMED, self.theirs_id, 0, [(number << 4) | fragments, 0, 0]);
            let mut packet = header.short_bytes().to_vec();
            packet.extend_from_slice(chunk);
            mask_short(&mut packet, &self.peer.intro_key, &k2)?;
            packets.push(packet);
        }
        Ok((packets, split(&self.noise, true, &self.our_intro, &self.peer.intro_key)))
    }
}

/// Bob: the side that answers.
pub struct Responder {
    /// Transcript and chaining key.
    noise: Noise,
    /// Our intro key.
    our_intro: [u8; 32],
    /// Alice's ephemeral key.
    theirs: [u8; 32],
    /// Our connection ID: what Alice sends to.
    pub ours_id: u64,
    /// Alice's connection ID: what we send to.
    pub theirs_id: u64,
    /// Our ephemeral key and the key of Session Created, once made.
    created: Option<(KeyPair, Key)>,
    /// Session Created as sent, for retransmission.
    pub reply: Vec<u8>,
    /// Masks the rest of the Session Confirmed headers.
    pub confirmed_k2: Option<Key>,
    /// The fragments of Session Confirmed received so far; the first keeps its header.
    fragments: Vec<Option<Vec<u8>>>,
}

impl Responder {
    /// Reads a Session Request whose header and ephemeral key are unmasked (the token has been
    /// checked). Returns the handshake and the request's blocks.
    ///
    /// # Errors
    /// If it fails to decrypt.
    pub fn accept(ours: &KeyPair, our_intro: &[u8; 32], packet: &[u8]) -> Result<(Self, Vec<Block>)> {
        let header = Header::read_long(packet)?;
        if header.kind != SESSION_REQUEST || !header.is_ours() || header.source == header.destination {
            return Err(Error::Invalid("Session Request header"));
        }
        let theirs: [u8; 32] =
            packet.get(LONG..LONG + 32).and_then(|it| it.try_into().ok()).ok_or(Error::Truncated)?;
        let mut noise = Noise::new(PROTOCOL, ours.public());
        noise.mix_hash(packet.get(..LONG).ok_or(Error::Truncated)?);
        noise.mix_hash(&theirs);
        let key = noise.mix_key(&*ours.dh(&theirs)?);
        let payload = noise.open(&key, 0, packet.get(LONG + 32..).ok_or(Error::Truncated)?)?;
        let blocks = blocks::read(&payload)?;
        let this = Self {
            noise,
            our_intro: *our_intro,
            theirs,
            ours_id: header.destination,
            theirs_id: header.source,
            created: None,
            reply: Vec::new(),
            confirmed_k2: None,
            fragments: Vec::new(),
        };
        Ok((this, blocks))
    }

    /// Makes Session Created: our clock, Alice's address as we see it, and `extra` blocks.
    ///
    /// # Errors
    /// If Alice's ephemeral key is no valid point.
    pub fn create(&mut self, alice: std::net::SocketAddr, now: u32, extra: &[Block]) -> Result<Vec<u8>> {
        let k2 = hkdf1(self.noise.chaining_key(), &[], "SessCreateHeader");
        let header =
            Header::long(SESSION_CREATED, self.theirs_id, u32::from_be_bytes(random()), self.ours_id, 0);
        let mut plain = vec![Block::DateTime(now), Block::Address(alice)];
        plain.extend_from_slice(extra);
        let payload = with_padding(blocks::write(&plain), 1100);
        let ephemeral = KeyPair::generate();
        let bytes = header.long_bytes();
        self.noise.mix_hash(&bytes);
        self.noise.mix_hash(ephemeral.public());
        let key = self.noise.mix_key(&*ephemeral.dh(&self.theirs)?);
        let mut packet = bytes.to_vec();
        packet.extend_from_slice(ephemeral.public());
        packet.extend_from_slice(&self.noise.seal(&key, 0, &payload));
        mask_short(&mut packet, &self.our_intro, &k2)?;
        mask_long(&mut packet, &k2, true)?;
        self.confirmed_k2 = Some(hkdf1(self.noise.chaining_key(), &[], "SessionConfirmed"));
        self.created = Some((ephemeral, key));
        self.reply.clone_from(&packet);
        Ok(packet)
    }

    /// Takes a packet of Session Confirmed whose connection ID is unmasked. Returns whether all
    /// fragments are in; a packet that is no fragment of it is refused and changes nothing.
    ///
    /// # Errors
    /// If the packet is no Session Confirmed of this session.
    pub fn add_fragment(&mut self, packet: &mut [u8]) -> Result<bool> {
        let k2 = self.confirmed_k2.as_ref().ok_or(Error::Invalid("no Session Created yet"))?;
        let header = peek(packet, k2).ok_or(Error::Truncated)?;
        let (number, count) = (usize::from(header.flags[0] >> 4), usize::from(header.flags[0] & 15));
        // As in Java I2P, packet number 0 too: a Session Request sent again, unmasked with the wrong
        // key, says Session Confirmed once in 256.
        let ours =
            header.kind == SESSION_CONFIRMED && header.number == 0 && header.destination == self.ours_id;
        if !ours || number >= count {
            return Err(Error::Invalid("not our Session Confirmed"));
        }
        if self.fragments.is_empty() {
            self.fragments.resize(count, None);
        }
        if self.fragments.len() != count {
            return Err(Error::Invalid("Session Confirmed fragment count"));
        }
        mask_rest(packet, k2)?;
        let kept = if number == 0 { &packet[..] } else { packet.get(SHORT..).ok_or(Error::Truncated)? };
        if let Some(slot) = self.fragments.get_mut(number) {
            *slot = Some(kept.to_vec());
        }
        Ok(self.fragments.iter().all(Option::is_some))
    }

    /// Reads Session Confirmed once [`Responder::add_fragment`] has all of it. Returns Alice's
    /// router info, the other blocks, and the keys of the data phase.
    ///
    /// # Errors
    /// If it fails to decrypt, or the router info is bad or does not hold Alice's keys.
    pub fn confirm(mut self) -> Result<(RouterInfo, Vec<Block>, DataKeys)> {
        let mut parts = std::mem::take(&mut self.fragments).into_iter();
        let whole = parts.next().flatten().ok_or(Error::Invalid("Session Confirmed is missing"))?;
        let (first, rest) = whole.split_at_checked(SHORT).ok_or(Error::Truncated)?;
        let mut jumbo = rest.to_vec();
        for part in parts {
            jumbo.extend_from_slice(&part.ok_or(Error::Invalid("Session Confirmed fragment missing"))?);
        }
        let (ephemeral, key) = self.created.take().ok_or(Error::Invalid("Session Created is missing"))?;
        self.noise.mix_hash(first);
        let (sealed_static, sealed) =
            jumbo.as_slice().split_at_checked(32 + TAG_LEN).ok_or(Error::Truncated)?;
        let alice: [u8; 32] = self
            .noise
            .open(&key, 1, sealed_static)?
            .try_into()
            .map_err(|_| Error::Invalid("static key length"))?;
        let key = self.noise.mix_key(&*ephemeral.dh(&alice)?);
        let payload = Zeroizing::new(self.noise.open(&key, 0, sealed)?);
        let mut blocks = blocks::read(&payload)?;
        let Some(Block::RouterInfo { data, .. }) = blocks.first().cloned() else {
            return Err(Error::Invalid("Session Confirmed without a router info"));
        };
        blocks.remove(0);
        let info = RouterInfo::parse(&data)?;
        let address = info
            .addresses()
            .iter()
            .find(|address| address.is_ssu2() && address.static_key() == Some(alice))
            .ok_or(Error::Invalid("router info without the SSU2 key it used"))?;
        let theirs = address.intro_key().ok_or(Error::Invalid("SSU2 address without an intro key"))?;
        let keys = split(&self.noise, false, &self.our_intro, &theirs);
        Ok((info, blocks, keys))
    }
}

/// Makes a Retry for a Session or Token Request with this header: a token, or 0 and a
/// termination reason to refuse.
///
/// # Errors
/// Never in practice.
pub fn retry(
    request: &Header,
    our_intro: &[u8; 32],
    token: u64,
    alice: std::net::SocketAddr,
    now: u32,
    refusal: Option<u8>,
) -> Result<Vec<u8>> {
    let header =
        Header::long(header::RETRY, request.source, u32::from_be_bytes(random()), request.destination, token);
    let mut plain = vec![Block::DateTime(now), Block::Address(alice)];
    if let Some(reason) = refusal {
        plain.push(Block::Termination { received: 0, reason });
    }
    seal_long(&header, our_intro, &with_padding(blocks::write(&plain), 64))
}

/// Reads the header of a packet whose connection ID was unmasked with `k1`, as far as the
/// message type, without changing the packet.
pub fn peek(packet: &[u8], k2: &[u8; 32]) -> Option<Header> {
    let mut copy = packet.get(..)?.to_vec();
    mask_rest(&mut copy, k2).ok()?;
    Header::read_short(&copy).ok()
}

/// Unmasks the rest of a Session Request whose connection ID is unmasked: header and ephemeral
/// key, with our intro key. Returns the header.
///
/// # Errors
/// If the packet is too short.
pub fn unmask_request(packet: &mut [u8], our_intro: &[u8; 32]) -> Result<Header> {
    mask_rest(packet, our_intro)?;
    mask_long(packet, our_intro, true)?;
    Header::read_long(packet)
}

/// Unmasks the connection ID of a packet with `k1` (an intro key) and returns it.
///
/// # Errors
/// If the packet is too short.
pub fn connection_id(packet: &mut [u8], k1: &[u8; 32]) -> Result<u64> {
    mask_id(packet, k1)?;
    Ok(Header::read_short(packet)?.destination)
}
