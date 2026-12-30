// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! NTCP2 without the sockets: the Noise XK handshake from both sides, and the framed data phase.
//!
//! See <https://i2p.net/en/docs/specs/ntcp2/>. [`Initiator`] makes message 1, reads message 2 and
//! makes message 3; [`Initiator::finish`] then yields a [`Sealer`] and an [`Opener`].
//! [`Responder`] is the other side.

use std::hash::Hasher as _;

use siphasher::sip::SipHasher24;
use zeroize::Zeroize;

use crate::crypto::{
    AesCbc, Key, KeyPair, Noise, TAG_LEN, hkdf1, hkdf2, random_below, random_fill, seal_in_place,
};
use crate::data::{Address, Hash, RouterInfo};
use crate::error::{Error, Result};
use crate::i2np::Message;
use crate::wire::{Put, Reader};

/// The network ID of the public I2P network.
pub const NETWORK_ID: u8 = 2;
/// Length of message 1 and of message 2 without their padding.
pub const FIXED_LEN: usize = 64;
/// The most padding we add to message 1.
const MAX_PADDING1: usize = 64;
/// The most padding we accept in messages 1 and 2 (the limit of the hybrid variants, used by newer
/// routers).
const MAX_THEIR_PADDING: usize = 1024;
/// The sealed static key that message 3 starts with.
const SEALED_KEY: usize = 32 + TAG_LEN;
/// The largest second part of message 3. A router info has at most about 3 KB.
const MAX_INTRODUCTION: usize = 16 * 1024;
/// The most padding in one data frame of ours.
const MAX_FRAME_PADDING: usize = 64;
/// How far apart two clocks may be, in seconds.
pub const MAX_SKEW: u32 = 60;
/// The Noise protocol name.
const PROTOCOL: &str = "Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256";
/// The largest frame, MAC included.
const MAX_FRAME: usize = 65_535;

/// Block type: the sender's clock.
const DATE_TIME: u8 = 0;
/// Block type: padding and dummy traffic options.
const OPTIONS: u8 = 1;
/// Block type: a router info.
const ROUTER_INFO: u8 = 2;
/// Block type: an I2NP message.
const I2NP: u8 = 3;
/// Block type: goodbye.
const TERMINATION: u8 = 4;
/// Block type: padding.
const PADDING: u8 = 254;

/// Something inside a data frame.
#[derive(Debug)]
pub enum Block {
    /// The sender's clock, in seconds since the epoch.
    DateTime(u32),
    /// The sender's current router info, unparsed.
    RouterInfo(Vec<u8>),
    /// A message.
    I2np(Message),
    /// The sender closes the link, for this reason.
    Termination(u8),
}

/// What an initiator must know about the router it dials.
#[derive(Debug, Clone)]
pub struct Peer {
    /// Its hash, which keys the obfuscation of the ephemeral keys.
    pub hash: Hash,
    /// Its NTCP2 static key.
    pub static_key: [u8; 32],
    /// Its published IV.
    pub iv: [u8; 16],
}

/// The dialing side of a handshake.
pub struct Initiator {
    /// Transcript and chaining key.
    noise: Noise,
    /// Our static key.
    ours: KeyPair,
    /// Our ephemeral key.
    ephemeral: KeyPair,
    /// AES-CBC state continues from message 1 to message 2.
    obfuscation: (AesCbc, [u8; 16]),
    /// What message 3 carries: our router info and some padding.
    payload: Vec<u8>,
    /// After message 2: its key, Bob's ephemeral key and the padding still to read.
    reply: Option<(Key, [u8; 32], usize)>,
}

/// Appends random handshake padding and includes it in the transcript.
fn pad_handshake(message: &mut Vec<u8>, noise: &mut Noise, len: usize) -> Result<()> {
    if len != 0 {
        let start = message.len();
        message.resize(start.checked_add(len).ok_or(Error::Invalid("NTCP2 padding length"))?, 0);
        let padding = message.get_mut(start..).ok_or(Error::Truncated)?;
        random_fill(padding);
        noise.mix_hash(padding);
    }
    Ok(())
}

impl Initiator {
    /// Starts a handshake and returns message 1. `now` is in seconds since the epoch.
    pub fn new(ours: &KeyPair, info: &RouterInfo, peer: &Peer, now: u32) -> Result<(Self, Vec<u8>)> {
        let mut payload = Vec::with_capacity(info.as_bytes().len().saturating_add(80));
        put_router_info(&mut payload, info)?;
        put_padding(&mut payload, random_below(MAX_FRAME_PADDING));

        let mut noise = Noise::new(PROTOCOL, &peer.static_key);
        let ephemeral = KeyPair::generate();
        noise.mix_hash(ephemeral.public());
        let key = noise.mix_key(&*ephemeral.dh(&peer.static_key)?);

        let padding = random_below(MAX_PADDING1);
        let mut options = Vec::with_capacity(16);
        options.put_u8(NETWORK_ID);
        options.put_u8(2); // Protocol version.
        options.put_len16(padding);
        options.put_len16(payload.len().checked_add(TAG_LEN).ok_or(Error::Invalid("frame is too large"))?);
        options.put_u16(0);
        options.put_u32(now);
        options.put_u32(0);

        let mut message = ephemeral.public().to_vec();
        let cipher = AesCbc::new(&peer.hash.0);
        cipher.encrypt(&peer.iv, &mut message);
        let iv = *message.last_chunk().ok_or(Error::Truncated)?;
        message.put(&noise.seal(&key, 0, &options));
        pad_handshake(&mut message, &mut noise, padding)?;
        let this =
            Self { noise, ours: ours.clone(), ephemeral, obfuscation: (cipher, iv), payload, reply: None };
        Ok((this, message))
    }

    /// Reads message 2 up to its padding. Returns Bob's clock (seconds since the epoch) and how
    /// many bytes of padding follow.
    pub fn read_reply(&mut self, message: &[u8; FIXED_LEN]) -> Result<(u32, usize)> {
        let mut theirs = [0; 32];
        theirs.copy_from_slice(&message[..32]);
        self.obfuscation.0.decrypt(&self.obfuscation.1, &mut theirs);
        self.noise.mix_hash(&theirs);
        let key = self.noise.mix_key(&*self.ephemeral.dh(&theirs)?);
        let options = self.noise.open(&key, 0, &message[32..])?;
        let mut reader = Reader::new(&options);
        reader.u16()?;
        let padding = usize::from(reader.u16()?);
        reader.u32()?;
        let time = reader.u32()?;
        if padding > MAX_THEIR_PADDING {
            return Err(Error::Invalid("too much NTCP2 padding"));
        }
        self.reply = Some((key, theirs, padding));
        Ok((time, padding))
    }

    /// Takes the padding of message 2; returns message 3 and the two halves of the link.
    pub fn finish(mut self, padding: &[u8]) -> Result<(Vec<u8>, Sealer, Opener)> {
        let (key, theirs, expected) = self.reply.take().ok_or(Error::Invalid("message 2 is missing"))?;
        if padding.len() != expected {
            return Err(Error::Invalid("NTCP2 padding length"));
        }
        if !padding.is_empty() {
            self.noise.mix_hash(padding);
        }
        let mut message = self.noise.seal(&key, 1, self.ours.public());
        let key = self.noise.mix_key(&*self.ours.dh(&theirs)?);
        message.put(&self.noise.seal(&key, 0, &self.payload));
        let (ab, ba) = split(&self.noise);
        Ok((message, Sealer(ab), Opener(ba)))
    }
}

/// The answering side of a handshake.
pub struct Responder {
    /// Transcript and chaining key.
    noise: Noise,
    /// Our ephemeral key.
    ephemeral: KeyPair,
    /// The dialer's ephemeral key.
    theirs: [u8; 32],
    /// AES-CBC state continues from message 1 to message 2.
    obfuscation: (AesCbc, [u8; 16]),
    /// Padding of message 1 still to read.
    padding: usize,
    /// Length of the second part of message 3.
    introduction: usize,
    /// The key of message 2 and of the first part of message 3; none before message 2.
    key: Option<Key>,
}

impl Responder {
    /// Reads message 1 up to its padding. `us` is our hash, `iv` the one we publish, and `now` is
    /// in seconds since the epoch. Whoever does not know our keys fails here, and must not get an
    /// answer.
    pub fn new(
        ours: &KeyPair,
        us: &Hash,
        iv: &[u8; 16],
        message: &[u8; FIXED_LEN],
        now: u32,
    ) -> Result<Self> {
        let mut theirs = [0; 32];
        theirs.copy_from_slice(&message[..32]);
        let mut next_iv = [0; 16];
        next_iv.copy_from_slice(&message[16..32]);
        let cipher = AesCbc::new(&us.0);
        cipher.decrypt(iv, &mut theirs);
        let mut noise = Noise::new(PROTOCOL, ours.public());
        noise.mix_hash(&theirs);
        let key = noise.mix_key(&*ours.dh(&theirs)?);
        let options = noise.open(&key, 0, &message[32..])?;
        let mut reader = Reader::new(&options);
        if reader.u8()? != NETWORK_ID || reader.u8()? != 2 {
            return Err(Error::Invalid("another network or protocol version"));
        }
        let padding = usize::from(reader.u16()?);
        let introduction = usize::from(reader.u16()?);
        reader.u16()?;
        if reader.u32()?.abs_diff(now) > MAX_SKEW {
            return Err(Error::Invalid("the dialer's clock is off"));
        }
        if padding > MAX_THEIR_PADDING || !(TAG_LEN..=MAX_INTRODUCTION).contains(&introduction) {
            return Err(Error::Invalid("NTCP2 message lengths"));
        }
        let (ephemeral, obfuscation) = (KeyPair::generate(), (cipher, next_iv));
        Ok(Self { noise, ephemeral, theirs, obfuscation, padding, introduction, key: None })
    }

    /// How many bytes of padding follow message 1.
    pub const fn padding(&self) -> usize {
        self.padding
    }

    /// Takes the padding of message 1 and returns message 2.
    pub fn reply(&mut self, padding: &[u8], now: u32) -> Result<Vec<u8>> {
        if padding.len() != self.padding || self.key.is_some() {
            return Err(Error::Invalid("NTCP2 padding length"));
        }
        if !padding.is_empty() {
            self.noise.mix_hash(padding);
        }
        self.noise.mix_hash(self.ephemeral.public());
        let key = self.noise.mix_key(&*self.ephemeral.dh(&self.theirs)?);
        let ours = random_below(MAX_PADDING1);
        let mut options = Vec::with_capacity(16);
        options.put_u16(0);
        options.put_len16(ours);
        options.put_u32(0);
        options.put_u32(now);
        options.put_u32(0);
        let mut message = self.ephemeral.public().to_vec();
        self.obfuscation.0.encrypt(&self.obfuscation.1, &mut message);
        message.put(&self.noise.seal(&key, 0, &options));
        pad_handshake(&mut message, &mut self.noise, ours)?;
        self.key = Some(key);
        Ok(message)
    }

    /// The length of message 3.
    pub const fn message3_len(&self) -> usize {
        SEALED_KEY.saturating_add(self.introduction)
    }

    /// Reads message 3; returns who dialed and the two halves of the link.
    ///
    /// The router info must publish the static key that the dialer proved to have. Otherwise anyone
    /// could claim to be any router, as router infos are public.
    pub fn finish(mut self, message: &[u8]) -> Result<(RouterInfo, Sealer, Opener)> {
        let key = self.key.take().ok_or(Error::Invalid("message 2 was not sent"))?;
        if message.len() != self.message3_len() {
            return Err(Error::Truncated);
        }
        let (sealed_key, introduction) = message.split_at(SEALED_KEY);
        let alice: [u8; 32] =
            self.noise.open(&key, 1, sealed_key)?.try_into().map_err(|_| Error::Truncated)?;
        let key = self.noise.mix_key(&*self.ephemeral.dh(&alice)?);
        let blocks = read_blocks(&self.noise.open(&key, 0, introduction)?)?;
        let Some(Block::RouterInfo(raw)) = blocks.into_iter().next() else {
            return Err(Error::Invalid("message 3 without a router info"));
        };
        let info = RouterInfo::parse(&raw)?;
        let ours =
            |address: &Address| address.style.starts_with("NTCP") && address.static_key() == Some(alice);
        if info.options().get("netId") != Some("2") || !info.addresses().iter().any(ours) {
            return Err(Error::Crypto("the router info belongs to somebody else"));
        }
        let (ab, ba) = split(&self.noise);
        Ok((info, Sealer(ba), Opener(ab)))
    }
}

/// Derives the keys of the data phase: Alice to Bob, then Bob to Alice.
pub fn split(noise: &Noise) -> (FrameKeys, FrameKeys) {
    let (key_ab, key_ba) = hkdf2(noise.chaining_key(), &[], "");
    let ask = hkdf1(noise.chaining_key(), &[], "ask");
    let sip = hkdf1(&ask, &[noise.hash().as_slice(), b"siphash"].concat(), "");
    let (sip_ab, sip_ba) = hkdf2(&sip, &[], "");
    (FrameKeys::new(key_ab, &sip_ab), FrameKeys::new(key_ba, &sip_ba))
}

/// The keys of one direction of a link.
pub struct FrameKeys {
    /// Encrypts the frames.
    key: Key,
    /// Counts the frames.
    counter: u64,
    /// Keys of the generator that hides the frame lengths.
    sip: (u64, u64),
    /// Its running value.
    iv: u64,
}

impl Drop for FrameKeys {
    fn drop(&mut self) {
        self.sip.0.zeroize();
        self.sip.1.zeroize();
    }
}

impl FrameKeys {
    /// Splits the SipHash material into two keys and an IV.
    fn new(key: Key, sip: &[u8; 32]) -> Self {
        let word = |bytes: &[u8]| {
            let mut buf = [0; 8];
            buf.copy_from_slice(bytes);
            u64::from_le_bytes(buf)
        };
        Self { key, counter: 0, sip: (word(&sip[..8]), word(&sip[8..16])), iv: word(&sip[16..24]) }
    }

    /// Hides or reveals the next frame length.
    fn mask(&mut self, len: [u8; 2]) -> [u8; 2] {
        let mut hasher = SipHasher24::new_with_keys(self.sip.0, self.sip.1);
        hasher.write(&self.iv.to_le_bytes());
        self.iv = hasher.finish();
        let [low, high, ..] = self.iv.to_le_bytes();
        // The length is big-endian, the mask is the generator's low 16 bits: they meet as integers.
        [len[0] ^ high, len[1] ^ low]
    }

    /// The nonce of the next frame.
    fn next(&mut self) -> Result<u64> {
        let counter = self.counter;
        self.counter = counter.checked_add(1).ok_or(Error::Crypto("link nonces are used up"))?;
        Ok(counter)
    }
}

/// The sending half of a link.
pub struct Sealer(pub FrameKeys);

impl Sealer {
    /// Encrypts a payload of whole blocks into a frame with its length.
    fn seal(&mut self, mut blocks: Vec<u8>) -> Result<Vec<u8>> {
        // `blocks` starts with two spare bytes for the length.
        let len = blocks
            .len()
            .checked_sub(2)
            .ok_or(Error::Invalid("frame length"))?
            .checked_add(TAG_LEN)
            .ok_or(Error::Invalid("frame is too large"))?;
        let len = u16::try_from(len).map_err(|_| Error::Invalid("frame is too large"))?;
        let counter = self.0.next()?;
        seal_in_place(&self.0.key, counter, &[], &mut blocks, 2);
        *blocks.first_chunk_mut().ok_or(Error::Truncated)? = self.0.mask(len.to_be_bytes());
        Ok(blocks)
    }

    /// A frame with an already encoded I2NP message (9-byte header).
    pub fn message(&mut self, short: &[u8]) -> Result<Vec<u8>> {
        let mut blocks = Vec::with_capacity(short.len().saturating_add(MAX_FRAME_PADDING + 24));
        blocks.put_u16(0);
        blocks.put_u8(I2NP);
        blocks.put_len16(short.len());
        blocks.put(short);
        let room = (MAX_FRAME - TAG_LEN - 3).saturating_sub(blocks.len());
        put_padding(&mut blocks, random_below(MAX_FRAME_PADDING.min(room)));
        self.seal(blocks)
    }

    /// A frame that only carries our clock, to keep a link alive.
    pub fn keepalive(&mut self, now: u32) -> Result<Vec<u8>> {
        let mut blocks = vec![0, 0, DATE_TIME, 0, 4];
        blocks.put_u32(now);
        put_padding(&mut blocks, random_below(MAX_FRAME_PADDING));
        self.seal(blocks)
    }

    /// A frame with our current router info.
    pub fn router_info(&mut self, info: &RouterInfo) -> Result<Vec<u8>> {
        let mut blocks = vec![0, 0];
        put_router_info(&mut blocks, info)?;
        put_padding(&mut blocks, random_below(MAX_FRAME_PADDING));
        self.seal(blocks)
    }

    /// The last frame: goodbye, after `received` good frames.
    pub fn termination(&mut self, received: u64, reason: u8) -> Result<Vec<u8>> {
        let mut blocks = vec![0, 0, TERMINATION, 0, 9];
        blocks.put_u64(received);
        blocks.put_u8(reason);
        put_padding(&mut blocks, random_below(MAX_FRAME_PADDING));
        self.seal(blocks)
    }
}

/// Adds our router info to a handshake or data frame.
fn put_router_info(payload: &mut Vec<u8>, info: &RouterInfo) -> Result<()> {
    payload.put_u8(ROUTER_INFO);
    payload.put_len16(info.as_bytes().len().checked_add(1).ok_or(Error::Invalid("frame is too large"))?);
    payload.put_u8(0); // No flooding requested.
    payload.put(info.as_bytes());
    Ok(())
}

/// Appends a padding block of zeros, which encryption hides.
fn put_padding(blocks: &mut Vec<u8>, len: usize) {
    blocks.put_u8(PADDING);
    blocks.put_len16(len);
    blocks.extend(std::iter::repeat_n(0, len));
}

/// The receiving half of a link.
pub struct Opener(pub FrameKeys);

impl Opener {
    /// Reveals the length of the next frame, MAC included.
    pub fn length(&mut self, hidden: [u8; 2]) -> Result<usize> {
        let len = usize::from(u16::from_be_bytes(self.0.mask(hidden)));
        if len < TAG_LEN { Err(Error::Invalid("frame length")) } else { Ok(len) }
    }

    /// Checks and decrypts a frame and lists its blocks.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<Block>> {
        let counter = self.0.next()?;
        read_blocks(&crate::crypto::open(&self.0.key, counter, &[], frame)?)
    }

    /// How many frames were read.
    pub const fn received(&self) -> u64 {
        self.0.counter
    }
}

/// Parses the blocks of a decrypted frame. Unknown blocks are skipped, and so is a message that
/// does not parse: one odd message must not cost us the link.
pub fn read_blocks(data: &[u8]) -> Result<Vec<Block>> {
    let mut reader = Reader::new(data);
    let mut blocks = Vec::new();
    while !reader.is_empty() {
        let kind = reader.u8()?;
        let len = usize::from(reader.u16()?);
        let mut body = Reader::new(reader.bytes(len)?);
        match kind {
            DATE_TIME => blocks.push(Block::DateTime(body.u32()?)),
            ROUTER_INFO => {
                body.u8()?;
                blocks.push(Block::RouterInfo(body.take_rest().to_vec()));
            }
            I2NP => blocks.extend(Message::from_short(body.take_rest()).ok().map(Block::I2np)),
            TERMINATION => {
                body.u64()?;
                blocks.push(Block::Termination(body.u8()?));
            }
            PADDING => break,
            OPTIONS | 5..=253 | 255 => {}
        }
    }
    Ok(blocks)
}
