// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Building tunnels with short ECIES records.
//!
//! See <https://i2p.net/en/docs/specs/tunnel-creation-ecies/>. The creator encrypts one record to
//! each hop, adds records that fill up the message, and undoes in advance the ChaCha20 each earlier
//! hop will apply to the records it cannot read.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Record slots and offsets in a tunnel build."
)]

use zeroize::Zeroizing;

use super::layer::LayerKeys;
use crate::crypto::{Key, KeyPair, Noise, chacha20_xor, hkdf2, random, random_below, random_id};
use crate::data::{Hash, Mapping};
use crate::error::{Error, Result};
use crate::i2np::{SHORT_RECORD_LEN, ShortRecord};
use crate::wire::Put;

/// Length of a record's plaintext.
const PLAIN_LEN: usize = 154;
/// The fewest records in a message, so that its size says little about the tunnel's length.
const MIN_RECORDS: usize = 4;
/// The most records in a message.
pub const MAX_RECORDS: usize = 8;
/// Flag: the hop takes messages from anyone.
const FLAG_GATEWAY: u8 = 0x80;
/// Flag: the hop delivers messages to anyone.
const FLAG_ENDPOINT: u8 = 0x40;
/// How long a tunnel lives, in seconds. The network supports no other value.
pub const LIFETIME: u32 = 600;

/// The Noise protocol name of records and of messages to routers.
pub(crate) const NOISE_N: &str = "Noise_N_25519_ChaChaPoly_SHA256";

/// A router asked to join a tunnel.
#[derive(Debug, Clone, Copy)]
pub struct Hop {
    /// Its hash.
    pub router: Hash,
    /// Its encryption key.
    pub key: [u8; 32],
}

/// Which way a tunnel goes, and what happens at its far end.
#[derive(Debug, Clone, Copy)]
pub enum Direction {
    /// Towards us.
    Inbound {
        /// Our own router.
        us: Hash,
        /// The tunnel ID under which the last hop sends to us.
        tunnel: u32,
    },
    /// Away from us; the answers come back through an inbound tunnel of ours.
    Outbound {
        /// Gateway of the tunnel for the answers.
        reply_gateway: Hash,
        /// Its tunnel ID there.
        reply_tunnel: u32,
    },
}

/// A build message on its way, and what is needed to read the answers.
pub struct Build {
    /// The records to send to the first hop.
    pub records: Vec<ShortRecord>,
    /// The message ID under which the answers arrive.
    pub reply_id: u32,
    /// The tunnel ID at the first hop.
    pub first_tunnel: u32,
    /// For outbound builds: key and tag that the last hop encrypts the answers with.
    pub reply_garlic: Option<(Key, [u8; 8])>,
    /// Per hop, in order from the gateway.
    hops: Vec<HopState>,
    /// For inbound builds: our own record, which must come back untouched.
    ours: Option<(usize, ShortRecord)>,
}

/// A hop's answer to a build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// 0 if the hop joined; anything else is a refusal (30, bandwidth, from today's routers).
    pub code: u8,
    /// What the hop says along with it, such as `b`, the bandwidth it grants in KB/s (proposal
    /// 168).
    pub options: Mapping,
}

impl Answer {
    /// Whether the hop joined the tunnel.
    #[must_use]
    pub const fn joined(&self) -> bool {
        self.code == 0
    }
}

/// What the creator remembers about one hop.
struct HopState {
    /// Where its record is.
    slot: usize,
    /// Encrypts its answer and everyone else's records.
    reply_key: Key,
    /// Associated data of its answer.
    hash: [u8; 32],
    /// The keys for tunnel cells.
    layer: LayerKeys,
}

/// The keys both sides derive from a record.
pub struct RecordKeys {
    /// Encrypts the hop's answer and the other records.
    pub reply: Key,
    /// Encrypts cell data.
    pub layer: Key,
    /// Encrypts cell IVs.
    pub iv: Key,
    /// For an outbound endpoint: encrypts the answers as a whole.
    pub garlic: Option<(Key, [u8; 8])>,
}

impl RecordKeys {
    /// Derives the keys from the chaining key after the record's handshake.
    pub fn derive(chaining_key: &[u8; 32], endpoint: bool) -> Self {
        let (ck, reply) = hkdf2(chaining_key, &[], "SMTunnelReplyKey");
        let (ck, layer) = hkdf2(&ck, &[], "SMTunnelLayerKey");
        if !endpoint {
            return Self { reply, layer, iv: ck, garlic: None };
        }
        let (ck, iv) = hkdf2(&ck, &[], "TunnelLayerIVKey");
        let (tag, key) = hkdf2(&ck, &[], "RGarlicKeyAndTag");
        let tag = std::array::from_fn(|at| tag[at]);
        Self { reply, layer, iv, garlic: Some((key, tag)) }
    }
}

impl Build {
    /// Prepares a build through `hops`, in order from the gateway. `now` is in seconds since the
    /// epoch.
    pub fn new(hops: &[Hop], direction: Direction, now: u32) -> Result<Self> {
        Self::with_options(hops, direction, now, &[])
    }

    /// The same, with `options[i]` in the record of hop `i`, which no other hop can read; hops
    /// beyond the end of `options` get none. Proposal 168 defines `m`, `r` and `l`, the minimum,
    /// requested and (for an inbound gateway) most bandwidth for the tunnel, in KB/s. Options too
    /// long for a record are an error.
    ///
    /// ```
    /// use i2p::crypto::{KeyPair, random};
    /// use i2p::data::{Hash, Mapping};
    /// use i2p::tunnel::build::{Build, Direction, Hop};
    ///
    /// let hop = Hop { router: Hash(random()), key: *KeyPair::generate().public() };
    /// let direction = Direction::Inbound { us: Hash(random()), tunnel: 7 };
    /// let limit = [Mapping::of(&[("l", "25")])];
    /// assert!(Build::with_options(&[hop], direction, 1_700_000_000, &limit).is_ok());
    /// ```
    pub fn with_options(hops: &[Hop], direction: Direction, now: u32, options: &[Mapping]) -> Result<Self> {
        let inbound = matches!(direction, Direction::Inbound { .. });
        let needed = hops.len() + usize::from(inbound);
        if hops.is_empty() || needed > MAX_RECORDS {
            return Err(Error::Invalid("number of tunnel hops"));
        }
        let mut records: Vec<ShortRecord> = (0..needed.max(MIN_RECORDS)).map(|_| random()).collect();
        let mut slots: Vec<usize> = (0..records.len()).collect();
        let mut take_slot = || slots.swap_remove(random_below(slots.len()));
        let tunnels: Vec<u32> = hops.iter().map(|_| random_id()).collect();
        let reply_id = random_id();
        let mut state = Vec::with_capacity(hops.len());
        let mut reply_garlic = None;
        for (at, hop) in hops.iter().enumerate() {
            let last = at + 1 == hops.len();
            let (next_router, next_tunnel) = match (hops.get(at + 1), direction) {
                (Some(next), _) => (next.router, tunnels[at + 1]),
                (None, Direction::Inbound { us, tunnel }) => (us, tunnel),
                (None, Direction::Outbound { reply_gateway, reply_tunnel }) => (reply_gateway, reply_tunnel),
            };
            let flags = match (at, last, inbound) {
                (0, _, true) => FLAG_GATEWAY,
                (_, true, false) => FLAG_ENDPOINT,
                _ => 0,
            };
            let mut plain = Zeroizing::new(Vec::with_capacity(PLAIN_LEN));
            plain.put_u32(tunnels[at]);
            plain.put_u32(next_tunnel);
            plain.put(&next_router.0);
            plain.put(&[flags, 0, 0, 0]); // Flags, two unused bytes, AES layers.
            plain.put_u32(now / 60);
            plain.put_u32(LIFETIME);
            plain.put_u32(if last { reply_id } else { random_id() });
            match options.get(at) {
                Some(mapping) => mapping.write(&mut plain),
                None => plain.put_u16(0),
            }
            if plain.len() > PLAIN_LEN {
                return Err(Error::Invalid("build options longer than a record"));
            }
            let padding = PLAIN_LEN - plain.len();
            plain.put(&random::<PLAIN_LEN>()[..padding]);
            let slot = take_slot();
            let (record, keys, hash) = seal_record(hop, &plain, flags == FLAG_ENDPOINT)?;
            records[slot] = record;
            reply_garlic = keys.garlic;
            let layer = LayerKeys::new(&keys.layer, &keys.iv);
            state.push(HopState { slot, reply_key: keys.reply, hash, layer });
        }
        let ours = if let Direction::Inbound { us, .. } = direction {
            let slot = take_slot();
            records[slot][..16].copy_from_slice(&us.0[..16]);
            records[slot][16..48].copy_from_slice(KeyPair::generate().public());
            Some((slot, records[slot]))
        } else {
            None
        };
        // A hop's ChaCha20 falls on every record but its own, so take it off the later ones first.
        for (at, hop) in state.iter().enumerate() {
            let later = state[at + 1..].iter().map(|later| later.slot).chain(ours.map(|(slot, _)| slot));
            for slot in later {
                chacha20_xor(&hop.reply_key, slot as u64, &mut records[slot]);
            }
        }
        Ok(Self { records, reply_id, first_tunnel: tunnels[0], reply_garlic, hops: state, ours })
    }

    /// Reads the answers: per hop, whether it joined. When all did, the tunnel exists and
    /// [`Build::into_layers`] yields its keys. An altered record of ours is an error, because it
    /// may be someone probing who built the tunnel.
    pub fn read_replies(&self, records: &[ShortRecord]) -> Result<Vec<bool>> {
        Ok(self.read_answers(records)?.iter().map(Answer::joined).collect())
    }

    /// Reads the answers in full: per hop, in order from the gateway, its code and options. The
    /// same errors as [`Build::read_replies`].
    pub fn read_answers(&self, records: &[ShortRecord]) -> Result<Vec<Answer>> {
        if records.len() != self.records.len() {
            return Err(Error::Invalid("number of build records"));
        }
        let mut records = records.to_vec();
        let mut answers = vec![Answer { code: 0, options: Mapping::default() }; self.hops.len()];
        for (at, hop) in self.hops.iter().enumerate().rev() {
            // The hops after this one are already taken off; its own record is sealed by it.
            let record = records[hop.slot];
            let plain = crate::crypto::open(&hop.reply_key, hop.slot as u64, &hop.hash, &record)?;
            let code = plain.last().copied().ok_or(Error::Truncated)?;
            // Options a hop garbled cost it nothing but them: its code still counts.
            let options = Mapping::read(&mut crate::wire::Reader::new(&plain)).unwrap_or_default();
            answers[at] = Answer { code, options };
            for earlier in &self.hops[..at] {
                chacha20_xor(&hop.reply_key, earlier.slot as u64, &mut records[earlier.slot]);
            }
        }
        match self.ours {
            // Each hop put back the layer that `new` had taken off, so it arrives as it was made.
            Some((slot, original)) if records[slot] != original => {
                Err(Error::Crypto("our own build record was altered"))
            }
            _ => Ok(answers),
        }
    }

    /// The layer keys, in order from the gateway.
    pub fn into_layers(self) -> Vec<LayerKeys> {
        self.hops.into_iter().map(|hop| hop.layer).collect()
    }
}

/// Encrypts one record to its hop.
fn seal_record(hop: &Hop, plain: &[u8], endpoint: bool) -> Result<(ShortRecord, RecordKeys, [u8; 32])> {
    let mut noise = Noise::new(NOISE_N, &hop.key);
    let ephemeral = KeyPair::generate();
    noise.mix_hash(ephemeral.public());
    let key = noise.mix_key(&*ephemeral.dh(&hop.key)?);
    let sealed = noise.seal(&key, 0, plain);
    let mut record = [0; SHORT_RECORD_LEN];
    record[..16].copy_from_slice(&hop.router.0[..16]);
    record[16..48].copy_from_slice(ephemeral.public());
    record[48..].copy_from_slice(&sealed);
    Ok((record, RecordKeys::derive(noise.chaining_key(), endpoint), *noise.hash()))
}
