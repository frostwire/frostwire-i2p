// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Sessions between destinations: ECIES-X25519-AEAD-Ratchet.
//!
//! See <https://i2p.net/en/docs/specs/ecies/>. The first side sends *New Session* messages until
//! the other answers with a *New Session Reply*; from then on every message costs one symmetric
//! key, found by an eight-byte tag. [`Sessions`] holds all sessions of one local destination.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Tag prefixes, key numbers and session windows."
)]

use std::collections::{HashMap, HashSet, VecDeque};

use zeroize::Zeroize as _;

use super::{Clove, NextKey, Payload, Target};
use crate::crypto::{HiddenKeyPair, Key, KeyPair, Noise, hkdf1, hkdf2, open, seal};
use crate::data::Hash;
use crate::error::{Error, Result};
use crate::i2np::{Body, Entry, Store};
use crate::wire::{Put, Reader};

/// The Noise protocol name.
const NOISE_IK: &str = "Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256";
/// How many tags beyond the furthest message that came a session listens for.
const LOOKAHEAD: usize = 256;
/// How far behind it a message may be, times the above. A tunnel that stalls delivers late.
const LOOKBEHIND: usize = 2;
/// How many replies to one New Session message we listen for.
const REPLY_LOOKAHEAD: usize = 12;
/// Messages in one direction after which the sender proposes new Diffie-Hellman keys.
const RATCHET_AFTER: u32 = 16_384;
/// The most messages one tag set can number.
const MAX_MESSAGES: u32 = 65_535;
/// The most peers with sessions.
const MAX_PEERS: usize = 2048;
/// How long a peer has to be silent before a stranger may take the place of its session, in
/// milliseconds.
const REPLACEABLE: u64 = 60_000;
/// The most unanswered handshakes kept per peer, in each role.
const MAX_PENDING: usize = 8;
/// Of these, how many of the first ones are kept when there are more. Most peers take the first
/// session that they are offered.
const KEEP_FIRST: usize = 4;
/// How many handshakes go out at once, and how long the next one waits for an answer, in
/// milliseconds. Each one after that waits twice as long, so that those we remember cover the time in
/// which an answer may come.
const OPENING: (usize, u64) = (2, 3_000);
/// The most acknowledgements waiting for a message to ride on.
const MAX_ACKS: usize = 16;
/// How old, and how far in the future, a New Session message may be, in seconds.
const NEW_SESSION_AGE: (u32, u32) = (300, 120);
/// The most New Session messages remembered to recognise them when they come again. With more than
/// that in seven minutes the oldest are forgotten.
const MAX_SEEN: usize = 32_768;
/// When messages still come in the session this long after a New Session message, in milliseconds, the
/// peer uses the session, and the other message was only late.
const STILL_USED: u64 = 5_000;
/// How long an unanswered handshake stays usable, in milliseconds.
const PENDING_LIFETIME: u64 = 180_000;
/// How long a replaced tag set still receives, in milliseconds.
const OLD_SET_LIFETIME: u64 = 180_000;
/// How long a silent session is kept, in milliseconds.
const IDLE_LIFETIME: u64 = 600_000;
/// When this long has passed since the first message that was not answered, and this many messages
/// since then, the peer has probably lost the session, and we start over.
const LOST_AFTER: (u64, u32) = (60_000, 8);
/// How long an acknowledgement, a key or the answer to a handshake waits for a message to ride on, in
/// milliseconds.
const RESPONSE_DELAY: u64 = 1_000;
/// How many handshakes get an answer without a message each time, and how long after they came, in
/// milliseconds. Anybody can make them, and each answer costs us two Diffie-Hellman exchanges and
/// hundreds of tags. Whoever got none asks again.
const EMPTY_REPLIES: (usize, u64) = (8, 10_000);

/// A peer's X25519 public key, which names the session.
pub type PeerKey = [u8; 32];

/// The tag and key ratchets of one direction.
pub struct TagSet {
    /// Its number: 0 after the handshake, then one more per Diffie-Hellman ratchet.
    id: u16,
    /// Feeds the next Diffie-Hellman ratchet.
    next_root: Key,
    /// Chains the tags.
    tag_chain: Key,
    /// Mixed into every tag.
    tag_constant: Key,
    /// Chains the keys.
    key_chain: Key,
    /// The number of the next message.
    next: u32,
}

impl TagSet {
    /// Derives the ratchets from a root key and fresh key material.
    pub fn new(root: &[u8; 32], material: &[u8; 32], id: u16) -> Self {
        let (next_root, chain) = hkdf2(root, material, "KDFDHRatchetStep");
        let (tags, key_chain) = hkdf2(&chain, &[], "TagAndKeyGenKeys");
        let (tag_chain, tag_constant) = hkdf2(&tags, &[], "STInitialization");
        Self { id, next_root, tag_chain, tag_constant, key_chain, next: 0 }
    }

    /// The next message's number, tag and key.
    pub fn advance(&mut self) -> Option<(u16, [u8; 8], Key)> {
        let number = u16::try_from(self.next).ok().filter(|_| self.next < MAX_MESSAGES)?;
        self.next += 1;
        let (tag_chain, tag) = hkdf2(&self.tag_chain, &*self.tag_constant, "SessionTagKeyGen");
        let (key_chain, key) = hkdf2(&self.key_chain, &[], "SymmetricRatchet");
        self.tag_chain = tag_chain;
        self.key_chain = key_chain;
        Some((number, std::array::from_fn(|at| tag[at]), key))
    }

    /// The tag set that follows this one after a Diffie-Hellman exchange.
    fn ratchet(&self, shared: &[u8; 32], id: u16) -> Self {
        Self::new(&self.next_root, &hkdf1(shared, &[], "XDHRatchetTagSet"), id)
    }
}

/// What a received tag opens.
struct TagEntry {
    /// Who sends under it.
    peer: PeerKey,
    /// Which of our listening sets it belongs to.
    set: u64,
    /// The message's number in the set.
    number: u16,
    /// The message's key.
    key: Key,
}

/// What the messages under a listening set are.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetKind {
    /// Replies to the New Session message with this serial number.
    Reply(u64),
    /// Session messages; the peer may not have used the session yet.
    Session,
}

/// A tag set we receive under.
struct Listening {
    /// Who sends under it.
    peer: PeerKey,
    /// The ratchets.
    tags: TagSet,
    /// What arrives under it.
    kind: SetKind,
    /// Tags registered and not yet used, oldest first.
    waiting: VecDeque<(u16, [u8; 8])>,
    /// The number after that of the furthest message that came.
    reached: usize,
    /// When to stop listening, if the set was replaced, in milliseconds.
    until: Option<u64>,
}

/// A New Session message of ours that awaits its reply.
struct Asked {
    /// Its serial number.
    serial: u64,
    /// Handshake state after it.
    noise: Noise,
    /// Its ephemeral key.
    ephemeral: KeyPair,
    /// When it was sent, in milliseconds.
    since: u64,
}

/// A New Session message of the peer's that we may reply to.
struct Invited {
    /// Handshake state after it.
    noise: Noise,
    /// Its ephemeral key.
    ephemeral: [u8; 32],
    /// The tags for our replies.
    replies: TagSet,
    /// One possible session per reply.
    offered: Vec<Offer>,
    /// When it came, in milliseconds.
    since: u64,
}

/// A session that a reply of ours offers.
struct Offer {
    /// The set we listen under.
    set: u64,
    /// The one we would send under.
    send: TagSet,
    /// When we sent it, in milliseconds.
    since: u64,
}

/// Our half of the Diffie-Hellman ratchet in one direction.
#[derive(Default)]
struct Ratchet {
    /// Our newest key and its number.
    ours: Option<(u16, KeyPair)>,
    /// The peer's newest key and its number.
    theirs: Option<(u16, [u8; 32])>,
}

impl Ratchet {
    /// Both keys' shared secret and the number of the tag set it makes.
    fn agree(&self) -> Option<(Key, u16)> {
        let (our_id, ours) = self.ours.as_ref()?;
        let (their_id, theirs) = self.theirs.as_ref()?;
        let id = our_id.checked_add(*their_id)?.checked_add(1)?;
        Some((ours.dh(theirs).ok()?, id))
    }
}

/// The direction in which we send.
struct Sending {
    /// The ratchets.
    tags: TagSet,
    /// Diffie-Hellman keys of this direction.
    ratchet: Ratchet,
    /// The key we announced and that the peer has not answered yet.
    announced: Option<NextKey>,
}

impl Sending {
    /// Starts with the tag set of a handshake.
    fn new(tags: TagSet) -> Self {
        Self { tags, ratchet: Ratchet::default(), announced: None }
    }

    /// Proposes new keys when the tag set is well used.
    fn announce(&mut self) {
        if self.announced.is_some() || self.tags.next < RATCHET_AFTER {
            return;
        }
        // Tag set 1 needs a key from each side; then the sides take turns, the sender first.
        let fresh = self.tags.id % 2 == 1 || self.tags.id == 0;
        if fresh {
            let id = self.ratchet.ours.as_ref().map_or(0, |(id, _)| id + 1);
            self.ratchet.ours = Some((id, KeyPair::generate()));
        }
        self.announced = self.ratchet.ours.as_ref().map(|(id, pair)| NextKey {
            id: *id,
            key: fresh.then(|| *pair.public()),
            reverse: false,
            wants_reverse: self.tags.id.is_multiple_of(2),
        });
    }

    /// Handles the peer's answer to our announcement.
    fn answered(&mut self, next: &NextKey) {
        if self.announced.is_none() {
            return;
        }
        match next.key {
            Some(key) => self.ratchet.theirs = Some((next.id, key)),
            None if self.ratchet.theirs.as_ref().is_some_and(|(id, _)| *id == next.id) => {}
            None => return,
        }
        if let Some((shared, id)) = self.ratchet.agree()
            && Some(id) == self.tags.id.checked_add(1)
        {
            self.tags = self.tags.ratchet(&shared, id);
            self.announced = None;
        }
    }
}

/// The direction in which we receive, beyond its tag sets.
#[derive(Default)]
struct Receiving {
    /// The newest set we listen under.
    set: Option<u64>,
    /// Diffie-Hellman keys of this direction.
    ratchet: Ratchet,
    /// The last announcement we acted on, to recognise repetitions.
    handled: Option<NextKey>,
    /// Our answer to it.
    answer: Option<NextKey>,
}

/// Everything about one peer.
#[derive(Default)]
struct Peer {
    /// The session we send in.
    sending: Option<Sending>,
    /// The session we receive in.
    receiving: Receiving,
    /// Our New Session messages without a reply.
    asked: Vec<Asked>,
    /// The peer's New Session messages since the session we have.
    invited: Vec<Invited>,
    /// Acknowledgements to send.
    acks: Vec<(u16, u16)>,
    /// Since when something waits to be sent without cloves, in milliseconds.
    owes_since: Option<u64>,
    /// Whether the announcement's answer has to go out again.
    owes_answer: bool,
    /// When we last heard from the peer, in milliseconds.
    heard: u64,
    /// When we last used the session, in milliseconds.
    used: u64,
    /// Messages sent since we last heard from the peer.
    unheard: u32,
    /// When the first of them was sent, in milliseconds.
    unheard_since: u64,
    /// The destination of which it sent us the lease set. Not checked: that lease set has to name the
    /// peer's key.
    home: Option<Hash>,
}

/// A decrypted message and who sent it.
#[derive(Debug)]
pub struct Received {
    /// The sender's static key; none for anonymous senders.
    pub peer: Option<PeerKey>,
    /// What it says.
    pub payload: Payload,
}

/// All sessions of one local destination.
pub struct Sessions {
    /// Our static key pair, published in the lease set.
    keys: KeyPair,
    /// The peers by static key.
    peers: HashMap<PeerKey, Peer>,
    /// Every tag we listen for.
    tags: HashMap<[u8; 8], TagEntry>,
    /// The sets those tags come from.
    sets: HashMap<u64, Listening>,
    /// Ephemeral keys of recent New Session messages, against replays. The decoded ones: two bits of
    /// what is on the wire mean nothing, so anybody can change them.
    seen: HashSet<[u8; 32]>,
    /// The same keys and when they came, oldest first.
    seen_at: VecDeque<(u64, [u8; 32])>,
    /// Numbers sets and handshakes.
    serial: u64,
}

impl Sessions {
    /// No sessions yet.
    pub fn new(keys: KeyPair) -> Self {
        let (peers, tags, sets, seen, seen_at) = Default::default();
        Self { keys, peers, tags, sets, seen, seen_at, serial: 0 }
    }

    /// Our static public key.
    pub const fn public(&self) -> &[u8; 32] {
        self.keys.public()
    }

    /// Whether messages to this peer already go in a session that it has answered.
    pub fn established(&self, peer: &PeerKey) -> bool {
        self.peers.get(peer).is_some_and(|peer| peer.sending.is_some())
    }

    /// Whether a message to this peer should wait because enough handshakes are under way.
    ///
    /// Until one is answered, each message makes another. Neither side keeps many, so that most
    /// answers would be useless. Ask again after the next message from the peer, or in a second.
    pub fn must_wait(&self, peer: &PeerKey, now: u64) -> bool {
        let Some(peer) = self.peers.get(peer).filter(|peer| peer.sending.is_none()) else { return false };
        let (count, newest) = if peer.invited.is_empty() {
            (peer.asked.len(), peer.asked.last().map(|asked| asked.since))
        } else {
            let offers = peer.invited.iter().flat_map(|invited| &invited.offered);
            (offers.clone().count(), offers.map(|offer| offer.since).max())
        };
        let Some(more) = count.checked_sub(OPENING.0) else { return false };
        let patience = OPENING.1 << more.min(MAX_PENDING);
        newest.is_some_and(|newest| now.saturating_sub(newest) < patience)
    }

    /// The destination that a peer says it is, for an answer to a peer to which we have sent nothing.
    pub fn home(&self, peer: &PeerKey) -> Option<Hash> {
        self.peers.get(peer)?.home
    }

    /// How many peers have state here.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Whether there are no peers.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Encrypts cloves to a peer with whatever the session's state calls for. `now` is in
    /// milliseconds since the epoch.
    pub fn encrypt(&mut self, to: &PeerKey, cloves: &[Clove], now: u64) -> Result<Vec<u8>> {
        if !self.peers.contains_key(to) && self.peers.len() >= MAX_PEERS {
            let idle = self.peers.iter().min_by_key(|(_, peer)| peer.used).map(|(key, _)| *key);
            if let Some(idle) = idle {
                self.forget(&idle);
            }
        }
        let peer = self.peers.entry(*to).or_default();
        peer.used = now;
        peer.owes_since = None;
        // A quiet time does not count, or the first burst after it would end a good session.
        if peer.unheard == 0 {
            peer.unheard_since = now;
        }
        let silence = now.saturating_sub(peer.unheard_since);
        let lost = peer.unheard >= LOST_AFTER.1 && silence > LOST_AFTER.0;
        let spent = peer.sending.as_ref().is_some_and(|sending| sending.tags.next >= MAX_MESSAGES);
        if peer.sending.is_some() && (lost || spent) {
            peer.sending = None;
            peer.unheard = 0;
            peer.unheard_since = now;
        }
        peer.unheard = peer.unheard.saturating_add(1);
        if !peer.invited.is_empty() {
            return self.reply(to, cloves, now);
        }
        let Some(sending) = &mut peer.sending else {
            return self.ask(to, cloves, now);
        };
        sending.announce();
        let mut payload = Payload::of(cloves);
        payload.acks = std::mem::take(&mut peer.acks);
        // A peer with nothing to say is silent, too. Ask before we take the session for lost.
        payload.ack_requested = peer.unheard >= LOST_AFTER.1 / 2 && silence >= LOST_AFTER.0 / 2;
        payload.next_keys.extend(sending.announced.clone());
        if std::mem::take(&mut peer.owes_answer) {
            payload.next_keys.extend(peer.receiving.answer.clone());
        }
        let (number, tag, key) = sending.tags.advance().ok_or(Error::Crypto("session is used up"))?;
        let mut out = tag.to_vec();
        out.put(&seal(&key, u64::from(number), &tag, &payload.encode()));
        Ok(out)
    }

    /// Makes a New Session message.
    fn ask(&mut self, to: &PeerKey, cloves: &[Clove], now: u64) -> Result<Vec<u8>> {
        let mut noise = Noise::new(NOISE_IK, to);
        let ephemeral = HiddenKeyPair::generate();
        noise.mix_hash(ephemeral.pair.public());
        let key = noise.mix_key(&*ephemeral.pair.dh(to)?);
        let mut out = ephemeral.wire.to_vec();
        out.put(&noise.seal(&key, 0, self.keys.public()));
        let key = noise.mix_key(&*self.keys.dh(to)?);
        let payload = Payload { time: Some(crate::i2np::seconds(now)), ..Payload::of(cloves) };
        out.put(&noise.seal(&key, 0, &payload.encode()));
        self.serial += 1;
        let serial = self.serial;
        self.listen(to, reply_tags(&noise), SetKind::Reply(serial));
        let peer = self.peers.entry(*to).or_default();
        peer.asked.push(Asked { serial, noise, ephemeral: ephemeral.pair, since: now });
        if peer.asked.len() > MAX_PENDING {
            let oldest = peer.asked.remove(0).serial;
            self.drop_sets(|set| set.kind == SetKind::Reply(oldest));
        }
        Ok(out)
    }

    /// Makes a New Session Reply to the newest New Session message.
    fn reply(&mut self, to: &PeerKey, cloves: &[Clove], now: u64) -> Result<Vec<u8>> {
        let peer = self.peers.get_mut(to).ok_or(Error::Invalid("no such peer"))?;
        let invited = peer.invited.last_mut().ok_or(Error::Invalid("nothing to reply to"))?;
        let (_, tag, _) = invited.replies.advance().ok_or(Error::Crypto("session is used up"))?;
        let mut noise = invited.noise.clone();
        noise.mix_hash(&tag);
        let ephemeral = HiddenKeyPair::generate();
        noise.mix_hash(ephemeral.pair.public());
        noise.mix_key(&*ephemeral.pair.dh(&invited.ephemeral)?);
        let key = noise.mix_key(&*ephemeral.pair.dh(to)?);
        let mut out = tag.to_vec();
        out.put(&ephemeral.wire);
        out.put(&noise.seal(&key, 0, &[]));
        let (alice, bob) = hkdf2(noise.chaining_key(), &[], "");
        let key = hkdf1(&bob, &[], "AttachPayloadKDF");
        out.put(&seal(&key, 0, noise.hash(), &Payload::of(cloves).encode()));
        let receive = TagSet::new(noise.chaining_key(), &alice, 0);
        let send = TagSet::new(noise.chaining_key(), &bob, 0);
        self.serial += 1;
        invited.offered.push(Offer { set: self.serial, send, since: now });
        let dropped = (invited.offered.len() > MAX_PENDING).then(|| invited.offered.remove(KEEP_FIRST).set);
        self.listen_as(self.serial, to, receive, SetKind::Session);
        self.drop_set(dropped);
        Ok(out)
    }

    /// Decrypts a message to us. `now` is in milliseconds since the epoch.
    pub fn decrypt(&mut self, data: &[u8], now: u64) -> Result<Received> {
        let mut reader = Reader::new(data);
        let tag = reader.array()?;
        let Some(entry) = self.tags.remove(&tag) else {
            return self.invitation(data, now);
        };
        let kind = self.sets.get(&entry.set).map(|set| set.kind).ok_or(Error::Crypto("stale session tag"))?;
        let received = match kind {
            SetKind::Reply(serial) => self.answer(&entry, serial, tag, &mut reader),
            SetKind::Session => self.session(&entry, tag, reader.take_rest(), now),
        };
        if let Some(set) = self.sets.get_mut(&entry.set) {
            set.reached = set.reached.max(usize::from(entry.number) + 1);
        }
        self.extend(entry.set, &entry.peer);
        received
    }

    /// Reads a New Session Reply to message `serial` of ours.
    fn answer(
        &mut self,
        entry: &TagEntry,
        serial: u64,
        tag: [u8; 8],
        reader: &mut Reader<'_>,
    ) -> Result<Received> {
        let peer = self.peers.get_mut(&entry.peer).ok_or(Error::Crypto("stale session tag"))?;
        let asked = peer
            .asked
            .iter()
            .find(|asked| asked.serial == serial)
            .ok_or(Error::Crypto("stale session tag"))?;
        let theirs = HiddenKeyPair::decode(&reader.array()?);
        let mut noise = asked.noise.clone();
        noise.mix_hash(&tag);
        noise.mix_hash(&theirs);
        noise.mix_key(&*asked.ephemeral.dh(&theirs)?);
        let key = noise.mix_key(&*self.keys.dh(&theirs)?);
        noise.open(&key, 0, reader.bytes(16)?)?;
        let (alice, bob) = hkdf2(noise.chaining_key(), &[], "");
        let key = hkdf1(&bob, &[], "AttachPayloadKDF");
        let payload = Payload::decode(&open(&key, 0, noise.hash(), reader.take_rest())?)?;
        peer.unheard = 0;
        // Every reply offers a session of its own. We take the first and only read the others.
        if peer.sending.is_none() {
            peer.sending = Some(Sending::new(TagSet::new(noise.chaining_key(), &alice, 0)));
            let receive = TagSet::new(noise.chaining_key(), &bob, 0);
            let set = self.listen(&entry.peer, receive, SetKind::Session);
            self.start_receiving(&entry.peer, set);
        }
        Ok(Received { peer: Some(entry.peer), payload })
    }

    /// Reads a message inside a session.
    fn session(&mut self, entry: &TagEntry, tag: [u8; 8], sealed: &[u8], now: u64) -> Result<Received> {
        let payload = Payload::decode(&open(&entry.key, u64::from(entry.number), &tag, sealed)?)?;
        let peer = self.peers.get_mut(&entry.peer).ok_or(Error::Crypto("stale session tag"))?;
        peer.heard = now;
        peer.used = now;
        peer.unheard = 0;
        // The peer picked one of the sessions we offered: that one counts, the others are dropped.
        let offer = peer.invited.iter_mut().find_map(|invited| {
            let at = invited.offered.iter().position(|offer| offer.set == entry.set)?;
            Some(invited.offered.swap_remove(at).send)
        });
        let chosen = offer.is_some();
        let current = peer.receiving.set == Some(entry.set) && peer.sending.is_some();
        let late = |invited: &mut Invited| now.saturating_sub(invited.since) >= STILL_USED;
        let settled: Vec<Invited> = if chosen {
            std::mem::take(&mut peer.invited)
        } else if current {
            peer.invited.extract_if(.., late).collect()
        } else {
            Vec::new()
        };
        if let Some(send) = offer {
            peer.sending = Some(Sending::new(send));
        }
        for offer in settled.into_iter().flat_map(|invited| invited.offered) {
            self.drop_set(Some(offer.set));
        }
        if chosen {
            self.start_receiving(&entry.peer, entry.set);
        }
        let set_id = self.sets.get(&entry.set).map_or(0, |set| set.tags.id);
        let peer = self.peers.get_mut(&entry.peer).ok_or(Error::Crypto("stale session tag"))?;
        if payload.ack_requested && peer.acks.len() < MAX_ACKS {
            peer.acks.push((set_id, entry.number));
            peer.owes_since.get_or_insert(now);
        }
        for next in &payload.next_keys {
            if next.reverse {
                if let Some(sending) = &mut self.peers.entry(entry.peer).or_default().sending {
                    sending.answered(next);
                }
            } else {
                self.announced(&entry.peer, next, now);
            }
        }
        if payload.terminated {
            self.forget(&entry.peer);
        }
        Ok(Received { peer: Some(entry.peer), payload })
    }

    /// Handles the peer's announcement of new keys for the direction in which it sends.
    fn announced(&mut self, from: &PeerKey, next: &NextKey, now: u64) {
        let Some(peer) = self.peers.get_mut(from) else { return };
        peer.owes_answer = true;
        peer.owes_since.get_or_insert(now);
        if peer.receiving.handled.as_ref() == Some(next) {
            return; // The peer repeats itself until it sees our answer.
        }
        let Some(old) = peer.receiving.set.and_then(|set| self.sets.get_mut(&set)) else { return };
        let ratchet = &mut peer.receiving.ratchet;
        match next.key {
            Some(key) => ratchet.theirs = Some((next.id, key)),
            None if ratchet.theirs.as_ref().is_some_and(|(id, _)| *id == next.id) => {}
            None => return,
        }
        if next.wants_reverse {
            let id = ratchet.ours.as_ref().map_or(0, |(id, _)| id + 1);
            ratchet.ours = Some((id, KeyPair::generate()));
        }
        let Some((shared, id)) = ratchet.agree() else { return };
        if Some(id) != old.tags.id.checked_add(1) {
            return;
        }
        peer.receiving.answer = ratchet.ours.as_ref().map(|(id, pair)| NextKey {
            id: *id,
            key: next.wants_reverse.then(|| *pair.public()),
            reverse: true,
            wants_reverse: false,
        });
        peer.receiving.handled = Some(next.clone());
        let tags = old.tags.ratchet(&shared, id);
        old.until = Some(now + OLD_SET_LIFETIME);
        let set = self.listen(from, tags, SetKind::Session);
        if let Some(peer) = self.peers.get_mut(from) {
            peer.receiving.set = Some(set);
        }
    }

    /// Reads a New Session message.
    fn invitation(&mut self, data: &[u8], now: u64) -> Result<Received> {
        let mut reader = Reader::new(data);
        let wire: [u8; 32] = reader.array()?;
        let sealed_key = reader.bytes(48)?;
        let ephemeral = HiddenKeyPair::decode(&wire);
        if self.seen.contains(&ephemeral) {
            return Err(Error::Crypto("replayed session"));
        }
        let mut noise = Noise::new(NOISE_IK, self.keys.public());
        noise.mix_hash(&ephemeral);
        let key = noise.mix_key(&*self.keys.dh(&ephemeral)?);
        let theirs = noise.open(&key, 0, sealed_key)?;
        let theirs: PeerKey = theirs.try_into().map_err(|_| Error::Truncated)?;
        let anonymous = theirs == [0; 32];
        let payload = if anonymous {
            noise.open(&key, 1, reader.take_rest())?
        } else {
            let key = noise.mix_key(&*self.keys.dh(&theirs)?);
            noise.open(&key, 0, reader.take_rest())?
        };
        let payload = Payload::decode(&payload)?;
        let time = payload.time.ok_or(Error::Invalid("session without a time"))?;
        let seconds = crate::i2np::seconds(now);
        if time.saturating_add(NEW_SESSION_AGE.0) < seconds
            || time > seconds.saturating_add(NEW_SESSION_AGE.1)
        {
            return Err(Error::Crypto("session is too old"));
        }
        self.remember(ephemeral, now);
        if anonymous {
            return Ok(Received { peer: None, payload });
        }
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&theirs) {
            let place = self.place_for_a_stranger(now).ok_or(Error::Invalid("too many sessions"))?;
            self.forget(&place);
        }
        let replies = reply_tags(&noise);
        let peer = self.peers.entry(theirs).or_default();
        peer.heard = now;
        peer.used = now;
        // It waits for an answer, even if nobody here has one.
        peer.owes_since.get_or_insert(now);
        peer.home = lease_set_of(&payload).or(peer.home);
        peer.invited.push(Invited { noise, ephemeral, replies, offered: Vec::new(), since: now });
        if peer.invited.len() > MAX_PENDING {
            for offer in peer.invited.remove(0).offered {
                self.drop_set(Some(offer.set));
            }
        }
        Ok(Received { peer: Some(theirs), payload })
    }

    /// Which peer to forget for a new one that asks: the least used without a session, as anybody can
    /// fill the table with those, or else the least used of all if it has been silent for long.
    fn place_for_a_stranger(&self, now: u64) -> Option<PeerKey> {
        let active = |peer: &Peer| peer.used.max(peer.heard);
        let least = self.peers.iter().min_by_key(|(_, peer)| (peer.sending.is_some(), active(peer)));
        least
            .filter(|(_, peer)| peer.sending.is_none() || now.saturating_sub(active(peer)) >= REPLACEABLE)
            .map(|(key, _)| *key)
    }

    /// Notes a New Session message by its ephemeral key.
    fn remember(&mut self, ephemeral: [u8; 32], now: u64) {
        if self.seen_at.len() >= MAX_SEEN
            && let Some((_, oldest)) = self.seen_at.pop_front()
        {
            self.seen.remove(&oldest);
        }
        self.seen.insert(ephemeral);
        self.seen_at.push_back((now, ephemeral));
    }

    /// The peers that wait for an acknowledgement, a key or the answer to a handshake, when nothing
    /// else was sent to them. Encrypting an empty list of cloves to them settles it. Of handshakes
    /// these are only a few at a time, so call it once a second.
    pub fn owed(&self, now: u64) -> Vec<PeerKey> {
        let (mut due, mut asking) = (Vec::new(), Vec::new());
        for (key, peer) in &self.peers {
            let Some(age) = peer.owes_since.map(|at| now.saturating_sub(at)) else { continue };
            if age < RESPONSE_DELAY {
                continue;
            }
            if peer.invited.is_empty() {
                due.extend(peer.sending.is_some().then_some(*key));
            } else if age <= EMPTY_REPLIES.1 {
                asking.push((age, *key));
            }
        }
        asking.sort_unstable();
        due.extend(asking.into_iter().take(EMPTY_REPLIES.0).map(|(_, key)| key));
        due
    }

    /// Forgets what is over: call it every few seconds.
    pub fn expire(&mut self, now: u64) {
        let old = |since: u64, limit: u64| now.saturating_sub(since) > limit;
        let replay_window = u64::from(NEW_SESSION_AGE.0 + NEW_SESSION_AGE.1) * 1000;
        while let Some((_, key)) = self.seen_at.pop_front_if(|(since, _)| old(*since, replay_window)) {
            self.seen.remove(&key);
        }
        let idle: HashSet<PeerKey> = self
            .peers
            .iter()
            .filter(|(_, peer)| old(peer.used.max(peer.heard), IDLE_LIFETIME))
            .map(|(key, _)| *key)
            .collect();
        if !idle.is_empty() {
            self.peers.retain(|key, _| !idle.contains(key));
            self.drop_sets(|set| idle.contains(&set.peer));
        }
        let mut dropped = Vec::new();
        let mut unanswered = Vec::new();
        for peer in self.peers.values_mut() {
            peer.asked.retain(|asked| {
                let keep = !old(asked.since, PENDING_LIFETIME);
                if !keep {
                    unanswered.push(asked.serial);
                }
                keep
            });
            peer.invited.retain(|invited| {
                let keep = !old(invited.since, PENDING_LIFETIME);
                if !keep {
                    dropped.extend(invited.offered.iter().map(|offer| offer.set));
                }
                keep
            });
        }
        dropped.extend(
            self.sets.iter().filter(|(_, set)| set.until.is_some_and(|at| at < now)).map(|(id, _)| *id),
        );
        for set in dropped {
            self.drop_set(Some(set));
        }
        self.drop_sets(|set| matches!(set.kind, SetKind::Reply(serial) if unanswered.contains(&serial)));
    }

    /// The clock turned back to `now`. What we noted since then counts from now: in the future, it
    /// would hold up handshakes and hide lost sessions until the clock is there again.
    pub fn clock_moved(&mut self, now: u64) {
        let turn = |at: &mut u64| *at = now.min(*at);
        for peer in self.peers.values_mut() {
            [&mut peer.heard, &mut peer.used, &mut peer.unheard_since].into_iter().for_each(turn);
            peer.owes_since.iter_mut().for_each(turn);
            peer.asked.iter_mut().for_each(|asked| turn(&mut asked.since));
            for invited in &mut peer.invited {
                turn(&mut invited.since);
                invited.offered.iter_mut().for_each(|offer| turn(&mut offer.since));
            }
        }
        self.sets.values_mut().filter_map(|set| set.until.as_mut()).for_each(|until| {
            *until = now.saturating_add(OLD_SET_LIFETIME).min(*until);
        });
        // Handshakes we have seen keep their old times, and so stay longer: were the clock right
        // before, and wrong now, they could be repeated once they are forgotten.
    }

    /// Drops all state about a peer.
    pub fn forget(&mut self, key: &PeerKey) {
        self.peers.remove(key);
        self.drop_sets(|set| set.peer == *key);
    }

    /// Makes `set` the one we receive in, with a fresh Diffie-Hellman ratchet.
    fn start_receiving(&mut self, key: &PeerKey, set: u64) {
        let peer = self.peers.entry(*key).or_default();
        let old =
            std::mem::replace(&mut peer.receiving, Receiving { set: Some(set), ..Receiving::default() });
        peer.owes_answer = false;
        peer.acks.clear();
        // The old set goes with the old session, except that stragglers are welcome for a while.
        if let Some(old) = old.set.filter(|old| *old != set).and_then(|old| self.sets.get_mut(&old)) {
            old.until = Some(peer.used + OLD_SET_LIFETIME);
        }
    }

    /// Starts listening under a new set.
    fn listen(&mut self, peer: &PeerKey, tags: TagSet, kind: SetKind) -> u64 {
        self.serial += 1;
        self.listen_as(self.serial, peer, tags, kind);
        self.serial
    }

    /// Starts listening under a new set that already has its serial number.
    fn listen_as(&mut self, serial: u64, peer: &PeerKey, tags: TagSet, kind: SetKind) {
        self.sets.insert(
            serial,
            Listening { peer: *peer, tags, kind, waiting: VecDeque::new(), reached: 0, until: None },
        );
        self.extend(serial, peer);
    }

    /// Registers tags until the set listens far enough ahead of the furthest message that came, and
    /// forgets those too far behind it. As in Java I2P, messages that got lost take no places
    /// from those to come: once they had taken all, nothing could be read any more.
    fn extend(&mut self, serial: u64, peer: &PeerKey) {
        let Some(set) = self.sets.get_mut(&serial) else { return };
        let ahead = if set.kind == SetKind::Session { LOOKAHEAD } else { REPLY_LOOKAHEAD };
        set.waiting.retain(|(_, tag)| self.tags.contains_key(tag));
        while (set.tags.next as usize) < set.reached + ahead {
            let Some((number, tag, key)) = set.tags.advance() else { break };
            set.waiting.push_back((number, tag));
            self.tags.insert(tag, TagEntry { peer: *peer, set: serial, number, key });
        }
        let behind = |(number, _): &mut (u16, _)| usize::from(*number) + ahead * LOOKBEHIND < set.reached;
        while let Some((_, tag)) = set.waiting.pop_front_if(behind) {
            self.tags.remove(&tag);
        }
    }

    /// Stops listening under the sets that match.
    fn drop_sets(&mut self, matches: impl Fn(&Listening) -> bool) {
        let sets: Vec<_> = self.sets.iter().filter(|(_, set)| matches(set)).map(|(id, _)| *id).collect();
        for set in sets {
            self.drop_set(Some(set));
        }
    }

    /// Stops listening under one set.
    fn drop_set(&mut self, serial: Option<u64>) {
        if let Some(set) = serial.and_then(|serial| self.sets.remove(&serial)) {
            for (_, tag) in set.waiting {
                if let Some(mut entry) = self.tags.remove(&tag) {
                    entry.key.zeroize();
                }
            }
        }
    }
}

/// Whose lease set came along, if one did.
fn lease_set_of(payload: &Payload) -> Option<Hash> {
    payload.cloves.iter().find_map(|clove| match (&clove.target, &clove.message.body) {
        (Target::Local, Body::Store(Store { key, entry: Entry::LeaseSet(_), .. })) => Some(*key),
        _ => None,
    })
}

/// The tags of replies to a New Session message.
fn reply_tags(noise: &Noise) -> TagSet {
    let ck = noise.chaining_key();
    TagSet::new(ck, &hkdf1(ck, &[], "SessionReplyTags"), 0)
}
