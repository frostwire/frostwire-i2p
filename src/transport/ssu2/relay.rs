// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2 relays: how a router reaches one that nobody can dial, in all three roles, without sockets.
//!
//! Charlie, behind a firewall, asks routers that others can dial for a relay tag, and publishes
//! them as his introducers: their hashes and tags, without a host of his own. Alice, who wants to
//! reach Charlie, asks one of them, Bob, over a session. Bob passes the request to Charlie, who
//! agrees, sends Alice a token through Bob, and a Hole Punch straight to her address, which opens
//! his firewall to her. Alice then starts an ordinary handshake with that token.
//!
//! See the Relay Process section of <https://i2p.net/en/docs/specs/ssu2/>.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use super::blocks::{self, Block};
use super::handshake::{seal_long, with_padding};
use super::header::{HOLE_PUNCH, Header, nonce_ids};
use super::peer_test::{Context, endpoint_bytes, parse_endpoint, ssu2_of, testable};
use super::{Waiting, pending_room};
use crate::crypto::{random, random_below};
use crate::data::{Hash, RouterInfo};
use crate::i2np::seconds;

/// What signatures of relay requests start with.
const REQUEST: &[u8] = b"RelayRequestData";
/// What signatures of relay responses start with.
const AGREEMENT: &[u8] = b"RelayAgreementOK";
/// Introducers we keep, as the specification allows.
pub const MAX_INTRODUCERS: usize = 3;
/// How long an introducer is published for, in ms.
const INTRODUCER_FOR: u64 = 60 * 60_000;
/// When we ask an introducer for a tag again, in ms.
const RENEW_AFTER: u64 = 50 * 60_000;
/// How long a tag request may go unanswered, in ms.
const ASK_FOR: u64 = 15_000;
/// How long Alice tries, the handshake with an introducer included, in ms.
const INTRODUCE_FOR: u64 = 30_000;
/// How long Bob and Charlie keep an introduction, in ms.
const HELPER_FOR: u64 = 15_000;
/// Routers that we keep a tag for, as Bob.
const MAX_TAGS: usize = 256;
/// How often we forget the tags of sessions that ended, in ms. With 256 tags and a thousand
/// sessions that takes too long to do for every datagram.
const SWEEP_EVERY: u64 = 1_000;
/// Introductions at once in each role.
const MAX_PENDING: usize = 64;
/// How far a timestamp may be from our clock, in seconds.
const MAX_SKEW: u32 = 120;
/// How long Charlie's token for Alice is good, in seconds.
const TOKEN_FOR: u32 = 60;
/// Codes of answers.
mod code {
    /// Accepted.
    pub const ACCEPT: u8 = 0;
    /// Bob refused: too many introductions.
    pub const BOB_LIMIT: u8 = 3;
    /// Bob refused: the signature is wrong.
    pub const BOB_SIGNATURE: u8 = 4;
    /// Bob refused: no router has that tag.
    pub const NO_TAG: u8 = 5;
    /// Bob refused: he does not know Alice.
    pub const NO_ALICE: u8 = 6;
    /// Charlie refused, for no reason he says.
    pub const CHARLIE: u8 = 64;
    /// Charlie refused: the address cannot be reached.
    pub const CHARLIE_ADDRESS: u8 = 65;
    /// Charlie refused: too many introductions.
    pub const CHARLIE_LIMIT: u8 = 66;
    /// Charlie refused: the signature is wrong.
    pub const CHARLIE_SIGNATURE: u8 = 67;
    /// Charlie refused: he has a session with Alice already.
    pub const CONNECTED: u8 = 68;
    /// Charlie refused: he does not know Alice.
    pub const UNKNOWN: u8 = 70;
}

/// A router that introduces us, as published in our SSU2 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Introducer {
    /// The router.
    pub router: Hash,
    /// The tag it gave us.
    pub tag: u32,
    /// When the introducer expires, in seconds.
    pub expires: u32,
}

/// What the endpoint should do.
#[derive(Debug)]
pub enum Act {
    /// Send blocks over a session, in this order.
    Session(u64, Vec<Block>),
    /// Send a datagram.
    Send(SocketAddr, Vec<u8>),
    /// Alice: Charlie agreed. Start the handshake as `id`, at `at`, with `token`.
    Dial {
        /// The ID that [`Relays::introduce`] returned.
        id: u64,
        /// Charlie.
        info: Box<RouterInfo>,
        /// Where Charlie is.
        at: SocketAddr,
        /// The token for the Session Request.
        token: u64,
    },
    /// Alice: the introduction failed.
    Failed(u64, Hash),
    /// Charlie: a token that Alice's Session Request from this address will carry.
    Issue(SocketAddr, u64, u32),
    /// Charlie: our introducers changed.
    Introducers,
}

/// What a relay request says: the part that Alice signed, and the signature after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request {
    /// The introduction.
    pub nonce: u32,
    /// Charlie's tag at Bob.
    pub tag: u32,
    /// When Alice signed it, in seconds.
    pub time: u32,
    /// Where Alice is.
    pub alice: SocketAddr,
    /// How long the signed part is.
    pub signed: usize,
}

/// Reads the data of a Relay Request or Relay Intro block.
pub fn parse_request(data: &[u8]) -> Option<Request> {
    let (nonce, rest) = data.split_first_chunk::<4>()?;
    let (tag, rest) = rest.split_first_chunk::<4>()?;
    let (time, rest) = rest.split_first_chunk::<4>()?;
    let (&version, rest) = rest.split_first()?;
    let (alice, read) = parse_endpoint(rest)?;
    (version == 2).then_some(Request {
        nonce: u32::from_be_bytes(*nonce),
        tag: u32::from_be_bytes(*tag),
        time: u32::from_be_bytes(*time),
        alice,
        signed: read.saturating_add(13),
    })
}

/// What a relay response says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Response {
    /// The introduction.
    pub nonce: u32,
    /// When it was signed, in seconds; 0 if the response stops after the nonce.
    pub time: u32,
    /// Where Charlie is, if he says.
    pub charlie: Option<SocketAddr>,
    /// How long the signed part is.
    pub signed: usize,
    /// Charlie's token for Alice, when he agreed.
    pub token: Option<u64>,
}

/// Reads the data of a Relay Response block. A response that agrees ends with a token.
pub fn parse_response(data: &[u8], accepted: bool) -> Option<Response> {
    let (nonce, rest) = data.split_first_chunk::<4>()?;
    let nonce = u32::from_be_bytes(*nonce);
    let Some((time, rest)) = rest.split_first_chunk::<4>() else {
        return (!accepted).then_some(Response { nonce, time: 0, charlie: None, signed: 4, token: None });
    };
    let (&version, rest) = rest.split_first()?;
    let (charlie, read) = match rest.first()? {
        0 => (None, 1),
        _ => parse_endpoint(rest).map(|(at, read)| (Some(at), read))?,
    };
    let signed = read.saturating_add(9);
    // After the signed part: the signature, and the token if Charlie agreed.
    let token = if accepted {
        let (signature, token) = data.get(signed..)?.split_last_chunk::<8>()?;
        if signature.is_empty() {
            return None;
        }
        Some(u64::from_be_bytes(*token))
    } else {
        None
    };
    (version == 2 && (charlie.is_some() || !accepted)).then_some(Response {
        nonce,
        time: u32::from_be_bytes(*time),
        charlie,
        signed,
        token,
    })
}

/// What a signature covers: the prologue, Bob's hash, Charlie's for a request, the data.
fn signed_message(prologue: &[u8], bob: &Hash, charlie: Option<&Hash>, data: &[u8]) -> Vec<u8> {
    let mut message = prologue.to_vec();
    message.extend_from_slice(&bob.0);
    if let Some(charlie) = charlie {
        message.extend_from_slice(&charlie.0);
    }
    message.extend_from_slice(data);
    message
}

/// Whether `data` carries a good signature of `by` over `message`, after its first `part`
/// bytes. The signature ends `tail` bytes before the end.
fn verified(by: &RouterInfo, message: &[u8], data: &[u8], part: usize, tail: usize) -> bool {
    let Some(rest) = data.get(part..) else { return false };
    let Some(signature) = rest.get(..rest.len().saturating_sub(tail)) else { return false };
    !signature.is_empty() && by.identity().verify(message, signature).is_ok()
}

/// A relay response's signed part: nonce, time, version and an endpoint, if any.
fn response_part(nonce: u32, time: u32, charlie: Option<SocketAddr>) -> Vec<u8> {
    let mut out = nonce.to_be_bytes().to_vec();
    out.extend_from_slice(&time.to_be_bytes());
    out.push(2);
    match charlie {
        Some(at) => out.extend_from_slice(&endpoint_bytes(at)),
        None => out.push(0),
    }
    out
}

/// A router's introducers from its SSU2 address, those that have not expired.
fn introducers_of(info: &RouterInfo, now: u64) -> Vec<(Hash, u32)> {
    let time = seconds(now);
    info.addresses()
        .iter()
        .filter(|address| address.is_ssu2())
        .flat_map(crate::data::Address::introducers)
        .filter(|(_, _, expires)| expires.is_none_or(|expires| expires > time))
        .map(|(router, tag, _)| (router, tag))
        .collect()
}

/// An introduction of ours, as Alice.
struct AliceIntro {
    /// The ID of the dial, which the handshake with Charlie takes.
    id: u64,
    /// Charlie.
    charlie: RouterInfo,
    /// The introducer, and its tag for Charlie.
    bob: (Hash, u32),
    /// Whether the request went out.
    asked: bool,
    /// Whether the handshake started.
    started: bool,
    /// When we give up.
    deadline: u64,
}

/// A request that we pass on as Bob.
struct BobIntro {
    /// Alice across all her sessions.
    alice_hash: Hash,
    /// The session with Alice.
    alice: u64,
    /// The session with Charlie.
    charlie: u64,
    /// When we forget it.
    deadline: u64,
}

/// An introduction we agreed to as Charlie.
struct Agreement {
    bob: Hash,
    alice: Hash,
    deadline: u64,
}

/// One of our introducers, as Charlie.
struct Ours {
    /// Its session.
    session: u64,
    /// What we publish.
    published: Introducer,
    /// When it gave us the tag.
    since: u64,
}

/// Every relay in progress, in every role.
#[derive(Default)]
pub struct Relays {
    /// Ours, by nonce.
    alice: HashMap<u32, AliceIntro>,
    /// Tags we gave, as Bob: the session of the router that has each.
    tags: HashMap<u32, u64>,
    /// Requests we pass on, by nonce.
    bob: HashMap<u32, BobIntro>,
    /// Whether we want introducers, being firewalled.
    wanted: bool,
    /// Our introducers.
    ours: Vec<Ours>,
    /// Sessions we asked for a tag, and when.
    asked: HashMap<u64, u64>,
    /// Sessions that did not answer when asked: a router may decline in silence, and is not asked
    /// again in the same session.
    silent: HashSet<u64>,
    /// Relay Intros waiting for Alice's router info.
    waiting: Vec<Waiting>,
    /// When we agreed to introductions lately, as Charlie.
    agreed: Vec<Agreement>,
    /// When we last forgot the tags of sessions that ended, in ms.
    swept: u64,
}

impl Relays {
    /// Our introducers, as we publish them.
    pub fn introducers(&self) -> Vec<Introducer> {
        self.ours.iter().map(|ours| ours.published).collect()
    }

    /// Whether to look for introducers: we are firewalled. Without, we drop those we have.
    pub fn want_introducers(&mut self, wanted: bool) -> Vec<Act> {
        self.wanted = wanted;
        if wanted || self.ours.is_empty() {
            return Vec::new();
        }
        self.ours.clear();
        self.asked.clear();
        vec![Act::Introducers]
    }

    /// Charlie: whether to ask for a tag in the Session Request of the dial `id` to `info`: we
    /// want introducers, and it introduces others. If so, the request counts as asked. A dial that
    /// got a Retry makes a second Session Request, which asks if the first did.
    pub fn ask_at_once(&mut self, info: &RouterInfo, id: u64, now: u64) -> bool {
        self.asked.remove(&id);
        let room = MAX_INTRODUCERS.saturating_sub(self.ours.len()).saturating_sub(self.asked.len());
        let ask = self.wanted && room > 0 && introduces_others(info);
        if ask {
            self.asked.insert(id, now);
        }
        ask
    }

    /// Alice: starts an introduction to `charlie`, through an introducer we have a session with,
    /// else one we can dial among `known`. Returns the dial ID, or None if no introducer will do.
    pub fn introduce(
        &mut self,
        context: &Context<'_>,
        charlie: &RouterInfo,
        known: &[RouterInfo],
    ) -> Option<(u64, Option<RouterInfo>)> {
        if self.alice.len() >= MAX_PENDING {
            return None;
        }
        let introducers = introducers_of(charlie, context.now);
        let linked = introducers.iter().filter(|(router, _)| context.session_with(router).is_some()).copied();
        let linked: Vec<(Hash, u32)> = linked.collect();
        let (bob, dial) = if let Some(&bob) = linked.get(random_below(linked.len().max(1))) {
            (bob, None)
        } else {
            let dialable: Vec<(Hash, u32, &RouterInfo)> = introducers
                .iter()
                .filter_map(|(router, tag)| {
                    let info = known.iter().find(|info| info.hash() == *router && info.ssu2().is_some())?;
                    Some((*router, *tag, info))
                })
                .collect();
            let &(router, tag, info) = dialable.get(random_below(dialable.len().max(1)))?;
            ((router, tag), Some(info.clone()))
        };
        let id = u64::from_be_bytes(random());
        let nonce = loop {
            let nonce = u32::from_be_bytes(random());
            if nonce != 0 && !self.alice.contains_key(&nonce) {
                break nonce;
            }
        };
        let intro = AliceIntro {
            id,
            charlie: charlie.clone(),
            bob,
            asked: false,
            started: false,
            deadline: context.now.saturating_add(INTRODUCE_FOR),
        };
        self.alice.insert(nonce, intro);
        Some((id, dial))
    }

    /// Alice: ends the introduction that [`Relays::introduce`] called `id`. Whoever answers it later
    /// answers nobody.
    pub fn cancel(&mut self, id: u64) {
        self.alice.retain(|_, intro| intro.id != id);
    }

    /// A relay block that came over the session `from`.
    pub fn in_session(&mut self, context: &Context<'_>, from: u64, block: Block) -> Vec<Act> {
        match block {
            Block::RelayTagRequest => self.tag_asked(context, from),
            Block::RelayTag(tag) => self.tag_given(context, from, tag),
            Block::RelayRequest(data) => self.bob_asked(context, from, data),
            Block::RelayIntro { alice, data } => self.charlie_asked(context, from, alice, data),
            Block::RelayResponse { code, data } => self.answered(context, from, code, data),
            _ => Vec::new(),
        }
    }

    /// Bob: a router asks for a tag. We give one if others can dial us.
    fn tag_asked(&mut self, context: &Context<'_>, from: u64) -> Vec<Act> {
        if !context.reachable {
            return Vec::new();
        }
        let tag = match self.tags.iter().find(|(_, session)| **session == from) {
            Some((tag, _)) => *tag,
            None if self.tags.len() < MAX_TAGS => loop {
                let tag = u32::from_be_bytes(random());
                if tag != 0 && !self.tags.contains_key(&tag) {
                    self.tags.insert(tag, from);
                    break tag;
                }
            },
            None => return Vec::new(),
        };
        vec![Act::Session(from, vec![Block::RelayTag(tag)])]
    }

    /// Charlie: an introducer gives us a tag.
    fn tag_given(&mut self, context: &Context<'_>, from: u64, tag: u32) -> Vec<Act> {
        let Some((router, _)) = context.session(from) else { return Vec::new() };
        if self.asked.remove(&from).is_none() || !self.wanted || tag == 0 {
            return Vec::new();
        }
        self.ours.retain(|ours| ours.session != from);
        if self.ours.len() >= MAX_INTRODUCERS {
            return Vec::new();
        }
        let expires = seconds(context.now.saturating_add(INTRODUCER_FOR));
        let published = Introducer { router, tag, expires };
        self.ours.push(Ours { session: from, published, since: context.now });
        vec![Act::Introducers]
    }

    /// Bob: Alice asks us to introduce her. We pass her request to Charlie, or refuse.
    fn bob_asked(&mut self, context: &Context<'_>, alice: u64, data: Vec<u8>) -> Vec<Act> {
        let (Some((alice_hash, _)), Some(request)) = (context.session(alice), parse_request(&data)) else {
            return Vec::new();
        };
        if self.bob.contains_key(&request.nonce) {
            return Vec::new();
        }
        let refuse = |code: u8| {
            let part = response_part(request.nonce, seconds(context.now), None);
            let signature = context.keys.sign(&signed_message(AGREEMENT, &context.us, None, &part));
            let mut data = part;
            data.extend_from_slice(&signature);
            vec![Act::Session(alice, vec![Block::RelayResponse { code, data }])]
        };
        let Some(&charlie) = self.tags.get(&request.tag) else { return refuse(code::NO_TAG) };
        let Some((charlie_hash, _)) = context.session(charlie) else { return refuse(code::NO_TAG) };
        let Some(info) = context.infos.get(&alice_hash) else { return refuse(code::NO_ALICE) };
        let message = signed_message(
            REQUEST,
            &context.us,
            Some(&charlie_hash),
            data.get(..request.signed).unwrap_or(&[]),
        );
        if !verified(info, &message, &data, request.signed, 0) {
            return refuse(code::BOB_SIGNATURE);
        }
        if alice_hash == charlie_hash
            || !pending_room(&mut self.bob, alice_hash, context.now, MAX_PENDING, |intro| {
                (intro.alice_hash, intro.deadline)
            })
        {
            return refuse(code::BOB_LIMIT);
        }
        let deadline = context.now.saturating_add(HELPER_FOR);
        self.bob.insert(request.nonce, BobIntro { alice_hash, alice, charlie, deadline });
        let info = Block::RouterInfo { data: info.as_bytes().to_vec(), flood: false };
        vec![Act::Session(charlie, vec![info, Block::RelayIntro { alice: alice_hash, data }])]
    }

    /// A Relay Response: Bob passes Charlie's on to Alice; Alice learns whether Charlie agreed.
    fn answered(&mut self, context: &Context<'_>, from: u64, result: u8, data: Vec<u8>) -> Vec<Act> {
        let Some(response) = parse_response(&data, result == code::ACCEPT) else { return Vec::new() };
        if let Some(intro) = self.bob.get(&response.nonce)
            && intro.charlie == from
        {
            let alice = intro.alice;
            self.bob.remove(&response.nonce);
            return vec![Act::Session(alice, vec![Block::RelayResponse { code: result, data }])];
        }
        let Some((bob, _)) = context.session(from) else { return Vec::new() };
        self.alice_answered(context, &bob, None, result, &data, &response)
    }

    /// Alice: Charlie's answer, through Bob or in a Hole Punch from `punched`.
    fn alice_answered(
        &mut self,
        context: &Context<'_>,
        bob: &Hash,
        punched: Option<SocketAddr>,
        result: u8,
        data: &[u8],
        response: &Response,
    ) -> Vec<Act> {
        let Some(intro) =
            self.alice.get(&response.nonce).filter(|intro| intro.bob.0 == *bob && !intro.started)
        else {
            return Vec::new();
        };
        let (id, charlie) = (intro.id, intro.charlie.hash());
        let agreed = result == code::ACCEPT
            && response.time.abs_diff(seconds(context.now)) <= MAX_SKEW
            && verified(
                &intro.charlie,
                &signed_message(AGREEMENT, bob, None, data.get(..response.signed).unwrap_or(&[])),
                data,
                response.signed,
                8,
            );
        // Charlie may sit behind a NAT that gave the Hole Punch another port than he thinks.
        // Introductions stay in IPv4.
        let usable = |at: &SocketAddr| at.is_ipv4() && testable(*at);
        let at = punched.filter(usable).or(response.charlie.filter(usable));
        let (Some(at), Some(token), true) = (at, response.token, agreed) else {
            self.alice.remove(&response.nonce);
            return vec![Act::Failed(id, charlie)];
        };
        let info = Box::new(intro.charlie.clone());
        if let Some(intro) = self.alice.get_mut(&response.nonce) {
            intro.started = true;
        }
        vec![Act::Dial { id, info, at, token }]
    }

    /// Charlie: Bob passes us Alice's request.
    fn charlie_asked(&mut self, context: &Context<'_>, bob: u64, alice: Hash, data: Vec<u8>) -> Vec<Act> {
        if !context.infos.contains_key(&alice) {
            Waiting::enqueue(&mut self.waiting, MAX_PENDING, context, bob, alice, data);
            return Vec::new();
        }
        self.charlie_decides(context, bob, alice, &data)
    }

    /// Bob can ask for many Alices. Each Alice gets at most four hole punches per helper window.
    fn agreement_room(&mut self, now: u64, bob: Hash, alice: Hash) -> bool {
        let (mut from_bob, mut for_alice) = (0usize, 0usize);
        self.agreed.retain(|entry| {
            if entry.deadline <= now {
                return false;
            }
            from_bob = from_bob.saturating_add(usize::from(entry.bob == bob));
            for_alice = for_alice.saturating_add(usize::from(entry.alice == alice));
            true
        });
        super::has_room(self.agreed.len(), from_bob, MAX_PENDING) && for_alice < 4
    }

    /// Charlie, once Alice's router info is known: we answer Bob, and if we agree, punch a hole
    /// toward Alice.
    fn charlie_decides(&mut self, context: &Context<'_>, bob: u64, alice: Hash, data: &[u8]) -> Vec<Act> {
        let (Some((bob_hash, _)), Some(request)) = (context.session(bob), parse_request(data)) else {
            return Vec::new();
        };
        let info = context.infos.get(&alice);
        let intro = info.and_then(|info| ssu2_of(info, false)).map(|(_, intro)| intro);
        let ours = self.ours.iter().find(|ours| ours.session == bob);
        let message =
            signed_message(REQUEST, &bob_hash, Some(&context.us), data.get(..request.signed).unwrap_or(&[]));
        let result = if info.is_none() || intro.is_none() {
            code::UNKNOWN
        } else if !request.alice.is_ipv4() || !testable(request.alice) {
            code::CHARLIE_ADDRESS
        } else if !info.is_some_and(|info| verified(info, &message, data, request.signed, 0))
            || request.time.abs_diff(seconds(context.now)) > MAX_SKEW
        {
            code::CHARLIE_SIGNATURE
        } else if ours.is_none_or(|ours| ours.published.tag != request.tag) || context.address.is_none() {
            code::CHARLIE
        } else if context.session_with(&alice).is_some() {
            code::CONNECTED
        } else if !self.agreement_room(context.now, bob_hash, alice) {
            code::CHARLIE_LIMIT
        } else {
            code::ACCEPT
        };
        if result == code::ACCEPT {
            let deadline = context.now.saturating_add(HELPER_FOR);
            self.agreed.push(Agreement { bob: bob_hash, alice, deadline });
        }
        let time = seconds(context.now);
        let charlie = context.address.filter(|_| result == code::ACCEPT);
        let part = response_part(request.nonce, time, charlie);
        let signature = context.keys.sign(&signed_message(AGREEMENT, &bob_hash, None, &part));
        let mut response = part;
        response.extend_from_slice(&signature);
        let mut todo = Vec::new();
        if result == code::ACCEPT
            && let Some(intro) = intro
        {
            let token = loop {
                let token = u64::from_be_bytes(random());
                if token != 0 {
                    break token;
                }
            };
            response.extend_from_slice(&token.to_be_bytes());
            todo.push(Act::Issue(request.alice, token, time.saturating_add(TOKEN_FOR)));
            let block = Block::RelayResponse { code: result, data: response.clone() };
            if let Some(packet) = hole_punch(request.nonce, &intro, request.alice, block, context.now) {
                todo.push(Act::Send(request.alice, packet));
            }
        }
        todo.insert(0, Act::Session(bob, vec![Block::RelayResponse { code: result, data: response }]));
        todo
    }

    /// Alice: a Hole Punch from `from`, already opened.
    pub fn hole_punch(&mut self, context: &Context<'_>, from: SocketAddr, read: &[Block]) -> Vec<Act> {
        let Some((result, data)) = read.iter().find_map(|block| match block {
            Block::RelayResponse { code, data } => Some((*code, data)),
            _ => None,
        }) else {
            return Vec::new();
        };
        let Some(response) = parse_response(data, result == code::ACCEPT) else { return Vec::new() };
        let Some(bob) = self.alice.get(&response.nonce).map(|intro| intro.bob.0) else { return Vec::new() };
        if result != code::ACCEPT {
            return Vec::new();
        }
        self.alice_answered(context, &bob, Some(from), result, data, &response)
    }

    /// Sends requests whose introducer is linked now, asks for tags while we want introducers,
    /// goes on with Relay Intros whose router info came, and ends what is over.
    pub fn poll(&mut self, context: &Context<'_>) -> Vec<Act> {
        // Tags and introducers live as long as their session.
        let open = |id: &u64| context.sessions.link(*id).is_some();
        // Tags may wait to go: a request for one whose session ended is refused anyway.
        if context.now.saturating_sub(self.swept) >= SWEEP_EVERY {
            self.swept = context.now;
            let open: HashSet<u64> = context.sessions.links().map(|(id, ..)| id).collect();
            self.tags.retain(|_, session| open.contains(session));
            self.silent.retain(|session| open.contains(session));
        }
        let before = self.ours.len();
        self.ours.retain(|ours| open(&ours.session));
        let mut todo = if self.ours.len() == before { Vec::new() } else { vec![Act::Introducers] };
        let waiting = std::mem::take(&mut self.waiting);
        for request in waiting {
            let Waiting { bob, alice, ref data, deadline, .. } = request;
            if context.infos.contains_key(&alice) || deadline <= context.now {
                todo.extend(self.charlie_decides(context, bob, alice, data));
            } else {
                self.waiting.push(request);
            }
        }
        self.bob.retain(|_, intro| intro.deadline > context.now);
        let mut over = Vec::new();
        for (nonce, intro) in &mut self.alice {
            if !intro.asked
                && let Some(session) = context.session_with(&intro.bob.0)
                && let Some(alice) = context.address
            {
                intro.asked = true;
                let mut part = nonce.to_be_bytes().to_vec();
                part.extend_from_slice(&intro.bob.1.to_be_bytes());
                part.extend_from_slice(&seconds(context.now).to_be_bytes());
                part.push(2);
                part.extend_from_slice(&endpoint_bytes(alice));
                let charlie = intro.charlie.hash();
                let signature =
                    context.keys.sign(&signed_message(REQUEST, &intro.bob.0, Some(&charlie), &part));
                part.extend_from_slice(&signature);
                todo.push(Act::Session(session, vec![Block::RelayRequest(part)]));
            }
            if intro.started || context.now >= intro.deadline {
                over.push(*nonce);
            }
        }
        for nonce in over {
            if let Some(intro) = self.alice.remove(&nonce)
                && !intro.started
            {
                todo.push(Act::Failed(intro.id, intro.charlie.hash()));
            }
        }
        todo.extend(self.ask_for_tags(context));
        todo
    }

    /// Charlie: asks routers that introduce others for tags, while we want more introducers.
    fn ask_for_tags(&mut self, context: &Context<'_>) -> Vec<Act> {
        let now = context.now;
        let silent = &mut self.silent;
        self.asked.retain(|id, at| {
            let waiting = now.saturating_sub(*at) < ASK_FOR;
            if !waiting {
                silent.insert(*id);
            }
            waiting
        });
        let before = self.ours.len();
        self.ours.retain(|ours| now.saturating_sub(ours.since) < RENEW_AFTER);
        let mut todo = if self.ours.len() == before { Vec::new() } else { vec![Act::Introducers] };
        if !self.wanted {
            return todo;
        }
        let mut wanted = MAX_INTRODUCERS.saturating_sub(self.ours.len()).saturating_sub(self.asked.len());
        for (id, router, _) in context.sessions.links() {
            if wanted == 0 {
                break;
            }
            let busy = self.asked.contains_key(&id)
                || self.silent.contains(&id)
                || self.ours.iter().any(|ours| ours.session == id);
            if !busy && context.infos.get(&router).is_some_and(introduces_others) {
                self.asked.insert(id, now);
                todo.push(Act::Session(id, vec![Block::RelayTagRequest]));
                wanted = wanted.saturating_sub(1);
            }
        }
        todo
    }

    /// When [`Relays::poll`] has something to do, in ms.
    pub fn wakeup(&self, now: u64) -> Option<u64> {
        let alice = self.alice.values().map(|intro| intro.deadline);
        let waiting = self.waiting.iter().map(|request| request.deadline);
        let renew = self.ours.iter().map(|ours| ours.since.saturating_add(RENEW_AFTER));
        let asked = self.asked.values().map(|at| at.saturating_add(ASK_FOR));
        alice.chain(waiting).chain(renew).chain(asked).min().map(|at| at.max(now))
    }
}

/// Whether a router offers to introduce others: an SSU2 address with a host and the `C` capability.
pub fn introduces_others(info: &RouterInfo) -> bool {
    info.addresses().iter().any(|address| {
        address.dialable_ssu2() && address.options.get("caps").is_some_and(|caps| caps.contains('C'))
    })
}

/// A Hole Punch from Charlie to Alice, sealed with her intro key.
fn hole_punch(nonce: u32, key: &[u8; 32], alice: SocketAddr, response: Block, now: u64) -> Option<Vec<u8>> {
    let (destination, source) = nonce_ids(nonce);
    let token = u64::from_be_bytes(random()) | 1;
    let header = Header::long(HOLE_PUNCH, destination, u32::from_be_bytes(random()), source, token);
    let plain = [Block::DateTime(seconds(now)), Block::Address(alice), response];
    seal_long(&header, key, &with_padding(blocks::write(&plain), 200)).ok()
}
