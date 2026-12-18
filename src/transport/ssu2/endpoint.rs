// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Every SSU2 session of one UDP socket, without the socket.
//!
//! [`Endpoint::receive`] takes a datagram and finds what it belongs to: a session, a handshake we
//! answer, a handshake we started, or a new router greeting us. [`Endpoint::poll`] returns what to
//! send and what happened: sessions up and down, messages, router infos.
//!
//! A router that has no token from us gets a Retry with one before we keep any state for it, so a
//! spoofed source address costs us one packet. Tokens are single use.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use super::blocks::{self, Block};
use super::handshake::{
    self, Initiator, MAX_PACKET, Peer, Responder, connection_id, open_long, peek, unmask_request,
};
use super::header::{
    self, MIN_PACKET as SMALLEST, PEER_TEST, SESSION_CONFIRMED, SESSION_REQUEST, TOKEN_REQUEST,
};
use super::peer_test::{Context, Do, Outcome, PeerTests};
use super::session::{Event, Session};
use crate::crypto::{Key, KeyPair, random};
use crate::data::{Hash, Keys, RouterInfo};
use crate::i2np::{Body, Entry, Message, Store, seconds};

/// Retransmission of handshake messages: the first wait, and the longest a handshake may take,
/// in ms.
const HANDSHAKE: (u64, u64) = (1_250, 15_000);
/// Handshakes others started with us, at once.
const MAX_ANSWERING: usize = 64;
/// Handshakes we started, at once.
const MAX_DIALING: usize = 64;
/// Sessions at once.
const MAX_SESSIONS: usize = 512;
/// Tokens we gave out and still accept.
const MAX_ISSUED: usize = 4096;
/// Tokens of others we keep.
const MAX_KEPT: usize = 1024;
/// Router infos we keep for peer tests and relays.
const MAX_INFOS: usize = 512;
/// The largest router info block we send; a larger router info goes as a DatabaseStore message,
/// which can be cut into fragments.
const MAX_INFO_BLOCK: usize = 1_000;
/// How long a token from a Retry is good, and one from a NewToken block, in seconds.
const TOKEN_FOR: (u32, u32) = (60, 3600);
/// Termination reasons from the specification.
mod reason {
    /// Normal close.
    pub const NORMAL: u8 = 0;
    /// Clock skew.
    pub const SKEW: u8 = 7;
    /// Connection limits.
    pub const LIMITS: u8 = 19;
}

/// What happened, for the driver.
#[derive(Debug)]
pub enum Output {
    /// A datagram to send.
    Send(SocketAddr, Vec<u8>),
    /// A session we dialed is up. Its ID names it from now on.
    Up {
        /// The session.
        id: u64,
        /// The router.
        router: Hash,
    },
    /// A router dialed us and the handshake is over.
    Accepted {
        /// The session.
        id: u64,
        /// Its router info, as it sent it.
        info: Box<RouterInfo>,
    },
    /// A dial failed, or a session ended.
    Down {
        /// The session, or the dial.
        id: u64,
        /// The router.
        router: Hash,
    },
    /// A message came in.
    Message(Hash, Message),
    /// A router info came in.
    Info(Vec<u8>),
    /// A router told us the address it sees us at.
    Observed(Hash, SocketAddr),
    /// A block for the relay machinery.
    Block(Hash, Block),
    /// A peer test of ours ended.
    Tested(Outcome),
}

/// A dial in progress.
struct Dialing {
    /// The router.
    router: Hash,
    /// Its keys.
    peer: Peer,
    /// Where it is.
    at: SocketAddr,
    /// The largest packet it takes.
    max_packet: usize,
    /// Its connection ID, from the Token Request; the token, once we have one.
    theirs_id: u64,
    /// The handshake, once Session Request went out.
    initiator: Option<Initiator>,
    /// The packet to send again: Token Request or Session Request.
    packet: Vec<u8>,
    /// When to send it again, and the wait after that.
    again: (u64, u64),
    /// When we give up.
    deadline: u64,
}

/// A handshake somebody started with us.
struct Answering {
    /// The handshake.
    responder: Responder,
    /// Where the router is.
    at: SocketAddr,
    /// When to send Session Created again, and the wait after that.
    again: (u64, u64),
    /// When we give up.
    deadline: u64,
}

/// A session after its handshake.
struct Open {
    /// The router.
    router: Hash,
    /// The data phase.
    session: Session,
    /// Alice: Session Confirmed, sent again until Bob sends anything.
    confirming: Option<Confirming>,
    /// Bob: the key of Session Confirmed headers, to acknowledge one that comes again.
    confirmed_k2: Option<Key>,
}

/// Session Confirmed, until Bob answers.
struct Confirming {
    /// Its packets.
    packets: Vec<Vec<u8>>,
    /// When to send them again, and the wait after that.
    again: (u64, u64),
    /// When we give up on the session.
    deadline: u64,
}

/// Every SSU2 session of one socket.
pub struct Endpoint {
    /// Our router identity, which signs peer tests and relay requests.
    identity: Keys,
    /// Our SSU2 static key.
    keys: KeyPair,
    /// Our intro key.
    intro: [u8; 32],
    /// Our router info, for Session Confirmed.
    info: RouterInfo,
    /// Our router.
    us: Hash,
    /// Dials by our connection ID.
    dialing: HashMap<u64, Dialing>,
    /// Handshakes we answer, by our connection ID.
    answering: HashMap<u64, Answering>,
    /// Sessions by our connection ID.
    open: HashMap<u64, Open>,
    /// Tokens we gave, by address: the token and when it expires, in seconds.
    issued: HashMap<SocketAddr, (u64, u32)>,
    /// Tokens others gave us, by their address.
    kept: HashMap<SocketAddr, (u64, u32)>,
    /// Router infos of the routers we talk to and of those they tell us about.
    infos: HashMap<Hash, RouterInfo>,
    /// Peer tests in every role.
    tests: PeerTests,
    /// What happened.
    out: VecDeque<Output>,
}

impl Endpoint {
    /// An endpoint with our router identity, SSU2 static key, intro key and router info.
    pub fn new(identity: Keys, keys: KeyPair, intro: [u8; 32], info: RouterInfo) -> Self {
        let us = info.hash();
        Self {
            identity,
            keys,
            intro,
            info,
            us,
            dialing: HashMap::new(),
            answering: HashMap::new(),
            open: HashMap::new(),
            issued: HashMap::new(),
            kept: HashMap::new(),
            infos: HashMap::new(),
            tests: PeerTests::default(),
            out: VecDeque::new(),
        }
    }

    /// Keeps a router info for peer tests and relays.
    fn learn(&mut self, info: RouterInfo) {
        if info.hash() == self.us {
            return;
        }
        if self.infos.len() >= MAX_INFOS
            && let Some(old) = self.infos.keys().next().copied()
        {
            self.infos.remove(&old);
        }
        self.infos.insert(info.hash(), info);
    }

    /// Sends a router info over a session: as a block if it is small, else as a DatabaseStore
    /// message.
    fn send_info(&mut self, id: u64, data: Vec<u8>, now: u64) {
        let Some(open) = self.open.get_mut(&id) else { return };
        let block = Block::RouterInfo { data, flood: false };
        if blocks::write(std::slice::from_ref(&block)).len() <= MAX_INFO_BLOCK {
            open.session.send_control(block);
        } else if let Block::RouterInfo { data, .. } = block
            && let Ok(info) = RouterInfo::parse(&data)
            && let Ok(zipped) = crate::i2np::gzip(&data)
        {
            let store = Store { key: info.hash(), reply: None, entry: Entry::Router(zipped) };
            open.session.send(&Message::new(now.saturating_add(60_000), Body::Store(store)), now);
        }
    }

    /// Our static public key, for our address.
    pub fn static_key(&self) -> &[u8; 32] {
        self.keys.public()
    }

    /// Our intro key, for our address.
    pub const fn intro_key(&self) -> &[u8; 32] {
        &self.intro
    }

    /// A new router info of ours, for later handshakes.
    pub fn set_info(&mut self, info: RouterInfo) {
        self.info = info;
    }

    /// Sessions open.
    pub fn sessions(&self) -> usize {
        self.open.len()
    }

    /// Dials a router at `at`, the place its SSU2 address names. Returns the ID that names this
    /// dial and its session; a failure, such as a router without SSU2, comes as [`Output::Down`].
    pub fn dial(&mut self, info: &RouterInfo, at: SocketAddr, now: u64) -> u64 {
        let router = info.hash();
        let address = info.addresses().iter().find(|address| address.is_ssu2());
        let Some((peer, mtu)) = address.and_then(|address| Some((Peer::of(address)?, address.mtu()))) else {
            let id = handshake::random_id();
            self.out.push_back(Output::Down { id, router });
            return id;
        };
        self.learn(info.clone());
        let max_packet = mtu.map_or(MAX_PACKET, |mtu| mtu.saturating_sub(28));
        let full = self.dialing.len() >= MAX_DIALING || self.open.len() >= MAX_SESSIONS;
        let token = self.take_token(at, now);
        let first = if let Some(token) = token {
            Initiator::new(&self.keys, &self.intro, &peer, token, None, seconds(now), &[]).map(|initiator| {
                (initiator.request.clone(), initiator.ours_id, initiator.theirs_id, Some(initiator))
            })
        } else {
            Initiator::token_request(&peer, seconds(now))
                .map(|(packet, ours, theirs)| (packet, ours, theirs, None))
        };
        let Ok((packet, ours, theirs_id, initiator)) =
            first.map_err(|_| ()).and_then(|it| (!full).then_some(it).ok_or(()))
        else {
            let id = handshake::random_id();
            self.out.push_back(Output::Down { id, router });
            return id;
        };
        self.out.push_back(Output::Send(at, packet.clone()));
        let dialing = Dialing {
            router,
            peer,
            at,
            max_packet,
            theirs_id,
            initiator,
            packet,
            again: (now.saturating_add(HANDSHAKE.0), HANDSHAKE.0.saturating_mul(2)),
            deadline: now.saturating_add(HANDSHAKE.1),
        };
        self.dialing.insert(ours, dialing);
        ours
    }

    /// A token for an address, used up.
    fn take_token(&mut self, at: SocketAddr, now: u64) -> Option<u64> {
        let (token, expires) = self.kept.remove(&at)?;
        (expires > seconds(now)).then_some(token)
    }

    /// Keeps a token another router gave us.
    fn keep_token(&mut self, at: SocketAddr, token: u64, expires: u32, now: u64) {
        if token == 0 {
            return;
        }
        if self.kept.len() >= MAX_KEPT {
            let time = seconds(now);
            self.kept.retain(|_, (_, expires)| *expires > time);
        }
        if self.kept.len() < MAX_KEPT {
            self.kept.insert(at, (token, expires));
        }
    }

    /// Gives a token to an address.
    fn issue_token(&mut self, at: SocketAddr, lasts: u32, now: u64) -> (u64, u32) {
        if self.issued.len() >= MAX_ISSUED {
            let time = seconds(now);
            self.issued.retain(|_, (_, expires)| *expires > time);
        }
        let token = u64::from_be_bytes(random()).max(1);
        let expires = seconds(now).saturating_add(lasts);
        if self.issued.len() < MAX_ISSUED {
            self.issued.insert(at, (token, expires));
        }
        (token, expires)
    }

    /// Whether a token is one we gave to this address and still good; it is used up.
    fn token_ok(&mut self, at: SocketAddr, token: u64, now: u64) -> bool {
        token != 0
            && self.issued.get(&at).is_some_and(|(ours, expires)| *ours == token && *expires > seconds(now))
            && self.issued.remove(&at).is_some()
    }

    /// Queues a message for a session.
    pub fn send(&mut self, id: u64, message: &Message, now: u64) {
        if let Some(open) = self.open.get_mut(&id) {
            open.session.send(message, now);
        }
    }

    /// Queues a block that must arrive, for the peer test and relay machinery.
    pub fn send_control(&mut self, id: u64, block: Block) {
        if let Some(open) = self.open.get_mut(&id) {
            open.session.send_control(block);
        }
    }

    /// Starts a peer test of `tested`, our address as we think others see it, through a router
    /// we have a session with that offers to help. False if there is none, or a test of ours runs
    /// already. The outcome comes as [`Output::Tested`].
    pub fn peer_test(&mut self, tested: SocketAddr, now: u64) -> bool {
        if self.tests.testing() {
            return false;
        }
        let sessions = self.session_list();
        let helpers: Vec<u64> = sessions
            .iter()
            .filter(|(_, router, _)| self.infos.get(router).is_some_and(super::peer_test::tests_others))
            .map(|(id, ..)| *id)
            .collect();
        let Some(&bob) = helpers.get(crate::crypto::random_below(helpers.len().max(1))) else { return false };
        let context =
            Context { keys: &self.identity, us: self.us, now, sessions: &sessions, infos: &self.infos };
        let Some(todo) = self.tests.start(&context, bob, tested) else { return false };
        self.apply(vec![todo], now);
        true
    }

    /// Whether a peer test of ours runs.
    pub fn testing(&self) -> bool {
        self.tests.testing()
    }

    /// The open sessions: ID, router and address.
    fn session_list(&self) -> Vec<(u64, Hash, SocketAddr)> {
        self.open.iter().map(|(id, open)| (*id, open.router, open.session.peer)).collect()
    }

    /// Does what the peer tests ask.
    fn apply(&mut self, todo: Vec<Do>, now: u64) {
        for item in todo {
            match item {
                Do::Session(id, blocks) => {
                    for block in blocks {
                        if let Block::RouterInfo { data, .. } = block {
                            self.send_info(id, data, now);
                        } else if let Some(open) = self.open.get_mut(&id) {
                            open.session.send_control(block);
                        }
                    }
                }
                Do::Send(at, packet) => self.out.push_back(Output::Send(at, packet)),
                Do::Tested(outcome) => self.out.push_back(Output::Tested(outcome)),
            }
        }
    }

    /// Ends a session or a dial. Nothing is reported for it.
    pub fn close(&mut self, id: u64, now: u64) {
        self.dialing.remove(&id);
        if let Some(mut open) = self.open.remove(&id)
            && let Some(packet) = open.session.close(reason::NORMAL, now)
        {
            self.out.push_back(Output::Send(open.session.peer, packet));
        }
    }

    /// Ends every session, telling each router.
    pub fn close_all(&mut self, now: u64) {
        let ids: Vec<u64> = self.open.keys().copied().collect();
        for id in ids {
            self.close(id, now);
        }
        self.dialing.clear();
        self.answering.clear();
    }

    /// Takes a datagram. Anything that is not ours, or fails, is dropped without a word.
    pub fn receive(&mut self, from: SocketAddr, datagram: &[u8], now: u64) {
        if datagram.len() < SMALLEST || datagram.len() > 1500 {
            return;
        }
        let mut packet = datagram.to_vec();
        let Ok(id) = connection_id(&mut packet, &self.intro) else { return };
        if self.open.contains_key(&id) {
            self.on_session(id, from, &mut packet, now);
        } else if self.answering.contains_key(&id) {
            self.on_answering(id, from, &mut packet, now);
        } else if let Some(kind) =
            peek(&packet, &self.intro).filter(super::header::Header::is_ours).map(|h| h.kind)
        {
            match kind {
                SESSION_REQUEST => self.on_request(from, &mut packet, now),
                TOKEN_REQUEST => self.on_token_request(from, &mut packet, now),
                PEER_TEST => self.on_peer_test(from, &mut packet, now),
                _ => self.on_dialing(from, datagram, now),
            }
        } else {
            self.on_dialing(from, datagram, now);
        }
    }

    /// A packet of an open session.
    fn on_session(&mut self, id: u64, from: SocketAddr, packet: &mut [u8], now: u64) {
        let Some(open) = self.open.get_mut(&id) else { return };
        match open.session.receive(packet, from, now) {
            Ok(events) => {
                // Alice: Bob heard Session Confirmed.
                open.confirming = None;
                let router = open.router;
                for event in events {
                    self.on_event(id, router, event, now);
                }
            }
            Err(_) => {
                // Bob: Session Confirmed again, because our acknowledgement was lost.
                if let Some(k2) = &open.confirmed_k2
                    && peek(packet, k2).is_some_and(|header| header.kind == SESSION_CONFIRMED)
                {
                    open.session.confirmed(now);
                }
            }
        }
    }

    /// What a session's packet brought.
    fn on_event(&mut self, id: u64, router: Hash, event: Event, now: u64) {
        match event {
            Event::Message(message) => {
                if let Body::Store(Store { entry: Entry::Router(zipped), .. }) = &message.body
                    && let Ok(raw) = crate::i2np::gunzip(zipped, 64 * 1024)
                    && let Ok(info) = RouterInfo::parse(&raw)
                {
                    self.learn(info);
                }
                self.out.push_back(Output::Message(router, message));
            }
            Event::Closed(_) => {
                if let Some(mut open) = self.open.remove(&id) {
                    for (at, packet) in open.session.poll(now) {
                        self.out.push_back(Output::Send(at, packet));
                    }
                }
                self.out.push_back(Output::Down { id, router });
            }
            Event::Moved(_) => {}
            Event::Block(Block::RouterInfo { data, .. }) => {
                if let Ok(info) = RouterInfo::parse(&data) {
                    self.learn(info);
                }
                self.out.push_back(Output::Info(data));
            }
            Event::Block(Block::PeerTest { number, code, hash, data }) => {
                let sessions = self.session_list();
                let context = Context {
                    keys: &self.identity,
                    us: self.us,
                    now,
                    sessions: &sessions,
                    infos: &self.infos,
                };
                let todo = self.tests.in_session(&context, id, number, code, hash, data);
                self.apply(todo, now);
            }
            Event::Block(Block::NewToken { expires, token }) => {
                if let Some(at) = self.open.get(&id).map(|open| open.session.peer) {
                    let expires = expires.min(seconds(now).saturating_add(TOKEN_FOR.1));
                    self.keep_token(at, token, expires, now);
                }
            }
            Event::Block(Block::Address(at)) => self.out.push_back(Output::Observed(router, at)),
            Event::Block(block) => self.out.push_back(Output::Block(router, block)),
        }
    }

    /// A packet for a handshake we answer: Session Request again, or Session Confirmed.
    fn on_answering(&mut self, id: u64, from: SocketAddr, packet: &mut [u8], now: u64) {
        let Some(answering) = self.answering.get_mut(&id) else { return };
        if from != answering.at {
            return;
        }
        if peek(packet, &self.intro).is_some_and(|header| header.kind == SESSION_REQUEST) {
            // Our Session Created was lost.
            self.out.push_back(Output::Send(from, answering.responder.reply.clone()));
            return;
        }
        let Ok(complete) = answering.responder.add_fragment(packet) else { return };
        if !complete {
            return;
        }
        let Some(answering) = self.answering.remove(&id) else { return };
        let confirmed_k2 = answering.responder.confirmed_k2.clone();
        let theirs_id = answering.responder.theirs_id;
        let Ok((info, blocks, keys)) = answering.responder.confirm() else { return };
        let router = info.hash();
        if router == self.us || self.open.len() >= MAX_SESSIONS {
            return;
        }
        let mut session = Session::new(keys, theirs_id, from, now);
        let mtu = info.addresses().iter().find(|a| a.is_ssu2()).and_then(crate::data::Address::mtu);
        if let Some(mtu) = mtu {
            session.set_max_packet(mtu.saturating_sub(28));
        }
        session.confirmed(now);
        // A token for next time, so that Alice need not ask.
        let (token, expires) = self.issue_token(from, TOKEN_FOR.1, now);
        session.send_once(Block::NewToken { expires, token });
        self.open.insert(id, Open { router, session, confirming: None, confirmed_k2 });
        self.learn(info.clone());
        self.out.push_back(Output::Accepted { id, info: Box::new(info) });
        for block in blocks {
            self.on_event(id, router, Event::Block(block), now);
        }
    }

    /// A Peer Test message out of session: 5 or 7 for a test of ours, 6 for one we answer.
    fn on_peer_test(&mut self, from: SocketAddr, packet: &mut [u8], now: u64) {
        let Ok((_, read)) = open_long(packet, &self.intro) else { return };
        let sessions = self.session_list();
        let context =
            Context { keys: &self.identity, us: self.us, now, sessions: &sessions, infos: &self.infos };
        let todo = self.tests.out_of_session(&context, from, &read);
        self.apply(todo, now);
    }

    /// A Token Request: we answer with a Retry that carries a token.
    fn on_token_request(&mut self, from: SocketAddr, packet: &mut [u8], now: u64) {
        let Ok((header, blocks)) = open_long(packet, &self.intro) else { return };
        let skewed = handshake::date_time(&blocks).is_none_or(|time| !handshake::fresh(time, seconds(now)));
        let (token, _) = if skewed { (0, 0) } else { self.issue_token(from, TOKEN_FOR.0, now) };
        let refusal = skewed.then_some(reason::SKEW);
        if let Ok(retry) = handshake::retry(&header, &self.intro, token, from, seconds(now), refusal) {
            self.out.push_back(Output::Send(from, retry));
        }
    }

    /// A Session Request: with a good token we answer, otherwise a Retry gives one.
    fn on_request(&mut self, from: SocketAddr, packet: &mut [u8], now: u64) {
        let Ok(header) = unmask_request(packet, &self.intro) else { return };
        if !self.token_ok(from, header.token, now) {
            let (token, _) = self.issue_token(from, TOKEN_FOR.0, now);
            if let Ok(retry) = handshake::retry(&header, &self.intro, token, from, seconds(now), None) {
                self.out.push_back(Output::Send(from, retry));
            }
            return;
        }
        let full = self.answering.len() >= MAX_ANSWERING || self.open.len() >= MAX_SESSIONS;
        if full || self.answering.values().filter(|a| a.at.ip() == from.ip()).count() >= 4 {
            if let Ok(retry) =
                handshake::retry(&header, &self.intro, 0, from, seconds(now), Some(reason::LIMITS))
            {
                self.out.push_back(Output::Send(from, retry));
            }
            return;
        }
        let Ok((mut responder, blocks)) = Responder::accept(&self.keys, &self.intro, packet) else { return };
        if handshake::date_time(&blocks).is_none_or(|time| !handshake::fresh(time, seconds(now))) {
            if let Ok(retry) =
                handshake::retry(&header, &self.intro, 0, from, seconds(now), Some(reason::SKEW))
            {
                self.out.push_back(Output::Send(from, retry));
            }
            return;
        }
        let Ok(created) = responder.create(from, seconds(now), &[]) else { return };
        self.out.push_back(Output::Send(from, created));
        let answering = Answering {
            responder,
            at: from,
            again: (now.saturating_add(1_000), 2_000),
            deadline: now.saturating_add(HANDSHAKE.1),
        };
        self.answering.insert(header.destination, answering);
    }

    /// A packet for a dial of ours: Retry or Session Created, masked with the router's intro key.
    fn on_dialing(&mut self, from: SocketAddr, datagram: &[u8], now: u64) {
        let candidates: Vec<u64> =
            self.dialing.iter().filter(|(_, dialing)| dialing.at == from).map(|(id, _)| *id).collect();
        for ours in candidates {
            let Some(dialing) = self.dialing.get(&ours) else { continue };
            let intro = dialing.peer.intro_key;
            let mut packet = datagram.to_vec();
            if connection_id(&mut packet, &intro).ok() != Some(ours) {
                continue;
            }
            if let Some(initiator) = &dialing.initiator
                && initiator.is_created(&packet)
            {
                self.on_created(ours, &mut packet, now);
                return;
            }
            if peek(&packet, &intro).is_some_and(|header| header.kind == header::RETRY) {
                self.on_retry(ours, &mut packet, now);
                return;
            }
        }
    }

    /// A Retry to a dial of ours: a token, or a refusal.
    fn on_retry(&mut self, ours: u64, packet: &mut [u8], now: u64) {
        let Some(dialing) = self.dialing.get(&ours) else { return };
        let Ok((header, blocks)) = open_long(packet, &dialing.peer.intro_key) else { return };
        if header.destination != ours || header.source != dialing.theirs_id {
            return;
        }
        let refused = blocks.iter().any(|block| matches!(block, Block::Termination { .. }));
        if let Some(at) = blocks.iter().find_map(|block| match block {
            Block::Address(at) => Some(*at),
            _ => None,
        }) {
            self.out.push_back(Output::Observed(dialing.router, at));
        }
        let Some(mut dialing) = self.dialing.remove(&ours) else { return };
        if refused || header.token == 0 {
            self.out.push_back(Output::Down { id: ours, router: dialing.router });
            return;
        }
        let Ok(initiator) = Initiator::new(
            &self.keys,
            &self.intro,
            &dialing.peer,
            header.token,
            Some((ours, dialing.theirs_id)),
            seconds(now),
            &[],
        ) else {
            self.out.push_back(Output::Down { id: ours, router: dialing.router });
            return;
        };
        dialing.packet.clone_from(&initiator.request);
        dialing.initiator = Some(initiator);
        dialing.again = (now.saturating_add(HANDSHAKE.0), HANDSHAKE.0.saturating_mul(2));
        self.out.push_back(Output::Send(dialing.at, dialing.packet.clone()));
        self.dialing.insert(ours, dialing);
    }

    /// Session Created to a dial of ours: we confirm, and the session is open.
    fn on_created(&mut self, ours: u64, packet: &mut [u8], now: u64) {
        let Some(mut dialing) = self.dialing.remove(&ours) else { return };
        let Some(mut initiator) = dialing.initiator.take() else { return };
        let router = dialing.router;
        let Ok(blocks) = initiator.read_created(packet) else {
            self.out.push_back(Output::Down { id: ours, router });
            return;
        };
        if handshake::date_time(&blocks).is_none_or(|time| !handshake::fresh(time, seconds(now))) {
            self.out.push_back(Output::Down { id: ours, router });
            return;
        }
        let theirs_id = initiator.theirs_id;
        let Ok((packets, keys)) = initiator.confirm(&self.info, &[], dialing.max_packet) else {
            self.out.push_back(Output::Down { id: ours, router });
            return;
        };
        for packet in &packets {
            self.out.push_back(Output::Send(dialing.at, packet.clone()));
        }
        let mut session = Session::new(keys, theirs_id, dialing.at, now);
        session.skip_first();
        session.set_max_packet(dialing.max_packet);
        let confirming = Some(Confirming {
            packets,
            again: (now.saturating_add(HANDSHAKE.0), HANDSHAKE.0.saturating_mul(2)),
            deadline: now.saturating_add(HANDSHAKE.1),
        });
        self.open.insert(ours, Open { router, session, confirming, confirmed_k2: None });
        self.out.push_back(Output::Up { id: ours, router });
        for block in blocks {
            if let Block::Address(at) = block {
                self.out.push_back(Output::Observed(router, at));
            }
        }
    }

    /// What to send and what happened, as of `now`.
    pub fn poll(&mut self, now: u64) -> Vec<Output> {
        self.retransmit(now);
        let sessions = self.session_list();
        let context =
            Context { keys: &self.identity, us: self.us, now, sessions: &sessions, infos: &self.infos };
        let todo = self.tests.poll(&context);
        self.apply(todo, now);
        let mut dead = Vec::new();
        for (id, open) in &mut self.open {
            for (at, packet) in open.session.poll(now) {
                self.out.push_back(Output::Send(at, packet));
            }
            if open.session.is_dead(now) || open.session.closed {
                dead.push((*id, open.router));
            }
        }
        for (id, router) in dead {
            self.open.remove(&id);
            self.out.push_back(Output::Down { id, router });
        }
        self.out.drain(..).collect()
    }

    /// Sends handshake messages again, and gives up on handshakes that took too long.
    fn retransmit(&mut self, now: u64) {
        let mut failed = Vec::new();
        for (id, dialing) in &mut self.dialing {
            if now >= dialing.deadline {
                failed.push((*id, dialing.router));
            } else if now >= dialing.again.0 {
                self.out.push_back(Output::Send(dialing.at, dialing.packet.clone()));
                dialing.again = (now.saturating_add(dialing.again.1), dialing.again.1.saturating_mul(2));
            }
        }
        for (id, router) in failed {
            self.dialing.remove(&id);
            self.out.push_back(Output::Down { id, router });
        }
        self.answering.retain(|_, answering| now < answering.deadline);
        for answering in self.answering.values_mut() {
            if now >= answering.again.0 {
                self.out.push_back(Output::Send(answering.at, answering.responder.reply.clone()));
                answering.again =
                    (now.saturating_add(answering.again.1), answering.again.1.saturating_mul(2));
            }
        }
        let mut unanswered = Vec::new();
        for (id, open) in &mut self.open {
            let Some(confirming) = &mut open.confirming else { continue };
            if now >= confirming.deadline {
                unanswered.push((*id, open.router));
            } else if now >= confirming.again.0 {
                for packet in &confirming.packets {
                    self.out.push_back(Output::Send(open.session.peer, packet.clone()));
                }
                confirming.again =
                    (now.saturating_add(confirming.again.1), confirming.again.1.saturating_mul(2));
            }
        }
        for (id, router) in unanswered {
            self.open.remove(&id);
            self.out.push_back(Output::Down { id, router });
        }
    }

    /// When [`Endpoint::poll`] has something to do next, in ms.
    pub fn wakeup(&self, now: u64) -> u64 {
        let mut at = now.saturating_add(1_000);
        for dialing in self.dialing.values() {
            at = at.min(dialing.again.0).min(dialing.deadline);
        }
        for answering in self.answering.values() {
            at = at.min(answering.again.0).min(answering.deadline);
        }
        for open in self.open.values() {
            at = at.min(open.session.wakeup());
            if let Some(confirming) = &open.confirming {
                at = at.min(confirming.again.0).min(confirming.deadline);
            }
        }
        if let Some(test) = self.tests.wakeup(now) {
            at = at.min(test);
        }
        if !self.out.is_empty() {
            at = now;
        }
        at
    }
}
