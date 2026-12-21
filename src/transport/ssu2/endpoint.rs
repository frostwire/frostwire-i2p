// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Every SSU2 session of one UDP socket, without the socket.
//!
//! [`Endpoint::receive`] takes a datagram and finds what it belongs to: a session, a handshake we
//! answer, a handshake we started, or a new router greeting us. [`Endpoint::poll`] returns what to
//! send and what happened: sessions up and down, messages, router infos.
//!
//! A router that has no token from us gets a Retry with one before we start a handshake with it, so
//! a spoofed source address costs us one packet and one entry in a table of fixed size. Tokens are
//! single use.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;

use super::blocks::{self, Block};
use super::handshake::{self, Initiator, Peer, Responder, connection_id, open_long, peek, unmask_request};
use super::header::{
    self, HOLE_PUNCH, MIN_PACKET as SMALLEST, PEER_TEST, SESSION_CONFIRMED, SESSION_REQUEST, TOKEN_REQUEST,
};
use super::peer_test::{Context, Do, Outcome, PeerTests};
use super::relay::{Act, Introducer, Relays};
use super::session::{Event, Session};
use crate::crypto::{Key, KeyPair, random};
use crate::data::{Address, Hash, Keys, RouterInfo};
use crate::i2np::{Body, Entry, Message, Store, seconds};

/// Retransmission of handshake messages: the first wait, and the longest a handshake may take,
/// in ms.
const HANDSHAKE: (u64, u64) = (1_250, 15_000);
/// Handshakes others started with us, at once.
const MAX_ANSWERING: usize = 64;
/// Handshakes we started, at once.
const MAX_DIALING: usize = 64;
/// Sessions at once: as many as the core allows links for the highest bandwidth class (2 x 50 x
/// 14), so that it is the core that decides how many to keep.
const MAX_SESSIONS: usize = 1400;
/// Tokens we gave out and still accept. Strangers get them too, so a new one takes the place of the
/// oldest: whoever wants to crowd others out has to send this many requests per round trip.
const MAX_ISSUED: usize = 4096;
/// Tokens of others we keep.
const MAX_KEPT: usize = 1024;
/// Router infos we keep for peer tests and relays: one for each session, and as many again as those
/// routers may tell us about at once.
const MAX_INFOS: usize = MAX_SESSIONS + 512;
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
    /// A router sent its own router info.
    Info(Vec<u8>),
    /// A router told us the address it sees us at.
    Observed(Hash, SocketAddr),
    /// A block that no part of SSU2 takes.
    Block(Hash, Block),
    /// A peer test of ours ended.
    Tested(Outcome),
    /// Our introducers changed: the router info should say so.
    Introducers,
}

/// Where an address that a router told us really leads. Tests run routers on loopback that
/// publish public addresses; everywhere else, an address leads where it says.
pub type Route = std::sync::Arc<dyn Fn(SocketAddr) -> SocketAddr + Send + Sync>;

/// An open session as [`Context::sessions`] lists it: ID, router and address.
type Listed = (u64, Hash, SocketAddr);

/// What the peer test and relay machinery see of the endpoint.
macro_rules! context {
    ($self:ident, $now:expr, $sessions:expr) => {
        Context {
            keys: &$self.identity,
            us: $self.us,
            now: $now,
            sessions: $sessions,
            infos: &$self.infos,
            address: $self.address,
            reachable: $self.reachable,
            ipv6: $self.ipv6,
            route: &*$self.route,
        }
    };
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
    /// Its connection ID, from the Token Request.
    theirs_id: u64,
    /// The token of our Session Request, 0 before it.
    token: u64,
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
    /// Whether Session Request asked us for a relay tag.
    wants_tag: bool,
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

/// A token we gave to an address.
struct Issued {
    /// The token.
    token: u64,
    /// When it expires, in seconds.
    expires: u32,
    /// Its number, in the order in which we gave them.
    serial: u64,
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
    /// Tokens we gave, by address.
    issued: HashMap<SocketAddr, Issued>,
    /// How many tokens we ever gave, which tells the older from the newer.
    issues: u64,
    /// Tokens others gave us, by their address.
    kept: HashMap<SocketAddr, (u64, u32)>,
    /// Router infos of the routers we talk to and of those they tell us about.
    infos: HashMap<Hash, RouterInfo>,
    /// Peer tests in every role.
    tests: PeerTests,
    /// Introductions in every role.
    relays: Relays,
    /// Our address as others see it, if known.
    address: Option<SocketAddr>,
    /// Whether our router info says that others can dial us.
    reachable: bool,
    /// Whether to answer new inbound handshakes.
    listening: bool,
    /// Whether the driver can send to IPv6 addresses.
    ipv6: bool,
    /// Where addresses from other routers lead.
    route: Route,
    /// What happened.
    out: VecDeque<Output>,
}

impl Endpoint {
    /// An endpoint with our router identity, SSU2 static key, intro key and router info.
    pub fn new(identity: Keys, keys: KeyPair, intro: [u8; 32], info: RouterInfo) -> Self {
        let (us, reachable) = (info.hash(), info.ssu2().is_some());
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
            issues: 0,
            kept: HashMap::new(),
            infos: HashMap::new(),
            tests: PeerTests::default(),
            relays: Relays::default(),
            address: None,
            reachable,
            listening: true,
            ipv6: false,
            route: std::sync::Arc::new(|at| at),
            out: VecDeque::new(),
        }
    }

    /// Keeps a router info for peer tests and relays, unless we have a newer one. To make room, one
    /// of a router we have no session with goes: any router may send us as many as it likes.
    fn learn(&mut self, info: RouterInfo) {
        let router = info.hash();
        let known = self.infos.get(&router);
        if router == self.us || known.is_some_and(|known| known.published() > info.published()) {
            return;
        }
        if known.is_none() && self.infos.len() >= MAX_INFOS {
            let linked: HashSet<Hash> = self.open.values().map(|open| open.router).collect();
            if let Some(old) = self.infos.keys().find(|router| !linked.contains(router)).copied() {
                self.infos.remove(&old);
            }
        }
        self.infos.insert(router, info);
    }

    /// Sends a router info over a session: as a block if it is small, else as a DatabaseStore
    /// message.
    fn send_info(&mut self, id: u64, data: Vec<u8>, now: u64) {
        let Some(open) = self.open.get_mut(&id) else { return };
        let block = Block::RouterInfo { data, flood: false };
        // One that is small only when zipped would not go into a packet: see `Session::fits`.
        if open.session.fits(&block) && blocks::write(std::slice::from_ref(&block)).len() <= MAX_INFO_BLOCK {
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
        self.reachable = info.ssu2().is_some();
        self.info = info;
    }

    /// Where addresses that other routers tell us lead: those of peer tests and introductions.
    /// Tests use it; by default an address leads where it says.
    #[doc(hidden)]
    pub fn set_route(&mut self, route: Route) {
        self.route = route;
    }

    /// Whether to answer new inbound handshakes.
    pub fn set_listening(&mut self, listening: bool) {
        self.listening = listening;
    }

    /// Whether the driver can send to IPv6 addresses: then we test them, and help others test
    /// theirs.
    pub fn set_ipv6(&mut self, ipv6: bool) {
        self.ipv6 = ipv6;
    }

    /// Tells where others see us, once known: peer tests and introductions need it.
    pub fn set_address(&mut self, address: Option<SocketAddr>) {
        self.address = address;
    }

    /// Whether to look for introducers, because nobody can dial us. Without, those we have go.
    pub fn want_introducers(&mut self, wanted: bool, now: u64) {
        let acts = self.relays.want_introducers(wanted);
        self.act(acts, now);
    }

    /// Our introducers, to publish.
    pub fn introducers(&self) -> Vec<Introducer> {
        self.relays.introducers()
    }

    /// Reaches a router that nobody can dial, through one of its introducers: one we have a
    /// session with, else one among `known` that we can dial. Returns the ID that names this
    /// dial, as [`Endpoint::dial`] does, and the introducer to dial first, if any: the request
    /// goes out once a session with it is open.
    pub fn introduce(
        &mut self,
        info: &RouterInfo,
        known: &[RouterInfo],
        now: u64,
    ) -> (u64, Option<RouterInfo>) {
        let sessions = self.session_list();
        let context = context!(self, now, &sessions);
        let Some((id, bob)) = self.relays.introduce(&context, info, known) else {
            let id = handshake::random_id();
            self.out.push_back(Output::Down { id, router: info.hash() });
            return (id, None);
        };
        self.learn(info.clone());
        (id, bob)
    }

    /// Sessions open.
    pub fn sessions(&self) -> usize {
        self.open.len()
    }

    /// Dials a router at `at`, the place its SSU2 address names. Returns the ID that names this
    /// dial and its session; a failure, such as a router without SSU2, comes as [`Output::Down`].
    pub fn dial(&mut self, info: &RouterInfo, at: SocketAddr, now: u64) -> u64 {
        self.dial_as(info, at, now, None)
    }

    /// [`Endpoint::dial`], with the ID that an introduction has promised for it and the token that
    /// came of it, if this is one. Whatever happens is reported under that ID, as the driver waits
    /// for nothing else.
    fn dial_as(
        &mut self,
        info: &RouterInfo,
        at: SocketAddr,
        now: u64,
        introduced: Option<(u64, u64)>,
    ) -> u64 {
        let ours = introduced.map_or_else(handshake::random_id, |(id, _)| id);
        let router = info.hash();
        let address = ssu2_address(info, at);
        let Some((peer, mtu)) = address.and_then(|address| Some((Peer::of(address)?, address.mtu()))) else {
            self.out.push_back(Output::Down { id: ours, router });
            return ours;
        };
        self.learn(info.clone());
        let max_packet = handshake::max_packet(at, mtu);
        let full = self.dialing.len() >= MAX_DIALING || self.open.len() >= MAX_SESSIONS;
        // Token 0 is none: then we ask for one, as for a router that we have none of.
        let token = introduced.map(|(_, token)| token).filter(|token| *token != 0);
        let token = token.or_else(|| self.take_token(at, now));
        let first = if let Some(token) = token {
            let ids = Some((ours, handshake::random_id()));
            // Looking for introducers, we ask a router that introduces others for a tag at once.
            let ask = self.relays.ask_at_once(info, ours, now).then_some(Block::RelayTagRequest);
            Initiator::new(&self.keys, &self.intro, &peer, token, ids, seconds(now), ask.as_slice())
                .map(|initiator| (initiator.request.clone(), initiator.theirs_id, Some(initiator)))
        } else {
            Initiator::token_request_as(&peer, ours, seconds(now))
                .map(|(packet, theirs)| (packet, theirs, None))
        };
        let Ok((packet, theirs_id, initiator)) =
            first.map_err(|_| ()).and_then(|it| (!full).then_some(it).ok_or(()))
        else {
            self.out.push_back(Output::Down { id: ours, router });
            return ours;
        };
        self.out.push_back(Output::Send(at, packet.clone()));
        let dialing = Dialing {
            router,
            peer,
            at,
            max_packet,
            theirs_id,
            token: token.unwrap_or(0),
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

    /// Keeps a token another router gave us. When there are too many, the one that expires first
    /// goes.
    fn keep_token(&mut self, at: SocketAddr, token: u64, expires: u32) {
        if token == 0 {
            return;
        }
        if self.kept.len() >= MAX_KEPT
            && !self.kept.contains_key(&at)
            && let Some(first) = self.kept.iter().min_by_key(|(_, (_, expires))| *expires).map(|(at, _)| *at)
        {
            self.kept.remove(&first);
        }
        self.kept.insert(at, (token, expires));
    }

    /// Gives a token to an address, good for `lasts` seconds: the one it has, if that is still good.
    /// Another one would spoil a handshake under way whenever a Token Request comes twice, or a
    /// stranger sends one from a spoofed address.
    fn issue_token(&mut self, at: SocketAddr, lasts: u32, now: u64) -> (u64, u32) {
        let time = seconds(now);
        let expires = time.saturating_add(lasts);
        if let Some(issued) = self.issued.get_mut(&at).filter(|issued| issued.expires > time) {
            issued.expires = issued.expires.max(expires);
            return (issued.token, issued.expires);
        }
        let token = u64::from_be_bytes(random()).max(1);
        self.issue(at, token, expires);
        (token, expires)
    }

    /// Keeps a token we gave to an address, good until `expires`, in seconds.
    fn issue(&mut self, at: SocketAddr, token: u64, expires: u32) {
        if self.issued.len() >= MAX_ISSUED
            && !self.issued.contains_key(&at)
            && let Some(oldest) =
                self.issued.iter().min_by_key(|(_, issued)| issued.serial).map(|(at, _)| *at)
        {
            self.issued.remove(&oldest);
        }
        self.issues = self.issues.wrapping_add(1);
        self.issued.insert(at, Issued { token, expires, serial: self.issues });
    }

    /// Whether a token is one we gave to this address and still good; it is used up.
    fn token_ok(&mut self, at: SocketAddr, token: u64, now: u64) -> bool {
        token != 0
            && self.issued.get(&at).is_some_and(|ours| ours.token == token && ours.expires > seconds(now))
            && self.issued.remove(&at).is_some()
    }

    /// Returns whether an open session queued the message.
    pub fn send(&mut self, id: u64, message: &Message, now: u64) -> bool {
        self.open.get_mut(&id).is_some_and(|open| open.session.send(message, now))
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
            // Bob is asked over the family that is tested, and must help in it.
            .filter(|(_, _, at)| at.is_ipv6() == tested.is_ipv6())
            .filter(|(_, router, _)| {
                self.infos
                    .get(router)
                    .is_some_and(|info| super::peer_test::tests_others(info, tested.is_ipv6()))
            })
            .map(|(id, ..)| *id)
            .collect();
        let Some(&bob) = helpers.get(crate::crypto::random_below(helpers.len().max(1))) else { return false };
        let context = context!(self, now, &sessions);
        let Some(todo) = self.tests.start(&context, bob, tested) else { return false };
        self.apply(vec![todo], now);
        true
    }

    /// Whether a peer test of ours runs.
    pub fn testing(&self) -> bool {
        self.tests.testing()
    }

    /// The open sessions: ID, router and address.
    fn session_list(&self) -> Vec<Listed> {
        self.open.iter().map(|(id, open)| (*id, open.router, open.session.peer)).collect()
    }

    /// Does what the relays ask.
    fn act(&mut self, acts: Vec<Act>, now: u64) {
        for act in acts {
            match act {
                Act::Session(id, blocks) => self.apply(vec![Do::Session(id, blocks)], now),
                Act::Send(at, packet) => self.out.push_back(Output::Send((self.route)(at), packet)),
                Act::Dial { id, info, at, token } => {
                    self.dial_as(&info, (self.route)(at), now, Some((id, token)));
                }
                Act::Failed(id, router) => self.out.push_back(Output::Down { id, router }),
                Act::Issue(at, token, expires) => self.issue(at, token, expires),
                Act::Introducers => self.out.push_back(Output::Introducers),
            }
        }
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
                Do::Send(at, packet) => self.out.push_back(Output::Send((self.route)(at), packet)),
                Do::Tested(outcome) => self.out.push_back(Output::Tested(outcome)),
            }
        }
    }

    /// Ends a session, a dial or an introduction. Nothing is reported for it.
    pub fn close(&mut self, id: u64, now: u64) {
        self.dialing.remove(&id);
        self.relays.cancel(id);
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
                SESSION_REQUEST if self.listening => self.on_request(from, &mut packet, now),
                TOKEN_REQUEST if self.listening => self.on_token_request(from, &mut packet, now),
                PEER_TEST => self.on_peer_test(from, &mut packet, now),
                HOLE_PUNCH => self.on_hole_punch(from, &mut packet, now),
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
                self.on_events(id, router, events, now);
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
    fn on_events(&mut self, id: u64, router: Hash, events: Vec<Event>, now: u64) {
        // One packet can hold hundreds of blocks that need the list: it is made once, if at all.
        let mut sessions = None;
        for event in events {
            self.on_event(id, router, event, &mut sessions, now);
        }
    }

    /// One thing that a session's packet brought. `sessions` is [`Endpoint::session_list`], once
    /// something has needed it.
    fn on_event(
        &mut self,
        id: u64,
        router: Hash,
        event: Event,
        sessions: &mut Option<Vec<Listed>>,
        now: u64,
    ) {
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
                // Those of others only serve peer tests and relays here: the rest of the router does
                // not take from one router what it says about others.
                if let Ok(info) = RouterInfo::parse(&data) {
                    if info.hash() == router {
                        self.out.push_back(Output::Info(data));
                    }
                    self.learn(info);
                }
            }
            Event::Block(Block::PeerTest { number, code, hash, data }) => {
                let sessions = sessions.get_or_insert_with(|| self.session_list());
                let context = context!(self, now, sessions);
                let todo = self.tests.in_session(&context, id, number, code, hash, data);
                self.apply(todo, now);
            }
            Event::Block(
                block @ (Block::RelayTagRequest
                | Block::RelayTag(_)
                | Block::RelayRequest(_)
                | Block::RelayIntro { .. }
                | Block::RelayResponse { .. }),
            ) => {
                let sessions = sessions.get_or_insert_with(|| self.session_list());
                let context = context!(self, now, sessions);
                let acts = self.relays.in_session(&context, id, block);
                self.act(acts, now);
            }
            Event::Block(Block::NewToken { expires, token }) => {
                if let Some(at) = self.open.get(&id).map(|open| open.session.peer) {
                    let expires = expires.min(seconds(now).saturating_add(TOKEN_FOR.1));
                    self.keep_token(at, token, expires);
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
        // Session Confirmed is masked with other keys: unmasked with ours, its type byte is
        // random. Only a header that is ours, from Alice's connection, is her Session Request.
        let mut copy = packet.to_vec();
        let repeated = peek(packet, &self.intro)
            .is_some_and(|header| header.is_ours() && header.kind == SESSION_REQUEST)
            && unmask_request(&mut copy, &self.intro)
                .is_ok_and(|header| header.source == answering.responder.theirs_id);
        if repeated {
            // Our Session Created was lost.
            self.out.push_back(Output::Send(from, answering.responder.reply.clone()));
            return;
        }
        let Ok(complete) = answering.responder.add_fragment(packet) else { return };
        if !complete {
            return;
        }
        let Some(answering) = self.answering.remove(&id) else { return };
        let wants_tag = answering.wants_tag;
        let confirmed_k2 = answering.responder.confirmed_k2.clone();
        let theirs_id = answering.responder.theirs_id;
        let Ok((info, blocks, keys)) = answering.responder.confirm() else { return };
        let router = info.hash();
        if router == self.us || self.open.len() >= MAX_SESSIONS {
            return;
        }
        let mut session = Session::new(keys, theirs_id, from, now);
        session.set_max_packet(handshake::max_packet(from, ssu2_address(&info, from).and_then(Address::mtu)));
        session.confirmed(now);
        // A token for next time, so that Alice need not ask.
        let (token, expires) = self.issue_token(from, TOKEN_FOR.1, now);
        session.send_once(Block::NewToken { expires, token });
        self.open.insert(id, Open { router, session, confirming: None, confirmed_k2 });
        self.learn(info.clone());
        self.out.push_back(Output::Accepted { id, info: Box::new(info) });
        let asked = wants_tag.then_some(Block::RelayTagRequest);
        self.on_events(id, router, blocks.into_iter().chain(asked).map(Event::Block).collect(), now);
    }

    /// A Peer Test message out of session: 5 or 7 for a test of ours, 6 for one we answer.
    fn on_peer_test(&mut self, from: SocketAddr, packet: &mut [u8], now: u64) {
        let Ok((_, read)) = open_long(packet, &self.intro) else { return };
        let sessions = self.session_list();
        let context = context!(self, now, &sessions);
        let todo = self.tests.out_of_session(&context, from, &read);
        self.apply(todo, now);
    }

    /// A Hole Punch: Charlie agreed to an introduction of ours, and opened his firewall to us.
    fn on_hole_punch(&mut self, from: SocketAddr, packet: &mut [u8], now: u64) {
        let Ok((_, read)) = open_long(packet, &self.intro) else { return };
        let sessions = self.session_list();
        let context = context!(self, now, &sessions);
        let acts = self.relays.hole_punch(&context, from, &read);
        self.act(acts, now);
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
        let wants_tag = blocks.iter().any(|block| matches!(block, Block::RelayTagRequest));
        let answering = Answering {
            responder,
            at: from,
            again: (now.saturating_add(1_000), 2_000),
            deadline: now.saturating_add(HANDSHAKE.1),
            wants_tag,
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
            if peek(&packet, &intro).is_some_and(|header| header.is_ours() && header.kind == header::RETRY) {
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
        if header.token != 0 && header.token == dialing.token {
            // The same Retry again, as our Token Request went out twice. The handshake it started
            // goes on: a new one would not understand the Session Created that is on its way.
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
        let info = self.infos.get(&dialing.router).cloned();
        let ask = info.is_some_and(|info| self.relays.ask_at_once(&info, ours, now));
        let Ok(initiator) = Initiator::new(
            &self.keys,
            &self.intro,
            &dialing.peer,
            header.token,
            Some((ours, dialing.theirs_id)),
            seconds(now),
            ask.then_some(Block::RelayTagRequest).as_slice(),
        ) else {
            self.out.push_back(Output::Down { id: ours, router: dialing.router });
            return;
        };
        dialing.packet.clone_from(&initiator.request);
        dialing.initiator = Some(initiator);
        dialing.token = header.token;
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
            match block {
                Block::Address(at) => self.out.push_back(Output::Observed(router, at)),
                // An introducer may answer our tag request right away.
                block @ Block::RelayTag(_) => self.on_events(ours, router, vec![Event::Block(block)], now),
                _ => {}
            }
        }
    }

    /// What to send and what happened, as of `now`.
    pub fn poll(&mut self, now: u64) -> Vec<Output> {
        self.retransmit(now);
        let sessions = self.session_list();
        let context = context!(self, now, &sessions);
        let todo = self.tests.poll(&context);
        let acts = self.relays.poll(&context);
        self.apply(todo, now);
        self.act(acts, now);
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
        if let Some(relay) = self.relays.wakeup(now) {
            at = at.min(relay);
        }
        if !self.out.is_empty() {
            at = now;
        }
        at
    }
}

/// The SSU2 address of a router that we reach at `at`: the one with that host, else one of the
/// same family, else any, such as one with introducers.
fn ssu2_address(info: &RouterInfo, at: SocketAddr) -> Option<&Address> {
    let ssu2 = || info.addresses().iter().filter(|address| address.is_ssu2());
    ssu2()
        .find(|address| address.socket().is_some_and(|socket| socket.ip() == at.ip()))
        .or_else(|| {
            ssu2().find(|address| address.socket().is_some_and(|socket| socket.is_ipv4() == at.is_ipv4()))
        })
        .or_else(|| ssu2().next())
}
