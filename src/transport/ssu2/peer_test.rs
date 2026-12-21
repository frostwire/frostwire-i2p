// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! SSU2 peer tests: whether other routers reach us, in all three roles, without sockets.
//!
//! Alice asks Bob, over a session, to test her address. Bob passes the request to Charlie, another
//! router he has a session with, and passes Charlie's answer back. If Charlie accepts, he sends
//! Alice message 5 out of session; Alice sends him message 6, and he answers with message 7, which
//! tells her the address he saw. Whether 5 and 7 arrive says whether Alice can be reached:
//!
//! | 4 | 5 | 7 | Result |
//! |---|---|---|---|
//! | no | – | – | unknown |
//! | yes | yes | – | reachable |
//! | yes | no | no | firewalled |
//! | yes | no | yes | firewalled, or behind a symmetric NAT if the port Charlie saw differs |
//!
//! See the Peer Test Process section of <https://i2p.net/en/docs/specs/ssu2/>.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use super::blocks::{self, Block};
use super::handshake::{date_time, seal_long, with_padding};
use super::header::{Header, PEER_TEST, nonce_ids};
use crate::crypto::{random, random_below};
use crate::data::{Hash, Keys, RouterInfo};
use crate::i2np::seconds;

/// What signatures of peer tests start with.
const PROLOGUE: &[u8] = b"PeerTestValidate";
/// How long Alice waits for an outcome, in ms.
const ALICE_FOR: u64 = 20_000;
/// How long Alice waits for message 5 after message 4 before she sends message 6 anyway.
const FIVE_FOR: u64 = 3_000;
/// Message 6 goes out this many times at most, this far apart, in ms.
const SIX: (u8, u64) = (3, 1_000);
/// How long Bob and Charlie keep a test, in ms.
const HELPER_FOR: u64 = 15_000;
/// How long Charlie waits for Alice's router info, which Bob sends before message 2, in ms.
const INFO_FOR: u64 = 3_000;
/// Tests at once in each role.
const MAX_TESTS: usize = 32;
/// Addresses we remember that message 5 came from.
const MAX_FIVES: usize = 4;
/// How far a timestamp may be from our clock, in seconds.
const MAX_SKEW: u32 = 120;
/// Codes of answers.
mod code {
    /// Accepted.
    pub const ACCEPT: u8 = 0;
    /// Bob refused: he knows no Charlie.
    pub const NO_CHARLIE: u8 = 2;
    /// Bob refused: too many tests.
    pub const BOB_LIMIT: u8 = 3;
    /// Bob refused: the signature is wrong, or he cannot check it.
    pub const BOB_SIGNATURE: u8 = 4;
    /// Bob refused: the address is not Alice's, or no port to test.
    pub const BOB_ADDRESS: u8 = 5;
    /// Charlie refused: the address cannot be tested.
    pub const CHARLIE_ADDRESS: u8 = 65;
    /// Charlie refused: too many tests.
    pub const CHARLIE_LIMIT: u8 = 66;
    /// Charlie refused: the signature is wrong.
    pub const CHARLIE_SIGNATURE: u8 = 67;
    /// Charlie refused: he has a session with Alice already.
    pub const CONNECTED: u8 = 68;
    /// Charlie refused: he does not know Alice.
    pub const UNKNOWN: u8 = 70;
}

/// Whether others can reach us, as a peer test found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reachability {
    /// The test did not tell.
    Unknown,
    /// Others can reach us at the address we tested.
    Reachable,
    /// Only routers we sent something to first can reach us.
    Firewalled,
    /// A NAT gives each router we talk to another port: nobody can reach us, and the port that
    /// others see does not tell where to.
    SymmetricNat,
}

/// The outcome of a peer test, for Alice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outcome {
    /// What it found.
    pub result: Reachability,
    /// The address we tested.
    pub tested: SocketAddr,
    /// Where Charlie saw message 6 come from, if he said.
    pub seen: Option<SocketAddr>,
}

/// The last 32 distinct routers reporting a public IPv4 socket. New routers
/// must be able to correct an old NAT mapping even after the table has filled.
#[derive(Default)]
pub struct Observations(Vec<(Hash, SocketAddr)>);

impl Observations {
    /// A router has one vote. Do not let IPv6 reports occupy the IPv4 table.
    pub fn record(&mut self, router: Hash, at: SocketAddr) {
        if !at.is_ipv4() || !testable(at) {
            return;
        }
        self.0.retain(|(hash, _)| *hash != router);
        if self.0.len() == 32 {
            self.0.remove(0);
        }
        self.0.push((router, at));
    }

    /// Two independent reports are required. Break ties by most recent report.
    pub fn candidate(&self) -> Option<SocketAddr> {
        let mut votes = HashMap::new();
        let (mut best, mut count) = (None, 2usize);
        for &(_, at) in &self.0 {
            let n = votes.entry(at).or_insert(0usize);
            *n = n.saturating_add(1);
            if *n >= count {
                (best, count) = (Some(at), *n);
            }
        }
        best
    }
}

/// Last conclusive peer test for one address family. A timeout changes the retry
/// interval but gives us no reason to change what we publish for that address.
#[derive(Default)]
pub struct Verdict(Option<(SocketAddr, Reachability)>);

impl Verdict {
    /// Forget the old decision on an address change, even if the new test failed.
    pub fn record(&mut self, outcome: Outcome) {
        if outcome.result != Reachability::Unknown || self.at(outcome.tested).is_none() {
            self.0 = Some((outcome.tested, outcome.result));
        }
    }

    /// What we know about this particular IP and port.
    pub fn at(&self, candidate: SocketAddr) -> Option<Reachability> {
        self.0.filter(|(at, _)| *at == candidate).map(|(_, result)| result)
    }
}

/// What the endpoint should do.
#[derive(Debug)]
pub enum Do {
    /// Send blocks over a session, in this order.
    Session(u64, Vec<Block>),
    /// Send a datagram.
    Send(SocketAddr, Vec<u8>),
    /// A test of ours ended.
    Tested(Outcome),
}

/// What the endpoint knows that the tests need.
pub struct Context<'a> {
    /// Our identity, for signatures.
    pub keys: &'a Keys,
    /// Our router.
    pub us: Hash,
    /// The time, in ms.
    pub now: u64,
    /// The open sessions: ID, router and address.
    pub sessions: &'a [(u64, Hash, SocketAddr)],
    /// Router infos we know.
    pub infos: &'a HashMap<Hash, RouterInfo>,
    /// Our address as others see it, if we know.
    pub address: Option<SocketAddr>,
    /// Whether others can dial us there.
    pub reachable: bool,
    /// Whether we can send to IPv6 addresses.
    pub ipv6: bool,
    /// Where addresses that other routers tell us lead.
    pub route: &'a dyn Fn(SocketAddr) -> SocketAddr,
}

impl Context<'_> {
    /// The router and address of a session.
    pub fn session(&self, id: u64) -> Option<(Hash, SocketAddr)> {
        self.sessions.iter().find(|(ours, ..)| *ours == id).map(|(_, router, at)| (*router, *at))
    }

    /// Whether we can send to an address that a test or an introduction names.
    pub fn can_reach(&self, at: SocketAddr) -> bool {
        testable(at) && (at.is_ipv4() || self.ipv6)
    }

    /// The session with a router, if any.
    pub fn session_with(&self, router: &Hash) -> Option<u64> {
        self.sessions.iter().find(|(_, theirs, _)| theirs == router).map(|(id, ..)| *id)
    }
}

/// Where a router takes SSU2 in one address family, IPv6 with `ipv6`, and its intro key, from its
/// router info. Without an address in that family, only the intro key.
pub fn ssu2_of(info: &RouterInfo, ipv6: bool) -> Option<(Option<SocketAddr>, [u8; 32])> {
    let ssu2 = || info.addresses().iter().filter(|address| address.is_ssu2());
    let family = |address: &&crate::data::Address| address.socket().is_some_and(|at| at.is_ipv6() == ipv6);
    let address = ssu2().find(family).or_else(|| ssu2().next())?;
    Some((address.socket().filter(|at| at.is_ipv6() == ipv6), address.intro_key()?))
}

/// Whether a router offers to be Bob or Charlie in one address family, IPv6 with `ipv6`: an SSU2
/// address of that family with a host and the `B` capability.
pub fn tests_others(info: &RouterInfo, ipv6: bool) -> bool {
    info.addresses().iter().any(|address| {
        address.is_ssu2()
            && address.socket().is_some_and(|at| at.is_ipv6() == ipv6)
            && address.options.get("caps").is_some_and(|caps| caps.contains('B'))
    })
}

/// An address as peer tests and relays write it: its size (6 or 18), the port, the IP.
pub fn endpoint_bytes(at: SocketAddr) -> Vec<u8> {
    let ip = match at.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let mut out = vec![if ip.len() == 4 { 6 } else { 18 }];
    out.extend_from_slice(&at.port().to_be_bytes());
    out.extend_from_slice(&ip);
    out
}

/// Reads an address that [`endpoint_bytes`] wrote, at the start of `data`, and how many bytes
/// it took.
pub fn parse_endpoint(data: &[u8]) -> Option<(SocketAddr, usize)> {
    let (&size, rest) = data.split_first()?;
    let (port, rest) = rest.split_first_chunk::<2>()?;
    let ip: IpAddr = match size {
        6 => IpAddr::from(*rest.first_chunk::<4>()?),
        18 => IpAddr::from(*rest.first_chunk::<16>()?),
        _ => return None,
    };
    Some((SocketAddr::new(ip, u16::from_be_bytes(*port)), usize::from(size).saturating_add(1)))
}

/// The part of a Peer Test block that is signed: version, nonce, time and Alice's address.
pub fn signed_part(nonce: u32, time: u32, alice: SocketAddr) -> Vec<u8> {
    let mut out = vec![2];
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&time.to_be_bytes());
    out.extend_from_slice(&endpoint_bytes(alice));
    out
}

/// What a Peer Test block's data says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parsed {
    /// The test.
    pub nonce: u32,
    /// When it was signed, in seconds.
    pub time: u32,
    /// The address to test.
    pub alice: SocketAddr,
    /// How long the signed part is; the signature follows.
    pub signed: usize,
}

/// Reads a Peer Test block's data.
pub fn parse(data: &[u8]) -> Option<Parsed> {
    let (&version, rest) = data.split_first()?;
    let (nonce, rest) = rest.split_first_chunk::<4>()?;
    let (time, rest) = rest.split_first_chunk::<4>()?;
    let (alice, read) = parse_endpoint(rest)?;
    (version == 2).then(|| Parsed {
        nonce: u32::from_be_bytes(*nonce),
        time: u32::from_be_bytes(*time),
        alice,
        signed: read.saturating_add(9),
    })
}

/// What a signature covers: the prologue, Bob's hash, Alice's for Charlie's signature, the data.
fn signed_message(bob: &Hash, alice: Option<&Hash>, data: &[u8]) -> Vec<u8> {
    let mut message = PROLOGUE.to_vec();
    message.extend_from_slice(&bob.0);
    if let Some(alice) = alice {
        message.extend_from_slice(&alice.0);
    }
    message.extend_from_slice(data);
    message
}

/// The signed part with our signature after it.
fn signed(keys: &Keys, bob: &Hash, alice: Option<&Hash>, data: Vec<u8>) -> Vec<u8> {
    let signature = keys.sign(&signed_message(bob, alice, &data));
    let mut out = data;
    out.extend_from_slice(&signature);
    out
}

/// Whether a block's data carries a good signature of `signer`.
fn verified(signer: &RouterInfo, bob: &Hash, alice: Option<&Hash>, data: &[u8], parsed: &Parsed) -> bool {
    let Some((part, signature)) = data.split_at_checked(parsed.signed) else { return false };
    !signature.is_empty() && signer.identity().verify(&signed_message(bob, alice, part), signature).is_ok()
}

/// Whether an address may be tested or introduced: public, and a port that no well-known service
/// uses.
pub fn testable(at: SocketAddr) -> bool {
    at.port() >= 1024 && crate::data::is_public(at.ip())
}

/// Whether two addresses are in one IPv6 network, where a computer may use one address to listen and
/// others to send.
fn same_network(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V6(a), IpAddr::V6(b)) => a.octets().first_chunk::<8>() == b.octets().first_chunk::<8>(),
        _ => false,
    }
}

/// An out-of-session Peer Test message: 5 and 7 from Charlie to Alice, 6 from Alice to Charlie,
/// sealed with the intro key of whoever receives it.
fn message(
    number: u8,
    nonce: u32,
    key: &[u8; 32],
    address: Option<SocketAddr>,
    data: &[u8],
    now: u64,
) -> Option<Vec<u8>> {
    let (to_alice, to_charlie) = nonce_ids(nonce);
    let (destination, source) = if number == 6 { (to_charlie, to_alice) } else { (to_alice, to_charlie) };
    let header = Header::long(
        PEER_TEST,
        destination,
        u32::from_be_bytes(random()),
        source,
        u64::from_be_bytes(random()),
    );
    let mut plain = vec![Block::DateTime(seconds(now))];
    plain.extend(address.map(Block::Address));
    plain.push(Block::PeerTest { number, code: code::ACCEPT, hash: None, data: data.to_vec() });
    seal_long(&header, key, &with_padding(blocks::write(&plain), 200)).ok()
}

/// A test of ours.
struct AliceTest {
    /// The session with Bob.
    bob: u64,
    /// Bob's router.
    bob_hash: Hash,
    /// Where Bob is.
    bob_at: SocketAddr,
    /// The address we test.
    tested: SocketAddr,
    /// Message 1's data, which message 6 carries again.
    data: Vec<u8>,
    /// When we give up.
    deadline: u64,
    /// Message 4: when it came, its code, Charlie's router.
    four: Option<(u64, u8, Hash)>,
    /// Its data, whose signature we check once we have Charlie's router info.
    signed: Vec<u8>,
    /// Whether we did.
    checked: bool,
    /// Where Charlie is and his intro key, once his router info is known.
    charlie: Option<(SocketAddr, [u8; 32])>,
    /// Where message 5 came from. Whether that was Charlie shows only after message 4, which may
    /// come later, so that there is room for a few.
    five: Vec<SocketAddr>,
    /// Whether one of them is Charlie.
    reached: bool,
    /// The address in message 7.
    seven: Option<SocketAddr>,
    /// How often message 6 went out, and when it goes next.
    six: (u8, u64),
}

impl AliceTest {
    /// Whether Charlie sent a message that came from `from`. Everyone who knows the nonce can make
    /// one, and Bob does, whose address passes our firewall as we have a session with him. So it
    /// must come from where Charlie's router info says he is, and that must not be where Bob is.
    fn by_charlie(&self, from: SocketAddr, route: &dyn Fn(SocketAddr) -> SocketAddr) -> bool {
        let (from, bob) = (from.ip(), self.bob_at.ip());
        self.charlie.map_or(from != bob, |(at, _)| {
            let charlie = route(at).ip();
            at.ip() != bob && (from == charlie || (from != bob && same_network(from, charlie)))
        })
    }
}

/// A test that we pass on as Bob.
struct BobTest {
    /// The session with Alice.
    alice: u64,
    /// The session with Charlie.
    charlie: u64,
    /// When we forget it.
    deadline: u64,
}

/// A test that we take part in as Charlie.
struct CharlieTest {
    /// Where Alice is.
    alice: SocketAddr,
    /// Her intro key.
    intro: [u8; 32],
    /// Message 3's data, which messages 5 and 7 carry again.
    data: Vec<u8>,
    /// When we forget it.
    deadline: u64,
}

/// Message 2 waiting for Alice's router info: Bob's session, Alice, the data, until when.
type Waiting = (u64, Hash, Vec<u8>, u64);

/// Every peer test in progress, in every role.
#[derive(Default)]
pub struct PeerTests {
    /// Ours, by nonce.
    alice: HashMap<u32, AliceTest>,
    /// Those we pass on, by nonce.
    bob: HashMap<u32, BobTest>,
    /// Those we answer, by nonce.
    charlie: HashMap<u32, CharlieTest>,
    /// Requests for which Alice's router info has not come yet.
    waiting: Vec<Waiting>,
}

impl PeerTests {
    /// Whether a test of ours runs.
    pub fn testing(&self) -> bool {
        !self.alice.is_empty()
    }

    /// Starts a test of `tested` through the session `bob`. None if there is no such session.
    pub fn start(&mut self, context: &Context<'_>, bob: u64, tested: SocketAddr) -> Option<Do> {
        let (bob_hash, bob_at) = context.session(bob)?;
        if self.alice.len() >= MAX_TESTS {
            return None;
        }
        let nonce = u32::from_be_bytes(random());
        let data = signed(context.keys, &bob_hash, None, signed_part(nonce, seconds(context.now), tested));
        let test = AliceTest {
            bob,
            bob_hash,
            bob_at,
            tested,
            data: data.clone(),
            deadline: context.now.saturating_add(ALICE_FOR),
            four: None,
            signed: Vec::new(),
            checked: false,
            charlie: None,
            five: Vec::new(),
            reached: false,
            seven: None,
            six: (0, 0),
        };
        self.alice.insert(nonce, test);
        Some(Do::Session(bob, vec![Block::PeerTest { number: 1, code: code::ACCEPT, hash: None, data }]))
    }

    /// A Peer Test block that came over the session `from`.
    pub fn in_session(
        &mut self,
        context: &Context<'_>,
        from: u64,
        number: u8,
        result: u8,
        hash: Option<Hash>,
        data: Vec<u8>,
    ) -> Vec<Do> {
        match (number, hash) {
            (1, _) => self.bob_asked(context, from, data),
            (2, Some(alice)) => self.charlie_asked(context, from, alice, data),
            (3, _) => self.bob_answered(context, from, result, data),
            (4, Some(charlie)) => {
                self.alice_answered(context, from, result, charlie, data);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// An out-of-session Peer Test message from `from`, already opened.
    pub fn out_of_session(&mut self, context: &Context<'_>, from: SocketAddr, read: &[Block]) -> Vec<Do> {
        let Some((number, data)) = read.iter().find_map(|block| match block {
            Block::PeerTest { number, data, .. } => Some((*number, data)),
            _ => None,
        }) else {
            return Vec::new();
        };
        let Some(parsed) = parse(data) else { return Vec::new() };
        let time = date_time(read);
        if time.is_none_or(|time| time.abs_diff(seconds(context.now)) > MAX_SKEW) {
            return Vec::new();
        }
        match number {
            5 => {
                if let Some(test) = self.alice.get_mut(&parsed.nonce)
                    && test.five.len() < MAX_FIVES
                    && !test.five.contains(&from)
                {
                    test.five.push(from);
                }
            }
            7 => {
                let seen = read.iter().find_map(|block| match block {
                    Block::Address(at) => Some(*at),
                    _ => None,
                });
                // Charlie sends it only as the answer to message 6.
                if let Some(test) = self.alice.get_mut(&parsed.nonce)
                    && test.six.0 > 0
                    && test.by_charlie(from, context.route)
                {
                    test.seven = seen.or(Some(from));
                }
            }
            6 => {
                if let Some(test) = self.charlie.get(&parsed.nonce)
                    && from.ip() == test.alice.ip()
                    && let Some(packet) =
                        message(7, parsed.nonce, &test.intro, Some(from), &test.data, context.now)
                {
                    return vec![Do::Send(from, packet)];
                }
            }
            _ => {}
        }
        Vec::new()
    }

    /// Bob: Alice asks for a test. We pass it to a Charlie, or refuse.
    fn bob_asked(&mut self, context: &Context<'_>, alice: u64, data: Vec<u8>) -> Vec<Do> {
        let refuse = |code: u8, data: Vec<u8>| {
            vec![Do::Session(
                alice,
                vec![Block::PeerTest { number: 4, code, hash: Some(Hash([0; 32])), data }],
            )]
        };
        let (Some((alice_hash, alice_at)), Some(parsed)) = (context.session(alice), parse(&data)) else {
            return Vec::new();
        };
        if parsed.alice.ip() != alice_at.ip() || !testable(parsed.alice) {
            return refuse(code::BOB_ADDRESS, data);
        }
        let signer = context.infos.get(&alice_hash);
        if !signer.is_some_and(|info| verified(info, &context.us, None, &data, &parsed)) {
            return refuse(code::BOB_SIGNATURE, data);
        }
        self.bob.retain(|_, test| test.deadline > context.now);
        if self.bob.len() >= MAX_TESTS || self.bob.contains_key(&parsed.nonce) {
            return refuse(code::BOB_LIMIT, data);
        }
        // Charlie must offer an address of Alice's family; Bob reaches him over either.
        let ipv6 = parsed.alice.is_ipv6();
        let charlies: Vec<(u64, Hash)> = context
            .sessions
            .iter()
            .filter(|(id, router, _)| *id != alice && *router != alice_hash)
            .filter(|(_, router, _)| context.infos.get(router).is_some_and(|info| tests_others(info, ipv6)))
            .map(|(id, router, _)| (*id, *router))
            .collect();
        let Some(&(charlie, _)) = charlies.get(random_below(charlies.len().max(1))) else {
            return refuse(code::NO_CHARLIE, data);
        };
        let Some(info) = signer else { return Vec::new() };
        self.bob.insert(
            parsed.nonce,
            BobTest { alice, charlie, deadline: context.now.saturating_add(HELPER_FOR) },
        );
        let info = Block::RouterInfo { data: info.as_bytes().to_vec(), flood: false };
        let two = Block::PeerTest { number: 2, code: code::ACCEPT, hash: Some(alice_hash), data };
        vec![Do::Session(charlie, vec![info, two])]
    }

    /// Bob: Charlie answers. We pass the answer to Alice, with Charlie's router info.
    fn bob_answered(&mut self, context: &Context<'_>, charlie: u64, result: u8, data: Vec<u8>) -> Vec<Do> {
        let Some(parsed) = parse(&data) else { return Vec::new() };
        if self.bob.get(&parsed.nonce).is_none_or(|test| test.charlie != charlie) {
            return Vec::new();
        }
        let (Some(test), Some((charlie_hash, _))) =
            (self.bob.remove(&parsed.nonce), context.session(charlie))
        else {
            return Vec::new();
        };
        let mut blocks = Vec::new();
        if result == code::ACCEPT
            && let Some(info) = context.infos.get(&charlie_hash)
        {
            blocks.push(Block::RouterInfo { data: info.as_bytes().to_vec(), flood: false });
        }
        blocks.push(Block::PeerTest { number: 4, code: result, hash: Some(charlie_hash), data });
        vec![Do::Session(test.alice, blocks)]
    }

    /// Charlie: Bob passes us a test. We answer him, and if we accept, reach out to Alice.
    fn charlie_asked(&mut self, context: &Context<'_>, bob: u64, alice: Hash, data: Vec<u8>) -> Vec<Do> {
        if !context.infos.contains_key(&alice) {
            // Bob sends her router info first; it may come a little later.
            if self.waiting.len() < MAX_TESTS {
                self.waiting.push((bob, alice, data, context.now.saturating_add(INFO_FOR)));
            }
            return Vec::new();
        }
        self.charlie_decides(context, bob, alice, &data)
    }

    /// Charlie, once Alice's router info is known.
    fn charlie_decides(&mut self, context: &Context<'_>, bob: u64, alice: Hash, data: &[u8]) -> Vec<Do> {
        let (Some((bob_hash, _)), Some(parsed)) = (context.session(bob), parse(data)) else {
            return Vec::new();
        };
        let info = context.infos.get(&alice);
        let intro = info.and_then(|info| ssu2_of(info, parsed.alice.is_ipv6())).map(|(_, intro)| intro);
        self.charlie.retain(|_, test| test.deadline > context.now);
        let result = if info.is_none() || intro.is_none() {
            code::UNKNOWN
        } else if !context.can_reach(parsed.alice) {
            code::CHARLIE_ADDRESS
        } else if !info.is_some_and(|info| verified(info, &bob_hash, None, data, &parsed))
            // Bob could keep what Alice signed, and have us write to her for ever.
            || parsed.time.abs_diff(seconds(context.now)) > MAX_SKEW
        {
            code::CHARLIE_SIGNATURE
        } else if context.session_with(&alice).is_some() {
            code::CONNECTED
        } else if self.charlie.len() >= MAX_TESTS || self.charlie.contains_key(&parsed.nonce) {
            code::CHARLIE_LIMIT
        } else {
            code::ACCEPT
        };
        let part = signed_part(parsed.nonce, seconds(context.now), parsed.alice);
        let three = signed(context.keys, &bob_hash, Some(&alice), part);
        let mut todo = vec![Do::Session(
            bob,
            vec![Block::PeerTest { number: 3, code: result, hash: None, data: three.clone() }],
        )];
        if result == code::ACCEPT
            && let Some(intro) = intro
        {
            if let Some(packet) = message(5, parsed.nonce, &intro, None, &three, context.now) {
                todo.push(Do::Send(parsed.alice, packet));
            }
            let deadline = context.now.saturating_add(HELPER_FOR);
            self.charlie
                .insert(parsed.nonce, CharlieTest { alice: parsed.alice, intro, data: three, deadline });
        }
        todo
    }

    /// Alice: Bob brings Charlie's answer. [`PeerTests::poll`] checks its signature, once Charlie's
    /// router info is there.
    fn alice_answered(&mut self, context: &Context<'_>, bob: u64, result: u8, charlie: Hash, data: Vec<u8>) {
        let Some(parsed) = parse(&data) else { return };
        if let Some(test) =
            self.alice.get_mut(&parsed.nonce).filter(|test| test.bob == bob && test.four.is_none())
        {
            let fresh = parsed.time.abs_diff(seconds(context.now)) <= MAX_SKEW;
            let result = if result == code::ACCEPT && !fresh { code::CHARLIE_SIGNATURE } else { result };
            test.four = Some((context.now, result, charlie));
            test.signed = data;
        }
    }

    /// Router infos came: requests that waited for one go on, and Alice learns where Charlie is.
    /// Message 6 goes out when due, and tests that are over end.
    pub fn poll(&mut self, context: &Context<'_>) -> Vec<Do> {
        let mut todo = Vec::new();
        let waiting = std::mem::take(&mut self.waiting);
        for (bob, alice, data, deadline) in waiting {
            if context.infos.contains_key(&alice) || deadline <= context.now {
                todo.extend(self.charlie_decides(context, bob, alice, &data));
            } else {
                self.waiting.push((bob, alice, data, deadline));
            }
        }
        self.bob.retain(|_, test| test.deadline > context.now);
        self.charlie.retain(|_, test| test.deadline > context.now);
        let mut over = Vec::new();
        for (nonce, test) in &mut self.alice {
            if let Some((four_at, code::ACCEPT, charlie)) = test.four
                && !test.checked
                && let Some(info) = context.infos.get(&charlie)
            {
                // An answer that Charlie did not sign: a Bob that made it up is no help.
                let signed = parse(&test.signed).is_some_and(|parsed| {
                    verified(info, &test.bob_hash, Some(&context.us), &test.signed, &parsed)
                });
                if signed {
                    test.charlie = ssu2_of(info, test.tested.is_ipv6())
                        .and_then(|(at, intro)| Some((at.filter(|at| context.can_reach(*at))?, intro)));
                } else {
                    test.four = Some((four_at, code::CHARLIE_SIGNATURE, charlie));
                }
                test.checked = true;
            }
            test.reached = test.five.iter().any(|from| test.by_charlie(*from, context.route));
            if let (Some((four_at, code::ACCEPT, _)), Some((charlie_at, intro))) = (test.four, test.charlie) {
                let due = test.reached || context.now >= four_at.saturating_add(FIVE_FOR);
                if due && test.seven.is_none() && test.six.0 < SIX.0 && context.now >= test.six.1 {
                    test.six = (test.six.0.saturating_add(1), context.now.saturating_add(SIX.1));
                    if let Some(packet) =
                        message(6, *nonce, &intro, Some(charlie_at), &test.data, context.now)
                    {
                        todo.push(Do::Send(charlie_at, packet));
                    }
                }
            }
            let refused = test.four.is_some_and(|(_, code, _)| code != code::ACCEPT);
            if test.seven.is_some() || refused || context.now >= test.deadline {
                over.push(*nonce);
            }
        }
        for nonce in over {
            if let Some(test) = self.alice.remove(&nonce) {
                todo.push(Do::Tested(judge(&test)));
            }
        }
        todo
    }

    /// When [`PeerTests::poll`] has something to do, in ms.
    pub fn wakeup(&self, now: u64) -> Option<u64> {
        let alice = self.alice.values().map(|test| match test.four {
            // Message 6 still to send: after message 5, or a while after message 4 without it.
            Some((at, code::ACCEPT, _))
                if test.charlie.is_some() && test.seven.is_none() && test.six.0 < SIX.0 =>
            {
                let after = if test.reached { at } else { at.saturating_add(FIVE_FOR) };
                test.deadline.min(after.max(test.six.1))
            }
            _ => test.deadline,
        });
        let waiting = self.waiting.iter().map(|(.., deadline)| *deadline);
        alice.chain(waiting).min().map(|at| at.max(now))
    }
}

/// What a test of ours found, from what came back. Message 5 says Charlie reached us. Without
/// it, message 4 and a message 7 that saw us at another port say that a NAT gave Charlie another
/// port than Bob: a symmetric one. That message 5 is missing says nothing if we never learned where
/// Charlie is, or if he is where Bob is: then he is no stranger to our firewall.
fn judge(test: &AliceTest) -> Outcome {
    let accepted = test.four.is_some_and(|(_, code, _)| code == code::ACCEPT);
    let stranger = test.charlie.is_some_and(|(at, _)| at.ip() != test.bob_at.ip());
    let result = if test.reached {
        Reachability::Reachable
    } else if !accepted || !stranger {
        Reachability::Unknown
    } else if test.seven.is_some_and(|seen| seen.port() != test.tested.port()) {
        Reachability::SymmetricNat
    } else {
        Reachability::Firewalled
    };
    Outcome { result, tested: test.tested, seen: test.seven }
}
