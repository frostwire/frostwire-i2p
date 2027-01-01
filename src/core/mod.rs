// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The router's brain: a state machine without sockets, clocks or tasks.
//!
//! [`Core`] takes events (a message came in, a link opened, time passed) and returns [`Action`]s
//! (dial, send, hang up). Whoever drives it owns the sockets, which lets the tests run whole
//! networks in memory.

mod client;
mod lookups;
mod transit;
mod tunnels;

pub use client::{ClientSettings, Inbound, Sink, StreamHandle};
pub use transit::{ForwardFailures, MIN_SHARE, TransitStats};
pub use tunnels::TunnelStats;

use std::collections::{HashMap, HashSet, VecDeque};

use tokio::sync::oneshot;

use crate::crypto::{Key, random, random_id};
use crate::data::{Destination, Hash, Keys, RouterInfo};
use crate::error::{Error, Result};
use crate::garlic::{Clove, Payload, Target, open_tagged};
use crate::i2np::{Body, Entry, LookupKind, Message, Store, unpack_router};
use crate::netdb::NetDb;

use client::Client;
use lookups::{Goal, Lookups};
use transit::Transit;
use tunnels::Tunnels;

/// How long a message may travel, in milliseconds.
const MESSAGE_LIFETIME: u64 = 60_000;
/// How long the key for one encrypted answer stays valid, in milliseconds.
const TAG_LIFETIME: u64 = 90_000;
/// The most messages that wait for a link to open.
const MAX_WAITING: usize = 32;
/// Links per step of our bandwidth class and per transport, as Java I2P's `MAX_CONNECTION_FACTOR`.
const LINKS_PER_STEP: usize = 50;
/// The fewest links at a time, whatever the share.
const MIN_LINKS: usize = 120;
/// How long a link must have carried nothing before a new one may take its place when all are in
/// use, in milliseconds.
const EVICTABLE_AFTER: u64 = 30_000;
/// The longest a link may carry nothing before we close it, in milliseconds: Java I2P's NTCP
/// `MAX_EXPIRE_IDLE_TIME`, where the idle time stays while a third of our links or fewer are in
/// use.
const MAX_LINK_IDLE: u64 = 11 * 60_000;
/// The shortest, however many links are in use: Java I2P's NTCP `MIN_EXPIRE_IDLE_TIME`.
const MIN_LINK_IDLE: u64 = 2 * 60_000;
/// How long a link may idle once [`Core::may_disconnect`] marked it, in milliseconds: Java
/// I2P's `MAY_DISCON_TIMEOUT`.
const MAY_DISCONNECT_IDLE: u64 = 10_000;
/// A link that brought more messages than this is no stranger to [`Core::may_disconnect`].
const MAY_DISCONNECT_RECEIVED: u32 = 2;
/// Nor one that we sent more than this over, as Java I2P's NTCP.
const MAY_DISCONNECT_SENT: u32 = 1;
/// Past this share of our links in use, other routers may open no more, as Java I2P's NTCP and
/// SSU refuse whoever dials past `haveCapacity(95)`.
const INCOMING_LINKS_PERCENT: usize = 95;
/// Below this share of our links in use, idle links may stay longer, as Java I2P's
/// `haveCapacity(33)`; above it, they go sooner.
const ROOMY_LINKS_PERCENT: usize = 33;
/// How often we publish our own router info, in milliseconds.
const PUBLISH_EVERY: u64 = 30 * 60_000;
/// Coalesce changes to addresses and relay tags rather than flooding every change.
const PUBLISH_CHANGED: u64 = 60_000;
/// How many floodfills must confirm our router info each time, as Java I2P asks of its own.
const PUBLISH_COPIES: usize = 4;
/// The most floodfills one publication asks.
const PUBLISH_TRIES: usize = 10;
/// How long a floodfill has to confirm our router info, in milliseconds.
const PUBLISH_TIMEOUT: u64 = 15_000;
/// Minimum time between polls of all streams, in milliseconds.
const STREAM_POLL_INTERVAL: u64 = 10;
/// A clock that turns back by more than this stops our timers for too long, in milliseconds.
const TURNED_BACK: u64 = 60_000;
/// Longer than any timer of a tunnel, search or stream runs, in milliseconds.
const ALL_TIMERS: u64 = 3_600_000;

/// What a transport queue admission contributes to the transit counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Traffic {
    /// A message of this router.
    Own,
    /// A forwarded short build, including the response at our hop.
    Build,
    /// Data carried on behalf of another router.
    Data,
    /// The answer to a lookup of another router.
    Answer,
}

/// What the driver must do.
#[derive(Debug)]
pub enum Action {
    /// Open a link.
    Dial(RouterInfo),
    /// Send a message over an open link.
    Send(Hash, Message, Traffic),
    /// Close a link.
    Close(Hash),
}

/// Names a local destination.
pub type ClientId = u64;

/// What a one-time tag is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagUse {
    /// Answers of an outbound build.
    Build,
    /// Answer to a lookup of this search.
    Lookup(Goal),
    /// A tunnel test.
    Test,
}

/// An answer we expect under a one-time tag.
struct Expected {
    /// What opens it.
    key: Key,
    /// What it answers.
    usage: TagUse,
    /// Whose inbound tunnel it must come out of. Whoever answers knows no more than that tunnel;
    /// if the answer also worked elsewhere, trying would tell them what else is ours.
    through: Option<ClientId>,
    /// Until when, in milliseconds.
    until: u64,
}

/// Who opened a link, and for whom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opened {
    /// The other router dialed.
    ByThem,
    /// We chose the router ourselves.
    ByUs,
    /// We dialed because others' tunnels or traffic needed it.
    ForOthers,
}

/// A link to another router.
struct Link {
    /// Who opened it. Links that others dialed, or that their tunnels made us open, never carry
    /// the last hop of our inbound tunnels: whoever wants to sit next to us could simply knock, or
    /// ask us to be a hop.
    opened: Opened,
    /// Whether the handshake is done.
    up: bool,
    /// When it last carried something, in milliseconds.
    used: u64,
    /// Messages it brought.
    received: u32,
    /// Messages we sent over it.
    sent: u32,
    /// Whether it may close after [`MAY_DISCONNECT_IDLE`]; see [`Core::may_disconnect`].
    may_disconnect: bool,
    /// Messages for when it opens.
    waiting: VecDeque<(Message, Traffic)>,
}

impl Link {
    /// A link that is not up yet.
    fn new(opened: Opened, now: u64) -> Self {
        Self {
            opened,
            up: false,
            used: now,
            received: 0,
            sent: 0,
            may_disconnect: false,
            waiting: VecDeque::new(),
        }
    }

    /// Whether the other router dialed.
    fn incoming(&self) -> bool {
        self.opened == Opened::ByThem
    }

    /// Whether we chose the router ourselves.
    fn chosen(&self) -> bool {
        self.opened == Opened::ByUs
    }

    /// Whether it carried so little that [`Core::may_disconnect`] applies.
    fn stranger(&self) -> bool {
        self.received <= MAY_DISCONNECT_RECEIVED && self.sent <= MAY_DISCONNECT_SENT
    }
}

/// Counters for the status.
#[derive(Debug, Clone, Copy, Default)]
pub struct Counters {
    /// Open links.
    pub links: usize,
    /// Routers we know.
    pub routers: usize,
    /// Floodfills among them.
    pub floodfills: usize,
    /// Tunnels and builds.
    pub tunnels: TunnelStats,
    /// Local destinations.
    pub clients: usize,
    /// Open streams.
    pub streams: usize,
    /// Traffic for others.
    pub transit: TransitStats,
    /// Stores of our router info sent to floodfills since the start.
    pub info_stores_sent: u64,
    /// Those that a floodfill confirmed, after which it floods our router info to the others.
    pub info_stores_confirmed: u64,
    /// How long a link may carry nothing now before we close it, in milliseconds: from 2 minutes
    /// when many links are in use to 11 when few are.
    pub link_idle: u64,
}

/// Our router info on its way to the floodfills closest to it.
#[derive(Default)]
struct Publication {
    /// Floodfills asked this time, whether they confirmed or not.
    asked: HashSet<Hash>,
    /// Stores not confirmed yet: the floodfill and when it was asked, by reply token.
    pending: HashMap<u32, (Hash, u64)>,
    /// How many floodfills confirmed this time.
    confirmed: usize,
    /// Stores sent since the start.
    sent_total: u64,
    /// Stores confirmed since the start.
    confirmed_total: u64,
}

/// The router's state.
pub struct Core {
    /// Milliseconds since the epoch; set by every entry point.
    now: u64,
    /// When the router started, in milliseconds since the epoch.
    started: u64,
    /// Our router keys.
    keys: Keys,
    /// Our own router info.
    info: RouterInfo,
    /// The routers we know.
    pub netdb: NetDb,
    /// Links by router.
    links: HashMap<Hash, Link>,
    /// Links that a transport needs kept open, such as those to our introducers.
    kept: HashSet<Hash>,
    /// All tunnels and builds.
    tunnels: Tunnels,
    /// Tunnels of others that we are a hop of.
    transit: Transit,
    /// Answers we expect, by tag.
    tags: HashMap<[u8; 8], Expected>,
    /// Running NetDB searches.
    lookups: Lookups,
    /// Local destinations.
    clients: HashMap<ClientId, Client>,
    /// Number of the next client.
    next_client: ClientId,
    /// What the driver must do next.
    actions: Vec<Action>,
    /// When we last published our router info.
    published: u64,
    /// The addresses or capabilities changed since publication.
    info_changed: bool,
    /// The publication under way.
    publication: Publication,
    /// When we last polled all streams.
    last_stream_poll: u64,
    /// When the last housekeeping was.
    housekeeping: u64,
    /// How long a link may carry nothing before we close it, in milliseconds; see
    /// [`Self::adapt_link_idle`].
    link_idle: u64,
    /// The congestion letter our router info carries, once [`Self::congestion_to_publish`] gave
    /// one, and when.
    congestion_published: Option<(Option<char>, u64)>,
    /// The router whose message is being handled, if it came over a link.
    sender: Option<Hash>,
}

#[expect(clippy::arithmetic_side_effects, reason = "Link limits, deadlines and publication counts.")]
impl Core {
    /// A router with no links yet. `info` describes it and `keys` are its own.
    pub fn new(keys: Keys, info: RouterInfo, mut netdb: NetDb, now: u64) -> Self {
        netdb.set_started(now);
        Self {
            now,
            started: now,
            keys,
            info,
            netdb,
            links: HashMap::new(),
            kept: HashSet::new(),
            tunnels: Tunnels::default(),
            transit: Transit::default(),
            tags: HashMap::new(),
            lookups: Lookups::default(),
            clients: HashMap::new(),
            next_client: 1,
            actions: Vec::new(),
            published: 0,
            info_changed: false,
            publication: Publication::default(),
            last_stream_poll: 0,
            housekeeping: 0,
            link_idle: MAX_LINK_IDLE,
            congestion_published: None,
            sender: None,
        }
    }

    /// Our router's hash.
    fn us(&self) -> Hash {
        self.info.hash()
    }

    /// Whether there is a link to a router, open or opening.
    pub fn is_linked(&self, router: &Hash) -> bool {
        self.links.contains_key(router)
    }

    /// Our own router info, as we publish it.
    pub const fn router_info(&self) -> &RouterInfo {
        &self.info
    }

    /// Takes what the driver must do.
    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    /// Replaces our own router info. It is published soon if it says something new about us.
    pub fn set_info(&mut self, info: RouterInfo) {
        if info.caps() != self.info.caps() || info.addresses() != self.info.addresses() {
            self.info_changed = true;
        }
        self.info = info;
    }

    /// One line per destination, stream and tunnel. Destination lines contain `D`, the client ID,
    /// counts of readable and unreadable encrypted messages, and the number of remembered peers.
    pub fn trace(&self) -> Vec<String> {
        let mut out = Vec::new();
        self.clients.values().for_each(|client| client.trace(&mut out));
        self.tunnels.trace(self.now, &mut out);
        out
    }

    /// The numbers for the status.
    pub fn counters(&self) -> Counters {
        Counters {
            links: self.links.values().filter(|link| link.up).count(),
            routers: self.netdb.len(),
            floodfills: self.netdb.floodfills(),
            tunnels: self.tunnels.stats(),
            clients: self.clients.len(),
            streams: self.clients.values().map(Client::streams).sum(),
            transit: self.transit_stats(),
            info_stores_sent: self.publication.sent_total,
            info_stores_confirmed: self.publication.confirmed_total,
            link_idle: self.link_idle,
        }
    }

    // ---- Links ----

    /// A link opened.
    pub fn link_up(&mut self, router: Hash, now: u64) {
        self.now = now;
        let Some(link) = self.links.get_mut(&router) else {
            self.actions.push(Action::Close(router));
            return;
        };
        link.up = true;
        link.used = now;
        let waiting = std::mem::take(&mut link.waiting);
        self.actions
            .extend(waiting.into_iter().map(|(message, traffic)| Action::Send(router, message, traffic)));
        self.fill_pools();
    }

    /// Whether a router that dialed us may stay. If so, [`Self::link_up`] has to follow.
    pub fn link_offered(&mut self, router: Hash, now: u64) -> bool {
        self.now = now;
        if self.links.contains_key(&router) {
            return true;
        }
        if router == self.us() || self.netdb.banned(&router, now) {
            return false;
        }
        // Others may open three quarters of our links, so that strangers cannot use them all up.
        let incoming = self.links.values().filter(|link| link.incoming()).count();
        if incoming >= self.max_links() * 3 / 4 && !self.make_room(true) {
            return false;
        }
        // As Java I2P's transports, nobody else may open the last of our links, however idle some
        // are: they are for the next hops of what we carry.
        if self.links.len() * 100 >= self.max_links() * INCOMING_LINKS_PERCENT {
            return false;
        }
        self.links.insert(router, Link::new(Opened::ByThem, now));
        true
    }

    /// Links that a transport needs kept open, however idle: those to our introducers.
    pub fn keep_links(&mut self, routers: HashSet<Hash>) {
        self.kept = routers;
    }

    /// Opens a link that a transport needs, such as one to an introducer, unless there is one.
    /// False if the router is not known, or there is no room.
    pub fn want_link(&mut self, router: Hash, now: u64) -> bool {
        self.now = now;
        self.open_link(router, false)
    }

    /// A link closed, or could not be opened.
    pub fn link_down(&mut self, router: Hash, now: u64) {
        self.now = now;
        if let Some(link) = self.links.remove(&router) {
            for (_, traffic) in link.waiting {
                self.lost(traffic, transit::Lost::LinkFailed);
            }
            if !link.up {
                self.netdb.failed(&router, now);
            }
            self.tunnels_lost_link(router);
        }
    }

    /// Opens a link to a router we chose, unless there is one.
    fn connect(&mut self, router: Hash) -> bool {
        self.open_link(router, true)
    }

    /// Opens a link unless there is one. `chosen` says whether we chose the router.
    fn open_link(&mut self, router: Hash, chosen: bool) -> bool {
        if self.links.contains_key(&router) {
            return true;
        }
        if self.netdb.banned(&router, self.now) {
            return false;
        }
        let ipv6 = self.netdb.ipv6();
        let Some(info) = self.netdb.get(&router).filter(|info| info.reachable_on(ipv6)) else { return false };
        let info = info.clone();
        if self.links.len() >= self.max_links() && !self.make_room(false) {
            return false;
        }
        self.actions.push(Action::Dial(info));
        self.links.insert(router, Link::new(if chosen { Opened::ByUs } else { Opened::ForOthers }, self.now));
        true
    }

    /// Sends a message to a router, opening a link first if need be.
    fn send(&mut self, router: Hash, message: Message) -> bool {
        self.deliver(router, message, Traffic::Own)
    }

    /// Only our own traffic may choose links for our own tunnels.
    fn deliver(&mut self, router: Hash, message: Message, traffic: Traffic) -> bool {
        if !self.open_link(router, traffic == Traffic::Own) {
            return false;
        }
        let now = self.now;
        let Some(link) = self.links.get_mut(&router) else { return false };
        link.used = now;
        link.sent = link.sent.saturating_add(1);
        if link.up {
            self.actions.push(Action::Send(router, message, traffic));
        } else if link.waiting.len() < MAX_WAITING {
            link.waiting.push_back((message, traffic));
        } else if traffic != Traffic::Own {
            return false;
        }
        true
    }

    /// A message with the usual lifetime.
    fn message(&self, body: Body) -> Message {
        Message::new(self.now + MESSAGE_LIFETIME, body)
    }

    /// The most links at a time, as Java I2P allows: 50 per transport times a factor of our
    /// bandwidth class (1 for K up to 14 for X), never fewer than [`MIN_LINKS`]. A router that
    /// carries transit is dialed by every previous hop and dials every next one.
    fn max_links(&self) -> usize {
        let factor = match self.share_kib() {
            0..12 => 1,
            12..=48 => 2,
            49..=64 => 3,
            65..=128 => 5,
            129..=256 => 9,
            257..=2000 => 11,
            _ => 14,
        };
        (2 * LINKS_PER_STEP * factor).max(MIN_LINKS)
    }

    /// Routers whose links tunnels or transports need.
    fn needed_links(&self) -> HashSet<Hash> {
        let mut needed = self.tunnels.adjacent();
        needed.extend(transit::transit_neighbours(&self.transit));
        needed.extend(self.kept.iter().copied());
        needed
    }

    /// Closes the link that has been idle longest, if one has carried nothing for
    /// [`EVICTABLE_AFTER`] and nothing needs it, so that a new one can take its place. Only one that
    /// another router opened if `incoming`. False if none may go.
    fn make_room(&mut self, incoming: bool) -> bool {
        let (needed, now) = (self.needed_links(), self.now);
        let idlest = (self.links.iter())
            .filter(|(router, link)| link.up && (link.incoming() || !incoming) && !needed.contains(router))
            .filter(|(_, link)| now.saturating_sub(link.used) >= EVICTABLE_AFTER)
            .min_by_key(|(_, link)| link.used)
            .map(|(router, _)| *router);
        let Some(router) = idlest else { return false };
        self.links.remove(&router);
        self.actions.push(Action::Close(router));
        true
    }

    /// Lets idle links stay longer while few are in use and makes them go sooner as more are, as
    /// Java I2P's NTCP `EventPumper` does: every 2 seconds, one more second of idle time up to
    /// [`MAX_LINK_IDLE`] while at most [`ROOMY_LINKS_PERCENT`] of our links are in use, else three
    /// less down to [`MIN_LINK_IDLE`]. `elapsed` is the time since the last call.
    fn adapt_link_idle(&mut self, elapsed: u64) {
        self.link_idle = if self.roomy() {
            (self.link_idle + elapsed / 2).min(MAX_LINK_IDLE)
        } else {
            self.link_idle.saturating_sub(elapsed * 3 / 2).max(MIN_LINK_IDLE)
        };
    }

    /// Lets the link to a router close after [`MAY_DISCONNECT_IDLE`] if it carried hardly anything,
    /// as Java I2P's `mayDisconnect()`: called when a build request that came over it was refused
    /// or dropped, when we became the gateway of a tunnel it asked for, and when a floodfill
    /// confirmed our router info. A link that the other router opened goes early only while over a
    /// third of our links are in use.
    pub(super) fn may_disconnect(&mut self, router: Hash) {
        if let Some(link) = self.links.get_mut(&router).filter(|link| link.up && link.stranger()) {
            link.may_disconnect = true;
        }
    }

    /// Whether at most [`ROOMY_LINKS_PERCENT`] of our links are in use.
    fn roomy(&self) -> bool {
        self.links.len() * 100 < self.max_links() * ROOMY_LINKS_PERCENT
    }

    /// Closes links that no tunnel needs and that carried nothing for [`Self::link_idle`], or for
    /// [`MAY_DISCONNECT_IDLE`] if [`Self::may_disconnect`] marked them.
    fn close_idle_links(&mut self) {
        let (needed, roomy) = (self.needed_links(), self.roomy());
        let idle: Vec<_> = self
            .links
            .iter()
            .filter(|(router, link)| {
                let early = link.may_disconnect && link.stranger() && (!roomy || !link.incoming());
                let allowed = if early { MAY_DISCONNECT_IDLE } else { self.link_idle };
                link.up && !needed.contains(router) && self.now.saturating_sub(link.used) > allowed
            })
            .map(|(router, _)| *router)
            .collect();
        for router in idle {
            self.links.remove(&router);
            self.actions.push(Action::Close(router));
        }
    }

    // ---- Messages ----

    /// Whether we have a link with a router, or are dialing it, because we chose it ourselves, and
    /// not because it dialed us or somebody named it.
    pub fn chose(&self, router: &Hash) -> bool {
        self.links.get(router).is_some_and(Link::chosen)
    }

    /// Takes the router info that `from` sent over a link: its own only. What it says about others
    /// is none of our business, or it could fill the NetDB with routers it made up.
    pub fn info_received(&mut self, from: Hash, raw: &[u8], now: u64) {
        if let Ok(info) = RouterInfo::parse(raw)
            && info.hash() == from
        {
            self.netdb.add(info, now);
        }
    }

    /// Handles a message that came over a link. Garbage is dropped: the sender may be anyone.
    pub fn receive(&mut self, from: Hash, message: Message, now: u64) {
        self.now = now;
        if let Some(link) = self.links.get_mut(&from) {
            link.used = now;
            link.received = link.received.saturating_add(1);
        }
        self.sender = Some(from);
        match message.body {
            Body::TunnelData { tunnel, data } => self.tunnel_data(from, tunnel, *data),
            Body::TunnelGateway { tunnel, inner } => self.transit_gateway(tunnel, &inner),
            Body::ShortBuild(records) => self.short_build(from, message.id, records),
            // Routers send us their own router info. Any other is none of our business: we asked
            // for it through a tunnel, or not at all.
            Body::Store(store) if store.key == from => self.router_received(&store),
            Body::DeliveryStatus { id, .. } => self.info_stored(id),
            Body::Garlic(data) => self.router_garlic(&data),
            Body::Lookup(lookup) => self.lookup_received(from, &lookup),
            _ => {}
        }
        self.sender = None;
    }

    /// Handles a message out of one of our own inbound tunnels. Its sender knows a lease or a
    /// reply tunnel and may look for the router behind it, so nothing that comes this way may
    /// change what we do or answer anywhere else: the only plain messages are confirmations of
    /// stores that went out for the same owner.
    fn tunnel_message(&mut self, message: Message, owner: Option<ClientId>) {
        match (message.body, owner) {
            (Body::Garlic(data), _) => self.garlic(&data, owner),
            (Body::DeliveryStatus { id, .. }, Some(client)) => self.lease_set_stored(client, id),
            (Body::DeliveryStatus { id, .. }, None) => self.info_stored(id),
            _ => {}
        }
    }

    /// Decrypts a garlic message out of a tunnel of `owner` and handles what is inside.
    fn garlic(&mut self, data: &[u8], owner: Option<ClientId>) {
        let tag = data
            .first_chunk::<8>()
            .filter(|tag| self.tags.get(*tag).is_some_and(|it| it.through == owner && it.until > self.now));
        if let Some(expected) = tag.and_then(|tag| self.tags.remove(tag)) {
            if let Ok(payload) = open_tagged(&expected.key, data) {
                self.answer_heard(owner);
                self.answered(expected.usage, payload);
            }
        } else if let Some(client) = owner {
            self.client_garlic(client, data);
        }
    }

    /// Garlic for our router's own key: the creator of an inbound tunnel hides from its gateway
    /// who asks. Nobody else has a reason to write to us like this.
    fn router_garlic(&mut self, data: &[u8]) {
        let Some(keys) = self.keys.crypto() else { return };
        let Ok(payload) = crate::garlic::open_as_router(keys, data) else { return };
        for Clove { target, message } in payload.cloves {
            if let (Target::Local, Body::ShortBuild(records)) = (target, message.body) {
                self.build_requested(records);
            }
        }
    }

    /// Handles the answer that came under a one-time tag. Only what we asked for under that tag
    /// counts: a floodfill could otherwise have the router behind a destination do things that
    /// show who it is.
    fn answered(&mut self, usage: TagUse, payload: Payload) {
        for Clove { target, message } in payload.cloves {
            if target != Target::Local {
                continue;
            }
            match (usage, message.body) {
                (TagUse::Build, Body::BuildReply(records)) => {
                    if self.tunnels.awaits_reply(message.id) {
                        self.build_answered(message.id, &records);
                    }
                }
                (TagUse::Lookup(goal), Body::Store(store)) if store.key == goal.key => {
                    match (&store.entry, goal.kind) {
                        (Entry::Router(_), LookupKind::Router) => match goal.owner {
                            Some(owner) => self.told_of(owner, &store),
                            None => self.router_received(&store),
                        },
                        // The router itself keeps one only until a destination adopts it: a second
                        // answer, after the search, would be there for the next destination.
                        (Entry::LeaseSet(raw), LookupKind::LeaseSet)
                            if goal.owner.is_some() || self.lookups.searches_for(&goal) =>
                        {
                            self.lease_set_received(goal.owner, store.key, raw);
                        }
                        _ => {}
                    }
                }
                (TagUse::Lookup(goal), Body::SearchReply { key, peers, from }) if key == goal.key => {
                    self.search_reply(goal, &peers, from);
                }
                (TagUse::Test, Body::DeliveryStatus { id, .. }) => self.test_passed(id),
                _ => {}
            }
        }
    }

    /// A build message from a router: the answers to one of our inbound builds, from its last hop,
    /// or a request to be a hop of somebody else's tunnel.
    fn short_build(&mut self, from: Hash, id: u32, records: Vec<crate::i2np::ShortRecord>) {
        if self.tunnels.awaits(id, &from) {
            self.build_answered(id, &records);
        } else {
            self.build_requested(records);
        }
    }

    /// Makes a key and a tag for an encrypted answer that comes through a tunnel of `through`.
    fn expect(&mut self, usage: TagUse, through: Option<ClientId>) -> ([u8; 32], [u8; 8]) {
        let (key, tag) = (random(), random());
        self.expect_with(Key::new(key), tag, usage, through);
        (key, tag)
    }

    /// Expects an answer under a given key and tag.
    fn expect_with(&mut self, key: Key, tag: [u8; 8], usage: TagUse, through: Option<ClientId>) {
        self.tags.insert(tag, Expected { key, usage, through, until: self.now + TAG_LIFETIME });
    }

    /// Takes a router info that we asked for or that its own router sent.
    fn router_received(&mut self, store: &Store) {
        let Entry::Router(packed) = &store.entry else { return };
        let Ok(info) = unpack_router(packed) else { return };
        if info.hash() == store.key {
            let floodfill = info.is_floodfill();
            let news = self.netdb.add(info, self.now);
            self.router_found(store.key, floodfill && news);
        }
    }

    /// A floodfill confirmed our router info, if the token is one of ours.
    fn info_stored(&mut self, token: u32) {
        let Some((floodfill, _)) = self.publication.pending.remove(&token) else { return };
        // As Java I2P's StoreJob: a link opened only to store our router info need not stay.
        self.may_disconnect(floodfill);
        self.publication.confirmed += 1;
        self.publication.confirmed_total += 1;
        self.netdb.succeeded(&floodfill);
    }

    // ---- Time ----

    /// Does what is due. Call it every 50 to 100 ms while [`Core::busy`], else every second.
    /// The driver also calls this after each event. Poll all streams at most every 10 ms for
    /// timers, readers and path changes. Packets, connects, writes and closes poll their stream at once.
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        if now.abs_diff(self.last_stream_poll) >= STREAM_POLL_INTERVAL {
            self.last_stream_poll = now;
            self.tick_clients();
        }
        self.flush_batches();
        if now.saturating_add(TURNED_BACK) < self.housekeeping {
            self.clock_moved(now);
        } else if now >= self.housekeeping && now - self.housekeeping < 1000 {
            return;
        }
        let elapsed = now.saturating_sub(self.housekeeping).min(10_000);
        self.housekeeping = now;
        self.adapt_link_idle(elapsed);
        self.tags.retain(|_, expected| expected.until > now);
        self.expire_tunnels();
        self.tick_transit();
        self.fill_pools();
        self.tick_lookups();
        self.maintain_clients();
        self.close_idle_links();
        self.netdb.expire(now);
        self.publish();
    }

    /// The clock turned back to `now`, because it was wrong or because somebody set it. Every time
    /// we noted now lies ahead, and what waits for it would stand still until the clock is there
    /// again. So whatever runs on a timer ends as if its time were up: our tunnels, builds, searches
    /// and streams, whose owners can open them again. Links, destinations and the tunnels of others
    /// stay.
    fn clock_moved(&mut self, now: u64) {
        let before = self.housekeeping;
        self.now = before.saturating_add(ALL_TIMERS);
        self.expire_tunnels();
        self.tick_lookups();
        self.tick_clients();
        // What is left are caches and searches that nobody waits for.
        self.fail_lookups(&Error::Timeout);
        self.lookups = Lookups::default();
        self.tags.clear();
        // Nobody failed us: it was our clock.
        self.netdb.forgive();
        self.now = now;
        self.transit.clock_moved(before, now);
        self.clients.values_mut().for_each(|client| client.clock_moved(now));
        self.started = self.started.min(now);
        self.netdb.set_started(self.started);
        self.links.values_mut().for_each(|link| link.used = link.used.min(now));
        self.congestion_published = None;
        self.publication.pending.clear();
        self.published = 0;
    }

    /// Whether streams, or messages waiting at the gateway of a tunnel of others, need short
    /// ticks.
    pub fn busy(&self) -> bool {
        self.clients.values().any(|client| client.streams() > 0) || self.batching()
    }

    /// Publishes our router info as Java I2P does: to the floodfills closest to it, each asked for a
    /// reply, until [`PUBLISH_COPIES`] have confirmed. A floodfill floods a store to the others near
    /// the key only when the store asks for a reply; without one our router info stays on the few
    /// floodfills we told, and the rest of the network hardly learns that we exist.
    fn publish(&mut self) {
        let interval = if self.info_changed { PUBLISH_CHANGED } else { PUBLISH_EVERY };
        if self.ready() && self.now.saturating_sub(self.published) >= interval {
            self.published = self.now;
            self.info_changed = false;
            let publication = &mut self.publication;
            publication.asked.clear();
            publication.pending.clear();
            publication.confirmed = 0;
        }
        self.continue_publication();
    }

    /// Gives up on floodfills that did not confirm in time and asks the next closest ones.
    fn continue_publication(&mut self) {
        let now = self.now;
        let late: Vec<(u32, Hash)> = (self.publication.pending.iter())
            .filter(|(_, (_, asked))| now.saturating_sub(*asked) > PUBLISH_TIMEOUT)
            .map(|(token, (floodfill, _))| (*token, *floodfill))
            .collect();
        for (token, floodfill) in late {
            self.publication.pending.remove(&token);
            self.netdb.failed(&floodfill, now);
        }
        while self.publication.confirmed + self.publication.pending.len() < PUBLISH_COPIES
            && self.publication.asked.len() < PUBLISH_TRIES
            && self.published > 0
        {
            let us = self.us();
            let Some(floodfill) = self.netdb.closest_floodfills(&us, 1, &self.publication.asked, now).pop()
            else {
                break;
            };
            self.publication.asked.insert(floodfill);
            if let Some(token) = self.store_info_at(floodfill) {
                self.publication.pending.insert(token, (floodfill, now));
                self.publication.sent_total += 1;
            }
        }
    }

    /// Sends our router info to one floodfill and returns the reply token. Directly when we can
    /// reach it, with the reply coming straight back: our router info is public anyway. Otherwise
    /// out of an exploratory tunnel, with the reply coming back through one.
    fn store_info_at(&mut self, floodfill: Hash) -> Option<u32> {
        let token = random_id();
        let ipv6 = self.netdb.ipv6();
        let direct = self.links.contains_key(&floodfill)
            || self.netdb.get(&floodfill).is_some_and(|info| info.reachable_on(ipv6));
        if direct {
            let store = Store::router(&self.info, Some((token, 0, self.us()))).ok()?;
            let message = self.message(Body::Store(store));
            return self.send(floodfill, message).then_some(token);
        }
        let (gateway, tunnel) = self.way_in(None)?;
        let store = Store::router(&self.info, Some((token, tunnel, gateway))).ok()?;
        let message = self.message(Body::Store(store));
        let to = self.floodfill_key(None, &floodfill)?;
        self.send_to_floodfill(None, floodfill, &to, message).then_some(token)
    }

    /// The congestion letter our router info should carry now, if it changed and may be published:
    /// the first time, then at most every 30 minutes ([`PUBLISH_EVERY`]). Java I2P looks at its
    /// caps only when `PublishLocalRouterInfoJob` runs, every 29 to 43 minutes, so a link count
    /// that crosses a threshold back and forth does not republish its router info each time.
    pub fn congestion_to_publish(&mut self, now: u64) -> Option<Option<char>> {
        let current = self.transit_stats().congestion();
        if let Some((published, at)) = self.congestion_published
            && (published == current || now.saturating_sub(at) < PUBLISH_EVERY)
        {
            return None;
        }
        self.congestion_published = Some((current, now));
        Some(current)
    }

    /// Whether the router has exploratory tunnels both ways.
    pub fn ready(&self) -> bool {
        self.tunnels.has_pair(None)
    }

    /// Looks up the destination behind a `.b32.i2p` hash.
    pub fn resolve(&mut self, key: Hash, reply: oneshot::Sender<Result<Destination>>, now: u64) {
        self.now = now;
        self.want_destination(key, reply);
    }

    /// Ends all waiting calls, before the driver stops.
    pub fn stop(&mut self) {
        self.fail_lookups(&Error::Stopped);
        let clients: Vec<_> = self.clients.keys().copied().collect();
        for client in clients {
            self.close_client(client);
        }
        let links: Vec<_> = self.links.drain().map(|(router, _)| router).collect();
        self.actions.extend(links.into_iter().map(Action::Close));
    }
}
