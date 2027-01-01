// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Local destinations: lease sets, sessions with other destinations, and streams.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Client counters, deadlines and bounded lease lists."
)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::{Semaphore, mpsc, oneshot};

use super::lookups::Waiter;
use super::tunnels::PoolSettings;
use super::{ClientId, Core};
use crate::crypto::{KeyPair, random_below, random_id};
use crate::data::{Destination, Hash, Keys, Lease, LeaseSet};
use crate::error::{Error, Result};
use crate::garlic::ratchet::{PeerKey, Sessions};
use crate::garlic::{Clove, Target};
use crate::handle::IN_USE;
use crate::i2np::{Body, Entry, Message, Store, seconds};
use crate::streaming::packet::{CLOSE, ECHO, Packet, RESET, SYN, TransientKey};
use crate::streaming::stream::Stream;
use crate::streaming::{PROTOCOL, header, unwrap, wrap};
use crate::tunnel::gateway::Delivery;

/// How many bytes a writer may have on their way.
pub const SEND_BUFFER: usize = 256 * 1024;
/// How many received bytes may wait for the reader before the peer is told to stop.
const RECEIVE_BUFFER: usize = 512 * 1024;
/// How many may wait before we take no more. A peer that stops when it is told to never gets there:
/// at most 128 packets of 1812 bytes are on their way from us, and few more from others.
const RECEIVE_LIMIT: usize = 3 * RECEIVE_BUFFER;
/// How far in the future the date of a lease set may be, in seconds: we refuse more from others.
const DATED_AHEAD: u32 = 180;
/// The most streams of one destination.
const MAX_STREAMS: usize = 1024;
/// Silent leases to remember for each peer; a lease set holds up to 16.
const MAX_SILENT: usize = 16;
/// How long to wait before looking again for a newer lease set, in milliseconds.
const REFRESH_PAUSE: u64 = 20_000;
/// The most packets that wait for a peer's lease set or for its answer to a handshake.
const MAX_WAITING: usize = 128;
/// How many waiting packets go into one message that opens a session.
const BUNDLE: usize = 8;
/// The most peers we remember per destination.
const MAX_PEERS: usize = 4096;
/// How long we wait for a floodfill to confirm that it stored our lease set before we ask others, in
/// milliseconds. A later answer still counts.
const STORE_TIMEOUT: u64 = 4_000;
/// How many floodfills get our lease set at once.
const STORE_COPIES: usize = 2;
/// How long changes of the lease set are collected before it is published, in milliseconds.
const SETTLE: u64 = 1_500;
/// How long after its first tunnel a destination counts as ready even if no floodfill confirmed.
const READY_ANYWAY: u64 = 30_000;
/// How long a destination may take to become ready, in milliseconds.
const READY_TIMEOUT: u64 = 300_000;
/// How long before a remote lease ends we stop using it, in seconds.
const LEASE_MARGIN: u32 = 15;
/// The most listeners of one destination.
const MAX_LISTENERS: usize = 32;
/// The most datagrams of one destination that wait for lease sets.
const MAX_WAITING_DATAGRAMS: usize = 64;
/// The most peers of one destination that only datagrams go to.
const MAX_DATAGRAM_PEERS: usize = 256;

/// What a local destination wants.
#[derive(Debug, Clone, Copy)]
pub struct ClientSettings {
    /// Inbound and outbound tunnels.
    pub quantity: usize,
    /// Hops in each.
    pub length: usize,
}

/// An open stream, for whoever reads and writes it.
#[derive(Debug)]
pub struct StreamHandle {
    /// The local destination it belongs to.
    pub client: ClientId,
    /// Its number there.
    pub id: u32,
    /// The other side.
    pub peer: Destination,
    /// Local and remote I2CP ports.
    pub ports: (u16, u16),
    /// Received data; ends when the peer is done.
    pub incoming: mpsc::UnboundedReceiver<Vec<u8>>,
    /// How many received bytes wait to be read. The reader subtracts what it takes.
    pub buffered: Arc<AtomicUsize>,
    /// One permit per byte that may be written.
    pub permits: Arc<Semaphore>,
    /// Set when the stream broke instead of ending.
    pub broken: Arc<AtomicBool>,
}

/// Where a destination's incoming streams go.
pub type Inbound = mpsc::Sender<StreamHandle>;

/// Who gets what arrives for one protocol and port of a destination.
#[derive(Debug, Clone)]
pub enum Sink {
    /// New streams.
    Streams(Inbound),
    /// Whole data messages of one protocol, or with 0 of any but streaming.
    Packets(u8, mpsc::Sender<Vec<u8>>),
}

impl Sink {
    /// Whether nobody listens any more.
    fn is_closed(&self) -> bool {
        match self {
            Self::Streams(sender) => sender.is_closed(),
            Self::Packets(_, sender) => sender.is_closed(),
        }
    }

    /// The protocol it gets; 0 for any.
    const fn protocol(&self) -> u8 {
        match self {
            Self::Streams(_) => PROTOCOL,
            Self::Packets(protocol, _) => *protocol,
        }
    }
}

/// One of the listeners that share a destination.
struct Listener {
    /// Its number, never used again for the same destination.
    id: u32,
    /// Its port; 0 for what no other listener takes.
    port: u16,
    /// Who listens.
    sink: Sink,
}

/// A stream and its channels.
struct Connection {
    ports: (u16, u16),
    /// The listener it belongs to, and ends with.
    listener: u32,
    /// The protocol state.
    stream: Stream,
    /// The peer's hash.
    peer: Hash,
    /// The static key of the session it runs over, once known.
    key: Option<PeerKey>,
    /// The key the peer signs with, if its identity is offline.
    transient: Option<TransientKey>,
    /// Received data goes here; none once the peer is done.
    incoming: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// How many received bytes wait to be read.
    buffered: Arc<AtomicUsize>,
    /// Returns permits for acknowledged bytes.
    permits: Arc<Semaphore>,
    /// Set when the stream ends before the peer said that it was done.
    broken: Arc<AtomicBool>,
    /// Who waits for the stream to open.
    opening: Option<(oneshot::Sender<Result<StreamHandle>>, StreamHandle)>,
}

impl Connection {
    /// Wraps a stream of a client and makes the handle for its user.
    fn new(stream: Stream, client: ClientId, listener: u32, ports: (u16, u16)) -> (Self, StreamHandle) {
        let (sender, incoming) = mpsc::unbounded_channel();
        let buffered = Arc::new(AtomicUsize::new(0));
        let permits = Arc::new(Semaphore::new(SEND_BUFFER));
        let broken = Arc::new(AtomicBool::new(false));
        let handle = StreamHandle {
            ports,
            client,
            id: stream.id,
            peer: stream.peer.clone(),
            incoming,
            buffered: buffered.clone(),
            permits: permits.clone(),
            broken: broken.clone(),
        };
        let peer = stream.peer.hash();
        let incoming = Some(sender);
        (
            Self {
                ports,
                listener,
                stream,
                peer,
                key: None,
                transient: None,
                incoming,
                buffered,
                permits,
                broken,
                opening: None,
            },
            handle,
        )
    }

    /// Tells everybody that the stream is gone.
    fn end(mut self, error: &Error) {
        // As long as the peer has not said that this was all, the reader must not take it for all.
        self.broken.store(self.incoming.is_some(), Ordering::Release);
        self.permits.close();
        if let Some((reply, _)) = self.opening.take() {
            drop(reply.send(Err(Error::Network(error.to_string()))));
        }
    }
}

/// What we know about another destination.
#[derive(Default)]
struct Peer {
    /// Packets that wait for its lease set.
    waiting: VecDeque<Vec<u8>>,
    /// The lease in use.
    lease: Option<Lease>,
    /// The outbound tunnel in use.
    tunnel: Option<u32>,
    /// Tunnels of its leases that went silent on us, and when, in milliseconds. Latest last.
    silent: VecDeque<(u32, u64)>,
    /// When we last looked for a newer lease set although we had one, in milliseconds.
    refreshed: u64,
    /// How often the path to it changed.
    switches: u64,
    /// The version of our lease set it got last, how often, and when.
    given: (u32, u32, u64),
    /// When it was last used, in milliseconds.
    used: u64,
}

impl Peer {
    /// Leaves a path that seems broken.
    fn reroute(&mut self, now: u64) {
        self.tunnel = None;
        if let Some(lease) = self.lease.take() {
            self.silent.retain(|(tunnel, _)| *tunnel != lease.tunnel);
            self.silent.push_back((lease.tunnel, now));
            if self.silent.len() > MAX_SILENT {
                self.silent.pop_front();
            }
        }
    }

    /// Whether to look for a newer lease set of a silent peer: if its tunnels died, the set that
    /// says so cannot reach us through them.
    fn refresh_due(&mut self, now: u64) -> bool {
        let due = now.saturating_sub(self.refreshed) >= REFRESH_PAUSE;
        if due {
            self.refreshed = now;
        }
        due
    }

    /// Picks one of the leases that never went silent, or else the one that did so longest ago.
    fn pick(&self, leases: &[&Lease]) -> Option<Lease> {
        let silent = |lease: &Lease| {
            self.silent.iter().find(|(tunnel, _)| *tunnel == lease.tunnel).map_or(0, |(_, at)| *at)
        };
        let best = leases.iter().map(|lease| silent(lease)).min()?;
        let best: Vec<_> = leases.iter().filter(|lease| silent(lease) == best).collect();
        best.get(random_below(best.len().max(1))).map(|lease| ***lease)
    }
}

/// A local destination.
pub(super) struct Client {
    /// Its number.
    id: ClientId,
    /// Its keys.
    keys: Keys,
    /// Its settings.
    settings: ClientSettings,
    /// Its sessions with others.
    sessions: Sessions,
    /// Its streams, by our number.
    streams: HashMap<u32, Connection>,
    /// Other destinations.
    peers: HashMap<Hash, Peer>,
    /// Who gets what arrives. The first is number 0, whoever opened the destination.
    listeners: Vec<Listener>,
    /// The number of the next listener.
    next_listener: u32,
    /// Gets everything instead, streaming packets too.
    payloads: Option<mpsc::Sender<Vec<u8>>>,
    external: Option<(Hash, mpsc::Sender<Vec<Lease>>)>,
    /// Its current lease set.
    lease_set: Option<LeaseSet>,
    /// The date of the last lease set from before the clock turned back, in seconds: the next needs
    /// a later one.
    dated: u32,
    /// Since when the lease set waits to be rebuilt, in milliseconds.
    changed: Option<u64>,
    /// Acknowledgement IDs of stores under way.
    tokens: Vec<u32>,
    /// Floodfills that were asked to store the current lease set.
    stored_at: HashSet<Hash>,
    /// Whether one confirmed.
    stored: bool,
    /// When the current lease set was last sent to floodfills, in milliseconds.
    sent_at: u64,
    /// Who waits for the destination to be reachable.
    ready: Option<oneshot::Sender<Result<()>>>,
    /// When it was opened, in milliseconds.
    since: u64,
    /// When it got its first lease set, in milliseconds.
    reachable_since: Option<u64>,
    /// How many encrypted messages to it could be read, and how many not.
    messages: (u64, u64),
}

impl Client {
    /// The clock turned back to `now`. Our lease set carries a date in the future, and its tunnels
    /// are gone, so there must be a new one as soon as there are others. Others take no older one in
    /// place of what they have, so if the date is one they accept, the next goes on from there.
    pub(super) fn clock_moved(&mut self, now: u64) {
        let dated = self.lease_set.take().map(|set| set.published);
        self.dated = dated.filter(|dated| *dated <= seconds(now).saturating_add(DATED_AHEAD)).unwrap_or(0);
        self.sessions.clock_moved(now);
        for peer in self.peers.values_mut() {
            let given = &mut peer.given.2;
            for at in [&mut peer.refreshed, &mut peer.used, given] {
                *at = now.min(*at);
            }
            peer.silent.clear();
        }
        self.changed = Some(now);
        self.stored = false;
        self.stored_at.clear();
        self.tokens.clear();
        self.sent_at = 0;
        self.since = self.since.min(now);
        self.reachable_since = self.reachable_since.map(|at| at.min(now));
    }

    /// The tunnels it wants.
    pub(super) const fn pool(&self) -> PoolSettings {
        PoolSettings { quantity: self.settings.quantity, length: self.settings.length }
    }

    /// A line for each stream: `S`, our client, stream, peer, its numbers ([`Stream::trace`]), the
    /// outbound tunnel and the lease in use, and how often the lease changed. Before them `D`, our
    /// client, the counts of readable and unreadable encrypted messages, and the number of peers
    /// the client remembers.
    pub(super) fn trace(&self, out: &mut Vec<String>) {
        out.push(format!("D,{},{},{},{}", self.id, self.messages.0, self.messages.1, self.peers.len()));
        for (number, connection) in &self.streams {
            let peer = self.peers.get(&connection.peer);
            let tunnel = peer.and_then(|peer| peer.tunnel).unwrap_or(0);
            let lease = peer.and_then(|peer| peer.lease).map_or(0, |lease| lease.tunnel);
            let switches = peer.map_or(0, |peer| peer.switches);
            let (name, numbers) = (connection.peer.b32(), connection.stream.trace());
            let name = name.get(..6).unwrap_or_default();
            out.push(format!("S,{},{number},{name},{numbers},{tunnel},{lease},{switches}", self.id));
        }
    }

    /// Remember a peer, making room first if needed.
    fn peer(&mut self, to: Hash, now: u64) -> &mut Peer {
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&to) {
            // MAX_STREAMS is smaller than MAX_PEERS, so there is always a candidate.
            let streaming: HashSet<Hash> = self.streams.values().map(|stream| stream.peer).collect();
            let oldest = self
                .peers
                .iter()
                .filter(|(id, _)| !streaming.contains(*id))
                .min_by_key(|(_, peer)| (!peer.waiting.is_empty(), peer.used))
                .map(|(id, _)| *id);
            if let Some(id) = oldest {
                self.peers.remove(&id);
            }
        }
        let peer = self.peers.entry(to).or_default();
        peer.used = now;
        peer
    }

    /// Whether datagrams come and go here.
    fn has_datagrams(&self) -> bool {
        self.payloads.is_some()
            || self.listeners.iter().any(|listener| matches!(listener.sink, Sink::Packets(..)))
    }

    /// Who gets new streams to a port, and the listener's number: whoever listens there, or else on 0.
    fn stream_listener(&self, port: u16) -> Option<(u32, &Inbound)> {
        let find = |port| {
            self.listeners.iter().find_map(|listener| match &listener.sink {
                Sink::Streams(sender) if listener.port == port && !sender.is_closed() => {
                    Some((listener.id, sender))
                }
                _ => None,
            })
        };
        find(port).or_else(|| find(0))
    }

    /// Who gets a datagram: the listener for its protocol and port, or for its protocol, or for its
    /// port, or for everything.
    fn packet_listener(&self, protocol: u8, port: u16) -> Option<&mpsc::Sender<Vec<u8>>> {
        [(protocol, port), (protocol, 0), (0, port), (0, 0)].into_iter().find_map(|wanted| {
            self.listeners.iter().find_map(|listener| match &listener.sink {
                Sink::Packets(protocol, sender)
                    if (*protocol, listener.port) == wanted && !sender.is_closed() =>
                {
                    Some(sender)
                }
                _ => None,
            })
        })
    }

    /// How many streams are open.
    pub(super) fn streams(&self) -> usize {
        self.streams.len()
    }

    /// Our lease set as a clove, if the peer needs it: always until the session stands, and twice
    /// when it has changed, in case one copy gets lost.
    fn lease_set_clove(&mut self, to: &Hash, key: &PeerKey, now: u64) -> Option<Clove> {
        let set = self.lease_set.as_ref()?;
        let peer = self.peers.get_mut(to)?;
        let (version, copies, at) = peer.given;
        let due = version != set.published || (copies < 2 && now.saturating_sub(at) > 3000);
        if self.sessions.established(key) && !due {
            return None;
        }
        peer.given =
            (set.published, if version == set.published { copies.saturating_add(1) } else { 1 }, now);
        let store = Store { key: set.hash(), reply: None, entry: Entry::LeaseSet(set.as_bytes().to_vec()) };
        Some(Clove::local(Message::new(now + super::MESSAGE_LIFETIME, Body::Store(store))))
    }
}

impl Core {
    /// Runs `f` with a client taken out of the table, so that both can be changed.
    fn with_client<R>(&mut self, id: ClientId, f: impl FnOnce(&mut Self, &mut Client) -> R) -> Option<R> {
        let mut client = self.clients.remove(&id)?;
        let result = f(self, &mut client);
        self.clients.insert(id, client);
        Some(result)
    }

    // ---- Opening and closing ----

    /// Opens a local destination. `ready` hears when others can reach it; `inbound` gets the
    /// streams others open. One that is open already is refused: each would publish its own lease set
    /// under the same name, and others would reach now one, now the other.
    pub fn open_client(
        &mut self,
        keys: Keys,
        settings: ClientSettings,
        inbound: Inbound,
        ready: oneshot::Sender<Result<()>>,
        now: u64,
    ) -> ClientId {
        self.now = now;
        let id = self.next_client;
        self.next_client += 1;
        let hash = keys.public().hash();
        let taken = |client: &Client| {
            client.external.as_ref().map_or_else(|| client.keys.public().hash(), |(owner, _)| *owner) == hash
        };
        if self.clients.values().any(taken) {
            drop(ready.send(Err(Error::Invalid(IN_USE)))); // The caller may have gone away.
            return id;
        }
        let client = Client {
            id,
            keys,
            settings: ClientSettings {
                quantity: settings.quantity.clamp(1, 6),
                length: settings.length.clamp(1, 4),
            },
            sessions: Sessions::new(KeyPair::generate()),
            streams: HashMap::new(),
            peers: HashMap::new(),
            listeners: vec![Listener { id: 0, port: 0, sink: Sink::Streams(inbound) }],
            next_listener: 1,
            payloads: None,
            external: None,
            lease_set: None,
            dated: 0,
            changed: None,
            tokens: Vec::new(),
            stored_at: HashSet::new(),
            stored: false,
            sent_at: 0,
            ready: Some(ready),
            since: now,
            reachable_since: None,
            messages: (0, 0),
        };
        self.clients.insert(id, client);
        self.fill_pools();
        id
    }

    /// Closes a local destination and all its streams.
    pub fn close_client(&mut self, id: ClientId) {
        self.with_client(id, |core, client| {
            core.reset_streams(client, None);
            if let Some(ready) = client.ready.take() {
                drop(ready.send(Err(Error::Stopped)));
            }
        });
        self.clients.remove(&id);
        self.drop_tunnels(id);
        self.forget_owner(id);
    }

    /// Ends the streams of one listener, or all, and tells their peers.
    fn reset_streams(&mut self, client: &mut Client, listener: Option<u32>) {
        let ending = |connection: &Connection| listener.is_none_or(|id| connection.listener == id);
        let resets: Vec<_> = client
            .streams
            .values()
            .filter(|connection| ending(connection) && connection.stream.is_open())
            .map(|connection| (connection.peer, connection.ports, connection.stream.reset()))
            .collect();
        for (peer, (from, to), reset) in resets {
            if let Ok(data) = wrap(&reset, from, to) {
                self.send_packets(client, peer, vec![data]);
            }
        }
        for (_, connection) in client.streams.extract_if(|_, connection| ending(connection)) {
            connection.end(&Error::Stopped);
        }
    }

    /// Adds a listener to a destination and returns its number. Each has a protocol and port of its
    /// own.
    pub fn add_listener(&mut self, id: ClientId, port: u16, sink: Sink) -> Result<u32> {
        let client = self.clients.get_mut(&id).ok_or(Error::Stopped)?;
        client.listeners.retain(|listener| !listener.sink.is_closed());
        if client.listeners.len() >= MAX_LISTENERS {
            return Err(Error::Invalid("too many listeners"));
        }
        let same = |other: &Listener| (other.sink.protocol(), other.port) == (sink.protocol(), port);
        if client.listeners.iter().any(same) {
            return Err(Error::Invalid("protocol and port in use"));
        }
        let number = client.next_listener;
        client.next_listener = number.checked_add(1).ok_or(Error::Invalid("too many listeners"))?;
        client.listeners.push(Listener { id: number, port, sink });
        Ok(number)
    }

    /// Removes a listener and ends its streams.
    pub fn remove_listener(&mut self, id: ClientId, listener: u32, now: u64) {
        self.now = now;
        self.with_client(id, |core, client| {
            client.listeners.retain(|other| other.id != listener);
            core.reset_streams(client, Some(listener));
        });
    }

    /// Enable client-signed LeaseSet2 sessions before the first tunnel is built.
    pub fn external_signer(&mut self, id: ClientId, owner: Hash, requests: mpsc::Sender<Vec<Lease>>) {
        if let Some(c) = self.clients.get_mut(&id) {
            c.external = Some((owner, requests));
        }
    }

    /// Install only the signed, current leases for this client and its matching session key.
    pub fn install_external(&mut self, id: ClientId, set: LeaseSet, key: KeyPair) -> Result<()> {
        let leases = self.leases(id);
        let c = self.clients.get_mut(&id).ok_or(Error::Stopped)?;
        let Some((owner, _)) = &c.external else {
            return Err(Error::Invalid("not an I2CP client"));
        };
        if set.hash() != *owner
            || set.x25519.as_ref() != Some(key.public())
            || set.leases.is_empty()
            || set.expires <= seconds(self.now)
            || set.published > seconds(self.now).saturating_add(60)
            || set.leases.len() > leases.len()
            || set.leases.iter().any(|lease| !leases.contains(lease))
            || set.leases.iter().enumerate().any(|(i, l)| set.leases[..i].contains(l))
        {
            return Err(Error::Invalid("unrequested I2CP lease or key"));
        }
        if c.sessions.public() != key.public() {
            c.sessions = Sessions::new(key);
        }
        c.lease_set = Some(set);
        c.stored = false;
        c.stored_at.clear();
        c.tokens.clear();
        c.sent_at = 0;
        c.reachable_since.get_or_insert(self.now);
        Ok(())
    }

    /// Route complete I2CP payloads to a non-streaming session.
    pub fn subscribe(&mut self, id: ClientId, tx: mpsc::Sender<Vec<u8>>) {
        if let Some(c) = self.clients.get_mut(&id) {
            c.payloads = Some(tx);
        }
    }

    /// Send an already framed payload, bounding queued traffic for offline destinations.
    pub fn send_payload(&mut self, id: ClientId, to: Hash, data: Vec<u8>, now: u64) -> Result<()> {
        self.now = now;
        self.with_client(id, |core, c| {
            // Streams that share the destination have limits of their own.
            let datagram = |frame: &&Vec<u8>| c.payloads.is_some() || frame.get(9) != Some(&PROTOCOL);
            let waiting =
                || c.peers.values().map(|p| p.waiting.iter().filter(datagram).count()).sum::<usize>();
            if !c.has_datagrams()
                || c.lease_set.is_none()
                || data.len() > 32768
                || waiting() >= MAX_WAITING_DATAGRAMS
            {
                return Err(Error::Invalid("payload queue limit"));
            }
            // Long-lived datagram sessions must not get stuck on their first 256 peers.
            // Never evict a peer that still has a packet waiting for a lookup, or a stream.
            if c.peers.len() >= MAX_DATAGRAM_PEERS && !c.peers.contains_key(&to) {
                let streaming: HashSet<Hash> = c.streams.values().map(|stream| stream.peer).collect();
                let others = || c.peers.iter().filter(|(peer, _)| !streaming.contains(*peer));
                if others().count() >= MAX_DATAGRAM_PEERS {
                    let idle = others()
                        .filter(|(_, p)| p.waiting.is_empty())
                        .min_by_key(|(_, p)| p.used)
                        .map(|(id, _)| *id)
                        .ok_or(Error::Invalid("no idle datagram peer"))?;
                    c.peers.remove(&idle);
                }
            }
            core.send_packets(c, to, vec![data]);
            Ok(())
        })
        .ok_or(Error::Stopped)?
    }

    /// Opens a stream to another destination.
    pub fn connect_stream(
        &mut self,
        id: ClientId,
        to: Destination,
        reply: oneshot::Sender<Result<StreamHandle>>,
        now: u64,
    ) {
        self.connect_ports(id, 0, to, (0, 0), reply, now);
    }

    /// Open a stream of a listener with local and remote I2CP ports.
    pub fn connect_ports(
        &mut self,
        id: ClientId,
        listener: u32,
        to: Destination,
        ports: (u16, u16),
        reply: oneshot::Sender<Result<StreamHandle>>,
        now: u64,
    ) {
        self.now = now;
        let Some(client) = self.clients.get_mut(&id) else {
            drop(reply.send(Err(Error::Stopped)));
            return;
        };
        if !client.listeners.iter().any(|other| other.id == listener) {
            drop(reply.send(Err(Error::Stopped))); // Removed meanwhile.
            return;
        }
        if client.streams.len() >= MAX_STREAMS {
            drop(reply.send(Err(Error::Network("too many streams".into()))));
            return;
        }
        let (mut connection, handle) =
            Connection::new(Stream::connect(client.keys.clone(), to, now), id, listener, ports);
        let number = connection.stream.id;
        connection.opening = Some((reply, handle));
        client.streams.insert(number, connection);
        self.with_client(id, |core, client| core.poll_stream(client, number));
    }

    /// Sends data down a stream. The writer holds permits for it.
    pub fn write(&mut self, id: ClientId, stream: u32, data: &[u8], now: u64) {
        self.now = now;
        self.with_client(id, |core, client| {
            if let Some(connection) = client.streams.get_mut(&stream) {
                connection.stream.write(data);
                core.poll_stream(client, stream);
            }
        });
    }

    /// Ends our side of a stream.
    pub fn close_stream(&mut self, id: ClientId, stream: u32, now: u64) {
        self.now = now;
        self.with_client(id, |core, client| {
            if let Some(connection) = client.streams.get_mut(&stream) {
                connection.stream.close(now);
                core.poll_stream(client, stream);
            }
        });
    }

    // ---- Time ----

    /// Lets every stream do what is due.
    pub(super) fn tick_clients(&mut self) {
        let ids: Vec<_> = self.clients.keys().copied().collect();
        for id in ids {
            self.with_client(id, |core, client| {
                let streams: Vec<_> = client.streams.keys().copied().collect();
                for stream in streams {
                    core.poll_stream(client, stream);
                }
            });
        }
    }

    /// Housekeeping, once a second.
    pub(super) fn maintain_clients(&mut self) {
        let now = self.now;
        let ids: Vec<_> = self.clients.keys().copied().collect();
        for id in ids {
            self.with_client(id, |core, client| {
                client.sessions.expire(now);
                for key in client.sessions.owed(now) {
                    core.send_owed(client, &key);
                }
                core.send_waiting(client);
                core.update_lease_set(client);
                core.publish_lease_set(client);
                core.announce_ready(client);
            });
        }
    }

    /// Sends an empty message to a peer that waits for an acknowledgement or for the answer to its
    /// handshake.
    fn send_owed(&mut self, client: &mut Client, key: &PeerKey) {
        let now = self.now;
        let names_key = |peer: &Hash| {
            self.lease_set(Some(client.id), peer).is_some_and(|set| set.x25519.as_ref() == Some(key))
        };
        let peer = client.peers.keys().copied().chain(client.sessions.home(key)).find(names_key);
        // Without a lease set there is no way to send it; a later message will carry it.
        let Some(peer) = peer else { return };
        client.peer(peer, now);
        if let Ok(sealed) = client.sessions.encrypt(key, &[], now) {
            self.send_garlic(client, peer, vec![sealed]);
        }
    }

    // ---- Our lease set ----

    /// A newer lease set of a peer arrived for a destination: its streams that wait for a sign of life try again now.
    pub(super) fn peer_moved(&mut self, id: ClientId, peer: &Hash) {
        let Some(client) = self.clients.get_mut(&id) else { return };
        let streams = client.streams.values_mut();
        streams.filter(|connection| connection.peer == *peer).for_each(|c| c.stream.path_changed());
    }

    /// The inbound tunnels of a destination changed.
    pub(super) fn leases_changed(&mut self, id: ClientId) {
        let now = self.now;
        if let Some(client) = self.clients.get_mut(&id) {
            client.changed.get_or_insert(now);
        }
    }

    /// Makes a new lease set when the tunnels have changed and settled.
    fn update_lease_set(&mut self, client: &mut Client) {
        let due = client.changed.is_some_and(|at| self.now.saturating_sub(at) >= SETTLE);
        if !due {
            return;
        }
        let leases = self.leases(client.id);
        if leases.is_empty() {
            return; // The old one is no worse than none; a new tunnel will come.
        }
        if let Some((_, requests)) = &client.external {
            if self.tunnels.has_pair(Some(client.id)) && requests.try_send(leases).is_ok() {
                client.changed = None;
            }
            return;
        }
        client.changed = None;
        let previous = client.lease_set.as_ref().map_or(client.dated, |set| set.published);
        let published = seconds(self.now).max(previous.saturating_add(1));
        let leases = &leases[..leases.len().min(16)];
        if let Ok(set) = LeaseSet::create(&client.keys, client.sessions.public(), leases, published) {
            client.lease_set = Some(set);
            client.stored = false;
            client.stored_at.clear();
            client.tokens.clear();
            client.sent_at = 0;
            client.reachable_since.get_or_insert(self.now);
        }
    }

    /// Sends the lease set to floodfills until one confirms it.
    fn publish_lease_set(&mut self, client: &mut Client) {
        let Some(set) = &client.lease_set else { return };
        if set.unpublished || client.stored || self.now.saturating_sub(client.sent_at) < STORE_TIMEOUT {
            return;
        }
        let key = set.hash();
        let raw = set.as_bytes().to_vec();
        if client.stored_at.len() >= 12 {
            client.stored_at.clear(); // Start over with the closest.
        }
        let near = self.netdb.closest_floodfills(&key, STORE_COPIES, &client.stored_at, self.now);
        let Some((gateway, tunnel)) = self.way_in(Some(client.id)) else { return };
        for floodfill in near {
            let token = random_id();
            let entry = Entry::LeaseSet(raw.clone());
            let store = Store { key, reply: Some((token, tunnel, gateway)), entry };
            let message = self.message(Body::Store(store));
            let Some(to) = self.floodfill_key(None, &floodfill) else { continue };
            if self.send_to_floodfill(Some(client.id), floodfill, &to, message) {
                client.tokens.push(token);
                client.stored_at.insert(floodfill);
                client.sent_at = self.now;
            }
        }
    }

    /// A floodfill confirmed a store.
    pub(super) fn lease_set_stored(&mut self, id: ClientId, token: u32) {
        if let Some(client) = self.clients.get_mut(&id).filter(|client| client.tokens.contains(&token)) {
            client.stored = true;
        }
    }

    /// Tells the owner once others can reach the destination, or that it takes too long.
    fn announce_ready(&self, client: &mut Client) {
        let waited = |since: u64, limit: u64| self.now.saturating_sub(since) > limit;
        let reachable = client.lease_set.is_some() && self.tunnels.has_pair(Some(client.id));
        let published = client.stored || client.reachable_since.is_some_and(|at| waited(at, READY_ANYWAY));
        let outcome = if reachable && published {
            Ok(())
        } else if waited(client.since, READY_TIMEOUT) {
            Err(Error::Timeout)
        } else {
            return;
        };
        if let Some(ready) = client.ready.take() {
            drop(ready.send(outcome));
        }
    }

    // ---- Sending ----

    /// Sends what a stream has to send, and drops it when it is over.
    fn poll_stream(&mut self, client: &mut Client, number: u32) {
        let now = self.now;
        let Some(connection) = client.streams.get_mut(&number) else { return };
        if connection.opening.as_ref().is_some_and(|(reply, _)| reply.is_closed()) {
            // Whoever wanted the stream has given up. The peer has not answered, so there is nobody
            // to tell.
            client.streams.remove(&number);
            return;
        }
        let waiting = connection.buffered.load(Ordering::Acquire);
        if waiting > RECEIVE_BUFFER {
            connection.stream.choke(true, now);
        } else if waiting < RECEIVE_BUFFER / 2 {
            connection.stream.choke(false, now);
        }
        if connection.incoming.as_ref().is_some_and(mpsc::UnboundedSender::is_closed) {
            connection.stream.abandon();
        }
        let packets = connection.stream.poll(now);
        let peer = connection.peer;
        let over = connection.stream.is_over(now);
        let (from, to) = connection.ports;
        let stuck = std::mem::take(&mut connection.stream.stuck);
        let silent = connection.stream.is_waiting();
        if (stuck || silent)
            && let Some(state) = client.peers.get_mut(&peer)
        {
            // Maybe it is the path: try other tunnels on both ends.
            if stuck {
                state.reroute(now);
            }
            if silent && state.refresh_due(now) {
                self.refresh_lease_set(peer, client.id);
                self.suspect_tunnels(Some(client.id));
                self.suspect_tunnels(None); // New ones are built through these.
            }
        }
        if !packets.is_empty() {
            self.send_packets(
                client,
                peer,
                packets.into_iter().filter_map(|p| wrap(&p, from, to).ok()).collect(),
            );
        }
        if over && let Some(connection) = client.streams.remove(&number) {
            connection.end(&Error::Timeout);
        }
    }

    /// Sends streaming packets to a destination, or keeps them until we have its lease set.
    fn send_packets(&mut self, client: &mut Client, to: Hash, packets: Vec<Vec<u8>>) {
        let now = self.now;
        let id = client.id;
        let peer = client.peer(to, now);
        self.adopt_lease_set(id, &to);
        let Some(set) = self.lease_set(Some(id), &to) else {
            for packet in packets {
                if peer.waiting.len() < MAX_WAITING {
                    peer.waiting.push_back(packet);
                }
            }
            return self.want_lease_set(to, Some(client.id), Waiter::Client(client.id));
        };
        let Some(key) = set.x25519 else { return };
        let mut sealed = Vec::with_capacity(packets.len());
        let mut packets = packets.into_iter().peekable();
        while packets.peek().is_some() && !client.sessions.must_wait(&key, now) {
            let bundle = if client.has_datagrams() || client.sessions.established(&key) { 1 } else { BUNDLE };
            let mut cloves: Vec<Clove> = client.lease_set_clove(&to, &key, now).into_iter().collect();
            for packet in packets.by_ref().take(bundle) {
                let data = packet;
                let message = Message::new(now + super::MESSAGE_LIFETIME, Body::Data(data));
                cloves.push(Clove { target: Target::Destination(to), message });
            }
            sealed.extend(client.sessions.encrypt(&key, &cloves, now));
        }
        if let Some(peer) = client.peers.get_mut(&to) {
            for packet in packets {
                // One that was sent again meanwhile need not go twice.
                if peer.waiting.len() < MAX_WAITING && !peer.waiting.contains(&packet) {
                    peer.waiting.push_back(packet);
                }
            }
        }
        if !sealed.is_empty() {
            self.send_garlic(client, to, sealed);
        }
    }

    /// Sends the packets that waited for an answer to a handshake, if they need not wait any more.
    fn send_waiting(&mut self, client: &mut Client) {
        let waiting = client.peers.iter().filter(|(_, peer)| !peer.waiting.is_empty());
        let ready: Vec<Hash> = waiting
            .filter(|(peer, _)| {
                let key = self.lease_set(Some(client.id), peer).and_then(|set| set.x25519);
                key.is_some_and(|key| !client.sessions.must_wait(&key, self.now))
            })
            .map(|(peer, _)| *peer)
            .collect();
        for to in ready {
            if let Some(peer) = client.peers.get_mut(&to) {
                let packets = std::mem::take(&mut peer.waiting);
                self.send_packets(client, to, packets.into());
            }
        }
    }

    /// Sends encrypted messages through one of our tunnels into one of the peer's.
    fn send_garlic(&mut self, client: &mut Client, to: Hash, sealed: Vec<Vec<u8>>) {
        let now = seconds(self.now);
        let Some(set) = self.lease_set(Some(client.id), &to) else { return };
        let Some(peer) = client.peers.get_mut(&to) else { return };
        let good = |lease: &Lease| lease.expires > now + LEASE_MARGIN;
        let current = peer.lease.filter(|lease| good(lease) && set.leases.contains(lease));
        let lease = current.or_else(|| {
            let good: Vec<_> = set.leases.iter().filter(|lease| good(lease)).collect();
            peer.pick(&good)
        });
        let Some(lease) = lease else {
            return self.forget_lease_set(client.id, &to); // The next packet looks for a newer one.
        };
        peer.switches += u64::from(peer.lease != Some(lease));
        peer.lease = Some(lease);
        let favorite = peer.tunnel;
        let delivery = Delivery::Tunnel(lease.gateway, lease.tunnel);
        let messages: Vec<_> =
            sealed.into_iter().map(|garlic| (delivery, self.message(Body::Garlic(garlic)))).collect();
        peer.tunnel = self.send_out(Some(client.id), favorite, &messages);
    }

    /// The search for a peer's lease set ended.
    pub(super) fn peer_resolved(&mut self, id: ClientId, key: Hash, found: bool) {
        self.with_client(id, |core, client| {
            let Some(peer) = client.peers.get_mut(&key) else { return };
            let waiting = std::mem::take(&mut peer.waiting);
            if found {
                core.send_packets(client, key, waiting.into());
                return;
            }
            // Streams that were open may recover; those that never opened will not.
            let failed: Vec<u32> = client
                .streams
                .iter()
                .filter(|(_, connection)| connection.peer == key && !connection.stream.is_open())
                .map(|(number, _)| *number)
                .collect();
            for number in failed {
                if let Some(connection) = client.streams.remove(&number) {
                    connection.end(&Error::Network("no lease set: the destination is offline".into()));
                }
            }
        });
    }

    // ---- Receiving ----

    /// Handles an encrypted message to one of our destinations.
    pub(super) fn client_garlic(&mut self, id: ClientId, data: &[u8]) {
        let now = self.now;
        let Some(client) = self.clients.get_mut(&id) else { return };
        let Ok(received) = client.sessions.decrypt(data, now) else {
            client.messages.1 += 1;
            return;
        };
        client.messages.0 += 1;
        for Clove { target, message } in received.payload.cloves {
            match (target, message.body) {
                (Target::Local, Body::Store(store)) => {
                    // Only its own: with others it could fill our memory and make us forget peers.
                    if let Entry::LeaseSet(raw) = &store.entry
                        && let Ok(set) = LeaseSet::parse(raw, seconds(now))
                        && set.x25519.is_some()
                        && set.x25519 == received.peer
                    {
                        self.lease_set_received(Some(id), store.key, raw);
                    }
                }
                (Target::Destination(_) | Target::Local, Body::Data(data)) => {
                    self.with_client(id, |core, client| core.data(client, received.peer, &data));
                }
                _ => {}
            }
        }
        self.with_client(id, Self::send_waiting);
    }

    /// Handles a data message: a packet of some stream.
    fn data(&mut self, client: &mut Client, key: Option<PeerKey>, data: &[u8]) {
        if let Some(queue) = &client.payloads {
            if data.len() <= 32768 {
                let _ = queue.try_send(data.to_vec());
            }
            return;
        }
        let Some((protocol, _, port)) = header(data) else { return };
        if protocol != PROTOCOL {
            if let Some(listener) = client.packet_listener(protocol, port)
                && data.len() <= 32768
            {
                // Like UDP: a slow reader misses some.
                let _ = listener.try_send(data.to_vec());
            }
            return;
        }
        let Ok((_, from, to, raw)) = unwrap(data) else { return };
        let Ok(packet) = Packet::decode(&raw, seconds(self.now)) else { return };
        if packet.has(ECHO) {
            return; // Nobody needs our pings answered.
        }
        // The answer to our opening packet may overtake: later packets then name only the peer's
        // number, which we do not know yet. They are sent again.
        let number = if packet.to != 0 {
            packet.to
        } else if packet.has(SYN) {
            let Some(number) = self.incoming_stream(client, &packet, (to, from)) else { return };
            number
        } else {
            return;
        };
        let Some(connection) = client.streams.get_mut(&number) else { return };
        // Only the peer may speak: what matters is signed, the rest comes over its session.
        let signed = packet.flags & (SYN | CLOSE | RESET) != 0;
        if signed && packet.verify(&connection.stream.peer, connection.transient.as_ref()).is_err() {
            return;
        }
        if !signed && connection.key.is_some() && connection.key != key {
            return;
        }
        if signed && !packet.has(RESET) {
            connection.key = key;
            connection.transient = packet.transient().cloned().or(connection.transient.take());
        }
        if !packet.has(SYN) && packet.from != connection.stream.peer_id() && !packet.has(RESET) {
            return;
        }
        connection.stream.full = connection.buffered.load(Ordering::Acquire) > RECEIVE_LIMIT;
        let heard = connection.stream.receive(packet, self.now);
        connection.permits.add_permits(heard.acknowledged);
        for data in heard.data {
            connection.buffered.fetch_add(data.len(), Ordering::AcqRel);
            // A reader that went away does not want the rest. The stream ends when we have closed too.
            let gone = connection.incoming.as_ref().is_none_or(|incoming| incoming.send(data).is_err());
            if gone {
                connection.buffered.store(0, Ordering::Release);
            }
        }
        if heard.finished {
            connection.incoming = None;
        }
        if heard.opened
            && let Some((reply, handle)) = connection.opening.take()
            && reply.send(Ok(handle)).is_err()
        {
            connection.stream.close(self.now);
        }
        self.poll_stream(client, number);
    }

    /// Accepts a stream somebody opened; returns our number for it. Repeated opening packets find
    /// the stream that the first one made.
    fn incoming_stream(&self, client: &mut Client, packet: &Packet, ports: (u16, u16)) -> Option<u32> {
        let sender = packet.sender.as_ref()?;
        packet.verify(sender, None).ok()?;
        let for_us = Packet::receiver_nacks(&client.keys.public().hash());
        if packet.nacks.len() == for_us.len() && packet.nacks != for_us {
            return None; // Replayed from a stream to somebody else.
        }
        let peer = sender.hash();
        let known = client
            .streams
            .iter()
            .find(|(_, connection)| connection.peer == peer && connection.stream.peer_id() == packet.from);
        if let Some((number, _)) = known {
            return Some(*number);
        }
        if client.streams.len() >= MAX_STREAMS {
            return None;
        }
        let (listener, inbound) = client.stream_listener(ports.0)?;
        let stream = Stream::accept(client.keys.clone(), sender.clone(), self.now);
        let number = stream.id;
        let (connection, handle) = Connection::new(stream, client.id, listener, ports);
        inbound.try_send(handle).ok()?;
        client.streams.insert(number, connection);
        Some(number)
    }
}
