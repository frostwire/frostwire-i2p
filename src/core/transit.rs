// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Traffic for others: the tunnels of other routers that we are a hop of.
//!
//! A router that only takes from the network weakens it; one that carries traffic for others also
//! hides its own among it. We accept builds while we have tunnels of our own, links to spare and
//! room in the share of bandwidth that [`Core::set_share`] grants, and refuse with code 30, which
//! the specification asks every refusal to use so that it tells nothing. Cells beyond the share are
//! dropped, as a congested hop would.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Transit budgets, counters and fixed cell offsets."
)]

use std::collections::{HashMap, HashSet, VecDeque};

use super::{Core, Traffic};
use crate::data::Hash;
use crate::data::Mapping;
use crate::garlic::{Clove, seal_tagged};
use crate::i2np::{Body, Message, ShortRecord, TUNNEL_DATA_LEN};
use crate::tunnel::build::LIFETIME;
use crate::tunnel::gateway::{Assembler, Delivery, Packer};
use crate::tunnel::hop::{Request, Role, answer_with, open_request};
use crate::tunnel::layer::{Cell, LayerKeys};

/// The answer that accepts.
const ACCEPT: u8 = 0;
/// The answer for every refusal: "bandwidth", which says nothing about why.
const REFUSE: u8 = 30;
/// Below this share, in bytes per second, we take no part in tunnels; the network does not use
/// slower routers.
pub const MIN_SHARE: u64 = 12 * 1024;
/// The most tunnels we are a hop of, whatever the share.
const MAX_TUNNELS: usize = 1000;
/// Tunnels per KiB/s of share: a tunnel carries a few cells a minute on average.
const TUNNELS_PER_KIB: usize = 8;
/// The most build requests for us that we decrypt in a second, from all routers. Each costs a
/// Diffie-Hellman.
const MAX_REQUESTS_PER_SECOND: u32 = 40;
/// The same from one router, so that one cannot shut out the others.
const MAX_REQUESTS_PER_SENDER: u32 = 8;
/// How long requests are counted per router before the counts start over, in milliseconds, as in
/// Java I2P's `ParticipatingThrottler`: a third of a tunnel's life.
const COUNTED_FOR: u64 = 220_000;
/// The fewest and the most requests per router in that time; between them, 1% of our tunnels.
const PER_ROUTER: (usize, usize) = (4, 22);
/// How long an inbound gateway waits for more messages to fill a cell, in milliseconds, as Java
/// I2P's `router.batchFrequency`.
const BATCH_DELAY: u64 = 75;
/// How old a request may be, in minutes.
const MAX_AGE_MINUTES: u32 = 8;
/// How far ahead of our clock a request may be, in minutes.
const MAX_FUTURE_MINUTES: u32 = 5;
/// How long the ephemeral key of a request is remembered, in milliseconds: longer than a request
/// stays acceptable.
const SEEN_FOR: u64 = 15 * 60_000;
/// The most ephemeral keys remembered: all that the request limit lets in during [`SEEN_FOR`].
const MAX_SEEN: usize = 40 * 15 * 60;
/// How long a tunnel is kept after its lifetime, for cells still on their way, in milliseconds.
const GRACE: u64 = 10_000;
/// Messages that may wait for the router info of where they go.
const MAX_PARKED: usize = 64;
/// Routers we look up for others at a time, so that our own lookups keep their room.
const MAX_LOOKUPS: usize = 8;
/// How long such a message waits, in milliseconds.
const PARK_FOR: u64 = 15_000;
/// Links left free for our own tunnels: nothing for others opens one below it.
const LINKS_KEPT_FREE: usize = 8;
/// The share of our links in use, in percent, past which we join no tunnel whose next hop we have
/// no link to, as Java I2P's `BuildHandler` (`haveOutboundCapacity(81)`): the links that remain
/// carry the tunnels we are in and the answers we pass on, refusals included.
const JOIN_LINKS_PERCENT: usize = 81;
/// The share of our links in use, in percent, past which what we pass on for others, refusals
/// above all, goes only over links we have: Java I2P's `BuildHandler` at `haveOutboundCapacity(96)`.
const PASS_ON_LINKS_PERCENT: usize = 96;
/// Past this share of our links in use we publish `D`, as Java I2P's `Router` does once
/// `haveOutboundCapacity(93)` fails: a little below where others may no longer dial us.
const NEARLY_FULL_LINKS_PERCENT: usize = 93;
/// What a cell costs on the wire: the cell, its tunnel ID, the I2NP and NTCP2 headers.
const CELL_COST: u64 = TUNNEL_DATA_LEN as u64 + 4 + 16 + 3;
/// The share may be saved up for this many seconds.
const BURST_SECONDS: u64 = 2;
/// Over how long the transit rate is measured for admission, in milliseconds, as Java I2P's 15 s
/// rate.
const RATE_WINDOW: u64 = 15_000;
/// What Java I2P expects a tunnel to carry: 40 messages of 1 KiB in its ten minutes.
const BYTES_PER_TUNNEL_PER_SECOND: u64 = 40 * 1024 / 600;
/// Over how long the transit rate is averaged for the bandwidth a tunnel may have, in
/// milliseconds, as Java I2P's 10-minute rate.
const SLOW_RATE_WINDOW: u64 = 600_000;
/// The most bandwidth one tunnel may have: this part of the share, as in Java I2P.
const MAX_SHARE_PER_TUNNEL: u64 = 20;
/// Proposal 168 counts bandwidth in KB/s of 1000 bytes.
const KB: u64 = 1000;
/// Bandwidth always left free when we take a tunnel, in bytes per second.
const MIN_AVAILABLE: i64 = 4 * 1024;
/// How long a cell is remembered to catch it coming again, in milliseconds: two such periods
/// cover a tunnel's life.
const CELLS_FOR: u64 = 5 * 60_000;
/// The most cells remembered in one period; a full period starts the next early.
const MAX_CELLS: usize = 200_000;

/// Totals for the status.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransitStats {
    /// Tunnels of others that we are a hop of now.
    pub tunnels: usize,
    /// Effective limit after bandwidth and operator constraints.
    pub limit: usize,
    /// Whether over 93% of the links we may have are open, when Java I2P publishes `D`.
    pub links_nearly_full: bool,
    /// Builds we accepted since the start.
    pub accepted: u64,
    /// Builds we refused since the start.
    pub refused: u64,
    /// Build responses admitted to a transport queue, including refusals.
    pub builds_queued: u64,
    /// Tunnels on which at least one data cell was admitted.
    pub active_total: u64,
    /// Transit messages lost before or at transport queue admission.
    pub forward_failures: u64,
    /// The same losses, by why they happened.
    pub failures: ForwardFailures,
    /// Estimated wire bytes charged against our share before forwarding.
    pub bytes: u64,
    /// Cells dropped because the share was used up, or because they came again.
    pub dropped: u64,
}

/// Why transit messages were lost before a transport took them: each loss counts once, under one
/// reason, so that [`ForwardFailures::total`] equals [`TransitStats::forward_failures`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForwardFailures {
    /// Of all losses, those of builds and build replies; the rest carried data.
    pub builds: u64,
    /// No link to spare for others, or too many messages already waiting for the next hop.
    pub no_room: u64,
    /// A next hop not in our NetDB that could not be looked up: the build was refused, or too
    /// many lookups were going on.
    pub unknown: u64,
    /// A next hop that was looked up and not found in time.
    pub not_found: u64,
    /// A next hop that publishes no address we can dial, nor introducers, or that is banned.
    pub unreachable: u64,
    /// A link to the next hop that could not be opened, or that closed with messages waiting.
    pub link_failed: u64,
    /// The transport refused the message: its queue was full, or the link was not up.
    pub queue_full: u64,
}

impl ForwardFailures {
    /// All losses, whatever their reason.
    ///
    /// ```
    /// use i2p::core::ForwardFailures;
    /// let why = ForwardFailures { builds: 1, not_found: 1, queue_full: 2, ..ForwardFailures::default() };
    /// assert_eq!(why.total(), 3);
    /// ```
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.no_room + self.unknown + self.not_found + self.unreachable + self.link_failed + self.queue_full
    }
}

/// Why a transit message was lost; see [`ForwardFailures`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lost {
    NoRoom,
    Unknown,
    NotFound,
    Unreachable,
    LinkFailed,
    QueueFull,
}

impl TransitStats {
    /// The congestion letter of our caps, as Java I2P publishes it: `E` when we take part in no
    /// tunnel or over 90% of our limit is used, `D` over 80%, with a limit of 50 or fewer, or
    /// with [`Self::links_nearly_full`], else none. Java routers mostly leave out `E` routers and prefer others to `D` ones, which costs
    /// us less in their profiles than refusing their requests.
    ///
    /// ```
    /// use i2p::core::TransitStats;
    /// let stats = TransitStats { tunnels: 470, limit: 512, ..TransitStats::default() };
    /// assert_eq!(stats.congestion(), Some('E'));
    /// let stats = TransitStats { tunnels: 10, limit: 512, links_nearly_full: true, ..TransitStats::default() };
    /// assert_eq!(stats.congestion(), Some('D'));
    /// ```
    #[must_use]
    pub const fn congestion(&self) -> Option<char> {
        if self.limit == 0 || self.tunnels * 10 > self.limit * 9 {
            Some('E')
        } else if self.tunnels * 10 > self.limit * 8 || self.limit <= 50 || self.links_nearly_full {
            Some('D')
        } else {
            None
        }
    }
}

/// A tunnel of somebody else, as one hop sees it.
struct Participant {
    /// Our place in it.
    role: Role,
    saw_data: bool,
    /// The router that sent us the build, and so the only one that may send cells; none for a
    /// gateway, which takes messages from anyone.
    previous: Option<Hash>,
    /// Where cells go next.
    next_router: Hash,
    /// The tunnel ID there.
    next_tunnel: u32,
    /// Our layer.
    layer: LayerKeys,
    /// When we forget it, in milliseconds since the epoch.
    expires: u64,
    /// At an endpoint: puts messages together.
    assembler: Assembler,
    /// At a gateway: a cell being filled, and since when.
    batch: Option<(Packer, u64)>,
    /// At a gateway whose creator set a limit (proposal 168's `l`): bytes per second, bytes that
    /// may still pass, and when they were last topped up.
    held_to: Option<(u64, u64, u64)>,
}

/// The tunnels we are a hop of.
#[derive(Default)]
pub(super) struct Transit {
    /// The share of bandwidth, in bytes per second; below [`MIN_SHARE`] none.
    share: u64,
    limit: Option<usize>,
    /// Whether we are about to stop: no new tunnels, but those we have go on.
    draining: bool,
    /// Tunnels by the ID under which cells reach us.
    tunnels: HashMap<u32, Participant>,
    /// Ephemeral keys of requests seen, and when to forget each.
    seen: HashMap<[u8; 32], u64>,
    /// Cells seen in this period and the one before, by IV and first block.
    cells: [HashSet<[u8; 16]>; 2],
    /// When this period began, in milliseconds.
    period: u64,
    /// Bytes we may still pass on now.
    tokens: u64,
    /// When the tokens were last topped up, in milliseconds.
    refilled: u64,
    /// When the current rate window began and the bytes counted then, and the rate of the last
    /// whole window in bytes per second.
    rate: (u64, u64, u64),
    /// The same over [`SLOW_RATE_WINDOW`]; until a window has passed, the rate is that since the
    /// first one began.
    slow_rate: (u64, u64, Option<u64>),
    /// The second in which requests were last counted, how many came in it, and from whom.
    requests: (u64, u32, HashMap<Hash, u32>),
    /// When the counts per router started, and how many accepted requests named each router as
    /// the previous or the next hop since.
    per_router: (u64, HashMap<Hash, usize>),
    /// Messages for routers whose router info is being looked up: router, message, deadline.
    parked: VecDeque<(Hash, Message, u64, Traffic)>,
    /// Totals.
    stats: TransitStats,
}

/// What the count of requests per router says about one more.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Throttle {
    /// Take it.
    Accept,
    /// Refuse it.
    Refuse,
    /// Drop it without an answer: the router asks far too often.
    Drop,
}

impl Transit {
    /// The clock turned back from `before` to `now`. The tunnels of others end when they would have,
    /// and the share goes on filling.
    pub(super) fn clock_moved(&mut self, before: u64, now: u64) {
        let back = before.saturating_sub(now);
        let turn = |at: &mut u64| *at = at.saturating_sub(back);
        for tunnel in self.tunnels.values_mut() {
            turn(&mut tunnel.expires);
            tunnel.assembler = Assembler::default(); // Halves of messages, which come again.
            tunnel.batch.iter_mut().for_each(|(_, since)| turn(since));
            tunnel.held_to.iter_mut().for_each(|(_, _, filled)| turn(filled));
        }
        for at in [&mut self.period, &mut self.refilled, &mut self.rate.0, &mut self.slow_rate.0] {
            turn(at);
        }
        turn(&mut self.per_router.0);
        self.requests = Default::default();
        self.parked.iter_mut().for_each(|(_, _, until, _)| turn(until));
    }

    /// Counts one more request naming `router` and says what to do with it, as Java I2P does:
    /// over max(4, min(22, 1% of our tunnels)) in 220 seconds refuse, over 9/8 of that drop.
    fn throttle(&mut self, router: Hash, now: u64) -> Throttle {
        if now.saturating_sub(self.per_router.0) >= COUNTED_FOR {
            self.per_router = (now, HashMap::new());
        }
        let limit = (self.tunnels.len() / 100).clamp(PER_ROUTER.0, PER_ROUTER.1);
        let count = self.per_router.1.entry(router).or_insert(0);
        *count += 1;
        if *count > limit * 9 / 8 {
            Throttle::Drop
        } else if *count > limit {
            Throttle::Refuse
        } else {
            Throttle::Accept
        }
    }

    /// Tops up the tokens for the time since the last top-up.
    fn refill(&mut self, now: u64) {
        let (start, bytes, _) = self.rate;
        let window = now.saturating_sub(start);
        if start == 0 {
            self.rate = (now, self.stats.bytes, 0);
        } else if window >= RATE_WINDOW {
            self.rate = (now, self.stats.bytes, (self.stats.bytes - bytes) * 1000 / window);
        }
        let (start, bytes, _) = self.slow_rate;
        let window = now.saturating_sub(start);
        if start == 0 {
            self.slow_rate = (now, self.stats.bytes, None);
        } else if window >= SLOW_RATE_WINDOW {
            self.slow_rate = (now, self.stats.bytes, Some((self.stats.bytes - bytes) * 1000 / window));
        }
        let elapsed = now.saturating_sub(self.refilled);
        self.refilled = now;
        let earned = self.share.saturating_mul(elapsed) / 1000;
        self.tokens = self.tokens.saturating_add(earned).min(self.share.saturating_mul(BURST_SECONDS));
    }

    /// Tops up the tokens and spends `bytes` if there are enough.
    fn spend(&mut self, bytes: u64, now: u64) -> bool {
        self.refill(now);
        if self.tokens < bytes {
            self.stats.dropped += 1;
            return false;
        }
        self.tokens -= bytes;
        self.stats.bytes = self.stats.bytes.saturating_add(bytes);
        true
    }

    /// Whether another request from `sender` may be decrypted in the second of `now`.
    fn may_read_request(&mut self, sender: Option<Hash>, now: u64) -> bool {
        let second = now / 1000;
        if self.requests.0 != second {
            self.requests = (second, 0, HashMap::new());
        }
        self.requests.1 += 1;
        let from_sender = sender.map_or(0, |sender| {
            let count = self.requests.2.entry(sender).or_default();
            *count += 1;
            *count
        });
        self.requests.1 <= MAX_REQUESTS_PER_SECOND && from_sender <= MAX_REQUESTS_PER_SENDER
    }

    /// Whether a cell is new; remembers it. A cell that comes again is a replay, and passing it on
    /// would let the hops around us tell that they are in the same tunnel.
    fn first_time(&mut self, cell: &Cell, now: u64) -> bool {
        if now.saturating_sub(self.period) >= CELLS_FOR || self.cells[0].len() >= MAX_CELLS {
            self.period = now;
            let [current, previous] = &mut self.cells;
            std::mem::swap(current, previous);
            current.clear();
        }
        let mut key = [0; 16];
        for (at, byte) in key.iter_mut().enumerate() {
            *byte = cell[at] ^ cell[16 + at];
        }
        if self.cells[1].contains(&key) || !self.cells[0].insert(key) {
            self.stats.dropped += 1;
            return false;
        }
        true
    }

    /// The most tunnels the share allows.
    fn capacity(&self) -> usize {
        let kib = usize::try_from(self.share / 1024).unwrap_or(usize::MAX);
        kib.saturating_mul(TUNNELS_PER_KIB).min(MAX_TUNNELS).min(self.limit.unwrap_or(MAX_TUNNELS))
    }

    /// Whether the share leaves room for one more tunnel, as Java I2P decides
    /// (`RouterThrottleImpl.allowTunnel`): what we use is the transit rate of the last 15 seconds,
    /// counted at most as what our tunnels are expected to carry. Refuse if less than 4 KiB/s of 90%
    /// of the share would be left; take it while under 83% full; above, refuse with a probability
    /// of the fullness to the 16th power.
    fn room_for_one_more(&self) -> bool {
        let share = i64::try_from(self.share).unwrap_or(i64::MAX);
        let measured = i64::try_from(self.rate.2).unwrap_or(i64::MAX);
        let allocated = self.tunnels.len() as u64 * BYTES_PER_TUNNEL_PER_SECOND;
        let used = measured.min(i64::try_from(allocated).unwrap_or(i64::MAX));
        let available = (share * 9 / 10 - measured).min(share - used);
        if available < MIN_AVAILABLE {
            return false;
        }
        let most = share * 9 / 10 - MIN_AVAILABLE;
        let full = ((most - available) * 1000 / most.max(1)).clamp(0, 1000);
        if full < 830 {
            return true;
        }
        // Fullness in thousandths, to the 16th power by squaring four times.
        let refused = (0..4).fold(full, |x, _| x * x / 1000);
        i64::try_from(crate::crypto::random_below(1000)).unwrap_or(0) >= refused
    }

    /// The transit rate of the last ten minutes, in bytes per second.
    fn slow_rate(&self, now: u64) -> u64 {
        let (start, bytes, rate) = self.slow_rate;
        rate.unwrap_or_else(|| {
            let elapsed = now.saturating_sub(start);
            (self.stats.bytes.saturating_sub(bytes) * 1000).checked_div(elapsed).unwrap_or(0)
        })
    }

    /// What proposal 168 asks of a tunnel, decided as Java I2P's `BuildHandler` does. The creator
    /// may give `m`, `r` and, to an inbound gateway, `l`: the minimum, requested and most
    /// bandwidth in KB/s. A tunnel may have a twentieth of the share, and a quarter of what the
    /// share leaves over the last ten minutes; we grant the requested bandwidth, at most four times
    /// the minimum, within that and the limit. `Err` refuses: a value that is no number in range,
    /// or a minimum we cannot give. `Ok(None)` means nothing was asked; `Ok(Some(b))` grants `b`
    /// bytes per second.
    fn bandwidth(&self, options: &Mapping, gateway: bool, now: u64) -> Result<Option<u64>, ()> {
        let min = bandwidth_option(options, "m")?;
        let mut requested = bandwidth_option(options, "r")?;
        let limit = if gateway { bandwidth_option(options, "l")? } else { 0 };
        if min == 0 && requested == 0 && limit == 0 {
            return Ok(None);
        }
        let most = self.share / MAX_SHARE_PER_TUNNEL;
        if min > most {
            return Err(());
        }
        let mut available = most.min(self.share.saturating_sub(self.slow_rate(now)) / 4);
        if min > available {
            return Err(());
        }
        if min > 0 && requested > 4 * min {
            requested = 4 * min;
        }
        if requested > 0 && requested < available {
            available = requested;
        }
        if limit > 0 && limit < available {
            available = limit;
        }
        Ok(Some(available))
    }

    /// The share in KiB/s.
    fn kib(&self) -> u64 {
        self.share / 1024
    }

    /// Whether we take part in new tunnels.
    const fn sharing(&self) -> bool {
        self.share >= MIN_SHARE && !self.draining
    }
}

/// A bandwidth option of proposal 168 in bytes per second, 0 if absent; `Err` if it is no number of
/// KB/s that Java I2P accepts.
fn bandwidth_option(options: &Mapping, key: &str) -> Result<u64, ()> {
    options.get(key).map_or(Ok(0), |value| {
        let kbps: i64 = value.parse().map_err(|_| ())?;
        if !(0..=i64::from(i32::MAX) / 1000).contains(&kbps) {
            return Err(());
        }
        Ok(kbps.unsigned_abs() * KB)
    })
}

impl Core {
    /// The share for tunnels of others, in KiB/s.
    pub(super) fn share_kib(&self) -> u64 {
        self.transit.kib()
    }

    /// Tighten the bandwidth-derived admission limit without dropping existing tunnels.
    pub fn set_transit_limit(&mut self, limit: usize) {
        self.transit.limit = Some(limit);
    }

    /// Sets the share of bandwidth for others' tunnels, in KiB/s. Below 12 we take part in none.
    pub fn set_share(&mut self, kib_per_second: u32) {
        self.transit.share = u64::from(kib_per_second) * 1024;
        // Start with a full bucket: a new tunnel should not wait for the share to build up.
        self.transit.tokens = self.transit.share * BURST_SECONDS;
        self.transit.refilled = self.now;
    }

    /// Takes no new tunnels of others, and carries on with those we have, so that they can end
    /// before we stop.
    pub fn drain_transit(&mut self) {
        self.transit.draining = true;
    }

    /// Totals of the traffic for others.
    pub(super) fn transit_stats(&self) -> TransitStats {
        TransitStats {
            limit: if self.transit.sharing() { self.transit.capacity() } else { 0 },
            tunnels: self.transit.tunnels.len(),
            links_nearly_full: self.links.len() * 100 >= self.max_links() * NEARLY_FULL_LINKS_PERCENT,
            ..self.transit.stats
        }
    }

    /// A build message that is no answer to one of ours: somebody asks us to be a hop. Unless we
    /// joined in the middle or at the end, the link it came over may go soon, as Java I2P's
    /// `BuildHandler` advises its transports.
    pub(super) fn build_requested(&mut self, records: Vec<ShortRecord>) {
        let joined = self.consider_build(records);
        if let Some(from) = self.sender.filter(|_| !joined) {
            self.may_disconnect(from);
        }
    }

    /// Answers a build request; true if we joined the tunnel as a hop other than its gateway.
    fn consider_build(&mut self, mut records: Vec<ShortRecord>) -> bool {
        let now = self.now;
        // Records for others cost nothing, and do not count against those for us.
        let us = self.us();
        if !records.iter().any(|record| record[..16] == us.0[..16]) {
            return false;
        }
        if !self.transit.may_read_request(self.sender, now) || self.transit.seen.len() >= MAX_SEEN {
            return false;
        }
        let Some(keys) = self.keys.crypto() else { return false };
        let Ok(request) = open_request(&us, keys, &records) else { return false };
        // A replay gets no answer at all: the first one has had it.
        if self.transit.seen.insert(request.ephemeral, now + SEEN_FOR).is_some() {
            return false;
        }
        // Somebody who names us as the next hop wants us to talk to ourselves.
        if request.next_router == us {
            self.transit.stats.refused += 1;
            return false;
        }
        // Loops that Java I2P drops without an answer: a hop in the middle or at the end of a tunnel
        // must have a previous hop other than us, and one in the middle a next hop other than the
        // previous one.
        let (gateway, endpoint) = (request.role == Role::Gateway, request.role == Role::Endpoint);
        let previous = self.sender.filter(|from| *from != us);
        if (!gateway && previous.is_none())
            || (!gateway && !endpoint && previous == Some(request.next_router))
        {
            self.transit.stats.refused += 1;
            return false;
        }
        self.transit.refill(now);
        let mut accepted = self.may_join(&request);
        // No router may have too many of our tunnels: count the previous hop, unless we are the
        // gateway, whom anyone may send to, and the next hop, unless we are the endpoint.
        let counted = [previous.filter(|_| !gateway), (!endpoint).then_some(request.next_router)];
        for router in counted.into_iter().flatten() {
            if accepted {
                match self.transit.throttle(router, now) {
                    Throttle::Accept => {}
                    Throttle::Refuse => accepted = false,
                    Throttle::Drop => {
                        self.transit.stats.refused += 1;
                        return false;
                    }
                }
            }
        }
        // Bandwidth the creator asks for (proposal 168) is weighed last, as in Java I2P.
        let mut granted = Mapping::default();
        if accepted {
            match self.transit.bandwidth(&request.options, gateway, now) {
                Ok(Some(bandwidth)) if bandwidth > 0 => {
                    granted = Mapping(vec![("b".into(), (bandwidth / KB).to_string())]);
                }
                Ok(_) => {}
                Err(()) => accepted = false,
            }
        }
        answer_with(&request, &mut records, if accepted { ACCEPT } else { REFUSE }, &granted);
        if accepted {
            self.transit.stats.accepted += 1;
            let lifetime = u64::from(request.lifetime.min(LIFETIME)) * 1000;
            let participant = Participant {
                role: request.role,
                saw_data: false,
                previous: if request.role == Role::Gateway { None } else { self.sender },
                next_router: request.next_router,
                next_tunnel: request.next_tunnel,
                layer: LayerKeys::new(&request.keys.layer, &request.keys.iv),
                expires: now + lifetime + GRACE,
                assembler: Assembler::default(),
                batch: None,
                // The spec has an inbound gateway hold the tunnel to the limit its creator set.
                held_to: bandwidth_option(&request.options, "l")
                    .ok()
                    .filter(|limit| gateway && *limit > 0)
                    .map(|limit| (limit, limit * BURST_SECONDS, now)),
            };
            self.transit.tunnels.insert(request.receive_tunnel, participant);
        } else {
            self.transit.stats.refused += 1;
        }
        self.pass_build_on(&request, records, accepted);
        accepted && !gateway
    }

    /// Whether we join the tunnel a request asks for.
    fn may_join(&self, request: &Request) -> bool {
        let minute = u32::try_from(self.now / 60_000).unwrap_or(u32::MAX);
        let fresh = minute.saturating_sub(request.minutes) <= MAX_AGE_MINUTES
            && request.minutes.saturating_sub(minute) <= MAX_FUTURE_MINUTES;
        let sound = request.receive_tunnel != 0
            && request.next_tunnel != 0
            && crate::tunnel::hop::valid_duration(request.minutes, request.lifetime)
            && !self.transit.tunnels.contains_key(&request.receive_tunnel)
            && !self.tunnels.has_inbound(request.receive_tunnel);
        let linked = self.links.contains_key(&request.next_router);
        let links_to_spare = self.links.len() * 100 < self.max_links() * JOIN_LINKS_PERCENT;
        let room = self.transit.tunnels.len() < self.transit.capacity() && (linked || links_to_spare);
        self.transit.sharing() && self.ready() && fresh && sound && room && self.transit.room_for_one_more()
    }

    /// Whether something for others, such as a refusal we pass on, may go to `router`: over a
    /// link we have, or one we open while under [`PASS_ON_LINKS_PERCENT`] of our links are in use,
    /// as Java I2P's `BuildHandler` drops a refusal to a next hop it has no link to past
    /// `haveOutboundCapacity(96)`.
    pub(super) fn may_link_for_others(&self, router: &Hash) -> bool {
        self.links.contains_key(router) || self.links.len() * 100 < self.max_links() * PASS_ON_LINKS_PERCENT
    }

    /// Room for a link that a tunnel we are in needs: whatever links others opened for us, as
    /// long as some remain, or one that has carried nothing for a while and that no tunnel needs.
    /// Java I2P keeps no share of its links apart either, and closes idle ones sooner the more it
    /// has.
    fn room_for_joined(&mut self) -> bool {
        self.links.len() + LINKS_KEPT_FREE < self.max_links() || self.make_room(false)
    }

    /// Sends the build on: to the next hop, or from an endpoint back to the creator as a reply. A
    /// next hop we do not know is looked up only for a tunnel we joined.
    fn pass_build_on(&mut self, request: &Request, records: Vec<ShortRecord>, accepted: bool) {
        let next = request.next_router;
        let message = if request.role == Role::Endpoint {
            let Some((key, tag)) = &request.keys.garlic else { return };
            let reply = Message { id: request.next_message, ..self.message(Body::BuildReply(records)) };
            let garlic = self.message(Body::Garlic(seal_tagged(key, tag, &[Clove::local(reply)])));
            let inner = garlic.to_standard();
            self.message(Body::TunnelGateway { tunnel: request.next_tunnel, inner })
        } else {
            Message { id: request.next_message, ..self.message(Body::ShortBuild(records)) }
        };
        self.send_for_others(next, message, accepted, Traffic::Build);
    }

    /// Records local queue admission only. A remote delivery requires separate evidence.
    pub fn transport_result(&mut self, traffic: Traffic, queued: bool) {
        if queued {
            if traffic == Traffic::Build {
                self.transit.stats.builds_queued += 1;
            }
        } else {
            self.lost(traffic, Lost::QueueFull);
        }
    }

    /// Counts a transit message lost, and why; our own messages and answers are not counted.
    pub(crate) fn lost(&mut self, traffic: Traffic, why: Lost) {
        if matches!(traffic, Traffic::Own | Traffic::Answer) {
            return;
        }
        let stats = &mut self.transit.stats;
        stats.forward_failures += 1;
        let failures = &mut stats.failures;
        failures.builds += u64::from(traffic == Traffic::Build);
        *match why {
            Lost::NoRoom => &mut failures.no_room,
            Lost::Unknown => &mut failures.unknown,
            Lost::NotFound => &mut failures.not_found,
            Lost::Unreachable => &mut failures.unreachable,
            Lost::LinkFailed => &mut failures.link_failed,
            Lost::QueueFull => &mut failures.queue_full,
        } += 1;
    }

    fn forward(&mut self, router: Hash, message: Message, traffic: Traffic) {
        if !self.deliver(router, message, traffic) {
            // A link we have refused it for messages already waiting, or there is no room for one;
            // else the router cannot be dialed.
            let dialable = !self.netdb.banned(&router, self.now)
                && self.netdb.get(&router).is_some_and(|info| info.reachable_on(self.netdb.ipv6()));
            let why =
                if self.links.contains_key(&router) || dialable { Lost::NoRoom } else { Lost::Unreachable };
            self.lost(traffic, why);
        }
    }

    /// Sends a message for somebody else's tunnel. A router we know nothing of is looked up first
    /// if `look_up`; the message waits for it a little.
    fn send_for_others(&mut self, router: Hash, message: Message, look_up: bool, traffic: Traffic) {
        // A tunnel we are in may also take a link from one that carries nothing.
        let joined = look_up || traffic == Traffic::Data;
        if router == self.us() || !(self.may_link_for_others(&router) || joined && self.room_for_joined()) {
            self.lost(traffic, Lost::NoRoom);
            return;
        }
        if self.links.contains_key(&router) || self.netdb.get(&router).is_some() {
            self.forward(router, message, traffic);
            return;
        }
        let looking: HashSet<Hash> = self.transit.parked.iter().map(|(router, ..)| *router).collect();
        let may_look = looking.contains(&router) || looking.len() < MAX_LOOKUPS;
        if !look_up || !may_look || self.transit.parked.len() >= MAX_PARKED {
            self.lost(traffic, Lost::Unknown);
            return;
        }
        self.transit.parked.push_back((router, message, self.now + PARK_FOR, traffic));
        self.want_router(router);
    }

    /// A cell for a tunnel we are a hop of, from the router `from`. Returns false if we are none
    /// of its hops.
    pub(super) fn transit_data(&mut self, from: Hash, id: u32, mut cell: Cell) -> bool {
        let now = self.now;
        let Some(participant) = self.transit.tunnels.get(&id) else { return false };
        // Only an inbound gateway takes whole messages; it makes its cells itself. Other hops take
        // cells only from the hop before them.
        if participant.role == Role::Gateway || participant.previous.is_some_and(|previous| previous != from)
        {
            return true;
        }
        if !self.transit.first_time(&cell, now) || !self.transit.spend(CELL_COST, now) {
            return true;
        }
        let Some(participant) = self.transit.tunnels.get_mut(&id) else { return true };
        if !std::mem::replace(&mut participant.saw_data, true) {
            self.transit.stats.active_total += 1;
        }
        participant.layer.encrypt(&mut cell);
        let (next, tunnel) = (participant.next_router, participant.next_tunnel);
        if participant.role == Role::Participant {
            let message = self.message(Body::TunnelData { tunnel, data: Box::new(cell) });
            self.send_for_others(next, message, false, Traffic::Data);
            return true;
        }
        // The endpoint of an outbound tunnel: the creator took all layers off in advance.
        let Ok(messages) = participant.assembler.push(&cell, now) else { return true };
        let us = self.us();
        for (delivery, raw) in messages {
            match delivery {
                // A tunnel whose gateway we are, or a message for us: as if it had come over a link.
                Delivery::Tunnel(gateway, tunnel) if gateway == us => self.transit_gateway(tunnel, &raw),
                Delivery::Router(router) if router == us => {
                    if let Ok(message) = Message::from_standard(&raw)
                        && message.expires > now
                    {
                        self.delivered_to_us(message);
                    }
                }
                Delivery::Tunnel(gateway, tunnel) => {
                    let message = self.message(Body::TunnelGateway { tunnel, inner: raw });
                    self.send_for_others(gateway, message, true, Traffic::Data);
                }
                Delivery::Router(router) => {
                    if let Ok(message) = Message::opaque_from_standard(&raw)
                        && message.expires > now
                    {
                        self.send_for_others(router, message, true, Traffic::Data);
                    }
                }
                // Nothing in an outbound tunnel is for the endpoint itself.
                Delivery::Local => {}
            }
        }
        true
    }

    /// A message that a tunnel we end delivered to us: requests to be a hop, and garlic for the
    /// router. Nothing else is taken this way.
    fn delivered_to_us(&mut self, message: Message) {
        match message.body {
            Body::ShortBuild(records) => self.build_requested(records),
            Body::Garlic(data) => self.router_garlic(&data),
            _ => {}
        }
    }

    /// A whole message for an inbound tunnel whose gateway we are: cut it into cells, add our
    /// layer, and send them down the tunnel.
    pub(super) fn transit_gateway(&mut self, id: u32, inner: &[u8]) {
        let now = self.now;
        let Some(participant) = self.transit.tunnels.get_mut(&id).filter(|it| it.role == Role::Gateway)
        else {
            return;
        };
        if let Some((rate, tokens, refilled)) = &mut participant.held_to {
            let earned = rate.saturating_mul(now.saturating_sub(*refilled)) / 1000;
            *tokens = tokens.saturating_add(earned).min(rate.saturating_mul(BURST_SECONDS));
            *refilled = now;
            let size = inner.len() as u64;
            if *tokens < size {
                self.transit.stats.dropped += 1;
                return;
            }
            *tokens -= size;
        }
        // As Java I2P's inbound gateways: small messages wait a moment for others to share a cell.
        let (mut packer, since) = participant.batch.take().unwrap_or_else(|| (Packer::default(), now));
        if packer.push(Delivery::Local, inner).is_err() {
            participant.batch = packer.waiting().then_some((packer, since));
            return;
        }
        let cells = packer.take_ready();
        participant.batch = packer.waiting().then_some((packer, since));
        self.send_gateway_cells(id, cells);
    }

    /// Sends the cells of gateway batches that have waited [`BATCH_DELAY`].
    pub(super) fn flush_batches(&mut self) {
        let now = self.now;
        let due: Vec<u32> = self
            .transit
            .tunnels
            .iter()
            .filter(|(_, it)| {
                it.batch.as_ref().is_some_and(|(_, since)| now.saturating_sub(*since) >= BATCH_DELAY)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            let batch = self.transit.tunnels.get_mut(&id).and_then(|it| it.batch.take());
            if let Some((packer, _)) = batch {
                self.send_gateway_cells(id, packer.finish());
            }
        }
    }

    /// Whether a gateway batch waits, and so short ticks are needed.
    pub(super) fn batching(&self) -> bool {
        self.transit.tunnels.values().any(|it| it.batch.is_some())
    }

    /// Encrypts cells at the gateway of tunnel `id` and sends them on, if the share allows.
    fn send_gateway_cells(&mut self, id: u32, mut cells: Vec<Cell>) {
        if cells.is_empty() {
            return;
        }
        let cost = CELL_COST.saturating_mul(cells.len() as u64);
        if !self.transit.spend(cost, self.now) {
            return;
        }
        let Some(participant) = self.transit.tunnels.get_mut(&id) else { return };
        let (next, tunnel) = (participant.next_router, participant.next_tunnel);
        if !std::mem::replace(&mut participant.saw_data, true) {
            self.transit.stats.active_total += 1;
        }
        for cell in &mut cells {
            participant.layer.encrypt(cell);
        }
        for cell in cells {
            let message = self.message(Body::TunnelData { tunnel, data: Box::new(cell) });
            self.send_for_others(next, message, false, Traffic::Data);
        }
    }

    /// Forgets tunnels that are over and keys that are old, and sends or drops waiting messages.
    pub(super) fn tick_transit(&mut self) {
        let now = self.now;
        self.transit.tunnels.retain(|_, participant| participant.expires > now);
        self.transit.seen.retain(|_, until| *until > now);
        // A creator could otherwise leave halves of messages in our memory until its tunnel ends.
        self.transit.tunnels.values_mut().for_each(|participant| participant.assembler.expire(now));
        let parked = std::mem::take(&mut self.transit.parked);
        for (router, message, until, traffic) in parked {
            if until <= now {
                self.lost(traffic, Lost::NotFound);
            } else if self.netdb.get(&router).is_some() {
                self.forward(router, message, traffic);
            } else {
                self.transit.parked.push_back((router, message, until, traffic));
            }
        }
    }

    /// Whether we are a hop of somebody's tunnel.
    pub fn carries_transit(&self) -> bool {
        !self.transit.tunnels.is_empty()
    }
}

/// The routers that tunnels of others lead to, so that their links stay open.
pub(super) fn transit_neighbours(transit: &Transit) -> impl Iterator<Item = Hash> + '_ {
    transit.tunnels.values().map(|participant| participant.next_router)
}
