// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Tunnel pools: building, testing, replacing and using tunnels.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Tunnel counts, rates and nonempty hop lists."
)]

use std::collections::{HashMap, HashSet};

use super::{ClientId, Core, TagUse};
use crate::crypto::{random_below, random_id};
use crate::data::{Hash, Lease, Mapping};
use crate::garlic::{Clove, seal_tagged, seal_to_router};
use crate::i2np::{Body, Message, ShortRecord, seconds};
use crate::tunnel::build::{Answer, Build, Direction, Hop, LIFETIME};
use crate::tunnel::gateway::{Assembler, Delivery, Packer};
use crate::tunnel::layer::{Cell, LayerKeys, peel};

/// How long a build may take, in milliseconds.
const BUILD_TIMEOUT: u64 = 15_000;
/// How long an owner without any tunnel waits for an answer before it asks others as well, in
/// milliseconds. Most answers take less than half of that.
const PATIENCE: u64 = 4_000;
/// How long before its end a tunnel gets a successor, in milliseconds.
const REBUILD_AHEAD: u64 = 120_000;
/// The last moments of a tunnel in which we no longer send into it, in milliseconds.
const CLOSING: u64 = 25_000;
/// How often each tunnel is tested, in milliseconds.
const TEST_EVERY: u64 = 45_000;
/// How long a test may take, in milliseconds.
const TEST_TIMEOUT: u64 = 20_000;
/// Failed tests in a row that end a tunnel.
const MAX_TEST_FAILURES: u32 = 2;
/// The most builds under way per pool and direction.
const MAX_PARALLEL: usize = 3;
/// The most builds under way in all.
const MAX_BUILDS: usize = 24;
/// Links we want before we choose the last hops of inbound tunnels.
const WANTED_LINKS: usize = 12;
/// How many links may be opening at a time for that purpose.
const MAX_OPENING: usize = 8;

/// How many tunnels of which length somebody wants.
#[derive(Debug, Clone, Copy)]
pub(super) struct PoolSettings {
    /// Tunnels each way.
    pub quantity: usize,
    /// Hops in each.
    pub length: usize,
}

/// The pool for our own lookups and publications. Its length is set per direction, see
/// [`exploratory_length`].
const EXPLORATORY: PoolSettings = PoolSettings { quantity: 2, length: 2 };

/// Hops of an exploratory tunnel, as in Java I2P: two inbound plus none or one at random, three
/// outbound.
fn exploratory_length(inbound: bool) -> usize {
    if inbound { 2 + crate::crypto::random_below(2) } else { 3 }
}

/// Above this many bytes per second per tunnel, a pool asks hops for bandwidth (proposal 168), as
/// Java I2P's `BuildRequestor` does.
const BUSY_TUNNEL: u64 = 7000;
/// The least an inbound gateway is allowed to pass, in bytes per second, before the random part:
/// Java I2P's limit for tunnels that carry little.
const MIN_GATEWAY_LIMIT: u64 = 20_000;

/// How long to wait before all routers get another chance once more, in milliseconds.
const START_OVER_PAUSE: u64 = 15_000;

/// Who owns a tunnel: a local destination, or the router itself.
type Owner = Option<ClientId>;

/// A tunnel that works.
struct Tunnel {
    /// Whose it is.
    owner: Owner,
    /// The routers in it, from the gateway on.
    hops: Vec<Hash>,
    /// Their layer keys.
    layers: Vec<LayerKeys>,
    /// The tunnel's ID at the first hop.
    entry_id: u32,
    /// When it ends, in milliseconds since the epoch.
    expires: u64,
    /// When it was last tested, in milliseconds since the epoch.
    tested: u64,
    /// Failed tests since the last good one.
    failures: u32,
    /// How long its last good test took, through it and a partner, in milliseconds.
    delay: Option<u64>,
    /// Puts inbound messages together.
    assembler: Assembler,
    /// Cells it carried, for the bandwidth its pool asks of hops.
    cells: u64,
}

/// A build whose answers we wait for.
struct Pending {
    /// The build.
    build: Build,
    /// Whose tunnel it will be.
    owner: Owner,
    /// The routers asked.
    hops: Vec<Hash>,
    /// For inbound builds: the tunnel's ID at our end.
    inbound: Option<u32>,
    /// When it was sent, in milliseconds since the epoch.
    since: u64,
}

/// A test under way.
struct Test {
    /// The tunnels it goes through: outbound, then inbound.
    tunnels: (u32, u32),
    /// When it started, in milliseconds since the epoch.
    since: u64,
}

/// Totals for the status.
#[derive(Debug, Clone, Copy, Default)]
pub struct TunnelStats {
    /// Working inbound tunnels.
    pub inbound: usize,
    /// Working outbound tunnels.
    pub outbound: usize,
    /// Builds sent.
    pub asked: u64,
    /// Builds all hops agreed to.
    pub built: u64,
    /// Builds that a hop refused.
    pub refused: u64,
    /// Builds without an answer.
    pub lost: u64,
    /// Tunnel tests that came back.
    pub tests_passed: u64,
    /// Tunnel tests that did not.
    pub tests_failed: u64,
    /// Hops that joined and granted bandwidth (proposal 168's `b`), which today's Java routers
    /// do when asked.
    pub granted: u64,
}

/// All tunnels.
#[derive(Default)]
pub(super) struct Tunnels {
    /// Inbound tunnels by their ID at our end.
    inbound: HashMap<u32, Tunnel>,
    /// Outbound tunnels by a number of ours.
    outbound: HashMap<u32, Tunnel>,
    /// Builds by the message ID of their answers.
    pending: HashMap<u32, Pending>,
    /// Tests by the ID of their acknowledgement.
    tests: HashMap<u32, Test>,
    /// Totals.
    stats: TunnelStats,
    /// When all routers last got another chance, in milliseconds.
    started_over: u64,
    /// Per pool (owner, inbound): what its tunnels that ended carried, in bytes per second per
    /// tunnel, as a running average.
    carried: HashMap<(Owner, bool), u64>,
}

impl Tunnels {
    /// Totals for the status.
    pub fn stats(&self) -> TunnelStats {
        TunnelStats { inbound: self.inbound.len(), outbound: self.outbound.len(), ..self.stats }
    }

    /// A line for each tunnel: `T`, its owner (`-` is the router), direction, number, the delay of
    /// its last good test, failed tests, and milliseconds left.
    pub fn trace(&self, now: u64, out: &mut Vec<String>) {
        let line = |way: &str, id: u32, tunnel: &Tunnel| {
            let owner = tunnel.owner.map_or("-".to_owned(), |owner| owner.to_string());
            let delay = tunnel.delay.map_or(String::new(), |delay| delay.to_string());
            let left = tunnel.expires.saturating_sub(now);
            format!("T,{owner},{way},{id},{delay},{},{left},{}", tunnel.failures, tunnel.hops.len())
        };
        out.extend(self.inbound.values().map(|tunnel| line("in", tunnel.entry_id, tunnel)));
        out.extend(self.outbound.iter().map(|(id, tunnel)| line("out", *id, tunnel)));
    }

    /// The routers our tunnels need a link to.
    pub fn adjacent(&self) -> HashSet<Hash> {
        let first = self.outbound.values().filter_map(|tunnel| tunnel.hops.first());
        let last = self.inbound.values().filter_map(|tunnel| tunnel.hops.last());
        let building = self.pending.values().flat_map(|pending| [pending.hops.first(), pending.hops.last()]);
        first.chain(last).chain(building.flatten()).copied().collect()
    }

    /// Whether one of our inbound tunnels ends under this ID.
    pub fn has_inbound(&self, id: u32) -> bool {
        self.inbound.contains_key(&id)
    }

    /// Whether `from` is the last hop of an inbound tunnel that we build under this message ID, and
    /// so brings the answers. From anyone else it is a request like any other: the ID of a build is
    /// known to its hops, who could tell from our silence that it is ours.
    pub fn awaits(&self, id: u32, from: &Hash) -> bool {
        self.pending.get(&id).is_some_and(|it| it.inbound.is_some() && it.hops.last() == Some(from))
    }

    /// Whether the answers to an outbound build of ours come under this message ID.
    pub fn awaits_reply(&self, id: u32) -> bool {
        self.pending.get(&id).is_some_and(|it| it.inbound.is_none())
    }

    /// Whether somebody has tunnels both ways.
    pub fn has_pair(&self, owner: Owner) -> bool {
        self.inbound.values().any(|tunnel| tunnel.owner == owner)
            && self.outbound.values().any(|tunnel| tunnel.owner == owner)
    }
}

/// The tunnel of an owner with the fewest failures, and among those a random one. Falls back to
/// other failing ones rather than to none.
fn choose(tunnels: &HashMap<u32, Tunnel>, owner: Owner, now: u64) -> Option<u32> {
    tunnels
        .iter()
        .filter(|(_, tunnel)| tunnel.owner == owner && tunnel.expires > now + CLOSING)
        .min_by_key(|(_, tunnel)| (tunnel.failures, random_id()))
        .map(|(id, _)| *id)
}

impl Core {
    // ---- Keeping the pools full ----

    /// Starts builds wherever tunnels are missing or about to end.
    pub(super) fn fill_pools(&mut self) {
        self.open_first_links();
        let mut pools = vec![(None, EXPLORATORY)];
        if self.ready() {
            pools.extend(self.clients.iter().map(|(id, client)| (Some(*id), client.pool())));
        }
        for (owner, pool) in pools {
            for inbound in [true, false] {
                let tunnels = if inbound { &self.tunnels.inbound } else { &self.tunnels.outbound };
                let lasting = tunnels
                    .values()
                    .filter(|tunnel| tunnel.owner == owner && tunnel.expires > self.now + REBUILD_AHEAD)
                    .count();
                let stranded = !tunnels.values().any(|tunnel| tunnel.owner == owner);
                let hopeful = |since: u64| !stranded || self.now.saturating_sub(since) < PATIENCE;
                let building = self
                    .tunnels
                    .pending
                    .values()
                    .filter(|pending| pending.owner == owner && pending.inbound.is_some() == inbound)
                    .filter(|pending| hopeful(pending.since))
                    .count();
                let missing = pool.quantity.saturating_sub(lasting);
                // Many builds fail, so ask for one more than is missing.
                let wanted = if missing == 0 { 0 } else { (missing + 1).min(MAX_PARALLEL) };
                for _ in building..wanted {
                    if self.tunnels.pending.len() < MAX_BUILDS {
                        let length = if owner.is_none() { exploratory_length(inbound) } else { pool.length };
                        self.start_build(owner, inbound, length);
                    }
                }
            }
        }
        self.start_over();
    }

    /// Without tunnels, and with nobody left to build some with, starts over with all routers.
    fn start_over(&mut self) {
        let hopeless = !self.ready() && self.tunnels.pending.is_empty() && self.links.values().all(|l| l.up);
        if hopeless && self.now.saturating_sub(self.tunnels.started_over) >= START_OVER_PAUSE {
            self.tunnels.started_over = self.now;
            self.netdb.forgive();
        }
    }

    /// Opens links to routers that may become last hops of inbound tunnels: nobody can open one to
    /// us, so the last hop must be a router we already talk to.
    fn open_first_links(&mut self) {
        let ours = || self.links.values().filter(|link| link.chosen());
        let up = ours().filter(|link| link.up).count();
        let opening = ours().count() - up;
        for _ in opening..MAX_OPENING.min(WANTED_LINKS.saturating_sub(up)) {
            let skip = self.links.keys().copied().collect();
            let Some(router) = self.netdb.pick_hop(&skip, &HashSet::new(), None, true, self.now) else {
                return;
            };
            self.connect(router);
        }
    }

    /// Chooses routers for a tunnel; from the gateway on.
    fn choose_hops(&self, inbound: bool, length: usize, exploratory: bool) -> Option<Vec<Hash>> {
        // Not those that dialed us: whoever wants to be next to us could simply knock.
        let ours = self.links.iter().filter(|(_, link)| link.up && link.chosen());
        let linked: Vec<Hash> = ours.map(|(router, _)| *router).collect();
        let mut skip = HashSet::from([self.us()]);
        // As Java I2P: no two hops from one /16, on one port or of one family.
        let mut restricted = HashSet::new();
        let mut hops = Vec::with_capacity(length);
        // Start next to us, where the choice is smallest.
        for at in 0..length {
            let only = (at == 0).then_some(linked.as_slice());
            let hop = self.netdb.pick_hop(&skip, &restricted, only, exploratory, self.now)?;
            skip.insert(hop);
            if let Some(info) = self.netdb.get(&hop) {
                restricted.extend(info.restrictions().iter().cloned());
            }
            hops.push(hop);
        }
        if inbound {
            hops.reverse();
        }
        Some(hops)
    }

    /// Asks routers to join a tunnel.
    fn start_build(&mut self, owner: Owner, inbound: bool, length: usize) {
        let Some(routers) = self.choose_hops(inbound, length, owner.is_none()) else { return };
        let hops: Option<Vec<Hop>> = routers
            .iter()
            .map(|router| Some(Hop { router: *router, key: *self.netdb.get(router)?.identity().x25519()? }))
            .collect();
        let Some(hops) = hops else { return };
        let our_end = random_id();
        let mut through_owner = None;
        let direction = if inbound {
            Direction::Inbound { us: self.us(), tunnel: our_end }
        } else {
            // The answers come back through any inbound tunnel.
            let reply = choose(&self.tunnels.inbound, owner, self.now)
                .or_else(|| choose(&self.tunnels.inbound, None, self.now));
            let Some(reply) = reply.and_then(|id| self.tunnels.inbound.get(&id)) else { return };
            let Some(gateway) = reply.hops.first() else { return };
            through_owner = reply.owner;
            Direction::Outbound { reply_gateway: *gateway, reply_tunnel: reply.entry_id }
        };
        let options = self.bandwidth_options(owner, inbound, hops.len());
        let Ok(build) = Build::with_options(&hops, direction, seconds(self.now), &options) else { return };
        if let Some((key, tag)) = &build.reply_garlic {
            self.expect_with(key.clone(), *tag, TagUse::Build, through_owner);
        }
        let message = self.message(Body::ShortBuild(build.records.clone()));
        let (first, key) = (hops[0].router, hops[0].key);
        // An inbound tunnel starts far away: hide from its gateway who is asking, if we can.
        let through = inbound.then(|| choose(&self.tunnels.outbound, None, self.now)).flatten();
        let sent = if let Some(through) = through {
            let garlic = seal_to_router(&key, &[Clove::local(message)], seconds(self.now));
            garlic.is_ok_and(|garlic| {
                let message = self.message(Body::Garlic(garlic));
                self.send_through(through, &[(Delivery::Router(first), message)])
            })
        } else {
            self.send(first, message)
        };
        if sent {
            self.tunnels.stats.asked += 1;
            let reply_id = build.reply_id;
            let inbound = inbound.then_some(our_end);
            let pending = Pending { build, owner, hops: routers, inbound, since: self.now };
            self.tunnels.pending.insert(reply_id, pending);
        }
    }

    /// What a pool carries per tunnel, in bytes per second, as Java I2P's `getAvgBWPerTunnel`: the
    /// mean of what its ended tunnels carried and what its current ones carry so far; a quarter of
    /// the former while it has no tunnel, since then hops may have refused what it asked.
    fn pool_bandwidth(&self, owner: Owner, inbound: bool) -> u64 {
        let bandwidth = self.tunnels.carried.get(&(owner, inbound)).copied().unwrap_or(0);
        let tunnels = if inbound { &self.tunnels.inbound } else { &self.tunnels.outbound };
        let (mut count, mut cells, mut age) = (0, 0, 0);
        for tunnel in tunnels.values().filter(|tunnel| tunnel.owner == owner) {
            count += 1;
            cells += tunnel.cells;
            age += self.now.saturating_sub(tunnel.expires.saturating_sub(u64::from(LIFETIME) * 1000));
        }
        if count == 0 {
            return bandwidth / 4;
        }
        match (1024 * 1000 * cells).checked_div(age) {
            Some(rate) => u64::midpoint(bandwidth, rate / count),
            None => bandwidth,
        }
    }

    /// The options of each hop's record, as Java I2P's `BuildRequestor` writes them (proposal
    /// 168): for a client pool that carries over 7000 B/s per tunnel, a minimum and a requested
    /// bandwidth around that, different for each hop; for the gateway of an inbound tunnel, a limit
    /// of three times that, at least 20 KB/s, plus up to 40% at random. In KB/s.
    fn bandwidth_options(&self, owner: Owner, inbound: bool, hops: usize) -> Vec<Mapping> {
        let carried = if owner.is_some() { self.pool_bandwidth(owner, inbound) } else { 0 };
        let busy = carried > BUSY_TUNNEL;
        let variance = 4 * carried / 10;
        let random = |below: u64| random_below(usize::try_from(below).unwrap_or(usize::MAX).max(1)) as u64;
        (0..hops)
            .map(|at| {
                let mut options = Vec::new();
                if busy {
                    let min = carried - random(variance);
                    let requested = carried + variance + random(variance);
                    options.push(("m".to_owned(), (min / 1000).to_string()));
                    options.push(("r".to_owned(), (requested / 1000).to_string()));
                }
                if inbound && at == 0 {
                    let limit = MIN_GATEWAY_LIMIT.max(carried * 3);
                    let limit = limit + random(4 * limit / 10);
                    options.push(("l".to_owned(), (limit / 1000).to_string()));
                }
                Mapping(options)
            })
            .collect()
    }

    /// Reads the answers to a build.
    pub(super) fn build_answered(&mut self, id: u32, records: &[ShortRecord]) {
        let Some(pending) = self.tunnels.pending.remove(&id) else { return };
        let Ok(answers) = pending.build.read_answers(records) else {
            self.tunnels.stats.refused += 1;
            return;
        };
        let joined: Vec<bool> = answers.iter().map(Answer::joined).collect();
        let granted = answers.iter().filter(|answer| answer.joined() && answer.options.get("b").is_some());
        self.tunnels.stats.granted += granted.count() as u64;
        for (hop, joined) in pending.hops.iter().zip(&joined) {
            if *joined {
                self.netdb.succeeded(hop);
            } else {
                self.netdb.failed(hop, self.now);
            }
        }
        if joined.contains(&false) {
            self.tunnels.stats.refused += 1;
            return;
        }
        self.tunnels.stats.built += 1;
        let tunnel = Tunnel {
            owner: pending.owner,
            hops: pending.hops,
            entry_id: pending.build.first_tunnel,
            layers: pending.build.into_layers(),
            expires: pending.since + u64::from(LIFETIME) * 1000,
            tested: self.now.saturating_sub(TEST_EVERY - 2000),
            failures: 0,
            delay: None,
            assembler: Assembler::default(),
            cells: 0,
        };
        if let Some(our_end) = pending.inbound {
            self.tunnels.inbound.insert(our_end, tunnel);
            if let Some(owner) = pending.owner {
                self.leases_changed(owner);
            }
        } else {
            self.tunnels.outbound.insert(random_id(), tunnel);
        }
        self.fill_pools();
    }

    /// Ends tunnels that are over, gives up on builds and tests, and starts tests.
    pub(super) fn expire_tunnels(&mut self) {
        let now = self.now;
        // What the tunnels that end carried tells what their pools will ask of hops.
        let lifetime = u64::from(LIFETIME) * 1000;
        self.tunnels.inbound.values_mut().for_each(|tunnel| tunnel.assembler.expire(now));
        let carried = &mut self.tunnels.carried;
        for (inbound, tunnels) in [(true, &mut self.tunnels.inbound), (false, &mut self.tunnels.outbound)] {
            tunnels.retain(|_, tunnel| {
                if tunnel.expires > now {
                    return true;
                }
                let rate = 1024 * 1000 * tunnel.cells / lifetime;
                carried
                    .entry((tunnel.owner, inbound))
                    .and_modify(|it| *it = (*it * 3 + rate) / 4)
                    .or_insert(rate);
                false
            });
        }
        let lost: Vec<u32> = self
            .tunnels
            .pending
            .iter()
            .filter(|(_, pending)| now.saturating_sub(pending.since) > BUILD_TIMEOUT)
            .map(|(id, _)| *id)
            .collect();
        for id in lost {
            if let Some(pending) = self.tunnels.pending.remove(&id) {
                self.tunnels.stats.lost += 1;
                // Builds travel through the router's own tunnels. Those may be what is broken.
                if self.ready() && !self.heard_since(None, pending.since) {
                    self.suspect_tunnels(None);
                    continue;
                }
                // Nobody knows which of them it was.
                for hop in &pending.hops {
                    self.netdb.failed(hop, now);
                }
            }
        }
        let failed: Vec<u32> = self
            .tunnels
            .tests
            .iter()
            .filter(|(_, test)| now.saturating_sub(test.since) > TEST_TIMEOUT)
            .map(|(id, _)| *id)
            .collect();
        for id in failed {
            if let Some(test) = self.tunnels.tests.remove(&id) {
                self.test_failed(test.tunnels);
            }
        }
        self.start_tests();
    }

    /// Nothing comes back through an owner's tunnels: test them now, not when their turn comes.
    pub(super) fn suspect_tunnels(&mut self, owner: Owner) {
        let due = self.now.saturating_sub(TEST_EVERY);
        let testing: Vec<u32> =
            self.tunnels.tests.values().flat_map(|test| [test.tunnels.0, test.tunnels.1]).collect();
        let Tunnels { inbound, outbound, .. } = &mut self.tunnels;
        for (id, tunnel) in inbound.iter_mut().chain(outbound.iter_mut()) {
            if tunnel.owner == owner && !testing.contains(id) {
                tunnel.tested = tunnel.tested.min(due);
            }
        }
    }

    /// Sends a message to ourselves through each tunnel that is due.
    fn start_tests(&mut self) {
        let now = self.now;
        let due = |tunnel: &Tunnel| now.saturating_sub(tunnel.tested) >= TEST_EVERY;
        let outbound: Vec<_> = self
            .tunnels
            .outbound
            .iter()
            .filter(|(_, tunnel)| due(tunnel))
            .map(|(id, tunnel)| (*id, tunnel.owner))
            .collect();
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        for (out, owner) in outbound {
            // Prefer an inbound tunnel that is due as well.
            let back = self
                .tunnels
                .inbound
                .iter()
                .filter(|(_, tunnel)| tunnel.owner == owner)
                .max_by_key(|(id, tunnel)| {
                    (due(tunnel), pairs.iter().all(|(_, used)| used != *id), random_id())
                })
                .map(|(id, _)| *id);
            pairs.extend(back.map(|back| (out, back)));
        }
        for (back, tunnel) in self.tunnels.inbound.iter().filter(|(_, tunnel)| due(tunnel)) {
            if pairs.iter().all(|(_, used)| used != back)
                && let Some(out) = choose(&self.tunnels.outbound, tunnel.owner, now)
            {
                pairs.push((out, *back));
            }
        }
        for pair in pairs {
            self.start_test(pair);
        }
    }

    /// Sends a message to ourselves through a pair of tunnels.
    fn start_test(&mut self, (out, back): (u32, u32)) {
        let now = self.now;
        let Some(inbound) = self.tunnels.inbound.get_mut(&back) else { return };
        inbound.tested = now;
        let Some(gateway) = inbound.hops.first().copied() else { return };
        let delivery = Delivery::Tunnel(gateway, inbound.entry_id);
        if let Some(outbound) = self.tunnels.outbound.get_mut(&out) {
            outbound.tested = now;
        }
        let (id, owner) = (random_id(), inbound.owner);
        let (key, tag) = self.expect(TagUse::Test, owner);
        let status = Clove::local(self.message(Body::DeliveryStatus { id, time: now }));
        let garlic = self.message(Body::Garlic(seal_tagged(&key, &tag, &[status])));
        if self.send_through(out, &[(delivery, garlic)]) {
            self.tunnels.tests.insert(id, Test { tunnels: (out, back), since: now });
        }
    }

    /// A test came back.
    pub(super) fn test_passed(&mut self, id: u32) {
        let Some(test) = self.tunnels.tests.remove(&id) else { return };
        self.tunnels.stats.tests_passed += 1;
        let delay = self.now.saturating_sub(test.since);
        let (out, back) = test.tunnels;
        let pair = [self.tunnels.outbound.get_mut(&out), self.tunnels.inbound.get_mut(&back)];
        for tunnel in pair.into_iter().flatten() {
            tunnel.failures = 0;
            tunnel.delay = Some(delay);
        }
    }

    /// A test did not come back: one of the two tunnels is broken, or both.
    fn test_failed(&mut self, (out, back): (u32, u32)) {
        self.tunnels.stats.tests_failed += 1;
        let now = self.now;
        let mut broken = Vec::new();
        let mut owners = Vec::new();
        for (tunnels, id, inbound) in
            [(&mut self.tunnels.outbound, out, false), (&mut self.tunnels.inbound, back, true)]
        {
            let Some(tunnel) = tunnels.get_mut(&id) else { continue };
            tunnel.failures += 1;
            tunnel.tested = now.saturating_sub(TEST_EVERY); // Again at once, with another partner.
            if tunnel.failures >= MAX_TEST_FAILURES
                && let Some(tunnel) = tunnels.remove(&id)
            {
                broken.extend(tunnel.hops);
                owners.extend(tunnel.owner.filter(|_| inbound));
            }
        }
        for hop in broken {
            self.netdb.failed(&hop, now);
        }
        for owner in owners {
            self.leases_changed(owner);
        }
    }

    /// Drops the tunnels that need a link which has closed.
    pub(super) fn tunnels_lost_link(&mut self, router: Hash) {
        self.tunnels.outbound.retain(|_, tunnel| tunnel.hops.first() != Some(&router));
        let before = self.tunnels.inbound.len();
        // The last hop of an inbound tunnel cannot dial us; a new link of ours would serve it
        // again, but its tunnel may be gone with its process.
        let mut owners = Vec::new();
        self.tunnels.inbound.retain(|_, tunnel| {
            let keep = tunnel.hops.last() != Some(&router);
            if !keep {
                owners.extend(tunnel.owner);
            }
            keep
        });
        if before != self.tunnels.inbound.len() {
            for owner in owners {
                self.leases_changed(owner);
            }
        }
        let lost: Vec<u32> = self
            .tunnels
            .pending
            .iter()
            .filter(|(_, pending)| {
                let next_to_us =
                    if pending.inbound.is_some() { pending.hops.last() } else { pending.hops.first() };
                next_to_us == Some(&router)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in lost {
            self.tunnels.pending.remove(&id);
            self.tunnels.stats.lost += 1;
        }
    }

    /// Drops all tunnels of a destination that closed.
    pub(super) fn drop_tunnels(&mut self, owner: ClientId) {
        self.tunnels.inbound.retain(|_, tunnel| tunnel.owner != Some(owner));
        self.tunnels.outbound.retain(|_, tunnel| tunnel.owner != Some(owner));
        self.tunnels.pending.retain(|_, pending| pending.owner != Some(owner));
        self.tunnels.carried.retain(|(it, _), _| *it != Some(owner));
    }

    // ---- Using tunnels ----

    /// Sends messages into one of our outbound tunnels.
    fn send_through(&mut self, id: u32, messages: &[(Delivery, Message)]) -> bool {
        let mut packer = Packer::default();
        for (delivery, message) in messages {
            if packer.push(*delivery, &message.to_standard()).is_err() {
                return false;
            }
        }
        let Some(tunnel) = self.tunnels.outbound.get(&id) else { return false };
        let Some(first) = tunnel.hops.first().copied() else { return false };
        let entry_id = tunnel.entry_id;
        let mut cells = packer.finish();
        for cell in &mut cells {
            peel(&tunnel.layers, cell);
        }
        if let Some(tunnel) = self.tunnels.outbound.get_mut(&id) {
            tunnel.cells += cells.len() as u64;
        }
        for cell in cells {
            let message = self.message(Body::TunnelData { tunnel: entry_id, data: Box::new(cell) });
            if !self.send(first, message) {
                return false;
            }
        }
        true
    }

    /// Sends messages through a tunnel of an owner; `favorite` is used while it works, so that
    /// packets of one stream stay in order. Returns the tunnel used.
    pub(super) fn send_out(
        &mut self,
        owner: Owner,
        favorite: Option<u32>,
        messages: &[(Delivery, Message)],
    ) -> Option<u32> {
        let usable = |id: &u32| {
            self.tunnels.outbound.get(id).is_some_and(|tunnel| {
                tunnel.owner == owner && tunnel.failures == 0 && tunnel.expires > self.now + CLOSING
            })
        };
        let id = favorite.filter(usable).or_else(|| choose(&self.tunnels.outbound, owner, self.now))?;
        self.send_through(id, messages).then_some(id)
    }

    /// Encrypts a message to a floodfill and sends it through a tunnel.
    pub(super) fn send_to_floodfill(
        &mut self,
        owner: Owner,
        floodfill: Hash,
        key: &[u8; 32],
        message: Message,
    ) -> bool {
        let Ok(garlic) = seal_to_router(key, &[Clove::local(message)], seconds(self.now)) else {
            return false;
        };
        let message = self.message(Body::Garlic(garlic));
        self.send_out(owner, None, &[(Delivery::Router(floodfill), message)]).is_some()
    }

    /// Where an owner's answers can come in: a gateway and the tunnel there.
    pub(super) fn way_in(&self, owner: Owner) -> Option<(Hash, u32)> {
        let id = choose(&self.tunnels.inbound, owner, self.now)?;
        let tunnel = self.tunnels.inbound.get(&id)?;
        Some((*tunnel.hops.first()?, tunnel.entry_id))
    }

    /// The leases of a destination's inbound tunnels, the longest-lasting first.
    pub(super) fn leases(&self, owner: ClientId) -> Vec<Lease> {
        let mut leases: Vec<_> = self
            .tunnels
            .inbound
            .values()
            .filter(|tunnel| tunnel.owner == Some(owner) && tunnel.expires > self.now + CLOSING)
            .filter_map(|tunnel| {
                let gateway = *tunnel.hops.first()?;
                Some(Lease { gateway, tunnel: tunnel.entry_id, expires: seconds(tunnel.expires) })
            })
            .collect();
        leases.sort_by_key(|lease| std::cmp::Reverse(lease.expires));
        leases
    }

    /// Handles a cell that arrived over a link.
    pub(super) fn tunnel_data(&mut self, from: Hash, id: u32, mut cell: Cell) {
        let Some(tunnel) = self.tunnels.inbound.get_mut(&id) else {
            self.transit_data(from, id, cell);
            return;
        };
        if tunnel.hops.last() != Some(&from) {
            return; // Only the last hop may speak into a tunnel.
        }
        peel(&tunnel.layers, &mut cell);
        tunnel.cells += 1;
        let owner = tunnel.owner;
        let Ok(messages) = tunnel.assembler.push(&cell, self.now) else { return };
        for (delivery, message) in messages {
            // An inbound tunnel that could make us send to others would be a way to find us.
            if delivery == Delivery::Local
                && let Ok(message) = Message::from_standard(&message)
            {
                self.tunnel_message(message, owner);
            }
        }
    }
}
