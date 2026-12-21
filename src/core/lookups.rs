// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! NetDB searches: asking floodfills for routers and lease sets, and exploring.

use std::collections::{HashMap, HashSet};

use tokio::sync::oneshot;

use super::{ClientId, Core, TagUse, Traffic};
use crate::crypto::{random, random_below};
use crate::data::{Destination, Hash, LeaseSet, RouterInfo};
use crate::error::{Error, Result};
use crate::garlic::{Clove, seal_tagged};
use crate::i2np::{Body, Entry, Lookup, LookupKind, Store, seconds, unpack_router};
use crate::netdb::{NetDb, routing_key};

/// How long we wait for one floodfill, in milliseconds.
const ASK_TIMEOUT: u64 = 8_000;
/// How long a search may take, in milliseconds.
const SEARCH_TIMEOUT: u64 = 60_000;
/// The most floodfills one search asks.
const MAX_ASKED: usize = 14;
/// Floodfills asked at the same time for a lease set.
const PARALLEL: usize = 3;
/// The most searches at a time for each destination; later ones are refused.
const MAX_SEARCHES: usize = 128;
/// The most searches for routers at a time that exploring may cause.
const MAX_EXPLORED: usize = 24;
/// The most searches for routers at a time, for each destination.
const MAX_ROUTER_SEARCHES: usize = 64;
/// How long a search waits for a closer floodfill it has only heard of before it asks one farther
/// away, in milliseconds.
const NAMED_PATIENCE: u64 = 5_000;
/// We explore while we know fewer routers than this, as Java I2P does (`StartExplorersJob`).
const ENOUGH_ROUTERS: usize = 3000;
/// Below this many routers we explore often.
const FEW_ROUTERS: usize = 800;
/// Above this many we explore seldom.
const MANY_ROUTERS: usize = 1600;
/// How often we explore when we know few routers, in milliseconds.
const EXPLORE_OFTEN: u64 = 10_000;
/// How often in the first hour, when nobody knows us yet, in milliseconds.
const EXPLORE_STARTING: u64 = 30_000;
/// How often otherwise, in milliseconds.
const EXPLORE_EVERY: u64 = 55_000;
/// How often when we know many routers, in milliseconds.
const EXPLORE_SELDOM: u64 = 15 * 60_000;
/// How long the first hour is, in milliseconds.
const STARTING: u64 = 3_600_000;
/// With fewer floodfills than this, exploring mostly looks for floodfills instead; with fewer than
/// twice as many, half the time; else one time in eight.
const FEW_FLOODFILLS: usize = 250;
/// The most lease sets kept for each destination. Each has its own limit, as peers of one could
/// otherwise push out what another holds and see it ask again.
const MAX_LEASE_SETS: usize = 2000;
/// The most floodfills kept for each destination that answers to its lookups named.
const MAX_TOLD: usize = 256;
/// The most routers that a destination fetches because of one answer. Other routers name three.
const MAX_FOLLOWED: usize = 3;
/// How long somebody who asks for a name waits, in milliseconds. SAM clients ask for one name at a
/// time, so one that nobody knows holds up the others. The search goes on for the next who asks.
const NAME_PATIENCE: u64 = 6_000;
/// The same for a name that was not found lately, and how long that counts.
const MISSING_PATIENCE: (u64, u64) = (2_000, 600_000);
/// For this long after a name was not found, nobody who asks for it waits at all, in milliseconds.
const MISSING_FOR_NOW: u64 = 30_000;
/// The most names kept, of those found and of those not found.
const MAX_NAMES: usize = 2000;

/// Who waits for a lease set.
pub(super) enum Waiter {
    /// Somebody who wants the destination behind a hash, and until when, in milliseconds.
    Resolve(oneshot::Sender<Result<Destination>>, u64),
    /// A local destination with data to send there.
    Client(ClientId),
}

/// What a search is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Goal {
    /// The key.
    pub key: Hash,
    /// What is under it. The same key may be sought as a router and as a destination: a floodfill
    /// may name anything as a router.
    pub kind: LookupKind,
    /// For which destination, through whose tunnels we ask; none for the router itself. Two
    /// destinations never share a search or what it found: from what one of them need not ask any
    /// more, others could tell that they live on the same router.
    pub owner: Option<ClientId>,
}

impl Goal {
    /// A router's info.
    fn router(key: Hash, owner: Option<ClientId>) -> Self {
        Self { key, kind: LookupKind::Router, owner }
    }
}

/// A search under way.
struct Search {
    /// Floodfills asked, ever.
    asked: HashSet<Hash>,
    /// Floodfills that have not answered, when they were asked, and through whose tunnels.
    waiting: HashMap<Hash, (u64, Option<ClientId>)>,
    /// Whether it only explores: it ends with the first answer, and nobody waits for it.
    exploring: bool,
    /// Routers that answers named and we did not know, and when we first heard of them.
    named: HashMap<Hash, u64>,
    /// When it started, in milliseconds since the epoch.
    since: u64,
    /// Who wants to know.
    waiters: Vec<Waiter>,
}

/// All searches, and the lease sets they found.
#[derive(Default)]
pub(super) struct Lookups {
    /// By goal.
    searches: HashMap<Goal, Search>,
    /// Lease sets of others, each only for the destination that got it.
    lease_sets: HashMap<(Option<ClientId>, Hash), LeaseSet>,
    /// The destinations behind hashes, and when each was last of use. They never change.
    names: HashMap<Hash, (Destination, u64)>,
    /// Names that were not found, and when.
    missing: HashMap<Hash, u64>,
    /// When we last explored.
    explored: u64,
    /// How many floodfills we knew when we last looked for more.
    floodfills_sought: Option<usize>,
    /// When an answer last came through the tunnels of each owner.
    heard: HashMap<Option<ClientId>, u64>,
    /// Lookups since the given time, by the router that sent them and by the router the answers go
    /// to.
    asked: (u64, HashMap<Hash, usize>, HashMap<Hash, usize>),
    /// Floodfills that answers to a destination's lookups named, and when it got their router infos.
    /// They serve its own lookups only: a hostile floodfill could name one that nobody else has
    /// heard of, and whoever then uses that one is on the same router.
    told: HashMap<ClientId, HashMap<Hash, (RouterInfo, u64)>>,
}

/// How many lookups one router may send us, and how many answers it may get, in [`ASKED_FOR`], as
/// Java I2P's `LookupThrottler`.
const MAX_LOOKUPS_HEARD: usize = 14;
/// The span of [`MAX_LOOKUPS_HEARD`], in milliseconds.
const ASKED_FOR: u64 = 180_000;

/// Adds an entry, in place of the oldest if there are too many.
fn remember<T>(names: &mut HashMap<Hash, T>, key: Hash, entry: T, age: impl Fn(&T) -> u64) {
    if names.len() >= MAX_NAMES && !names.contains_key(&key) {
        let oldest = names.iter().min_by_key(|(_, entry)| age(entry)).map(|(key, _)| *key);
        oldest.map(|oldest| names.remove(&oldest));
    }
    names.insert(key, entry);
}

impl Lookups {
    /// Whether a search for this is under way.
    pub fn searches_for(&self, goal: &Goal) -> bool {
        self.searches.contains_key(goal)
    }
}

impl Core {
    /// Answers a router that asked us directly: with our own router info, or else that we do not have
    /// the key.
    ///
    /// A Java I2P router that is no floodfill also hands out other router infos and names the
    /// floodfills closest to the key. We tell nobody whom we know or have links with: some of what
    /// we know came through our tunnels, and our links lead to the last hops of our tunnels, so
    /// answers would help to find the router behind a destination. Each router gets
    /// [`MAX_LOOKUPS_HEARD`] answers in [`ASKED_FOR`], and as many for lookups it sends.
    pub(super) fn lookup_received(&mut self, from: Hash, lookup: &Lookup) {
        let (key, (router, tunnel)) = (lookup.key, lookup.reply_to);
        if matches!(lookup.kind, LookupKind::Explore | LookupKind::Any) || !self.may_link_for_others(&router)
        {
            return;
        }
        let (since, senders, targets) = &mut self.lookups.asked;
        if self.now.saturating_sub(*since) >= ASKED_FOR {
            (*since, *senders, *targets) = (self.now, HashMap::new(), HashMap::new());
        }
        let below_limit = |counts: &mut HashMap<Hash, usize>, router: Hash| {
            let count = counts.entry(router).or_default();
            *count += 1;
            *count <= MAX_LOOKUPS_HEARD
        };
        // The sender first: that bounds how many routers to answer it can make us remember.
        // Those that others name count apart, or anybody could use up another router's share.
        if !below_limit(senders, from) || router != from && !below_limit(targets, router) {
            return;
        }
        let ours = lookup.kind == LookupKind::Router && key == self.us();
        let store = ours.then(|| Store::router(&self.info, None).ok()).flatten();
        let nothing = Body::SearchReply { key, peers: Vec::new(), from: self.us() };
        let mut message = self.message(store.map_or(nothing, Body::Store));
        if let Some((secret, tag)) = lookup.encrypt {
            let garlic = seal_tagged(&secret, &tag, &[Clove::local(message)]);
            message = self.message(Body::Garlic(garlic));
        }
        if let Some(tunnel) = tunnel {
            message = self.message(Body::TunnelGateway { tunnel, inner: message.to_standard() });
        }
        // Not as our own traffic: a router that others name never becomes a hop next to us.
        self.deliver(router, message, Traffic::Answer);
    }

    /// A lease set that a destination, or the router itself, holds and that still has a usable
    /// lease.
    pub(super) fn lease_set(&self, owner: Option<ClientId>, key: &Hash) -> Option<&LeaseSet> {
        let now = seconds(self.now);
        self.lookups
            .lease_sets
            .get(&(owner, *key))
            .filter(|set| set.expires > now && set.leases.iter().any(|lease| lease.expires > now + 10))
    }

    /// Hands a lease set that the router found when it looked up a name to the destination that now
    /// uses it, which saves it a search. The router keeps none, so no second destination gets it.
    pub(super) fn adopt_lease_set(&mut self, owner: ClientId, key: &Hash) {
        if self.lease_set(Some(owner), key).is_none()
            && let Some(set) = self.lookups.lease_sets.remove(&(None, *key))
        {
            self.lookups.lease_sets.insert((Some(owner), *key), set);
        }
    }

    /// Gets a lease set for somebody: at once if they hold it, else by asking floodfills.
    pub(super) fn want_lease_set(&mut self, key: Hash, owner: Option<ClientId>, waiter: Waiter) {
        if let Some(set) = self.lease_set(owner, &key) {
            let destination = set.destination.clone();
            return self.tell(waiter, key, Ok(destination));
        }
        self.search(Goal { key, kind: LookupKind::LeaseSet, owner }, Some(waiter));
    }

    /// Gets the destination behind a hash for somebody.
    pub(super) fn want_destination(&mut self, key: Hash, reply: oneshot::Sender<Result<Destination>>) {
        let now = self.now;
        if let Some((destination, used)) = self.lookups.names.get_mut(&key) {
            *used = now;
            drop(reply.send(Ok(destination.clone()))); // The caller may have gone away.
            return;
        }
        let missing = self.lookups.missing.get(&key).map(|since| now.saturating_sub(*since));
        if missing.is_some_and(|age| age < MISSING_FOR_NOW) {
            drop(reply.send(Err(Error::Network("not found in the network database".into()))));
            return;
        }
        let patience = if missing.is_some() { MISSING_PATIENCE.0 } else { NAME_PATIENCE };
        self.want_lease_set(key, None, Waiter::Resolve(reply, now + patience));
    }

    /// Tells those who have waited long enough for a name that it was not found. Their searches go
    /// on.
    fn end_waiting(&mut self) {
        let now = self.now;
        let mut late = Vec::new();
        for (goal, search) in &mut self.lookups.searches {
            let over = |waiter: &mut Waiter| matches!(waiter, Waiter::Resolve(_, until) if *until <= now);
            late.extend(search.waiters.extract_if(.., over).map(|waiter| (goal.key, search.since, waiter)));
        }
        for (key, since, waiter) in late {
            // If nothing has come back at all, it says nothing about the name.
            if self.heard_since(None, since) {
                remember(&mut self.lookups.missing, key, now, |since| *since);
            }
            self.tell(waiter, key, Err(Error::Network("not found in the network database".into())));
        }
    }

    /// Looks for a newer version of a lease set that we hold and go on using.
    pub(super) fn refresh_lease_set(&mut self, key: Hash, owner: ClientId) {
        self.search(Goal { key, kind: LookupKind::LeaseSet, owner: Some(owner) }, None);
    }

    /// Tells a waiter how its search ended.
    fn tell(&mut self, waiter: Waiter, key: Hash, outcome: Result<Destination>) {
        match waiter {
            // The caller may have gone away.
            Waiter::Resolve(reply, _) => drop(reply.send(outcome)),
            Waiter::Client(client) => self.peer_resolved(client, key, outcome.is_ok()),
        }
    }

    /// Starts a search, or joins the one under way.
    fn search(&mut self, goal: Goal, waiter: Option<Waiter>) {
        if self.add_search(goal, waiter) {
            self.advance_search(goal);
        }
    }

    /// Notes a new search without asking anybody yet. False if it runs already or is refused.
    fn add_search(&mut self, goal: Goal, waiter: Option<Waiter>) -> bool {
        if let Some(search) = self.lookups.searches.get_mut(&goal) {
            search.waiters.extend(waiter);
            return false;
        }
        if self.lookups.searches.keys().filter(|it| it.owner == goal.owner).count() >= MAX_SEARCHES {
            if let Some(waiter) = waiter {
                self.tell(waiter, goal.key, Err(Error::Network("too many lookups".into())));
            }
            return false;
        }
        let search = Search {
            asked: HashSet::new(),
            waiting: HashMap::new(),
            exploring: false,
            named: HashMap::new(),
            since: self.now,
            waiters: waiter.into_iter().collect(),
        };
        self.lookups.searches.insert(goal, search);
        true
    }

    /// How close to the key the closest floodfill is that we have heard of and are still fetching.
    /// Asking one farther away meanwhile would waste one of the few questions a search has.
    fn closest_named(&self, goal: &Goal, search: &Search, target: &Hash) -> Option<[u8; 32]> {
        let fetching = |peer: &Hash| {
            self.netdb.get(peer).is_none()
                && self.lookups.searches.contains_key(&Goal::router(*peer, goal.owner))
        };
        let fresh = |since: u64| self.now.saturating_sub(since) < NAMED_PATIENCE;
        let named = search.named.iter().filter(|(peer, since)| fresh(**since) && fetching(peer));
        named.map(|(peer, _)| target.distance(peer)).min()
    }

    /// Asks one floodfill on behalf of a search, and notes that.
    fn ask_for(&mut self, goal: Goal, floodfill: Hash) -> bool {
        let Some(search) = self.lookups.searches.get(&goal) else { return false };
        let asked = search.asked.clone();
        // A client whose own tunnels are not ready borrows the router's.
        let owner = goal.owner.filter(|owner| self.tunnels.has_pair(Some(*owner)));
        let sent = self.ask(floodfill, goal, owner, &asked);
        if sent && let Some(search) = self.lookups.searches.get_mut(&goal) {
            search.asked.insert(floodfill);
            search.waiting.insert(floodfill, (self.now, owner));
        }
        sent
    }

    /// Asks more floodfills, or gives up.
    fn advance_search(&mut self, goal: Goal) {
        let now = self.now;
        let Some(search) = self.lookups.searches.get_mut(&goal) else { return };
        let late: Vec<(Hash, u64, Option<ClientId>)> = search
            .waiting
            .iter()
            .filter(|(_, (since, _))| now.saturating_sub(*since) > ASK_TIMEOUT)
            .map(|(floodfill, (since, owner))| (*floodfill, *since, *owner))
            .collect();
        for (floodfill, ..) in &late {
            search.waiting.remove(floodfill);
        }
        let parallel = if goal.kind == LookupKind::LeaseSet { PARALLEL } else { 1 };
        let room =
            parallel.min(MAX_ASKED.saturating_sub(search.asked.len())).saturating_sub(search.waiting.len());
        let asked = search.asked.clone();
        let search_since = search.since;
        let over = now.saturating_sub(search_since) > SEARCH_TIMEOUT;
        let idle = search.waiting.is_empty();
        for (floodfill, since, owner) in late {
            // If nothing has come back since, it is our tunnels that are broken. Blaming the
            // floodfills would leave nobody to ask once there are new ones.
            if self.heard_since(owner, since) {
                if self.netdb.get(&floodfill).is_some() {
                    self.netdb.failed(&floodfill, now);
                }
                let told = goal.owner.and_then(|owner| self.lookups.told.get_mut(&owner));
                told.and_then(|told| told.remove(&floodfill));
            }
        }
        let target = routing_key(&goal.key, now);
        let Some(search) = self.lookups.searches.get(&goal) else { return };
        let coming = self.closest_named(&goal, search, &target);
        let mut sent = false;
        let candidates = self.closest_to_ask(&goal, &target, room, &asked);
        let nobody = candidates.is_empty() && coming.is_none();
        for floodfill in candidates {
            let closer = coming.is_none_or(|coming| target.distance(&floodfill) < coming);
            sent |= !over && closer && self.ask_for(goal, floodfill);
        }
        // Without tunnels nothing can be sent yet; then only the time limit ends the search.
        let asked_all = asked.len() >= MAX_ASKED || room > 0 && nobody;
        let exhausted = asked_all && self.ready();
        if idle && !sent && (over || exhausted) {
            // If nothing has come back at all, it says nothing about the name.
            if goal.kind == LookupKind::LeaseSet
                && goal.owner.is_none()
                && self.heard_since(None, search_since)
            {
                remember(&mut self.lookups.missing, goal.key, now, |since| *since);
            }
            self.finish_search(goal, &Err(Error::Network("not found in the network database".into())));
        }
    }

    /// The floodfills closest to a search's target among those its owner may ask.
    fn closest_to_ask(&self, goal: &Goal, target: &Hash, count: usize, asked: &HashSet<Hash>) -> Vec<Hash> {
        let mut near = self.netdb.closest_floodfills(&goal.key, count, asked, self.now);
        let told = goal.owner.and_then(|owner| self.lookups.told.get(&owner)).into_iter().flatten();
        let new = told
            .map(|(floodfill, _)| *floodfill)
            .filter(|it| !asked.contains(it) && self.netdb.get(it).is_none());
        near.extend(new);
        near.sort_unstable_by_key(|floodfill| target.distance(floodfill));
        near.truncate(count);
        near
    }

    /// Keeps a floodfill for the destination whose lookup led to it.
    pub(super) fn told_of(&mut self, owner: ClientId, store: &Store) {
        let Entry::Router(packed) = &store.entry else { return };
        let Ok(info) = unpack_router(packed) else { return };
        if info.hash() != store.key {
            return;
        }
        self.lookups.searches.remove(&Goal::router(store.key, Some(owner)));
        if NetDb::is_usable_floodfill(&info) {
            let told = self.lookups.told.entry(owner).or_default();
            if told.len() >= MAX_TOLD && !told.contains_key(&store.key) {
                let oldest = told.iter().min_by_key(|(_, (_, since))| *since).map(|(router, _)| *router);
                oldest.and_then(|router| told.remove(&router));
            }
            told.insert(store.key, (info, self.now));
        }
        self.advance_searches();
    }

    /// The key to write to a floodfill with that a destination, or the router itself, may ask.
    pub(super) fn floodfill_key(&self, owner: Option<ClientId>, floodfill: &Hash) -> Option<[u8; 32]> {
        let told = || self.lookups.told.get(&owner?)?.get(floodfill).map(|(info, _)| info);
        self.netdb.get(floodfill).or_else(told)?.identity().x25519().copied()
    }

    /// Asks one floodfill, encrypted and through tunnels both ways.
    fn ask(&mut self, floodfill: Hash, goal: Goal, owner: Option<ClientId>, asked: &HashSet<Hash>) -> bool {
        let Some((gateway, tunnel)) = self.way_in(owner) else { return false };
        let encrypt = Some(self.expect(TagUse::Lookup(goal), owner));
        let excluded = asked.iter().copied().take(16).collect();
        let reply_to = (gateway, Some(tunnel));
        let lookup = Lookup { key: goal.key, reply_to, kind: goal.kind, excluded, encrypt };
        let message = self.message(Body::Lookup(lookup));
        let Some(to) = self.floodfill_key(goal.owner, &floodfill) else { return false };
        self.send_to_floodfill(owner, floodfill, &to, message)
    }

    /// Ends a search.
    fn finish_search(&mut self, goal: Goal, outcome: &Result<Destination>) {
        let Some(search) = self.lookups.searches.remove(&goal) else { return };
        for waiter in search.waiters {
            let outcome = match outcome {
                Ok(destination) => Ok(destination.clone()),
                Err(error) => Err(Error::Network(error.to_string())),
            };
            self.tell(waiter, goal.key, outcome);
        }
    }

    /// A router info arrived; `new_floodfill` if it is news about a floodfill.
    pub(super) fn router_found(&mut self, key: Hash, new_floodfill: bool) {
        self.lookups.searches.remove(&Goal::router(key, None));
        if new_floodfill {
            // A search that ran out of floodfills may go on with this one.
            self.advance_searches();
        }
    }

    /// Takes a lease set for one of our destinations or for the router itself, from a floodfill or
    /// from whose it is.
    pub(super) fn lease_set_received(&mut self, owner: Option<ClientId>, key: Hash, raw: &[u8]) {
        let now = seconds(self.now);
        let Ok(set) = LeaseSet::parse(raw, now) else { return };
        let newer =
            self.lookups.lease_sets.get(&(owner, key)).is_none_or(|old| old.published < set.published);
        if set.hash() != key || set.expires <= now || set.published > now + 180 {
            return;
        }
        let destination = set.destination.clone();
        self.lookups.missing.remove(&key);
        remember(&mut self.lookups.names, key, (destination.clone(), self.now), |(_, used)| *used);
        if newer {
            let theirs = || self.lookups.lease_sets.iter().filter(|((it, _), _)| *it == owner);
            if theirs().count() >= MAX_LEASE_SETS {
                let first = theirs().min_by_key(|(_, set)| set.expires);
                if let Some(key) = first.map(|(key, _)| *key) {
                    self.lookups.lease_sets.remove(&key);
                }
            }
            self.lookups.lease_sets.insert((owner, key), set);
            if let Some(owner) = owner {
                self.peer_moved(owner, &key);
            }
        }
        self.finish_search(Goal { key, kind: LookupKind::LeaseSet, owner }, &Ok(destination));
    }

    /// A floodfill does not have the key, but names others.
    pub(super) fn search_reply(&mut self, goal: Goal, peers: &[Hash], from: Hash) {
        let Some(search) = self.lookups.searches.get_mut(&goal) else { return };
        if search.waiting.remove(&from).is_none() {
            return; // Nobody we asked.
        }
        let explored = search.exploring;
        if self.netdb.get(&from).is_some() {
            self.netdb.succeeded(&from);
        }
        if goal.owner.is_some() {
            self.follow(goal, peers, from);
            return self.advance_search(goal);
        }
        let us = self.us();
        for peer in peers.iter().take(16).filter(|peer| **peer != us) {
            if self.netdb.get(peer).is_some() {
                continue;
            }
            if let Some(search) = self.lookups.searches.get_mut(&goal) {
                search.named.entry(*peer).or_insert(self.now);
            }
            let limit = if explored { MAX_EXPLORED } else { MAX_ROUTER_SEARCHES };
            self.find_router(Goal::router(*peer, None), from, limit);
        }
        if explored {
            self.lookups.searches.remove(&goal);
        } else {
            self.advance_search(goal);
        }
    }

    /// Fetches the floodfills that an answer to a destination's lookup named, if they are closer to
    /// the key than the one that names them. Whether the router knows them already makes no
    /// difference: the one that named them would see it, and could tell by it that two
    /// destinations are on one router.
    fn follow(&mut self, goal: Goal, peers: &[Hash], from: Hash) {
        let target = routing_key(&goal.key, self.now);
        let limit = target.distance(&from);
        let mut closer: Vec<Hash> =
            peers.iter().take(16).filter(|peer| target.distance(peer) < limit).copied().collect();
        closer.sort_unstable_by_key(|peer| target.distance(peer));
        closer.dedup();
        for peer in closer.into_iter().take(MAX_FOLLOWED) {
            let told = goal.owner.and_then(|owner| self.lookups.told.get(&owner));
            if told.is_some_and(|told| told.contains_key(&peer)) {
                continue;
            }
            if let Some(search) = self.lookups.searches.get_mut(&goal) {
                search.named.entry(peer).or_insert(self.now);
            }
            // Our own hash is fetched like any other: not to would tell who we are.
            self.find_router(Goal::router(peer, goal.owner), from, MAX_ROUTER_SEARCHES);
        }
    }

    /// Looks for a router we have only heard of, unless `limit` such searches run. Asks the
    /// floodfill that named it first: that one has its router info.
    fn find_router(&mut self, goal: Goal, namer: Hash, limit: usize) {
        if self.router_searches(goal.owner) < limit && self.add_search(goal, None) {
            self.ask_for(goal, namer); // If that fails, the next tick asks others.
        }
    }

    /// Looks for the router info of a router that a tunnel of somebody else leads to.
    pub(super) fn want_router(&mut self, key: Hash) {
        if self.router_searches(None) < MAX_ROUTER_SEARCHES {
            self.search(Goal::router(key, None), None);
        }
    }

    /// How many searches for routers run for a destination or the router itself.
    fn router_searches(&self, owner: Option<ClientId>) -> usize {
        let theirs = |goal: &&Goal| goal.kind == LookupKind::Router && goal.owner == owner;
        self.lookups.searches.keys().filter(theirs).count()
    }

    /// Moves every search on.
    fn advance_searches(&mut self) {
        let goals: Vec<_> = self.lookups.searches.keys().copied().collect();
        for goal in goals {
            self.advance_search(goal);
        }
    }

    /// Moves searches on, explores, and forgets lease sets that are over.
    pub(super) fn tick_lookups(&mut self) {
        let now = self.now;
        self.lookups.lease_sets.retain(|_, set| u64::from(set.expires) * 1000 > now);
        self.lookups.missing.retain(|_, since| now.saturating_sub(*since) < MISSING_PATIENCE.1);
        self.end_waiting();
        self.advance_searches();
        if self.ready()
            && self.netdb.len() < ENOUGH_ROUTERS
            && now.saturating_sub(self.lookups.explored) > self.explore_interval()
        {
            self.lookups.explored = now;
            self.explore();
        }
    }

    /// How long to wait between two explorations, as Java I2P does: often while we know few
    /// routers or have just started, seldom once we know many.
    fn explore_interval(&self) -> u64 {
        let known = self.netdb.len();
        if known < FEW_ROUTERS {
            EXPLORE_OFTEN
        } else if self.now.saturating_sub(self.started) < STARTING {
            EXPLORE_STARTING
        } else if known < MANY_ROUTERS {
            EXPLORE_EVERY
        } else {
            EXPLORE_SELDOM
        }
    }

    /// Asks a floodfill for routers near a random key: those that are no floodfills, which is
    /// exploring, or, while we know few floodfills, the floodfills nearest the key.
    fn explore(&mut self) {
        let key = Hash(random());
        let kind = if self.floodfills_wanted() { LookupKind::Router } else { LookupKind::Explore };
        let goal = Goal { key, kind, owner: None };
        if self.add_search(goal, None) {
            if let Some(search) = self.lookups.searches.get_mut(&goal) {
                search.exploring = true;
            }
            self.advance_search(goal);
        }
    }

    /// Whether this exploration should look for floodfills. Java I2P always does below
    /// [`FEW_FLOODFILLS`]; we do three times in four while that brings new floodfills and once in
    /// four when it did not, so that a network with no more floodfills to find is still explored.
    fn floodfills_wanted(&mut self) -> bool {
        let known = self.netdb.floodfills();
        let grew = self.lookups.floodfills_sought.is_none_or(|before| known > before);
        let wanted = if known < FEW_FLOODFILLS {
            random_below(4) < if grew { 3 } else { 1 }
        } else if known < 2 * FEW_FLOODFILLS {
            random_below(2) == 0
        } else {
            random_below(8) == 0
        };
        if wanted {
            self.lookups.floodfills_sought = Some(known);
        }
        wanted
    }

    /// Forgets a lease set that does not work, so that the next use looks for a newer one.
    pub(super) fn forget_lease_set(&mut self, owner: ClientId, key: &Hash) {
        self.lookups.lease_sets.remove(&(Some(owner), *key));
    }

    /// An answer came through the tunnels of `owner`.
    pub(super) fn answer_heard(&mut self, owner: Option<ClientId>) {
        self.lookups.heard.insert(owner, self.now);
    }

    /// Whether the tunnels of `owner` have brought an answer since then.
    pub(super) fn heard_since(&self, owner: Option<ClientId>, since: u64) -> bool {
        self.lookups.heard.get(&owner).is_some_and(|heard| *heard > since)
    }

    /// Drops what belongs to a closed client.
    pub(super) fn forget_owner(&mut self, owner: ClientId) {
        self.lookups.heard.remove(&Some(owner));
        self.lookups.told.remove(&owner);
        self.lookups.lease_sets.retain(|(it, _), _| *it != Some(owner));
        self.lookups.searches.retain(|goal, _| goal.owner != Some(owner));
    }

    /// Ends all searches.
    pub(super) fn fail_lookups(&mut self, error: &Error) {
        for (_, search) in std::mem::take(&mut self.lookups.searches) {
            for waiter in search.waiters {
                if let Waiter::Resolve(reply, _) = waiter {
                    drop(reply.send(Err(Error::Network(error.to_string()))));
                }
            }
        }
    }
}
