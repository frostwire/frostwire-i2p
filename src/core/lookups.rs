// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! NetDB searches: asking floodfills for routers and lease sets, and exploring.

use std::collections::{HashMap, HashSet};

use tokio::sync::oneshot;

use super::{ClientId, Core, TagUse, Traffic};
use crate::crypto::{random, random_below};
use crate::data::{Destination, Hash, LeaseSet};
use crate::error::{Error, Result};
use crate::garlic::{Clove, seal_tagged};
use crate::i2np::{Body, Lookup, LookupKind, Store, seconds};
use crate::netdb::routing_key;

/// How long we wait for one floodfill, in milliseconds.
const ASK_TIMEOUT: u64 = 8_000;
/// How long a search may take, in milliseconds.
const SEARCH_TIMEOUT: u64 = 60_000;
/// The most floodfills one search asks.
const MAX_ASKED: usize = 14;
/// Floodfills asked at the same time for a lease set.
const PARALLEL: usize = 3;
/// The most searches at a time; later ones are refused.
const MAX_SEARCHES: usize = 128;
/// The most searches for routers at a time that exploring may cause.
const MAX_EXPLORED: usize = 24;
/// The most searches for routers at a time.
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
/// The most lease sets kept, those of all destinations together.
const MAX_LEASE_SETS: usize = 2000;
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
    /// A router's info. The router itself always asks for those.
    fn router(key: Hash) -> Self {
        Self { key, kind: LookupKind::Router, owner: None }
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
    /// Lookups since the given time, by the router that sent them and, if that is another one, by
    /// the router the answers go to.
    asked: (u64, HashMap<Hash, usize>),
}

/// The most floodfills a search reply names, as Java I2P's `MAX_ROUTERS_RETURNED`.
const MAX_REPLY_PEERS: usize = 3;
/// How many lookups one router may send us, and how many answers it may get, in [`ASKED_FOR`], as Java I2P's `LookupThrottler`.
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
    /// Answers a router that asked us directly, much as a Java I2P router that is no floodfill does:
    /// with the router info, our own or one of a router we have a link with, or else the floodfills
    /// closest to the key. Lease sets we do not hand out, and we do not explore for others.
    ///
    /// Unlike Java I2P, all we tell is who we are linked with. What else we know came through our
    /// tunnels, and whoever put it there could ask around for the router that knows it. Each router
    /// gets [`MAX_LOOKUPS_HEARD`] answers in [`ASKED_FOR`], and as many for lookups it sends.
    pub(super) fn lookup_received(&mut self, from: Hash, lookup: &Lookup) {
        let (key, (router, tunnel)) = (lookup.key, lookup.reply_to);
        if matches!(lookup.kind, LookupKind::Explore | LookupKind::Any) || !self.may_link_for_others(&router)
        {
            return;
        }
        let asked = &mut self.lookups.asked;
        if self.now.saturating_sub(asked.0) >= ASKED_FOR {
            *asked = (self.now, HashMap::new());
        }
        // The sender first: that bounds how many routers to answer it can make us remember.
        for asker in std::iter::once(from).chain((router != from).then_some(router)) {
            let count = asked.1.entry(asker).or_default();
            *count += 1;
            if *count > MAX_LOOKUPS_HEARD {
                return;
            }
        }
        let info = match key {
            _ if lookup.kind != LookupKind::Router => None,
            _ if key == self.us() => Some(&self.info),
            _ => self.links.get(&key).filter(|link| link.up).and_then(|_| self.netdb.get(&key)),
        };
        let stored = info.and_then(|info| Store::router(info, None).ok());
        let body = stored.map_or_else(
            || {
                let up = self.links.iter().filter(|(peer, link)| link.up && !lookup.excluded.contains(peer));
                let linked: Vec<Hash> = up.map(|(peer, _)| *peer).collect();
                let peers = self.netdb.closest_floodfills_of(&linked, &key, MAX_REPLY_PEERS, self.now);
                Body::SearchReply { key, peers, from: self.us() }
            },
            Body::Store,
        );
        let mut message = self.message(body);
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
        if self.lookups.searches.len() >= MAX_SEARCHES {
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
    fn closest_named(&self, search: &Search, target: &Hash) -> Option<[u8; 32]> {
        let fetching = |peer: &Hash| self.lookups.searches.contains_key(&Goal::router(*peer));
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
                self.netdb.failed(&floodfill, now);
            }
        }
        let target = routing_key(&goal.key, now);
        let Some(search) = self.lookups.searches.get(&goal) else { return };
        let coming = self.closest_named(search, &target);
        let mut sent = false;
        for floodfill in self.netdb.closest_floodfills(&goal.key, room, &asked, now) {
            let closer = coming.is_none_or(|coming| target.distance(&floodfill) < coming);
            sent |= !over && closer && self.ask_for(goal, floodfill);
        }
        // Without tunnels nothing can be sent yet; then only the time limit ends the search.
        let asked_all = asked.len() >= MAX_ASKED || room > 0 && !sent && coming.is_none();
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

    /// Asks one floodfill, encrypted and through tunnels both ways.
    fn ask(&mut self, floodfill: Hash, goal: Goal, owner: Option<ClientId>, asked: &HashSet<Hash>) -> bool {
        let Some((gateway, tunnel)) = self.way_in(owner) else { return false };
        let encrypt = Some(self.expect(TagUse::Lookup(goal), owner));
        let excluded = asked.iter().copied().take(16).collect();
        let reply_to = (gateway, Some(tunnel));
        let lookup = Lookup { key: goal.key, reply_to, kind: goal.kind, excluded, encrypt };
        let message = self.message(Body::Lookup(lookup));
        self.send_to_floodfill(owner, floodfill, message)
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
        self.lookups.searches.remove(&Goal::router(key));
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
            if self.lookups.lease_sets.len() >= MAX_LEASE_SETS {
                let first = self.lookups.lease_sets.iter().min_by_key(|(_, set)| set.expires);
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
        self.netdb.succeeded(&from);
        let us = self.us();
        for peer in peers.iter().take(16).filter(|peer| **peer != us) {
            if self.netdb.get(peer).is_some() {
                continue;
            }
            if let Some(search) = self.lookups.searches.get_mut(&goal) {
                search.named.entry(*peer).or_insert(self.now);
            }
            self.find_router(*peer, from, if explored { MAX_EXPLORED } else { MAX_ROUTER_SEARCHES });
        }
        if explored {
            self.lookups.searches.remove(&goal);
        } else {
            self.advance_search(goal);
        }
    }

    /// Looks for a router we have only heard of, unless `limit` such searches run. Asks the
    /// floodfill that named it first: that one has its router info.
    fn find_router(&mut self, key: Hash, namer: Hash, limit: usize) {
        let goal = Goal::router(key);
        if self.router_searches() < limit && self.add_search(goal, None) {
            self.ask_for(goal, namer); // If that fails, the next tick asks others.
        }
    }

    /// Looks for the router info of a router that a tunnel of somebody else leads to.
    pub(super) fn want_router(&mut self, key: Hash) {
        if self.router_searches() < MAX_ROUTER_SEARCHES {
            self.search(Goal::router(key), None);
        }
    }

    /// How many searches for routers run.
    fn router_searches(&self) -> usize {
        self.lookups.searches.keys().filter(|goal| goal.kind == LookupKind::Router).count()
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
