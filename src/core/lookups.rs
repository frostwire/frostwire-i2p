// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! NetDB searches: asking floodfills for routers and lease sets, and exploring.

use std::collections::{HashMap, HashSet};

use tokio::sync::oneshot;

use super::{ClientId, Core, TagUse};
use crate::crypto::random;
use crate::data::{Destination, Hash, LeaseSet};
use crate::error::{Error, Result};
use crate::i2np::{Body, Lookup, LookupKind, seconds};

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
/// The most searches for routers at a time.
const MAX_ROUTER_SEARCHES: usize = 24;
/// We explore while we know fewer routers than this.
const ENOUGH_ROUTERS: usize = 1500;
/// How often we explore, in milliseconds.
const EXPLORE_EVERY: u64 = 10_000;
/// How long a found lease set is kept beyond its use, in milliseconds.
const MAX_LEASE_SETS: usize = 2000;

/// Who waits for a lease set.
pub(super) enum Waiter {
    /// Somebody who wants the destination behind a hash.
    Resolve(oneshot::Sender<Result<Destination>>),
    /// A local destination with data to send there.
    Client(ClientId),
}

/// A search under way.
struct Search {
    /// What for.
    kind: LookupKind,
    /// Through whose tunnels.
    owner: Option<ClientId>,
    /// Floodfills asked, ever.
    asked: HashSet<Hash>,
    /// Floodfills that have not answered, and when they were asked.
    waiting: HashMap<Hash, u64>,
    /// When it started, in milliseconds since the epoch.
    since: u64,
    /// Who wants to know.
    waiters: Vec<Waiter>,
}

/// All searches, and the lease sets they found.
#[derive(Default)]
pub(super) struct Lookups {
    /// By key.
    searches: HashMap<Hash, Search>,
    /// Lease sets of others.
    lease_sets: HashMap<Hash, LeaseSet>,
    /// When we last explored.
    explored: u64,
}

impl Core {
    /// A lease set we hold and that still has a usable lease.
    pub(super) fn lease_set(&self, key: &Hash) -> Option<&LeaseSet> {
        let now = seconds(self.now);
        self.lookups
            .lease_sets
            .get(key)
            .filter(|set| set.expires > now && set.leases.iter().any(|lease| lease.expires > now + 10))
    }

    /// Gets a lease set for somebody: at once if we hold it, else by asking floodfills.
    pub(super) fn want_lease_set(&mut self, key: Hash, owner: Option<ClientId>, waiter: Waiter) {
        if let Some(set) = self.lease_set(&key) {
            let destination = set.destination.clone();
            return self.tell(waiter, key, Ok(destination));
        }
        self.search(key, LookupKind::LeaseSet, owner, Some(waiter));
    }

    /// Tells a waiter how its search ended.
    fn tell(&mut self, waiter: Waiter, key: Hash, outcome: Result<Destination>) {
        match waiter {
            // The caller may have gone away.
            Waiter::Resolve(reply) => drop(reply.send(outcome)),
            Waiter::Client(client) => self.peer_resolved(client, key, outcome.is_ok()),
        }
    }

    /// Starts a search, or joins the one under way.
    fn search(&mut self, key: Hash, kind: LookupKind, owner: Option<ClientId>, waiter: Option<Waiter>) {
        if let Some(search) = self.lookups.searches.get_mut(&key) {
            search.waiters.extend(waiter);
            return;
        }
        if self.lookups.searches.len() >= MAX_SEARCHES {
            if let Some(waiter) = waiter {
                self.tell(waiter, key, Err(Error::Network("too many lookups".into())));
            }
            return;
        }
        let search = Search {
            kind,
            owner,
            asked: HashSet::new(),
            waiting: HashMap::new(),
            since: self.now,
            waiters: waiter.into_iter().collect(),
        };
        self.lookups.searches.insert(key, search);
        self.advance_search(key);
    }

    /// Asks more floodfills, or gives up.
    fn advance_search(&mut self, key: Hash) {
        let now = self.now;
        let Some(search) = self.lookups.searches.get_mut(&key) else { return };
        let late: Vec<Hash> = search
            .waiting
            .iter()
            .filter(|(_, since)| now.saturating_sub(**since) > ASK_TIMEOUT)
            .map(|(floodfill, _)| *floodfill)
            .collect();
        for floodfill in &late {
            search.waiting.remove(floodfill);
        }
        let parallel = if search.kind == LookupKind::LeaseSet { PARALLEL } else { 1 };
        let room =
            parallel.min(MAX_ASKED.saturating_sub(search.asked.len())).saturating_sub(search.waiting.len());
        let (kind, owner, asked) = (search.kind, search.owner, search.asked.clone());
        let over = now.saturating_sub(search.since) > SEARCH_TIMEOUT;
        let idle = search.waiting.is_empty();
        for floodfill in late {
            self.netdb.failed(&floodfill, now);
        }
        let mut sent = false;
        for floodfill in self.netdb.closest_floodfills(&key, room, &asked, now) {
            if !over && self.ask(floodfill, key, kind, owner, &asked) {
                sent = true;
                if let Some(search) = self.lookups.searches.get_mut(&key) {
                    search.asked.insert(floodfill);
                    search.waiting.insert(floodfill, now);
                }
            }
        }
        // Without tunnels nothing can be sent yet; then only the time limit ends the search.
        let exhausted = room > 0 && !sent && self.ready();
        if idle && !sent && (over || exhausted) {
            self.finish_search(key, &Err(Error::Network("not found in the network database".into())));
        }
    }

    /// Asks one floodfill, encrypted and through tunnels both ways.
    fn ask(
        &mut self,
        floodfill: Hash,
        key: Hash,
        kind: LookupKind,
        owner: Option<ClientId>,
        asked: &HashSet<Hash>,
    ) -> bool {
        // A client whose own tunnels are not ready borrows the router's.
        let owner = owner.filter(|owner| self.tunnels.has_pair(Some(*owner)));
        let Some((gateway, tunnel)) = self.way_in(owner) else { return false };
        let encrypt = Some(self.expect(TagUse::Lookup));
        let excluded = asked.iter().copied().take(16).collect();
        let lookup = Lookup { key, reply_to: (gateway, Some(tunnel)), kind, excluded, encrypt };
        let message = self.message(Body::Lookup(lookup));
        self.send_to_floodfill(owner, floodfill, message)
    }

    /// Ends a search.
    fn finish_search(&mut self, key: Hash, outcome: &Result<Destination>) {
        let Some(search) = self.lookups.searches.remove(&key) else { return };
        for waiter in search.waiters {
            let outcome = match outcome {
                Ok(destination) => Ok(destination.clone()),
                Err(error) => Err(Error::Network(error.to_string())),
            };
            self.tell(waiter, key, outcome);
        }
    }

    /// A router info arrived.
    pub(super) fn router_found(&mut self, key: Hash, floodfill: bool) {
        if self.lookups.searches.get(&key).is_some_and(|search| search.kind == LookupKind::Router) {
            self.lookups.searches.remove(&key);
        }
        if floodfill {
            // A search that ran out of floodfills may go on with this one.
            self.advance_searches();
        }
    }

    /// Takes a lease set, from a floodfill or from its owner.
    pub(super) fn lease_set_received(&mut self, key: Hash, raw: &[u8]) {
        let now = seconds(self.now);
        let Ok(set) = LeaseSet::parse(raw, now) else { return };
        let newer = self.lookups.lease_sets.get(&key).is_none_or(|old| old.published < set.published);
        if set.hash() != key || set.expires <= now || set.published > now + 180 {
            return;
        }
        let destination = set.destination.clone();
        if newer {
            if self.lookups.lease_sets.len() >= MAX_LEASE_SETS {
                let first = self.lookups.lease_sets.iter().min_by_key(|(_, set)| set.expires);
                if let Some(key) = first.map(|(key, _)| *key) {
                    self.lookups.lease_sets.remove(&key);
                }
            }
            self.lookups.lease_sets.insert(key, set);
        }
        self.finish_search(key, &Ok(destination));
    }

    /// A floodfill does not have the key, but names others.
    pub(super) fn search_reply(&mut self, key: Hash, peers: &[Hash], from: Hash) {
        let Some(search) = self.lookups.searches.get_mut(&key) else { return };
        if search.waiting.remove(&from).is_none() {
            return; // Nobody we asked.
        }
        let explored = search.kind == LookupKind::Explore;
        self.netdb.succeeded(&from);
        for peer in peers.iter().take(16) {
            if self.netdb.get(peer).is_none() && *peer != self.us() {
                self.find_router(*peer);
            }
        }
        if explored {
            self.lookups.searches.remove(&key);
        } else {
            self.advance_search(key);
        }
    }

    /// Looks for a router we have only heard of.
    fn find_router(&mut self, key: Hash) {
        let running =
            self.lookups.searches.values().filter(|search| search.kind == LookupKind::Router).count();
        if running < MAX_ROUTER_SEARCHES {
            self.search(key, LookupKind::Router, None, None);
        }
    }

    /// Moves every search on.
    fn advance_searches(&mut self) {
        let keys: Vec<_> = self.lookups.searches.keys().copied().collect();
        for key in keys {
            self.advance_search(key);
        }
    }

    /// Moves searches on, explores, and forgets lease sets that are over.
    pub(super) fn tick_lookups(&mut self) {
        let now = self.now;
        self.lookups.lease_sets.retain(|_, set| u64::from(set.expires) * 1000 > now);
        self.advance_searches();
        if self.ready()
            && self.netdb.len() < ENOUGH_ROUTERS
            && now.saturating_sub(self.lookups.explored) > EXPLORE_EVERY
        {
            self.lookups.explored = now;
            self.search(Hash(random()), LookupKind::Explore, None, None);
        }
    }

    /// Forgets a lease set that does not work, so that the next use looks for a newer one.
    pub(super) fn forget_lease_set(&mut self, key: &Hash) {
        self.lookups.lease_sets.remove(key);
    }

    /// Ends all searches.
    pub(super) fn fail_lookups(&mut self, error: &Error) {
        for (_, search) in std::mem::take(&mut self.lookups.searches) {
            for waiter in search.waiters {
                if let Waiter::Resolve(reply) = waiter {
                    drop(reply.send(Err(Error::Network(error.to_string()))));
                }
            }
        }
    }
}
