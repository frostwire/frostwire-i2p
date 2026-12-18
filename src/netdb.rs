// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The network database: the routers we know, how well they served us, and who to ask for a key.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::crypto::{random_below, sha256};
use crate::data::{Hash, RouterInfo};
use crate::error::Result;

/// The network this router belongs to. Test networks use other numbers.
const NETWORK_ID: &str = "2";
/// The oldest version that understands everything we send: short builds and ECIES floodfills.
const MIN_VERSION: (u16, u16, u16) = (0, 9, 62);
/// How old a router info may get before we drop it, in milliseconds, when we know enough others.
const MAX_AGE: u64 = 27 * 3_600_000;
/// The same when we know few routers.
const MAX_AGE_WHEN_POOR: u64 = 14 * 24 * 3_600_000;
/// Below this many routers, old ones are better than none.
const POOR: usize = 100;
/// How far in the future a router info may be dated, in milliseconds.
const MAX_FUTURE: u64 = 2 * 60_000 + 60_000;
/// The most routers we keep.
const MAX_ROUTERS: usize = 4000;
/// How long a router rests after it failed, in milliseconds. Doubles with each further failure.
const REST: u64 = 10 * 60_000;
/// The same for a floodfill that missed a question. Only a few hold a given entry, so doing without
/// them for long means not finding it.
const FLOODFILL_REST: u64 = 15_000;
/// The longest rest, as a number of doublings.
const MAX_DOUBLINGS: u32 = 5;

/// With this many proven routers to choose from, others get a chance only now and then.
const ENOUGH_PROVEN: usize = 5;

/// What we remember about a router's service.
#[derive(Debug, Clone, Copy, Default)]
struct Profile {
    /// Tunnels it joined.
    accepted: u32,
    /// Failures since its last success.
    failures: u32,
    /// When the last failure was, in milliseconds.
    failed_at: u64,
}

impl Profile {
    /// Whether the router should be left alone for now.
    fn resting(&self, now: u64) -> bool {
        // One that has served us before gets the benefit of the doubt.
        let patience = if self.accepted > 0 { 3 } else { 1 };
        let Some(excess) = self.failures.checked_sub(patience) else { return false };
        now.saturating_sub(self.failed_at) < REST << excess.min(MAX_DOUBLINGS)
    }

    /// Whether not to ask it as a floodfill.
    fn silent(&self, now: u64) -> bool {
        let Some(excess) = self.failures.checked_sub(1) else { return false };
        now.saturating_sub(self.failed_at) < FLOODFILL_REST << excess.min(2 * MAX_DOUBLINGS)
    }
}

/// The routers we know.
#[derive(Default)]
pub struct NetDb {
    /// By hash.
    routers: HashMap<Hash, RouterInfo>,
    /// Service records; also of routers we no longer know.
    profiles: HashMap<Hash, Profile>,
    /// Our own hash: our own entry is never stored or chosen.
    us: Option<Hash>,
    /// Whether we reach IPv6 addresses.
    ipv6: bool,
}

/// The key under which an entry is stored today: closeness changes at midnight UTC, so that nobody
/// can settle next to a destination for good.
pub fn routing_key(key: &Hash, now: u64) -> Hash {
    Hash(sha256(&[&key.0, utc_date(now).as_bytes()]))
}

/// The date as `yyyyMMdd` in UTC. `now` is in milliseconds since the epoch.
pub fn utc_date(now: u64) -> String {
    // Days to civil date, after Howard Hinnant's public domain algorithm.
    let days = now / 86_400_000 + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 { shifted + 3 } else { shifted - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!("{year:04}{month:02}{day:02}")
}

impl NetDb {
    /// An empty database of the router `us`.
    pub fn new(us: Hash) -> Self {
        Self { us: Some(us), ..Self::default() }
    }

    /// Whether we reach IPv6 addresses too, and so routers that others reach only over IPv6.
    pub fn set_ipv6(&mut self, ipv6: bool) {
        self.ipv6 = ipv6;
    }

    /// Whether we reach IPv6 addresses.
    pub fn ipv6(&self) -> bool {
        self.ipv6
    }

    /// Keeps a verified router info if it is usable and news. Returns whether it was kept.
    pub fn add(&mut self, info: RouterInfo, now: u64) -> bool {
        let hash = info.hash();
        let known = self.routers.get(&hash);
        let limit = if self.routers.len() < POOR { MAX_AGE_WHEN_POOR } else { MAX_AGE };
        if Some(hash) == self.us
            || info.options().get("netId") != Some(NETWORK_ID)
            || info.published() > now.saturating_add(MAX_FUTURE)
            || info.published().saturating_add(limit) < now
            || known.is_some_and(|known| known.published() >= info.published())
            || (known.is_none() && self.routers.len() >= MAX_ROUTERS)
        {
            return false;
        }
        self.routers.insert(hash, info);
        true
    }

    /// A router by hash.
    pub fn get(&self, hash: &Hash) -> Option<&RouterInfo> {
        self.routers.get(hash)
    }

    /// How many routers we know.
    pub fn len(&self) -> usize {
        self.routers.len()
    }

    /// Whether we know no router.
    pub fn is_empty(&self) -> bool {
        self.routers.is_empty()
    }

    /// How many of them are floodfills.
    pub fn floodfills(&self) -> usize {
        self.routers.values().filter(|info| info.is_floodfill()).count()
    }

    /// Notes that a router did what we asked.
    pub fn succeeded(&mut self, hash: &Hash) {
        let profile = self.profiles.entry(*hash).or_default();
        profile.accepted = profile.accepted.saturating_add(1);
        profile.failures = 0;
    }

    /// Notes that a router did not do what we asked.
    pub fn failed(&mut self, hash: &Hash, now: u64) {
        let profile = self.profiles.entry(*hash).or_default();
        profile.failures = profile.failures.saturating_add(1);
        profile.failed_at = now;
    }

    /// Gives every router another chance. If all of them failed, it was our own connection.
    pub fn forgive(&mut self) {
        self.profiles.values_mut().for_each(|profile| profile.failures = 0);
    }

    /// Whether a router should be left alone for now.
    fn resting(&self, hash: &Hash, now: u64) -> bool {
        self.profiles.get(hash).is_some_and(|profile| profile.resting(now))
    }

    /// The floodfills closest to a key today, without the excluded ones.
    pub fn closest_floodfills(&self, key: &Hash, count: usize, skip: &HashSet<Hash>, now: u64) -> Vec<Hash> {
        let target = routing_key(key, now);
        let mut near: Vec<_> = self
            .routers
            .values()
            .filter(|info| {
                info.is_floodfill() && info.version() >= MIN_VERSION && info.identity().x25519().is_some()
            })
            .map(RouterInfo::hash)
            .filter(|hash| !skip.contains(hash) && !self.profiles.get(hash).is_some_and(|p| p.silent(now)))
            .map(|hash| (target.distance(&hash), hash))
            .collect();
        near.sort_unstable();
        near.into_iter().take(count).map(|(_, hash)| hash).collect()
    }

    /// Whether a router can be a hop of our tunnels.
    fn can_be_hop(&self, info: &RouterInfo, now: u64) -> bool {
        info.version() >= MIN_VERSION
            && !info.caps().contains(['G', 'E', 'H', 'U', 'K', 'L'])
            && info.identity().x25519().is_some()
            && info.dialable_on(self.ipv6)
            && !self.resting(&info.hash(), now)
    }

    /// Up to `count` routers at random that `wanted` takes and that are not resting.
    pub fn pick(&self, count: usize, now: u64, wanted: impl Fn(&RouterInfo) -> bool) -> Vec<Hash> {
        let mut found: Vec<Hash> = self
            .routers
            .values()
            .filter(|info| wanted(info) && !self.resting(&info.hash(), now))
            .map(RouterInfo::hash)
            .collect();
        let mut picked = Vec::new();
        while picked.len() < count && !found.is_empty() {
            picked.push(found.swap_remove(random_below(found.len())));
        }
        picked
    }

    /// Picks a hop at random, preferring routers that have served us, not from a network in
    /// `networks` and not in `skip`. With `only`, picks among those.
    pub fn pick_hop(
        &self,
        skip: &HashSet<Hash>,
        networks: &HashSet<[u8; 5]>,
        only: Option<&[Hash]>,
        now: u64,
    ) -> Option<Hash> {
        let usable = |info: &&RouterInfo| {
            !skip.contains(&info.hash())
                && info.network().is_some_and(|network| !networks.contains(&network))
                && self.can_be_hop(info, now)
        };
        let usable: Vec<&RouterInfo> = match only {
            Some(only) => only.iter().filter_map(|hash| self.routers.get(hash)).filter(usable).collect(),
            None => self.routers.values().filter(usable).collect(),
        };
        let proven =
            |info: &&&RouterInfo| self.profiles.get(&info.hash()).is_some_and(|profile| profile.accepted > 0);
        let good: Vec<&RouterInfo> = usable.iter().filter(proven).copied().collect();
        // Known good routers most of the time, but keep discovering others.
        let from = if good.len() >= ENOUGH_PROVEN && random_below(8) != 0 { good } else { usable };
        (!from.is_empty()).then(|| from[random_below(from.len())].hash())
    }

    /// Forgets stale routers.
    pub fn expire(&mut self, now: u64) {
        if self.routers.len() > POOR {
            self.routers.retain(|_, info| info.published().saturating_add(MAX_AGE) >= now);
        }
        self.profiles.retain(|hash, profile| self.routers.contains_key(hash) || profile.resting(now));
    }

    /// Writes all routers into one file: each with its two-byte length.
    pub fn save(&self, path: &Path) -> Result<()> {
        let mut out = Vec::new();
        for info in self.routers.values() {
            if let Ok(len) = u16::try_from(info.as_bytes().len()) {
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(info.as_bytes());
            }
        }
        // A crash while writing must not cost us the old file.
        let partial = path.with_extension("part");
        std::fs::write(&partial, out)?;
        std::fs::rename(partial, path)?;
        Ok(())
    }

    /// Reads what [`NetDb::save`] wrote, checking every signature again. A damaged or missing file
    /// only means fewer routers.
    pub fn load(&mut self, path: &Path, now: u64) -> usize {
        let data = std::fs::read(path).unwrap_or_default();
        let mut reader = crate::wire::Reader::new(&data);
        let mut kept = 0;
        while let Ok(raw) = reader.u16().and_then(|len| reader.bytes(usize::from(len))) {
            if let Ok(info) = RouterInfo::parse(raw) {
                kept += usize::from(self.add(info, now));
            }
        }
        kept
    }
}
