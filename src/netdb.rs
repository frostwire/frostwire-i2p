// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The network database: the routers we know, how well they served us, and who to ask for a key.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Calendar arithmetic, router selection and fixed record fields."
)]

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
/// The most routers we keep. When full, a newer router takes the place of the oldest.
const MAX_ROUTERS: usize = 4000;
/// The shortest that router infos are kept once we know many routers, in milliseconds, as Java I2P.
const MIN_AGE_LIMIT: u64 = 3_600_000;
/// Java I2P keeps router infos for 1 h + 26 h x this / (routers known + 1).
const AGE_LIMIT_ROUTERS: u64 = 90;
/// Older than this, a router info that says nobody can dial the router, or that has no address or
/// only introducers, is of no use, in milliseconds.
const OLD_UNREACHABLE: u64 = 54 * 60_000;
/// Older than this, one without an NTCP2 address is of no use either, in milliseconds.
const OLD_UDP_ONLY: u64 = 75 * 60_000;
/// How long the router must run before router infos expire by how many routers it knows, in
/// milliseconds: a router that starts with an old NetDB must not throw it away.
const SETTLED: u64 = 3_600_000;
/// The length of an NTCP2 IV in base64.
const IV_BASE64: usize = 24;
/// How long a router with a broken address is banned, in milliseconds, as Java I2P.
const BAN_BROKEN: u64 = 15 * 60_000;
/// How long a router whose clock is far ahead of ours is banned, in milliseconds, as Java I2P.
const BAN_SKEW: u64 = 3_600_000;
/// How long a router of another network is banned, in milliseconds. Java I2P bans it until it
/// restarts; a day keeps the list from growing without end.
const BAN_OTHER_NETWORK: u64 = 24 * 3_600_000;
/// The most routers banned at a time; then the ban that ends soonest gives way.
const MAX_BANNED: usize = 4000;
/// How long a router rests after it failed, in milliseconds. Doubles with each further failure.
const REST: u64 = 10 * 60_000;
/// The same for a floodfill that missed a question. Only a few hold a given entry, so doing without
/// them for long means not finding it.
const FLOODFILL_REST: u64 = 15_000;
/// The longest rest, as a number of doublings.
const MAX_DOUBLINGS: u32 = 5;

/// The extension of the profiles file beside the NetDB file.
const PROFILES: &str = "profiles";
/// The length of one saved profile: hash, tunnels joined, failures, when the last failure was.
const PROFILE_LEN: usize = 32 + 4 + 4 + 8;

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
    /// When the router started, in milliseconds since the epoch.
    started: u64,
    /// Routers we do not deal with, and until when.
    banned: HashMap<Hash, u64>,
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

/// Writes a file so that a crash while writing does not cost the old one.
fn write_whole(path: &Path, data: &[u8]) -> Result<()> {
    let partial = path.with_extension("part");
    std::fs::write(&partial, data)?;
    std::fs::rename(partial, path)?;
    Ok(())
}

/// Whether a router info says that nobody can dial the router, or only through others.
fn unreachable(info: &RouterInfo) -> bool {
    info.addresses().is_empty() || info.caps().contains('U') || info.introduced().is_some()
}

/// Whether a router info has an NTCP2 address whose IV is not 16 bytes.
fn broken_address(info: &RouterInfo) -> bool {
    let mut ntcp2 = info.addresses().iter().filter(|address| address.style == "NTCP2");
    ntcp2.any(|address| address.options.get("i").is_some_and(|iv| iv.len() != IV_BASE64))
}

impl NetDb {
    /// An empty database of the router `us`.
    pub fn new(us: Hash) -> Self {
        Self { us: Some(us), ..Self::default() }
    }

    /// When the router started. Router infos expire by how many routers we know only an hour after
    /// that, as in Java I2P; before, they are kept for up to 27 hours.
    ///
    /// ```
    /// let mut netdb = i2p::netdb::NetDb::new(i2p::data::Hash([0; 32]));
    /// netdb.set_started(1_800_000_000_000);
    /// assert!(netdb.is_empty());
    /// ```
    pub const fn set_started(&mut self, now: u64) {
        self.started = now;
    }

    /// How old a router info may be: 14 days while we know few routers, 27 hours in our first hour,
    /// then as in Java I2P 1 h + 26 h x 90 / (routers + 1). Java I2P's limit of 1 h beyond 5000 routers
    /// is left out: we never hold more than [`MAX_ROUTERS`].
    fn age_limit(&self, now: u64) -> u64 {
        let known = self.routers.len();
        if known < POOR {
            MAX_AGE_WHEN_POOR
        } else if now.saturating_sub(self.started) < SETTLED {
            MAX_AGE
        } else {
            let scaled = (MAX_AGE - MIN_AGE_LIMIT) * AGE_LIMIT_ROUTERS / (known as u64 + 1);
            MAX_AGE.min(MIN_AGE_LIMIT + scaled)
        }
    }

    /// Whether a router info is current and usable, by the rules of Java I2P's
    /// `KademliaNetworkDatabaseFacade.validate`.
    fn current(&self, info: &RouterInfo, now: u64) -> bool {
        let age = now.saturating_sub(info.published());
        let settled = now.saturating_sub(self.started) >= SETTLED;
        let ntcp2 = info.addresses().iter().any(|address| address.style == "NTCP2");
        age <= self.age_limit(now)
            && !(age > OLD_UNREACHABLE && unreachable(info))
            && !(settled && age > OLD_UDP_ONLY && !ntcp2)
            && !broken_address(info)
    }

    /// Whether a router info is of our network, current and not from the future.
    pub fn is_current(&self, info: &RouterInfo, now: u64) -> bool {
        info.options().get("netId") == Some(NETWORK_ID) && self.fresh(info, now)
    }

    /// Whether a router info is current and not from the future.
    fn fresh(&self, info: &RouterInfo, now: u64) -> bool {
        info.published() <= now.saturating_add(MAX_FUTURE) && self.current(info, now)
    }

    /// How many routers we know whose date is right by our clock. The others may be gone, or our
    /// clock is wrong.
    pub fn fresh_routers(&self, now: u64) -> usize {
        self.routers.values().filter(|info| self.fresh(info, now)).count()
    }

    /// How long to ban a router for what its router info says, as Java I2P does: one of another
    /// network, one with a broken NTCP2 address, and, once we have run an hour, one dated
    /// further ahead than our clock allows.
    fn misbehaves(&self, info: &RouterInfo, now: u64) -> Option<u64> {
        let settled = now.saturating_sub(self.started) >= SETTLED;
        if info.options().get("netId") != Some(NETWORK_ID) {
            Some(BAN_OTHER_NETWORK)
        } else if broken_address(info) {
            Some(BAN_BROKEN)
        } else if settled && info.published() > now.saturating_add(MAX_FUTURE) {
            Some(BAN_SKEW)
        } else {
            None
        }
    }

    /// Bans a router until `until`: it is forgotten, and gets no link and no place in our tunnels.
    ///
    /// ```
    /// use i2p::data::Hash;
    ///
    /// let mut netdb = i2p::netdb::NetDb::new(Hash([0; 32]));
    /// netdb.ban(Hash([1; 32]), 2_000);
    /// assert!(netdb.banned(&Hash([1; 32]), 1_999) && !netdb.banned(&Hash([1; 32]), 2_000));
    /// ```
    pub fn ban(&mut self, router: Hash, until: u64) {
        self.routers.remove(&router);
        if self.banned.len() >= MAX_BANNED && !self.banned.contains_key(&router) {
            let soonest = self.banned.iter().min_by_key(|(_, until)| **until).map(|(router, _)| *router);
            soonest.and_then(|router| self.banned.remove(&router));
        }
        let ban = self.banned.entry(router).or_default();
        *ban = (*ban).max(until);
    }

    /// Whether a router is banned at `now`.
    ///
    /// ```
    /// let netdb = i2p::netdb::NetDb::new(i2p::data::Hash([0; 32]));
    /// assert!(!netdb.banned(&i2p::data::Hash([1; 32]), 0));
    /// ```
    pub fn banned(&self, router: &Hash, now: u64) -> bool {
        self.banned.get(router).is_some_and(|until| *until > now)
    }

    /// Whether we reach IPv6 addresses too, and so routers that others reach only over IPv6.
    pub fn set_ipv6(&mut self, ipv6: bool) {
        self.ipv6 = ipv6;
    }

    /// Whether we reach IPv6 addresses.
    pub fn ipv6(&self) -> bool {
        self.ipv6
    }

    /// Keeps a verified router info if it is usable and news. Returns whether it was kept. When
    /// full, a router info takes the place of the oldest that never served us, if it is newer.
    pub fn add(&mut self, info: RouterInfo, now: u64) -> bool {
        let hash = info.hash();
        if Some(hash) == self.us || self.banned(&hash, now) {
            return false;
        }
        if let Some(ban) = self.misbehaves(&info, now) {
            self.ban(hash, now.saturating_add(ban));
            return false;
        }
        // One we hold from the future, by a clock that was wrong, gives way to one with a true date.
        let known = self.routers.get(&hash);
        if !self.fresh(&info, now)
            || known.is_some_and(|known| known.published() >= info.published() && self.fresh(known, now))
        {
            return false;
        }
        if known.is_none() && self.routers.len() >= MAX_ROUTERS {
            // One that has served us never goes for one we know nothing of: routers cost nothing to
            // make up, and enough of them would push out all others.
            let unproven = self.routers.iter().filter(|(hash, _)| !self.proven(hash));
            let oldest = unproven.min_by_key(|(_, known)| known.published());
            let Some((&oldest, _)) = oldest.filter(|(_, known)| known.published() < info.published()) else {
                return false;
            };
            self.routers.remove(&oldest);
        }
        self.routers.insert(hash, info);
        true
    }

    /// Keeps verified router infos from our own file or a signed reseed file, whatever their date:
    /// if it is our clock that is wrong, these are the routers that can tell. Stale ones go if
    /// enough others are current. Returns how many more routers we know now.
    pub fn add_undated(&mut self, infos: impl IntoIterator<Item = RouterInfo>, now: u64) -> usize {
        let before = self.routers.len();
        for info in infos {
            let hash = info.hash();
            let usable = info.options().get("netId") == Some(NETWORK_ID) && !broken_address(&info);
            if !usable || Some(hash) == self.us || self.banned(&hash, now) {
                continue;
            }
            let better = match self.routers.get(&hash) {
                Some(known) => info.published() > known.published(),
                None => self.routers.len() < MAX_ROUTERS,
            };
            if better {
                self.routers.insert(hash, info);
            }
        }
        self.drop_stale(now);
        self.routers.len().saturating_sub(before)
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

    /// Whether a router has done what we asked before.
    fn proven(&self, hash: &Hash) -> bool {
        self.profiles.get(hash).is_some_and(|profile| profile.accepted > 0)
    }

    /// Whether a router should be left alone for now.
    fn resting(&self, hash: &Hash, now: u64) -> bool {
        self.profiles.get(hash).is_some_and(|profile| profile.resting(now))
    }

    /// Whether a router can be asked as a floodfill.
    pub fn is_usable_floodfill(info: &RouterInfo) -> bool {
        info.is_floodfill() && info.version() >= MIN_VERSION && info.identity().x25519().is_some()
    }

    /// The floodfills closest to a key today, without the excluded ones.
    pub fn closest_floodfills(&self, key: &Hash, count: usize, skip: &HashSet<Hash>, now: u64) -> Vec<Hash> {
        if count == 0 {
            return Vec::new();
        }
        let target = routing_key(key, now);
        let mut near: Vec<_> = self
            .routers
            .values()
            .filter(|info| Self::is_usable_floodfill(info))
            .map(RouterInfo::hash)
            .filter(|hash| !skip.contains(hash) && !self.profiles.get(hash).is_some_and(|p| p.silent(now)))
            .map(|hash| (target.distance(&hash), hash))
            .collect();
        near.sort_unstable();
        near.into_iter().take(count).map(|(_, hash)| hash).collect()
    }

    /// Whether a router can be a hop of our tunnels.
    fn can_be_hop(&self, info: &RouterInfo, now: u64) -> bool {
        // As Java I2P's TunnelPeerSelector: not too slow, congested or refusing tunnels, and
        // with a bandwidth class at all. Unlike it, never a router that others must be introduced
        // to: nothing says the hop before it could reach it.
        info.version() >= MIN_VERSION
            && !info.caps().contains(['G', 'E', 'H', 'U', 'K'])
            && info.caps().contains(['L', 'M', 'N', 'O', 'P', 'X'])
            && info.identity().x25519().is_some()
            && info.dialable_on(self.ipv6)
            && !self.resting(&info.hash(), now)
            && !self.banned(&info.hash(), now)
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

    /// Picks a hop at random, preferring routers that have served us, sharing nothing in
    /// `restricted` (see [`RouterInfo::restrictions`]) and not in `skip`. With `only`, picks among
    /// those. For an `exploratory` tunnel, floodfills are left out three times in four.
    pub fn pick_hop(
        &self,
        skip: &HashSet<Hash>,
        restricted: &HashSet<String>,
        only: Option<&[Hash]>,
        exploratory: bool,
        now: u64,
    ) -> Option<Hash> {
        let usable = |info: &&RouterInfo| {
            !skip.contains(&info.hash())
                // Floodfills have the NetDB to serve: Java I2P spares them three times in four.
                && (!exploratory || !info.is_floodfill() || random_below(4) == 0)
                && info.network().is_some()
                && self.can_be_hop(info, now)
                && !info.restrictions().iter().any(|it| restricted.contains(it))
        };
        let usable: Vec<&RouterInfo> = match only {
            Some(only) => only.iter().filter_map(|hash| self.routers.get(hash)).filter(usable).collect(),
            None => self.routers.values().filter(usable).collect(),
        };
        let proven = |info: &&&RouterInfo| self.proven(&info.hash());
        let good: Vec<&RouterInfo> = usable.iter().filter(proven).copied().collect();
        // Known good routers most of the time, but keep discovering others.
        let from = if good.len() >= ENOUGH_PROVEN && random_below(8) != 0 { good } else { usable };
        (!from.is_empty()).then(|| from[random_below(from.len())].hash())
    }

    /// Forgets routers whose date is too old, or too far ahead. If fewer than [`POOR`] would be
    /// left, it may well be our clock that is wrong, and only other routers can tell: those that
    /// can be dialed stay, the best dated first.
    fn drop_stale(&mut self, now: u64) {
        let mut stale: Vec<(bool, u64, Hash)> = (self.routers.iter())
            .filter(|(_, info)| !self.fresh(info, now))
            .map(|(hash, info)| (unreachable(info), info.published().abs_diff(now), *hash))
            .collect();
        stale.sort_unstable();
        let spared = POOR.saturating_sub(self.routers.len() - stale.len());
        for (at, (unreachable, _, hash)) in stale.iter().enumerate() {
            if *unreachable || at >= spared {
                self.routers.remove(hash);
            }
        }
    }

    /// Forgets stale routers.
    pub fn expire(&mut self, now: u64) {
        if self.routers.len() > POOR {
            self.drop_stale(now);
        }
        self.profiles.retain(|hash, profile| self.routers.contains_key(hash) || profile.resting(now));
        self.banned.retain(|_, until| *until > now);
    }

    /// Writes all routers into one file, each with its two-byte length, and what each router
    /// did for us into a file beside it with the extension `profiles`. Without any router, a file
    /// that is there stays as it is: what it holds is better than nothing.
    pub fn save(&self, path: &Path) -> Result<()> {
        if self.routers.is_empty() && path.exists() {
            return Ok(());
        }
        let mut out = Vec::new();
        for info in self.routers.values() {
            if let Ok(len) = u16::try_from(info.as_bytes().len()) {
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(info.as_bytes());
            }
        }
        write_whole(path, &out)?;
        // What routers did for us, as Java I2P keeps its profiles: after a restart we still
        // prefer those that served us and leave alone those that kept failing.
        let mut profiles = Vec::new();
        for (hash, profile) in &self.profiles {
            profiles.extend_from_slice(&hash.0);
            profiles.extend_from_slice(&profile.accepted.to_be_bytes());
            profiles.extend_from_slice(&profile.failures.to_be_bytes());
            profiles.extend_from_slice(&profile.failed_at.to_be_bytes());
        }
        write_whole(&path.with_extension(PROFILES), &profiles)
    }

    /// Reads what [`NetDb::save`] wrote, checking every signature again, and the profiles beside
    /// it. A damaged or missing file only means fewer routers.
    pub fn load(&mut self, path: &Path, now: u64) -> usize {
        let data = std::fs::read(path).unwrap_or_default();
        let mut reader = crate::wire::Reader::new(&data);
        let mut infos = Vec::new();
        while let Ok(raw) = reader.u16().and_then(|len| reader.bytes(usize::from(len))) {
            infos.extend(RouterInfo::parse(raw));
        }
        let kept = self.add_undated(infos, now);
        let profiles = std::fs::read(path.with_extension(PROFILES)).unwrap_or_default();
        for record in profiles.as_chunks::<PROFILE_LEN>().0 {
            let field = |at: usize| -> [u8; 4] { record[at..at + 4].try_into().unwrap_or_default() };
            let profile = Profile {
                accepted: u32::from_be_bytes(field(32)),
                failures: u32::from_be_bytes(field(36)),
                // A failure in the future would make it rest until then.
                failed_at: u64::from_be_bytes(record[40..].try_into().unwrap_or_default()).min(now),
            };
            self.profiles.insert(Hash(record[..32].try_into().unwrap_or_default()), profile);
        }
        kept
    }
}
