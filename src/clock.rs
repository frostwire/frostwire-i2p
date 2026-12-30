// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Our clock, corrected by what the clocks of other routers say.
//!
//! I2P handshakes and tunnel builds fail when clocks differ by more than a minute or a few, so a
//! computer whose clock is wrong would get no links at all. Like Java I2P when it cannot reach a
//! time server, the router notes how far each router it dials is ahead of us. Once five have spoken
//! it shifts its own clock by the median, if more than half of them say about the same: liars
//! cannot move it unless they are the majority. A shift by more than a day takes ten routers. It
//! shifts only for ten seconds or more, then waits ten minutes before the next shift.
//!
//! Once routers have confirmed or corrected the clock, moving it again takes three quarters of the
//! last fifteen: whoever could turn the clock of one router would see which destinations turn theirs
//! with it. For the same reason the router asks only those it chose itself, never one that it dialed
//! because somebody named it.
//!
//! ```
//! use i2p::clock::Clock;
//! use i2p::data::Hash;
//!
//! let clock = Clock::new();
//! for n in 0..5 {
//!     clock.sample(Hash([n; 32]), 120);
//! }
//! assert_eq!(clock.offset_ms(), 120_000);
//! ```
#![expect(clippy::arithmetic_side_effects, reason = "Skews are clamped and the sample count is capped.")]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::data::Hash;

/// How many routers' samples are kept. Few, so that a clock that somebody sets wrong is outvoted
/// soon.
const MAX_SAMPLES: usize = 15;
/// How many routers must have spoken before we shift.
const MIN_SAMPLES: usize = 5;
/// How many before a shift by more than [`BIG_SHIFT`]. A wrong time zone needs less than that; an
/// empty battery, which sets a clock back by years, can wait for a few more routers.
const MIN_SAMPLES_BIG: usize = 10;
/// The largest shift that [`MIN_SAMPLES`] routers can make, in seconds.
const BIG_SHIFT: i64 = 86_400;
/// How far apart two routers that agree may be, in seconds. Routers refuse each other from 60 on.
const AGREE: i64 = 60;
/// The smallest shift worth making, in seconds.
const MIN_SHIFT: i64 = 10;
/// How long after a shift the next may come.
const BETWEEN_SHIFTS: Duration = Duration::from_mins(10);

/// What routers said about our clock.
#[derive(Debug)]
struct Samples {
    /// The latest skew of each router that spoke since the last shift.
    skews: VecDeque<(Hash, i64)>,
    /// When that shift was.
    shifted: Option<Instant>,
    /// Whether routers have confirmed or corrected the clock since we started.
    settled: bool,
}

/// The clock every router in this process reads: there is one system clock to correct.
///
/// ```
/// assert!(i2p::clock::SHARED.now_ms() > 1_700_000_000_000);
/// ```
pub static SHARED: Clock = Clock::new();

/// A clock that other routers correct. See the [module](self) docs.
///
/// ```
/// let clock = i2p::clock::Clock::new();
/// assert_eq!(clock.offset_ms(), 0); // Nobody has told it anything.
/// ```
#[derive(Debug)]
pub struct Clock {
    /// Milliseconds added to the system clock.
    offset: AtomicI64,
    /// What routers said since the last shift.
    samples: Mutex<Samples>,
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock {
    /// A clock that agrees with the system clock until routers say otherwise.
    ///
    /// ```
    /// assert_eq!(i2p::clock::Clock::new().offset_ms(), 0);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        let samples = Samples { skews: VecDeque::new(), shifted: None, settled: false };
        Self { offset: AtomicI64::new(0), samples: Mutex::new(samples) }
    }

    /// Milliseconds since the epoch, corrected.
    ///
    /// ```
    /// assert!(i2p::clock::Clock::new().now_ms() > 1_700_000_000_000);
    /// ```
    pub fn now_ms(&self) -> u64 {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let system = i64::try_from(since.as_millis()).unwrap_or(i64::MAX);
        u64::try_from(system.saturating_add(self.offset_ms())).unwrap_or(0)
    }

    /// How many milliseconds the clock is ahead of the system clock.
    ///
    /// ```
    /// assert_eq!(i2p::clock::Clock::new().offset_ms(), 0);
    /// ```
    pub fn offset_ms(&self) -> i64 {
        self.offset.load(Ordering::Relaxed)
    }

    /// Notes that `router`'s clock is `skew` seconds ahead of ours, as its handshake said, and
    /// shifts our clock if enough routers agree. A router counts once, with its latest word.
    ///
    /// ```
    /// let clock = i2p::clock::Clock::new();
    /// clock.sample(i2p::data::Hash([1; 32]), 300);
    /// assert_eq!(clock.offset_ms(), 0, "one router is not enough");
    /// ```
    pub fn sample(&self, router: Hash, skew: i64) {
        let mut guard = self.samples.lock().unwrap_or_else(PoisonError::into_inner);
        let Samples { skews: samples, shifted, settled } = &mut *guard;
        samples.retain(|(known, _)| *known != router);
        // On the wire a time has 32 bits, so no skew is larger.
        samples.push_back((router, skew.clamp(-i64::from(u32::MAX), i64::from(u32::MAX))));
        if samples.len() > MAX_SAMPLES {
            samples.pop_front();
        }
        if samples.len() < MIN_SAMPLES || shifted.is_some_and(|at| at.elapsed() < BETWEEN_SHIFTS) {
            return;
        }
        let mut skews: Vec<i64> = samples.iter().map(|(_, skew)| *skew).collect();
        skews.sort_unstable();
        let Some(median) = skews.get(skews.len() / 2).copied() else { return };
        let agree = skews.iter().filter(|skew| (*skew - median).abs() <= AGREE).count();
        if agree * 2 <= skews.len() {
            return;
        }
        if median.abs() < MIN_SHIFT {
            *settled = true;
            return;
        }
        let enough = if *settled {
            skews.len() >= MAX_SAMPLES && agree * 4 >= skews.len() * 3
        } else {
            median.abs() <= BIG_SHIFT || skews.len() >= MIN_SAMPLES_BIG
        };
        if enough {
            self.offset.fetch_add(median * 1000, Ordering::Relaxed);
            samples.clear();
            *shifted = Some(Instant::now());
            *settled = true;
        }
    }
}
