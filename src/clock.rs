// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Our clock, corrected by what the clocks of other routers say.
//!
//! I2P handshakes and tunnel builds fail when clocks differ by more than a minute or a few, so a
//! computer whose clock is wrong would get no links at all. Like Java I2P when it cannot reach a
//! time server, the router notes how far each router it dials is
//! ahead of us, and once five have spoken shifts its own clock by the mean of the middle half of
//! them, so that a few liars cannot move it. It shifts only for ten seconds or more, then waits ten
//! minutes before the next shift.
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

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::data::Hash;

/// How many routers' samples are kept.
const MAX_SAMPLES: usize = 64;
/// How many routers must have spoken before we shift.
const MIN_SAMPLES: usize = 5;
/// The smallest shift worth making, in seconds.
const MIN_SHIFT: i64 = 10;
/// How long after a shift the next may come.
const BETWEEN_SHIFTS: Duration = Duration::from_mins(10);

/// The latest skew of each router that spoke since the last shift, and when that shift was.
type Samples = (VecDeque<(Hash, i64)>, Option<Instant>);

/// The clock every router in this process reads: there is one system clock to correct.
///
/// ```
/// assert!(i2p::clock::SHARED.now_ms() > 1_700_000_000_000);
/// ```
pub static SHARED: Clock = Clock::new();

/// A clock that other routers correct. See the [module](self) docs.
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
        Self { offset: AtomicI64::new(0), samples: Mutex::new((VecDeque::new(), None)) }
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
        let (samples, shifted) = &mut *guard;
        samples.retain(|(known, _)| *known != router);
        samples.push_back((router, skew));
        if samples.len() > MAX_SAMPLES {
            samples.pop_front();
        }
        if samples.len() < MIN_SAMPLES || shifted.is_some_and(|at| at.elapsed() < BETWEEN_SHIFTS) {
            return;
        }
        let mut skews: Vec<i64> = samples.iter().map(|(_, skew)| *skew).collect();
        skews.sort_unstable();
        let cut = skews.len() / 4;
        let middle = &skews[cut..skews.len() - cut];
        let mean = middle.iter().sum::<i64>() / i64::try_from(middle.len()).unwrap_or(1);
        if mean.abs() >= MIN_SHIFT {
            self.offset.fetch_add(mean * 1000, Ordering::Relaxed);
            samples.clear();
            *shifted = Some(Instant::now());
        }
    }
}
