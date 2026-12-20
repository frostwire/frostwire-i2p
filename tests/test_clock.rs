// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The clock that other routers' clocks correct.
#![allow(clippy::unwrap_used)]

use i2p::clock::Clock;
use i2p::data::Hash;

fn router(n: u8) -> Hash {
    Hash([n; 32])
}

#[test]
fn test_the_clock_follows_most_routers_and_ignores_a_few_liars() {
    let clock = Clock::new();
    // Most routers say we are five minutes behind; one says an hour ahead, one an hour behind.
    clock.sample(router(1), 3600);
    clock.sample(router(2), -3600);
    for n in 3..10 {
        if n < 6 {
            assert_eq!(clock.offset_ms(), 0, "not before five routers spoke");
        }
        clock.sample(router(n), 300 + i64::from(n % 3) - 1);
    }
    let offset = clock.offset_ms();
    assert!((295_000..=305_000).contains(&offset), "{offset}");
    // Once corrected, the same routers agree with us, and the next change waits ten minutes.
    for n in 10..20 {
        clock.sample(router(n), 120);
    }
    assert_eq!(clock.offset_ms(), offset);
}

#[test]
fn test_small_differences_and_repeated_routers_do_not_move_the_clock() {
    let clock = Clock::new();
    for n in 0..10 {
        clock.sample(router(n), 4);
    }
    assert_eq!(clock.offset_ms(), 0, "under ten seconds is fine");
    let other = Clock::new();
    // One router saying it many times is one voice.
    for _ in 0..10 {
        other.sample(router(1), 900);
    }
    assert_eq!(other.offset_ms(), 0);
}
