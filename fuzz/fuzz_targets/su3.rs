// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Reseed files: the header up to the signature, and the ZIP inside.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    drop(i2p::reseed::verify_su3(data, 1_797_336_000));
    drop(i2p::reseed::unzip(data));
});
