// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Verifying with hostile keys and signatures of every type.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::crypto::sign::SigType;
    let Some((kind, data)) = data.split_first() else { return };
    let Ok(kind) = SigType::from_code(u16::from(kind % 12)) else { return };
    // Pad to the right lengths, or the fuzzer only ever tests the length check.
    let mut data = data.to_vec();
    data.resize(kind.public_len() + kind.signature_len(), 0);
    let (public, signature) = data.split_at(kind.public_len());
    assert!(kind.verify(public, b"never signed", signature).is_err());
});
