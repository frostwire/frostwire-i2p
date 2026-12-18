// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Requests to be a hop of a tunnel. The input is the plaintext of a record, sealed to our key, so
//! that the fuzzer reaches the parser behind the authentication.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    use i2p::crypto::{KeyPair, Noise};
    use i2p::data::Hash;
    use i2p::tunnel::hop::{answer, open_request};
    let ours = KeyPair::from_secret(&[7; 32]);
    let ephemeral = KeyPair::from_secret(&[9; 32]);
    let mut plain = data.to_vec();
    plain.resize(154, 0);
    let mut noise = Noise::new("Noise_N_25519_ChaChaPoly_SHA256", ours.public());
    noise.mix_hash(ephemeral.public());
    let Ok(shared) = ephemeral.dh(ours.public()) else { return };
    let key = noise.mix_key(&shared);
    let sealed = noise.seal(&key, 0, &plain);
    let us = Hash([1; 32]);
    let mut record = [0; 218];
    record[..16].copy_from_slice(&us.0[..16]);
    record[16..48].copy_from_slice(ephemeral.public());
    record[48..].copy_from_slice(&sealed);
    let mut records = [record, [2; 218]];
    if let Ok(request) = open_request(&us, &ours, &records) {
        answer(&request, &mut records, 30);
    }
});
