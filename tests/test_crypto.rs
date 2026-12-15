// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Signatures of every kind the network uses, checked against other implementations.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use i2p::crypto::sign::{SigType, Signer};
use i2p::crypto::{chacha20_xor, random, random_below};

/// Made with OpenSSL over I2P's DSA group.
const DSA_PUBLIC: &str = "5543abc47e23bba392cb9b7a6b5e335d7673b63a9f0793108e8a24fdd0e31075534adaff9c50b6d6d1740f7d01ee55ae\
    4e385a2f8bc7b4356638f238c0d49ba1124ac6f6cc3ab696e54508f712bc2dee99823c4da1ec5a7db27aa541c1d6b6f8\
    6896cf4922cceaea2f2d438301084b9ffd498b5951000a992a4512b537538073";
const DSA_SIGNATURE: &str =
    "98f9696491da733b233d642d7ebf5430f8006e6f60d7e2bee7f31cadcf78131bbdd4468864be5da5";
const DSA_MESSAGE: &[u8] = b"signed with the old algorithm";

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

/// Regression: the first DSA destination that the live network sent us panicked the router, because
/// the group's 160-bit order does not fill whole limbs.
#[test]
fn test_dsa_signatures_of_old_destinations_verify_without_panicking() {
    let (public, signature) = (hex(DSA_PUBLIC), hex(DSA_SIGNATURE));
    SigType::DsaSha1.verify(&public, DSA_MESSAGE, &signature).unwrap();
    assert!(SigType::DsaSha1.verify(&public, b"something else", &signature).is_err());
}

#[test]
fn test_hostile_keys_and_signatures_are_errors_for_every_type() {
    for kind in (0..=11).filter_map(|code| SigType::from_code(code).ok()) {
        let (public, signature) = (kind.public_len(), kind.signature_len());
        for fill in [0, 1, 0x7f, 0xff] {
            assert!(kind.verify(&vec![fill; public], b"x", &vec![fill; signature]).is_err(), "{kind:?}");
        }
        for _ in 0..20 {
            let noise: [u8; 1024] = random();
            assert!(kind.verify(&noise[..public], b"x", &noise[512..][..signature]).is_err(), "{kind:?}");
        }
        assert!(kind.verify(&[], b"x", &vec![0; signature]).is_err());
        assert!(kind.verify(&vec![0; public], b"x", &[]).is_err());
    }
}

#[test]
fn test_ed25519_signs_and_verifies() {
    let signer = Signer::generate();
    let signature = signer.sign(b"hello");
    SigType::Ed25519.verify(&signer.public(), b"hello", &signature).unwrap();
    assert!(SigType::Ed25519.verify(&signer.public(), b"hullo", &signature).is_err());
    assert_eq!(Signer::from_seed(&signer.seed()).public(), signer.public());
}

/// RFC 8439, section 2.4.2, with a nonce whose first word is zero as I2P uses it: the first block
/// must be number 1, because block 0 makes the Poly1305 key.
#[test]
fn test_chacha20_starts_at_block_one() {
    let (key, counter) = (random(), u64::try_from(random_below(8)).unwrap());
    let sealed = i2p::crypto::seal(&key, counter, &[], &[7; 100]);
    let mut plain = [7; 100];
    chacha20_xor(&key, counter, &mut plain);
    assert_eq!(sealed[..100], plain);
}

#[test]
fn test_signature_types_keep_their_numbers() {
    for code in 0..40 {
        match SigType::from_code(code) {
            Ok(kind) => assert_eq!(kind.code(), code),
            Err(_) => assert!(matches!(code, 8..=10 | 12..), "{code}"),
        }
    }
}
