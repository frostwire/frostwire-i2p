// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Tunnel building, layers and fragmentation, with hops written from the specification.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use common::{NOW, join};
use i2p::Error;
use i2p::crypto::{KeyPair, random};
use i2p::data::Hash;
use i2p::tunnel::build::{Build, Direction, Hop, MAX_RECORDS};
use i2p::tunnel::gateway::{Assembler, Delivery, MAX_MESSAGE, Packer};
use i2p::tunnel::layer::peel;

fn hops(count: usize) -> (Vec<KeyPair>, Vec<Hop>) {
    let pairs: Vec<_> = (0..count).map(|_| KeyPair::generate()).collect();
    let hops = pairs.iter().map(|pair| Hop { router: Hash(random()), key: *pair.public() }).collect();
    (pairs, hops)
}

#[test]
fn test_outbound_build_connects_the_hops_and_reads_their_answers() {
    for count in 1..=MAX_RECORDS {
        let (pairs, hops) = hops(count);
        let reply_gateway = Hash(random());
        let direction = Direction::Outbound { reply_gateway, reply_tunnel: 77 };
        let build = Build::new(&hops, direction, NOW).unwrap();
        assert_eq!(build.records.len(), count.max(4));
        let mut records = build.records.clone();
        let mut expected = build.first_tunnel;
        for (at, (pair, hop)) in pairs.iter().zip(&hops).enumerate() {
            let joined = join(hop.router, pair, &mut records, 0);
            assert_eq!(joined.receive_tunnel, expected);
            assert_eq!(joined.minutes, NOW / 60);
            expected = joined.next_tunnel;
            if at + 1 == count {
                assert_eq!((joined.flags, joined.next_router, joined.next_tunnel), (0x40, reply_gateway, 77));
                assert_eq!(joined.next_message, build.reply_id);
                assert_eq!(joined.garlic, build.reply_garlic);
            } else {
                assert_eq!((joined.flags, joined.next_router), (0, hops[at + 1].router));
                assert_ne!(joined.next_message, build.reply_id);
            }
        }
        assert_eq!(build.read_replies(&records).unwrap(), vec![true; count]);
    }
}

#[test]
fn test_inbound_build_keeps_our_record_intact_and_reports_who_refused() {
    let (pairs, hops) = hops(3);
    let us = Hash(random());
    let build = Build::new(&hops, Direction::Inbound { us, tunnel: 9 }, NOW).unwrap();
    let mut records = build.records.clone();
    for (at, (pair, hop)) in pairs.iter().zip(&hops).enumerate() {
        let joined = join(hop.router, pair, &mut records, if at == 1 { 30 } else { 0 });
        assert_eq!(joined.flags, if at == 0 { 0x80 } else { 0 });
        assert!(joined.garlic.is_none());
        if at == 2 {
            assert_eq!((joined.next_router, joined.next_tunnel), (us, 9));
            // The last hop must not be able to tell that nobody follows.
            assert!(records.iter().any(|record| record[..16] == us.0[..16]));
        }
    }
    assert_eq!(build.read_replies(&records).unwrap(), [true, false, true]);
    let ours = records.iter().position(|record| record[..16] == us.0[..16]).unwrap();
    records[ours][100] ^= 1;
    assert!(matches!(build.read_replies(&records), Err(Error::Crypto(_))));
}

#[test]
fn test_answers_that_were_tampered_with_or_cut_are_errors() {
    let (pairs, hops) = hops(2);
    let direction = Direction::Outbound { reply_gateway: Hash(random()), reply_tunnel: 1 };
    let build = Build::new(&hops, direction, NOW).unwrap();
    let mut records = build.records.clone();
    for (pair, hop) in pairs.iter().zip(&hops) {
        join(hop.router, pair, &mut records, 0);
    }
    assert!(build.read_replies(&records[1..]).is_err());
    for record in &mut records {
        record[60] ^= 1;
    }
    assert!(build.read_replies(&records).is_err());
    assert!(Build::new(&[], direction, NOW).is_err());
    let (_, many) = self::hops(MAX_RECORDS);
    assert!(Build::new(&many, Direction::Inbound { us: Hash(random()), tunnel: 1 }, NOW).is_err());
}

#[test]
fn test_layers_cancel_out_in_both_directions() {
    let (pairs, hops) = hops(3);
    let direction = Direction::Outbound { reply_gateway: Hash(random()), reply_tunnel: 1 };
    let build = Build::new(&hops, direction, NOW).unwrap();
    let mut records = build.records.clone();
    let theirs: Vec<_> =
        pairs.iter().zip(&hops).map(|(pair, hop)| join(hop.router, pair, &mut records, 0).layer).collect();
    let ours = build.into_layers();
    let original: [u8; 1024] = random();
    let mut cell = original;
    peel(&ours, &mut cell);
    for hop in &theirs {
        assert_ne!(cell, original);
        hop.encrypt(&mut cell);
    }
    assert_eq!(cell, original);
}

#[test]
fn test_messages_of_every_size_survive_fragmentation_in_any_order() {
    let sizes = [1, 100, 959, 960, 961, 1000, 1003, 1900, 5000, 20_000, MAX_MESSAGE];
    let deliveries = [Delivery::Local, Delivery::Router(Hash([7; 32])), Delivery::Tunnel(Hash([8; 32]), 12)];
    let mut packer = Packer::default();
    let mut expected = Vec::new();
    for (at, size) in sizes.into_iter().enumerate() {
        let message: Vec<u8> = (0..size).map(|byte| (byte % 251) as u8 ^ at as u8).collect();
        let delivery = deliveries[at % 3];
        packer.push(delivery, &message).unwrap();
        expected.push((delivery, message));
    }
    let mut cells = packer.finish();
    let total: usize = sizes.iter().sum();
    assert!(cells.len() <= total / 950 + 3, "{} cells", cells.len());
    cells.reverse();
    let mut assembler = Assembler::default();
    let mut got = Vec::new();
    for cell in &cells {
        got.extend(assembler.push(cell, 0).unwrap());
    }
    got.sort_by_key(|(_, message)| message.len());
    assert!(got == expected);
}

#[test]
fn test_packer_refuses_what_a_tunnel_cannot_carry() {
    let mut packer = Packer::default();
    assert!(packer.push(Delivery::Local, &[]).is_err());
    assert!(packer.push(Delivery::Local, &vec![0; MAX_MESSAGE + 1]).is_err());
    assert!(packer.finish().is_empty());
}

#[test]
fn test_assembler_rejects_bad_checksums_and_forgets_stale_fragments() {
    let mut packer = Packer::default();
    packer.push(Delivery::Local, &[5; 3000]).unwrap();
    let cells = packer.finish();
    let mut broken = cells[0];
    broken[1000] ^= 1;
    let mut assembler = Assembler::default();
    assert!(matches!(assembler.push(&broken, 0), Err(Error::Crypto(_))));
    assert!(assembler.push(&cells[0], 0).unwrap().is_empty());
    assert!(assembler.push(&cells[1], 0).unwrap().is_empty());
    // A minute later the start is gone, so the last piece completes nothing.
    for cell in &cells[2..] {
        assert!(assembler.push(cell, 60_000).unwrap().is_empty());
    }
    // A flood of first pieces cannot grow the table without bound, and later messages still pass.
    for _ in 0..1000 {
        let mut packer = Packer::default();
        packer.push(Delivery::Local, &[5; 3000]).unwrap();
        assembler.push(&packer.finish()[0], 60_000).unwrap();
    }
    let mut packer = Packer::default();
    packer.push(Delivery::Local, b"still alive").unwrap();
    assert_eq!(assembler.push(&packer.finish()[0], 60_000).unwrap()[0].1, b"still alive");
}

/// Seals a record of our own making to `pair`, as a creator would.
fn sealed_record(router: Hash, pair: &KeyPair, plain: &[u8]) -> [u8; 218] {
    use i2p::crypto::Noise;
    let mut noise = Noise::new("Noise_N_25519_ChaChaPoly_SHA256", pair.public());
    let ephemeral = KeyPair::generate();
    noise.mix_hash(ephemeral.public());
    let key = noise.mix_key(&ephemeral.dh(pair.public()).unwrap());
    let sealed = noise.seal(&key, 0, plain);
    let mut record = [0; 218];
    record[..16].copy_from_slice(&router.0[..16]);
    record[16..48].copy_from_slice(ephemeral.public());
    record[48..].copy_from_slice(&sealed);
    record
}

/// A record's plaintext: flags, layer encryption and the length of the options as given.
fn request_plain(flags: u8, layer: u8, options: u16) -> Vec<u8> {
    use i2p::wire::Put;
    let mut plain = Vec::new();
    plain.put_u32(5);
    plain.put_u32(6);
    plain.put(&[9; 32]);
    plain.put(&[flags, 0, 0, layer]);
    plain.put_u32(NOW / 60);
    plain.put_u32(600);
    plain.put_u32(42);
    plain.put_u16(options);
    plain.resize(154, 0);
    plain
}

#[test]
fn test_hops_read_what_the_creator_wrote_and_the_creator_reads_their_answers() {
    use i2p::tunnel::hop::{Role, answer, open_request};
    for (direction, roles) in [
        (
            Direction::Outbound { reply_gateway: Hash(random()), reply_tunnel: 3 },
            [Role::Participant, Role::Participant, Role::Endpoint],
        ),
        (
            Direction::Inbound { us: Hash(random()), tunnel: 4 },
            [Role::Gateway, Role::Participant, Role::Participant],
        ),
    ] {
        for refusing in [None, Some(1)] {
            let (pairs, hops) = hops(3);
            let build = Build::new(&hops, direction, NOW).unwrap();
            let mut records = build.records.clone();
            let mut receive = build.first_tunnel;
            for (at, (pair, hop)) in pairs.iter().zip(&hops).enumerate() {
                let request = open_request(&hop.router, pair, &records).unwrap();
                assert_eq!((request.role, request.receive_tunnel), (roles[at], receive));
                assert_eq!((request.minutes, request.lifetime), (NOW / 60, 600));
                assert_eq!(request.keys.garlic.is_some(), roles[at] == Role::Endpoint);
                receive = request.next_tunnel;
                answer(&request, &mut records, if refusing == Some(at) { 30 } else { 0 });
            }
            let joined = build.read_replies(&records).unwrap();
            let expected: Vec<bool> = (0..3).map(|at| refusing != Some(at)).collect();
            assert_eq!(joined, expected);
        }
    }
}

#[test]
fn test_options_travel_from_the_creator_to_each_hop_and_back_as_proposal_168_has_them() {
    use i2p::data::Mapping;
    use i2p::tunnel::hop::{answer_with, open_request};
    let (pairs, hops) = hops(3);
    let direction = Direction::Inbound { us: Hash(random()), tunnel: 4 };
    // Each hop sees only its own options: the gateway its limit, the others what they are asked.
    let asked = [Mapping::of(&[("l", "25")]), Mapping::of(&[("m", "8"), ("r", "16")]), Mapping::default()];
    let build = Build::with_options(&hops, direction, NOW, &asked).unwrap();
    let mut records = build.records.clone();
    for (at, (pair, hop)) in pairs.iter().zip(&hops).enumerate() {
        let request = open_request(&hop.router, pair, &records).unwrap();
        assert_eq!(request.options, asked[at], "hop {at}");
        let granted =
            if at == 2 { Mapping::default() } else { Mapping::of(&[("b", &(10 + at).to_string())]) };
        answer_with(&request, &mut records, 0, &granted);
    }
    let answers = build.read_answers(&records).unwrap();
    let granted: Vec<_> = answers.iter().map(|answer| answer.options.get("b")).collect();
    assert_eq!(granted, [Some("10"), Some("11"), None]);
    assert!(answers.iter().all(|answer| answer.code == 0 && answer.joined()));
    // Options that do not fit in a record are an error, not a cut mapping.
    let long = "x".repeat(200);
    let too_long = [Mapping::of(&[("m", &long)])];
    assert!(Build::with_options(&hops[..1], direction, NOW, &too_long).is_err());
}

#[test]
fn test_hops_reject_records_that_break_the_rules() {
    use i2p::tunnel::hop::{Role, open_request};
    let (pair, us) = (KeyPair::generate(), Hash(random()));
    let read = |plain: &[u8]| open_request(&us, &pair, &[sealed_record(us, &pair, plain)]);
    let gateway = read(&request_plain(0x80, 0, 0)).unwrap();
    assert_eq!((gateway.role, gateway.next_router, gateway.next_message), (Role::Gateway, Hash([9; 32]), 42));
    assert!(matches!(read(&request_plain(0xc0, 0, 0)), Err(Error::Invalid(_))));
    assert!(matches!(read(&request_plain(0, 1, 0)), Err(Error::Unsupported(_))));
    assert!(read(&request_plain(0, 0, 0xffff)).is_err(), "options longer than the record");
    // Not for us, or not for our key.
    assert!(
        open_request(&Hash(random()), &pair, &[sealed_record(us, &pair, &request_plain(0, 0, 0))]).is_err()
    );
    let other = KeyPair::generate();
    assert!(open_request(&us, &other, &[sealed_record(us, &pair, &request_plain(0, 0, 0))]).is_err());
}

#[test]
fn test_emissary_deadline_must_match_the_build_minute() {
    use i2p::tunnel::hop::valid_duration;
    let minutes = NOW / 60;
    let start = minutes * 60;
    for field in [1, 600, start + 10, start + 69] {
        assert!(valid_duration(minutes, field));
    }
    for field in [0, 601, start - 1, start + 9, start + 70, u32::MAX] {
        assert!(!valid_duration(minutes, field));
    }
    assert!(!valid_duration(u32::MAX, u32::MAX));
}
