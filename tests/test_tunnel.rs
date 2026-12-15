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
