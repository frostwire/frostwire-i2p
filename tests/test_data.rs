// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Encodings, identities, router infos, lease sets, I2NP messages, the NetDB and reseed files.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::collections::HashSet;

use common::net::describe;
use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Destination, Hash, Keys, Lease, LeaseSet, Mapping, RouterInfo};
use i2p::encoding::{base32_decode, base32_encode, base64_decode, base64_encode};
use i2p::i2np::{Body, Entry, Lookup, LookupKind, Message, Store, gunzip, gzip, unpack_router};
use i2p::netdb::{NetDb, routing_key, utc_date};
use i2p::reseed::{fetch, reseed_from, unzip, verify_su3, verify_su3_with};

const NOW: u32 = common::NOW;
const NOW_MS: u64 = NOW as u64 * 1000;

/// Every cut of a structure must be an error, never a panic.
fn cuts_fail<T>(raw: &[u8], parse: impl Fn(&[u8]) -> i2p::Result<T>) {
    for len in 0..raw.len() {
        assert!(parse(&raw[..len]).is_err(), "{len} of {} bytes", raw.len());
    }
}

#[test]
fn test_base64_and_base32_round_trip_and_reject_garbage() {
    for len in 0..70 {
        let data = &random::<70>()[..len];
        assert_eq!(base64_decode(&base64_encode(data)).unwrap(), data);
        assert_eq!(base32_decode(&base32_encode(data)).unwrap(), data);
    }
    assert_eq!(base64_encode(&[0xff, 0xff, 0xfe]), "~~~-");
    for bad in ["a", "ab=c", "+/==", "é"] {
        assert!(base64_decode(bad).is_err(), "{bad}");
    }
    assert!(base32_decode("a1").is_err());
    assert!(Hash::from_b32("short.b32.i2p").is_err());
    assert!(Hash::from_b32(&format!("{}.b32.i2p", "a".repeat(56))).is_err());
    assert!(Hash::from_b32("example.i2p").is_err());
}

#[test]
fn test_private_keys_survive_saving_and_damage_is_noticed() {
    for keys in [Keys::destination(), Keys::router()] {
        let saved = keys.to_bytes();
        let same = Keys::from_bytes(&saved).unwrap();
        assert_eq!(same.public(), keys.public());
        keys.public().verify(b"x", &same.sign(b"x")).unwrap();
        cuts_fail(&saved, Keys::from_bytes);
        let mut other = saved.to_vec();
        *other.last_mut().unwrap() ^= 1;
        assert!(Keys::from_bytes(&other).is_err(), "a key that does not fit its public half");
    }
    let destination = Keys::destination();
    cuts_fail(destination.public().as_bytes(), Destination::from_bytes);
}

#[test]
fn test_router_infos_parse_only_whole_and_signed() {
    let keys = Keys::router();
    let info = describe(&keys, 3, "XfR");
    assert!(info.is_floodfill() && info.has_cap('X') && !info.has_cap('U'));
    assert_eq!((info.version(), info.network()), ((0, 9, 71), Some([4, 11, 3, 0, 0])));
    cuts_fail(info.as_bytes(), RouterInfo::parse);
    for at in (0..info.as_bytes().len()).step_by(7) {
        let mut broken = info.as_bytes().to_vec();
        broken[at] ^= 0x10;
        assert!(RouterInfo::parse(&broken).is_err(), "byte {at}");
    }
    assert!(RouterInfo::parse(&[info.as_bytes(), &[0]].concat()).is_err());
}

#[test]
fn test_router_infos_cannot_point_us_at_private_networks() {
    let key = base64_encode(&[9; 32]);
    let iv = base64_encode(&[9; 16]);
    let address = |host: &str, port: &str| Address {
        cost: 1,
        style: "NTCP2".into(),
        options: Mapping::of(&[("host", host), ("port", port), ("s", &key), ("i", &iv), ("v", "2")]),
    };
    assert!(address("9.8.7.6", "80").dialable_ntcp2());
    for host in [
        "127.0.0.1",
        "10.1.1.1",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "100.64.0.1",
        "198.18.0.1",
        "::1",
        "2001:db8::1",
        "example.com",
    ] {
        assert!(!address(host, "80").dialable_ntcp2(), "{host}");
    }
    assert!(!address("9.8.7.6", "0").dialable_ntcp2());
    assert!(!address("9.8.7.6", "70000").dialable_ntcp2());
}

#[test]
fn test_lease_sets_parse_only_whole_and_signed() {
    let (keys, encryption) = (Keys::destination(), KeyPair::generate());
    let leases: Vec<Lease> =
        (0..3).map(|at| Lease { gateway: Hash(random()), tunnel: at + 1, expires: NOW + 500 + at }).collect();
    let set = LeaseSet::create(&keys, encryption.public(), &leases, NOW).unwrap();
    let read = LeaseSet::parse(set.as_bytes(), NOW).unwrap();
    assert_eq!((read.leases, read.x25519), (leases, Some(*encryption.public())));
    assert_eq!((read.published, read.expires, read.destination.hash()), (NOW, NOW + 502, set.hash()));
    cuts_fail(set.as_bytes(), |raw| LeaseSet::parse(raw, NOW));
    for at in 0..set.as_bytes().len() {
        let mut broken = set.as_bytes().to_vec();
        broken[at] ^= 1;
        assert!(LeaseSet::parse(&broken, NOW).is_err(), "byte {at}");
    }
}

#[test]
fn test_every_message_survives_both_headers() {
    let info = describe(&Keys::router(), 1, "R");
    let hash = || Hash(random());
    let lookup = |kind, encrypt, tunnel| {
        Body::Lookup(Lookup {
            key: hash(),
            reply_to: (hash(), tunnel),
            kind,
            excluded: vec![hash(); 3],
            encrypt,
        })
    };
    let bodies = vec![
        Body::Store(Store::router(&info, Some((7, 8, hash()))).unwrap()),
        Body::Store(Store { key: hash(), reply: None, entry: Entry::LeaseSet(vec![1, 2, 3]) }),
        lookup(LookupKind::LeaseSet, Some((random(), random())), Some(5)),
        lookup(LookupKind::Router, None, None),
        lookup(LookupKind::Explore, None, Some(1)),
        lookup(LookupKind::Any, None, None),
        Body::SearchReply { key: hash(), peers: vec![hash(), hash()], from: hash() },
        Body::DeliveryStatus { id: 9, time: NOW_MS },
        Body::Garlic(vec![1; 100]),
        Body::TunnelData { tunnel: 4, data: Box::new(random()) },
        Body::TunnelGateway { tunnel: 4, inner: vec![9; 50] },
        Body::Data(vec![3; 10]),
        Body::ShortBuild(vec![random(); 4]),
        Body::BuildReply(vec![random(); 5]),
    ];
    for body in bodies {
        let message = Message::new(NOW_MS, body);
        let standard = message.to_standard();
        let short = message.to_short();
        let read = Message::from_standard(&standard).unwrap();
        assert_eq!((read.id, read.expires), (message.id, NOW_MS));
        assert_eq!(read.to_standard(), standard);
        assert_eq!(Message::from_short(&short).unwrap().to_short(), short);
        cuts_fail(&standard, Message::from_standard);
        // The short header has no checksum: here the payload's own parser must notice.
        if !matches!(&message.body, Body::Store(Store { entry: Entry::LeaseSet(_), .. })) {
            cuts_fail(&short, Message::from_short);
        }
        let mut broken = standard.clone();
        // The checksum itself: it is one byte, so damage elsewhere passes once in 256 times.
        broken[15] ^= 1;
        assert!(Message::from_standard(&broken).is_err(), "the checksum");
    }
    assert!(matches!(Message::from_short(&[99, 0, 0, 0, 1, 0, 0, 0, 1]).unwrap().body, Body::Other(99)));
}

#[test]
fn test_compressed_router_infos_have_a_size_limit() {
    let info = describe(&Keys::router(), 1, "R");
    assert_eq!(unpack_router(&gzip(info.as_bytes()).unwrap()).unwrap().hash(), info.hash());
    let bomb = gzip(&vec![0; 1_000_000]).unwrap();
    assert!(unpack_router(&bomb).is_err());
    assert!(gunzip(&bomb, 1_000_000).is_ok() && gunzip(&bomb, 999_999).is_err());
    assert!(gunzip(b"not gzip", 10).is_err());
}

#[test]
fn test_routing_keys_change_at_midnight_utc() {
    assert_eq!(utc_date(0), "19700101");
    assert_eq!(utc_date(NOW_MS), "20261215");
    assert_eq!(utc_date(951_782_400_000), "20000229");
    assert_eq!(utc_date(1_709_251_199_999), "20240229");
    assert_eq!(utc_date(1_709_251_200_000), "20240301");
    let key = Hash([1; 32]);
    assert_eq!(routing_key(&key, NOW_MS), routing_key(&key, NOW_MS + 1));
    assert_ne!(routing_key(&key, NOW_MS), routing_key(&key, NOW_MS + 86_400_000));
}

#[test]
fn test_netdb_keeps_only_current_routers_of_this_network() {
    let us = Hash([0; 32]);
    let mut netdb = NetDb::new(us);
    let keys = Keys::router();
    let make = |published: u64, network: &str| {
        let options = Mapping::of(&[("netId", network), ("caps", "R"), ("router.version", "0.9.71")]);
        RouterInfo::create(&keys, published, &[], &options).unwrap()
    };
    let mut stranger = NetDb::new(us);
    assert!(!stranger.add(make(NOW_MS, "3"), NOW_MS), "another network");
    assert!(!stranger.add(make(NOW_MS + 600_000, "2"), NOW_MS), "from the future, and banned for it");
    assert!(!netdb.add(make(NOW_MS - 20 * 86_400_000, "2"), NOW_MS), "from the past");
    assert!(netdb.is_empty());
    assert!(netdb.add(make(NOW_MS - 1000, "2"), NOW_MS));
    assert!(!netdb.add(make(NOW_MS - 2000, "2"), NOW_MS), "older than what we have");
    assert!(netdb.add(make(NOW_MS, "2"), NOW_MS));
    assert_eq!((netdb.len(), netdb.floodfills()), (1, 0));
    let mut own = NetDb::new(keys.public().hash());
    assert!(!own.add(make(NOW_MS, "2"), NOW_MS), "ourselves");
}

#[test]
fn test_netdb_survives_saving_and_a_damaged_file_costs_only_routers() {
    let mut netdb = NetDb::default();
    for number in 0..20 {
        netdb.add(describe(&Keys::router(), number, "XfR"), NOW_MS);
    }
    let path = std::env::temp_dir().join(format!("i2p-netdb-{}", std::process::id()));
    netdb.save(&path).unwrap();
    assert_eq!(NetDb::default().load(&path, NOW_MS), 20);
    let mut raw = std::fs::read(&path).unwrap();
    raw[500] ^= 1;
    raw.truncate(raw.len() - 10);
    std::fs::write(&path, raw).unwrap();
    assert_eq!(NetDb::default().load(&path, NOW_MS), 18);
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(path.with_extension("profiles")).unwrap();
    assert_eq!(NetDb::default().load(&path, NOW_MS), 0);
    let target = Hash([5; 32]);
    let near = netdb.closest_floodfills(&target, 5, &HashSet::new(), NOW_MS);
    let key = routing_key(&target, NOW_MS);
    assert!(near.is_sorted_by_key(|hash| key.distance(hash)) && near.len() == 5);
    let skip = HashSet::from([near[0]]);
    assert_eq!(netdb.closest_floodfills(&target, 4, &skip, NOW_MS), near[1..]);
    netdb.failed(&near[0], NOW_MS);
    assert_eq!(netdb.closest_floodfills(&target, 4, &HashSet::new(), NOW_MS), near[1..], "it rests");
    assert_eq!(netdb.closest_floodfills(&target, 5, &HashSet::new(), NOW_MS + 3_600_000), near);
}

/// Made by tests/data/README.md's recipe: Python wrote it and OpenSSL signed it.
const SU3: &[u8] = include_bytes!("data/reseed.su3");
static MODULUS: &[u8] = include_bytes!("data/reseed.n");

#[test]
fn test_reseed_files_are_used_only_if_a_known_signer_vouches_for_them() {
    let now = u64::from(NOW);
    let known = |until| move |id: &str| (id == "test@example.i2p").then_some((MODULUS, until));
    let files = unzip(verify_su3_with(SU3, now, known(now)).unwrap()).unwrap();
    // The bomb and the bzip2 entry are left out.
    assert_eq!(files, [b"first ".repeat(100), b"second".to_vec()]);
    assert!(verify_su3_with(SU3, now, known(now - 1)).is_err(), "expired certificate");
    assert!(verify_su3(SU3, now).is_err(), "unknown signer");
    cuts_fail(SU3, |raw| verify_su3_with(raw, now, known(now)).map(<[u8]>::len));
    for at in [7, 9, 26, 27, 45, 70, 200, SU3.len() - 1] {
        let mut broken = SU3.to_vec();
        broken[at] ^= 1;
        assert!(verify_su3_with(&broken, now, known(now)).is_err(), "byte {at}");
    }
    assert!(unzip(b"no archive").is_err());
}

#[test]
fn test_reseeding_asks_host_after_host_until_it_has_enough() {
    let hosts = ["a", "b", "c", "d"];
    let info = |number| describe(&Keys::router(), number, "XfR");
    let refuse = |_: &str| Err(i2p::Error::Timeout);
    // All fail: the last error, after as many tries as allowed.
    let mut log = Vec::new();
    assert!(matches!(reseed_from(&hosts, 9, 3, refuse, |line| log.push(line)), Err(i2p::Error::Timeout)));
    assert!(log.len() == 3 && log[0].contains("failed: timed out"), "{log:?}");
    assert!(reseed_from(&[], 9, 3, refuse, |_| {}).is_err());
    // One fails, two bring a router each, and then it is enough.
    let mut asked = HashSet::new();
    let ask = |host: &str| {
        assert!(asked.insert(host.to_owned()), "no host twice");
        if asked.len() == 1 { Err(i2p::Error::Timeout) } else { Ok(vec![info(asked.len())]) }
    };
    assert_eq!(reseed_from(&hosts, 2, 4, ask, |_| {}).unwrap().len(), 2);
    assert_eq!(asked.len(), 3);
}

#[test]
fn test_reseed_files_come_over_https_only() {
    assert!(fetch("http://127.0.0.1:1/").is_err());
    assert!(fetch("https://127.0.0.1:1/").is_err(), "nobody listens");
    // Somebody who hangs up, but hears the start of a TLS handshake first.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut start = [0; 3];
        std::io::Read::read_exact(&mut listener.accept().unwrap().0, &mut start).unwrap();
        start
    });
    assert!(fetch(&format!("https://{at}/")).is_err());
    assert_eq!(server.join().unwrap(), [0x16, 3, 1]);
    assert!(i2p::reseed::read_su3(SU3, u64::from(NOW)).is_err(), "the test signer is not a real one");
}

/// A message of a type with a payload, as it comes over a link.
fn short(kind: u8, payload: &[u8]) -> i2p::Result<Message> {
    Message::from_short(&[&[kind, 0, 0, 0, 1, 0, 0, 0, 1], payload].concat())
}

#[test]
fn test_payloads_that_break_the_rules_are_errors() {
    let (lookup, short_build, reply) = (2, 25, 26);
    for kind in [short_build, reply] {
        assert!(short(kind, &[0]).is_err(), "no records");
        assert!(short(kind, &[&[9][..], &[0; 9 * 218]].concat()).is_err(), "more than eight");
    }
    let ask = |flags: u8, rest: &[u8]| short(lookup, &[&[1; 64][..], &[flags], rest].concat());
    assert!(ask(0, &[0, 0]).is_ok());
    assert!(ask(0, &[0xff; 2_000]).is_err(), "too many excluded peers");
    assert!(ask(0x02, &[0; 100]).is_err(), "reply encryption we do not know");
    assert!(ask(0x10, &[&[0; 34][..], &[2], &[0; 64]].concat()).is_err(), "two reply tags");
    let store = |kind: u8| short(1, &[&[1; 32][..], &[kind], &[0; 4]].concat()).unwrap();
    assert!(matches!(store(5).body, Body::Store(Store { entry: Entry::Other(5), .. })));
}

#[test]
fn test_mappings_parse_only_as_pairs() {
    let read = |body: &[u8]| {
        let raw = [&(body.len() as u16).to_be_bytes()[..], body].concat();
        Mapping::read(&mut i2p::wire::Reader::new(&raw))
    };
    let whole = b"\x01a=\x01b;\x01c=\x00;";
    let mapping = read(whole).unwrap();
    assert_eq!((mapping.get("a"), mapping.get("c"), mapping.get("d")), (Some("b"), Some(""), None));
    for len in 0..whole.len() {
        assert_eq!(read(&whole[..len]).is_ok(), len == 0 || len == 6, "{len} bytes");
    }
    assert!(read(b"\x01a:\x01b;").is_err() && read(b"\x01a=\x01b,").is_err());
    assert!(read(b"\x01\xff=\x01b;").is_err(), "not UTF-8");
}

#[test]
fn test_addresses_need_whole_keys() {
    let address = |s: &str, i: &str| Address {
        cost: 1,
        style: "NTCP2".into(),
        options: Mapping::of(&[("host", "9.8.7.6"), ("port", "80"), ("s", s), ("i", i), ("v", "2")]),
    };
    let (key, iv) = (base64_encode(&[9; 32]), base64_encode(&[9; 16]));
    assert!(address(&key, &iv).dialable_ntcp2());
    for (s, i) in [(&*iv, &*iv), (&key, &key), ("?", &iv), (&key, "?"), ("", "")] {
        assert!(!address(s, i).dialable_ntcp2(), "{s} {i}");
    }
    let bare = Address { cost: 1, style: "NTCP2".into(), options: Mapping::default() };
    assert!(bare.socket().is_none() && bare.static_key().is_none() && bare.iv().is_none());
}

#[test]
fn test_netdb_picks_routers_at_random_among_those_wanted_and_not_resting() {
    let mut netdb = NetDb::default();
    for number in 0..20 {
        netdb.add(describe(&Keys::router(), number, if number % 2 == 0 { "XfR" } else { "LR" }), NOW_MS);
    }
    let floodfill = |info: &RouterInfo| info.is_floodfill();
    let picked = netdb.pick(4, NOW_MS, floodfill);
    assert_eq!(picked.len(), 4);
    assert_eq!(picked.iter().collect::<HashSet<_>>().len(), 4, "no repeats");
    assert!(picked.iter().all(|hash| netdb.get(hash).is_some_and(RouterInfo::is_floodfill)));
    assert_eq!(netdb.pick(50, NOW_MS, floodfill).len(), 10, "all there are");
    netdb.failed(&picked[0], NOW_MS);
    assert!(!netdb.pick(50, NOW_MS, floodfill).contains(&picked[0]), "it rests");
    assert!(netdb.pick(5, NOW_MS, |_| false).is_empty());
}

#[test]
fn test_router_infos_offer_ipv6_addresses_only_to_routers_that_talk_ipv6() {
    let keys = Keys::router();
    let (s, i) = (base64_encode(&random::<32>()), base64_encode(&random::<32>()));
    let iv = base64_encode(&random::<16>());
    let address = |style: &str, host: &str, port: &str| {
        let key = if style == "SSU2" { &i } else { &iv };
        let options = [("host", host), ("port", port), ("s", &*s), ("i", &**key), ("v", "2")];
        Address { cost: 10, style: style.into(), options: Mapping::of(&options) }
    };
    let options = Mapping::of(&[("caps", "R"), ("netId", "2"), ("router.version", "0.9.71")]);
    // IPv6 listed first: IPv4 is still preferred.
    let both = [address("SSU2", "2a00::1", "9001"), address("SSU2", "11.1.1.1", "9001")];
    let info = RouterInfo::create(&keys, NOW_MS, &both, &options).unwrap();
    assert!(info.ssu2_on(true).unwrap().socket().unwrap().is_ipv4());
    assert_eq!(info.network(), Some([4, 11, 1, 0, 0]));
    let only6 = [address("SSU2", "2a00:1234::1", "9001"), address("NTCP2", "2a00:1234::1", "9002")];
    let info = RouterInfo::create(&keys, NOW_MS, &only6, &options).unwrap();
    assert!(!info.dialable() && info.dialable_on(true) && !info.reachable() && info.reachable_on(true));
    assert!(info.ssu2().is_none() && info.ntcp2().is_none());
    assert_eq!(info.ntcp2_on(true).unwrap().socket().unwrap().port(), 9002);
    assert_eq!(info.network(), Some([6, 0x2a, 0, 0x12, 0x34]), "a /32");
    let local = [address("SSU2", "fd00::1", "9001")];
    assert!(!RouterInfo::create(&keys, NOW_MS, &local, &options).unwrap().dialable_on(true), "not public");
}

#[test]
fn test_netdb_drops_router_infos_that_java_i2p_drops() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    let later = NOW_MS + 55 * 60_000;
    // Over 54 minutes old: one that says nobody can dial it, or has no address, is of no use.
    assert!(!netdb.add(describe(&Keys::router(), 1, "LU"), later), "firewalled");
    assert!(netdb.add(describe(&Keys::router(), 2, "LR"), later));
    let options = Mapping::of(&[("netId", "2"), ("caps", "LR"), ("router.version", "0.9.71")]);
    let bare = RouterInfo::create(&Keys::router(), NOW_MS, &[], &options).unwrap();
    assert!(!netdb.add(bare.clone(), later), "no address");
    assert!(netdb.add(bare, NOW_MS + 1000));
    // An NTCP2 address whose IV is not 16 bytes is broken, however new.
    let key = base64_encode(KeyPair::generate().public());
    let iv = base64_encode(&[7; 8]);
    let options_a =
        [("host", "11.1.7.7"), ("port", "9999"), ("s", key.as_str()), ("i", iv.as_str()), ("v", "2")];
    let broken = Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options_a) };
    let info = RouterInfo::create(&Keys::router(), NOW_MS, &[broken], &options).unwrap();
    assert!(!netdb.add(info, NOW_MS + 1000), "bad IV");
}

#[test]
fn test_netdb_keeps_router_infos_for_less_long_the_more_it_knows() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    netdb.set_started(NOW_MS - 2 * 3_600_000);
    for number in 0..1000 {
        assert!(netdb.add(describe(&Keys::router(), number, "PR"), NOW_MS));
    }
    // As in Java I2P: 1 h + 26 h x 90 / (known + 1), about 3 h 20 min here.
    let hours = |count: u64| NOW_MS + count * 3_600_000;
    assert!(netdb.add(describe(&Keys::router(), 1001, "PR"), hours(3)));
    assert!(!netdb.add(describe(&Keys::router(), 1002, "PR"), hours(4)));
    // Over 75 minutes old with no NTCP2 address and no introducers: gone too.
    let intro = base64_encode(&[3; 32]);
    let key = base64_encode(KeyPair::generate().public());
    let udp =
        [("host", "11.2.7.7"), ("port", "9999"), ("s", key.as_str()), ("i", intro.as_str()), ("v", "2")];
    let udp = Address { cost: 8, style: "SSU2".into(), options: Mapping::of(&udp) };
    let options = Mapping::of(&[("netId", "2"), ("caps", "PR"), ("router.version", "0.9.71")]);
    let udp_only = RouterInfo::create(&Keys::router(), NOW_MS, &[udp], &options).unwrap();
    assert!(!netdb.add(udp_only.clone(), NOW_MS + 76 * 60_000));
    assert!(netdb.add(udp_only, NOW_MS + 74 * 60_000));
}

#[test]
fn test_a_full_netdb_makes_room_for_newer_routers() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    let mut number = 0;
    while netdb.add(describe(&Keys::router(), number, "PR"), NOW_MS) {
        number += 1;
    }
    let full = netdb.len();
    assert_eq!(full, 4000, "beyond 5000 routers, Java I2P drops router infos after an hour");
    let options = Mapping::of(&[("netId", "2"), ("caps", "PR"), ("router.version", "0.9.71")]);
    let newer = describe(&Keys::router(), number + 1, "PR");
    let newer = RouterInfo::create(&Keys::router(), NOW_MS + 1000, newer.addresses(), &options).unwrap();
    assert!(netdb.add(newer, NOW_MS + 1000));
    assert_eq!(netdb.len(), full);
}

#[test]
fn test_a_tunnel_takes_no_two_routers_that_java_i2p_keeps_apart() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    let make = |hosts: &[&str], port: &str, family: Option<&str>| {
        let addresses: Vec<Address> = hosts
            .iter()
            .map(|host| {
                let key = base64_encode(KeyPair::generate().public());
                let iv = base64_encode(&[7; 16]);
                let options =
                    [("host", *host), ("port", port), ("s", key.as_str()), ("i", iv.as_str()), ("v", "2")];
                Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) }
            })
            .collect();
        let mut options = vec![("netId", "2"), ("caps", "PR"), ("router.version", "0.9.71")];
        options.extend(family.map(|family| ("family", family)));
        RouterInfo::create(&Keys::router(), NOW_MS, &addresses, &Mapping::of(&options)).unwrap()
    };
    let first = make(&["11.1.1.1", "2a00:1::1"], "1000", Some("acme"));
    let kept_apart = [
        make(&["12.1.1.1"], "2000", Some("acme")),          // one family
        make(&["13.1.1.1"], "1000", None),                  // one port
        make(&["11.1.9.9"], "3000", None),                  // one /16
        make(&["14.1.1.1", "2a00:1:0:5::1"], "4000", None), // one IPv6 /32, on an address we do not dial
    ];
    let fine = make(&["15.1.1.1"], "5000", None);
    for info in kept_apart.iter().chain([&first, &fine]) {
        assert!(netdb.add(info.clone(), NOW_MS));
    }
    let skip = HashSet::from([first.hash()]);
    for _ in 0..50 {
        assert_eq!(
            netdb.pick_hop(&skip, &first.restrictions().iter().cloned().collect(), None, false, NOW_MS),
            Some(fine.hash())
        );
    }
}

#[test]
fn test_choosing_a_hop_among_thousands_of_routers_is_quick() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    let options = Mapping::of(&[("netId", "2"), ("caps", "PR"), ("router.version", "0.9.71")]);
    let mut known = Vec::new();
    for number in 0..2_000 {
        // Both transports, as most routers have.
        let mut addresses = describe(&Keys::router(), number, "PR").addresses().to_vec();
        let mut udp = addresses[0].clone();
        udp.style = "SSU2".into();
        udp.options.0.retain(|(key, _)| key != "i");
        udp.options.0.push(("i".into(), base64_encode(&[7; 32])));
        addresses.push(udp);
        known.push(RouterInfo::create(&Keys::router(), NOW_MS, &addresses, &options).unwrap());
        assert!(netdb.add(known[number].clone(), NOW_MS));
    }
    let (skip, restricted) = (HashSet::new(), HashSet::from(["p1".to_owned()]));
    // A busy router chooses a hop whenever a link opens. Reading the text of every address again
    // each time took more than twice as long as reading it here. Measured against that reading and not against the clock,
    // because a busy or instrumented build is slower at both. The fastest round is the least disturbed.
    let fastest = |work: &dyn Fn()| {
        let round = || {
            let started = std::time::Instant::now();
            work();
            started.elapsed()
        };
        (0..100).map(|_| round()).min().unwrap()
    };
    let choosing = fastest(&|| assert!(netdb.pick_hop(&skip, &restricted, None, false, NOW_MS).is_some()));
    let reading = fastest(&|| {
        let read = |address: &Address| address.dialable_ntcp2() || address.dialable_ssu2();
        assert!(known.iter().all(|info| info.addresses().iter().all(read)));
    });
    assert!(choosing < reading, "{choosing:?}, and reading every address takes {reading:?}");
}

#[test]
fn test_hops_are_chosen_among_the_routers_java_i2p_would_choose() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    let (slow, floodfill) = (describe(&Keys::router(), 1, "LR"), describe(&Keys::router(), 2, "XfR"));
    for (number, caps) in [(3, "R"), (4, "XfU"), (5, "KR"), (6, "PRG"), (7, "PRE")] {
        assert!(netdb.add(describe(&Keys::router(), number, caps), NOW_MS));
    }
    assert!(netdb.add(slow.clone(), NOW_MS) && netdb.add(floodfill.clone(), NOW_MS));
    let (skip, restricted) = (HashSet::new(), HashSet::new());
    let count = |exploratory: bool| {
        let mut counts = std::collections::HashMap::new();
        for _ in 0..800 {
            *counts.entry(netdb.pick_hop(&skip, &restricted, None, exploratory, NOW_MS)).or_insert(0) += 1;
        }
        counts
    };
    // A client tunnel takes either; an L router too.
    let client = count(false);
    assert_eq!(client.len(), 2, "{client:?}");
    assert!(client[&Some(slow.hash())] > 300 && client[&Some(floodfill.hash())] > 300, "{client:?}");
    // An exploratory tunnel leaves floodfills out three times in four.
    let exploratory = count(true);
    let floodfills = exploratory.get(&Some(floodfill.hash())).copied().unwrap_or(0);
    assert!((40..=170).contains(&floodfills), "{exploratory:?}");
}

#[test]
fn test_routers_that_misbehave_are_banned_for_a_while_as_in_java_i2p() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    netdb.set_started(NOW_MS - 2 * 3_600_000);
    let keys = Keys::router();
    let make = |published: u64, network: &str, iv: &[u8]| {
        let (key, iv) = (base64_encode(KeyPair::generate().public()), base64_encode(iv));
        let options =
            [("host", "11.9.9.9"), ("port", "4567"), ("s", key.as_str()), ("i", iv.as_str()), ("v", "2")];
        let address = Address { cost: 10, style: "NTCP2".into(), options: Mapping::of(&options) };
        let options = Mapping::of(&[("netId", network), ("caps", "PR"), ("router.version", "0.9.71")]);
        RouterInfo::create(&keys, published, &[address], &options).unwrap()
    };
    // A broken NTCP2 address: fifteen minutes.
    assert!(!netdb.add(make(NOW_MS, "2", &[7; 8]), NOW_MS));
    assert!(netdb.banned(&keys.public().hash(), NOW_MS + 14 * 60_000));
    assert!(!netdb.add(make(NOW_MS + 60_000, "2", &[7; 16]), NOW_MS + 60_000), "still banned");
    assert!(netdb.add(make(NOW_MS + 16 * 60_000, "2", &[7; 16]), NOW_MS + 16 * 60_000));
    // A clock far ahead of ours: an hour. Another network: a day.
    let later = NOW_MS + 20 * 60_000;
    assert!(!netdb.add(make(later + 30 * 60_000, "2", &[7; 16]), later));
    assert!(netdb.banned(&keys.public().hash(), later + 59 * 60_000));
    assert!(!netdb.banned(&keys.public().hash(), later + 61 * 60_000));
    let later = later + 61 * 60_000;
    assert!(netdb.add(make(later, "2", &[7; 16]), later));
    assert!(!netdb.add(make(later + 1000, "3", &[7; 16]), later + 1000));
    assert!(netdb.banned(&keys.public().hash(), later + 23 * 3_600_000));
    assert!(netdb.get(&keys.public().hash()).is_none(), "a banned router is forgotten");
    netdb.expire(later + 25 * 3_600_000);
    assert!(!netdb.banned(&keys.public().hash(), later + 25 * 3_600_000));
}

#[test]
fn test_what_routers_did_for_us_survives_a_restart_as_in_java_i2p() {
    let mut netdb = NetDb::new(Hash([0; 32]));
    let routers: Vec<RouterInfo> = (0..20).map(|number| describe(&Keys::router(), number, "PR")).collect();
    for info in &routers {
        assert!(netdb.add(info.clone(), NOW_MS));
    }
    let proven: HashSet<Hash> = routers[..6].iter().map(RouterInfo::hash).collect();
    for hash in &proven {
        netdb.succeeded(hash);
    }
    let failing = routers[6].hash();
    for _ in 0..3 {
        netdb.failed(&failing, NOW_MS);
    }
    let path = std::env::temp_dir().join(format!("i2p-profiles-{}", std::process::id()));
    netdb.save(&path).unwrap();
    let mut restarted = NetDb::new(Hash([0; 32]));
    assert_eq!(restarted.load(&path, NOW_MS + 1000), 20);
    let (skip, restricted) = (HashSet::new(), HashSet::new());
    let picks: Vec<Hash> =
        (0..400).filter_map(|_| restarted.pick_hop(&skip, &restricted, None, false, NOW_MS + 1000)).collect();
    // Routers that served us are preferred, and one that kept failing still rests.
    assert!(picks.iter().filter(|hash| proven.contains(hash)).count() > 300);
    assert!(!picks.contains(&failing));
    std::fs::remove_file(&path).unwrap();
    std::fs::remove_file(path.with_extension("profiles")).unwrap();
}
