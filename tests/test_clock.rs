// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The clock that other routers' clocks correct.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::NOW;
use common::net::{Net, describe};
use i2p::clock::{Clock, SHARED};
use i2p::core::{ClientId, ClientSettings, StreamHandle};
use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Hash, Keys, LeaseSet, Mapping, RouterInfo};
use i2p::encoding::base64_encode;
use i2p::i2np::Entry;
use i2p::netdb::NetDb;
use i2p::transport::ssu2::endpoint::{Endpoint, Output};
use i2p::{Config, Router};
use tokio::sync::mpsc::{self, error::TryRecvError};
use tokio::sync::oneshot;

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
fn test_liars_cannot_move_the_clock_unless_they_are_the_majority() {
    let year = 365 * 86_400;
    // Two liars among the first five, which are enough to shift.
    let clock = Clock::new();
    for (n, skew) in [0, year, 1, year, 0].into_iter().enumerate() {
        clock.sample(router(n as u8), skew);
    }
    assert_eq!(clock.offset_ms(), 0);
    // Nor do routers count that all say something else.
    let clock = Clock::new();
    for n in 0..15 {
        clock.sample(router(n), 300 * i64::from(n));
    }
    assert_eq!(clock.offset_ms(), 0);
    // Honest routers correct a wrong time zone although two lie.
    let clock = Clock::new();
    for (n, skew) in [-7 * 3600, year, 1 - 7 * 3600, -year, -7 * 3600].into_iter().enumerate() {
        clock.sample(router(n as u8), skew);
    }
    assert_eq!(clock.offset_ms(), -7 * 3_600_000);
}

#[test]
fn test_a_clock_off_by_years_needs_ten_routers() {
    let (clock, years) = (Clock::new(), 20 * 365 * 86_400);
    for n in 0..10 {
        assert_eq!(clock.offset_ms(), 0);
        clock.sample(router(n), years);
    }
    assert_eq!(clock.offset_ms(), years * 1000);
}

#[test]
fn test_a_clock_set_wrong_after_days_is_soon_corrected() {
    let clock = Clock::new();
    for n in 0..100 {
        clock.sample(router(n), 0);
    }
    // Once settled, a mere majority is not enough: it takes three quarters.
    for n in 100..111 {
        clock.sample(router(n), 3600);
    }
    assert_eq!(clock.offset_ms(), 0);
    clock.sample(router(111), 3600);
    assert_eq!(clock.offset_ms(), 3_600_000);
}

#[test]
fn test_only_routers_we_chose_are_asked_for_the_time() {
    let mut net = settled();
    let core = &mut net.cores[0].1;
    let unlinked: Vec<Hash> = net.relays.keys().filter(|it| !core.is_linked(it)).copied().collect();
    let (dialed_us, chosen) = (unlinked[0], net.relays.keys().find(|it| core.chose(it)));
    assert!(chosen.is_some_and(|it| core.is_linked(it)));
    assert!(core.link_offered(dialed_us, net.now) && !core.chose(&dialed_us));
    assert!(core.want_link(unlinked[1], net.now) && !core.chose(&unlinked[1]));
    assert!(!core.chose(&unlinked[2]));
}

#[test]
fn test_a_wrong_clock_does_not_empty_the_netdb() {
    let now = u64::from(NOW) * 1000;
    for wrong in [now + 121 * 86_400_000, now - 121 * 86_400_000] {
        let mut netdb = NetDb::new(router(0));
        netdb.set_started(now);
        for number in 0..150 {
            assert!(netdb.add(describe(&Keys::router(), number, "PR"), now));
        }
        assert!(netdb.add(describe(&Keys::router(), 150, "LU"), now));
        assert_eq!((netdb.len(), netdb.fresh_routers(now)), (151, 151));
        netdb.expire(wrong);
        // Enough to ask for the time, and to go on with once it is right.
        assert_eq!((netdb.len(), netdb.fresh_routers(wrong)), (100, 0));
        assert_eq!(netdb.pick(200, wrong, |info| info.caps() == "PR").len(), 100);
        assert_eq!(netdb.fresh_routers(now), 100);
    }
}

/// A NetDB file with these routers, and how to be rid of it.
fn saved(name: &str, infos: impl IntoIterator<Item = RouterInfo>, now: u64) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("i2p-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut netdb = NetDb::new(router(0));
    for info in infos {
        assert!(netdb.add(info, now));
    }
    netdb.save(&dir.join("netdb.dat")).unwrap();
    dir
}

#[test]
fn test_a_wrong_clock_at_the_start_leaves_routers_to_ask_for_the_time() {
    let (now, hour) = (u64::from(NOW) * 1000, 3_600_000);
    let infos: Vec<_> = (0..20).map(|number| describe(&Keys::router(), number, "PR")).collect();
    let dir = saved("early", infos.clone(), now);
    let path = dir.join("netdb.dat");
    // Hours behind, as with a wrong time zone; a year behind or ahead, as with an empty battery.
    for wrong in [now - 7 * hour, now - 8760 * hour, now + 8760 * hour] {
        let mut netdb = NetDb::new(router(0));
        netdb.set_started(wrong);
        assert_eq!(netdb.load(&path, wrong), 20);
        assert_eq!(netdb.pick(30, wrong, |_| true).len(), 20);
        // The same from a reseed file, which its signer vouches for.
        assert_eq!(NetDb::new(router(0)).add_undated(infos.clone(), wrong), 20);
        // Strangers are not believed as easily.
        assert!(!netdb.add(describe(&Keys::router(), 21, "PR"), wrong));
        netdb.save(&path).unwrap();
        assert_eq!(NetDb::new(router(0)).load(&path, now), 20);
    }
    // Nor does a router that knows nobody overwrite what an earlier one knew.
    NetDb::new(router(0)).save(&path).unwrap();
    assert_eq!(NetDb::new(router(0)).load(&path, now), 20);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_a_router_info_from_the_future_gives_way_to_a_true_one() {
    let now = u64::from(NOW) * 1000;
    let (keys, options) = (Keys::router(), Mapping::of(&[("caps", "PR"), ("netId", "2")]));
    let address = describe(&keys, 1, "PR").addresses().to_vec();
    let dated = |at| RouterInfo::create(&keys, at, &address, &options).unwrap();
    let mut netdb = NetDb::new(router(0));
    assert_eq!(netdb.add_undated([dated(now + 7_200_000)], now), 1);
    assert!(netdb.add(dated(now), now));
    assert_eq!(netdb.get(&keys.public().hash()).unwrap().published(), now);
}

#[test]
fn test_a_restart_after_hours_keeps_a_large_netdb() {
    let now = u64::from(NOW) * 1000;
    let infos = (0..1000).map(|number| describe(&Keys::router(), number, "PR"));
    let (dir, later) = (saved("restart", infos, now), now + 10 * 3_600_000);
    let mut netdb = NetDb::new(router(0));
    netdb.set_started(later);
    assert_eq!(netdb.load(&dir.join("netdb.dat"), later), 1000);
    std::fs::remove_dir_all(dir).unwrap();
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

/// A core that has tunnels, on a network in memory.
fn settled() -> Net {
    let mut net = Net::new(80, 1, 60);
    assert!(net.run(120, |net| net.cores[0].1.ready()));
    net.run(60, |_| false);
    net
}

#[test]
fn test_a_router_whose_clock_turns_back_two_hours_goes_on_building() {
    let mut net = settled();
    let before = net.cores[0].1.counters();
    // What the clock said wrongly, or a clock set by hand: every time we noted is now ahead. The
    // tunnels of before are gone, too, which only tests of them can tell.
    net.now -= 2 * 3_600_000;
    net.break_tunnels();
    let built = |net: &mut Net| net.cores[0].1.counters().tunnels.built > before.tunnels.built + 3;
    assert!(net.run(60, built), "{:?}", net.cores[0].1.counters());
    let after = net.cores[0].1.counters();
    assert!(net.cores[0].1.ready() && after.links >= before.links / 2, "{before:?} {after:?}");
    // It tells the network again who it is, with the right date.
    assert!(net.run(60, |net| net.cores[0].1.counters().info_stores_sent > before.info_stores_sent));
}

/// Opens a destination on a core and waits until others can reach it.
fn open(net: &mut Net, core: usize, seconds: u64) -> (ClientId, Keys, mpsc::Receiver<StreamHandle>) {
    let (keys, settings) = (Keys::destination(), ClientSettings { quantity: 2, length: 3 });
    let (inbound, incoming) = mpsc::channel(64);
    let (ready, mut is_ready) = oneshot::channel();
    let now = net.now;
    let client = net.cores[core].1.open_client(keys.clone(), settings, inbound, ready, now);
    assert!(net.run(seconds, |_| matches!(is_ready.try_recv(), Ok(Ok(())))), "not ready");
    (client, keys, incoming)
}

/// Opens a stream from a destination to another.
fn connect(net: &mut Net, core: usize, from: ClientId, to: &Keys) -> StreamHandle {
    let (reply, mut answer) = oneshot::channel();
    let now = net.now;
    net.cores[core].1.connect_stream(from, to.public().clone(), reply, now);
    let mut stream = None;
    net.run(60, |_| {
        stream = answer.try_recv().ok();
        stream.is_some()
    });
    stream.expect("an answer").expect("a stream")
}

#[test]
fn test_a_clock_turned_back_a_little_stops_nothing() {
    let mut net = settled();
    net.now -= 50_000;
    // Lease sets are made and sent once a second: not only once the clock is where it was.
    open(&mut net, 0, 30);
    assert_eq!(net.cores[0].1.counters().tunnels.lost, 0);
}

/// A router on loopback that speaks SSU2 only and tells the time by the clock of this process, as
/// the router under test does. Counts who dials it.
async fn serve(dialed: Arc<AtomicUsize>) -> RouterInfo {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port().to_string();
    let (keys, transport, intro) = (Keys::router(), KeyPair::generate(), random::<32>());
    let (host, key) = ("11.1.8.8", base64_encode(transport.public()));
    let intro64 = base64_encode(&intro);
    let options = [("host", host), ("port", &*port), ("s", &*key), ("i", &*intro64), ("v", "2")];
    let address = Address { cost: 10, style: "SSU2".into(), options: Mapping::of(&options) };
    let options = Mapping::of(&[("caps", "PR"), ("netId", "2"), ("router.version", "0.9.71")]);
    let info = RouterInfo::create(&keys, SHARED.now_ms(), &[address], &options).unwrap();
    let mut endpoint = Endpoint::new(keys, transport, intro, info.clone());
    tokio::spawn(async move {
        let mut buffer = vec![0; 2048];
        loop {
            let received =
                tokio::time::timeout(Duration::from_millis(20), socket.recv_from(&mut buffer)).await;
            if let Ok(Ok((len, from))) = received {
                endpoint.receive(from, &buffer[..len], SHARED.now_ms());
            }
            for output in endpoint.poll(SHARED.now_ms()) {
                match output {
                    Output::Send(to, packet) => drop(socket.send_to(&packet, to).await),
                    Output::Accepted { .. } => drop(dialed.fetch_add(1, Ordering::Relaxed)),
                    _ => {}
                }
            }
        }
    });
    info
}

/// The only test here that moves the clock of the whole process.
#[test]
fn test_a_running_router_starts_ssu2_and_its_router_info_anew_when_the_clock_turns_back() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (dialed, mut netdb) = (Arc::new(AtomicUsize::new(0)), NetDb::default());
    assert!(netdb.add(runtime.block_on(serve(dialed.clone())), SHARED.now_ms()));
    let dir = std::env::temp_dir().join(format!("i2p-clock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    netdb.save(&dir.join("netdb.dat")).unwrap();
    let home = |at: SocketAddr| SocketAddr::new("127.0.0.1".parse().unwrap(), at.port());
    let config = Config::new(&dir).ipv6(false).reseed(false).listen(false);
    let router = Router::start_via(config, home).unwrap();
    let until = |what: &dyn Fn() -> bool| {
        let end = Instant::now() + Duration::from_secs(20);
        while !what() {
            assert!(Instant::now() < end, "{:?}", router.status());
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    until(&|| router.status().ssu2_links == 1);
    for n in 0..5 {
        SHARED.sample(self::router(n), -7200);
    }
    assert_eq!(SHARED.offset_ms(), -7_200_000);
    // The sessions are of no use with timers two hours ahead: it dials again.
    until(&|| dialed.load(Ordering::Relaxed) > 1 && router.status().ssu2_links > 0);
    // With a date in the future others would refuse it, and some would ban it.
    until(&|| router.status().info.unwrap().published() <= SHARED.now_ms());
    router.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_streams_end_and_destinations_stay_when_the_clock_turns_back() {
    let mut net = Net::new(80, 2, 60);
    let (client, keys, _incoming) = open(&mut net, 0, 120);
    let (_, server, mut visitors) = open(&mut net, 1, 120);
    let mut stream = connect(&mut net, 0, client, &server);
    let _visitor = visitors.try_recv().unwrap();
    net.now -= 2 * 3_600_000;
    // Its timers would wait two hours: better an end that the program sees.
    let ended = |stream: &mut StreamHandle| stream.incoming.try_recv() == Err(TryRecvError::Disconnected);
    assert!(net.run(5, |_| ended(&mut stream)));
    net.run(30, |_| false);
    let counters = net.cores[0].1.counters();
    assert!(counters.clients == 1 && counters.tunnels.inbound > 2, "{counters:?}");
    // Others find it by a lease set with the right date, as they refuse one from the future.
    let now = u32::try_from(net.now / 1000).unwrap();
    let dated_right = |entry: &Entry| match entry {
        Entry::LeaseSet(raw) => LeaseSet::parse(raw, now).is_ok_and(|set| set.published <= now),
        _ => false,
    };
    let hash = keys.public().hash();
    assert!(net.relays.values().filter_map(|relay| relay.stored.get(&hash)).any(dated_right));
}
