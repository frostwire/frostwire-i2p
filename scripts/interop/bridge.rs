// SPDX-License-Identifier: MIT
//! Independent creators and transit hops exchange standard I2NP frames.
mod common;
use super::*;
use i2p::{
    core::Action,
    data::Hash,
    i2np::{Body, Message as Frame},
};
use std::time::Duration;

fn decode(m: Message) -> Frame {
    Frame::from_standard(&m.serialize_standard()).unwrap()
}
fn encode(m: Frame) -> Message {
    Message::parse_standard(&m.to_standard()).unwrap()
}
fn marker(now: u64) -> Frame {
    Frame::new(now + 30000, Body::DeliveryStatus { id: 0x46574932, time: now })
}
fn hash(id: &[u8]) -> Hash {
    Hash(id.try_into().unwrap())
}

#[tokio::test]
async fn emissary_builds_through_frostwire() {
    let mut net = common::net::Net::new(40, 3, 40);
    assert!(net.run(120, |n| n.cores.iter().all(|(_, c)| c.ready())));
    let now = net.now;
    MockRuntime::set_time(Some(Duration::from_millis(now)));
    let (creator, _, _, noise, _) = make_router(true);
    let us = hash(&creator);
    let ids: Vec<_> = net.cores.iter().map(|p| p.0).collect();
    let hops: Vec<_> = net
        .cores
        .iter()
        .map(|(id, c)| {
            let key = *c.router_info().identity().x25519().unwrap();
            (Bytes::copy_from_slice(&id.0), StaticPublicKey::from_bytes(key))
        })
        .collect();
    for (i, next) in [(0, ids[1]), (1, us), (1, ids[2]), (2, us)] {
        let c = &mut net.cores[i].1;
        c.set_share(64);
        assert!(c.link_offered(next, now));
        c.link_up(next, now);
        c.take_actions();
    }
    let mut pass = |i: usize, from: Hash, to: Hash, msg: Message| {
        let c = &mut net.cores[i].1;
        c.receive(from, decode(msg), now);
        let mut actions = c.take_actions();
        if c.busy() {
            // An inbound gateway holds small messages 75 ms for company, as Java I2P does.
            c.tick(now + 80);
            actions.extend(c.take_actions());
        }
        let mut sent = actions.into_iter().filter_map(|a| match a {
            Action::Send(dest, msg, traffic) if dest == to => Some((msg, traffic)),
            _ => None,
        });
        let out = sent.next().unwrap_or_else(|| panic!("hop {i} failed: {:?}", c.counters().transit));
        assert!(sent.next().is_none());
        c.transport_result(out.1, true);
        encode(out.0)
    };
    let (_tx, rx) = channel(8);
    let params = TunnelPoolBuildParameters::new(Default::default());
    let (pending, _, request) =
        PendingTunnel::<_, InboundTunnel<MockRuntime>>::create_tunnel(TunnelBuildParameters {
            hops: hops[2..].to_vec(),
            name: Str::from("in"),
            noise: noise.clone(),
            metrics_handle: MockRuntime::register_metrics(vec![], None),
            message_id: MessageId::from(321u32),
            tunnel_info: TunnelInfo::Inbound { router_id: creator.clone(), tunnel_id: TunnelId::from(32u32) },
            receiver: ReceiverKind::Inbound { message_rx: rx, handle: params.context_handle },
        })
        .unwrap();
    let mut inbound = pending.try_build_tunnel(pass(2, us, us, request)).unwrap();
    let (pending, _, request) =
        PendingTunnel::<_, OutboundTunnel<MockRuntime>>::create_tunnel(TunnelBuildParameters {
            hops: hops[..2].to_vec(),
            name: Str::from("out"),
            noise,
            metrics_handle: MockRuntime::register_metrics(vec![], None),
            message_id: MessageId::from(654u32),
            tunnel_info: TunnelInfo::Outbound {
                router_id: creator,
                gateway: TunnelId::from(33u32),
                tunnel_id: TunnelId::from(34u32),
            },
            receiver: ReceiverKind::Outbound,
        })
        .unwrap();
    let onward = pass(0, us, ids[1], request);
    let response = pass(1, ids[0], us, onward);
    let envelope = gateway::TunnelGateway::parse(&response.payload).unwrap();
    let outbound = pending.try_build_tunnel(Message::parse_standard(&envelope.payload).unwrap()).unwrap();
    let (gw, tunnel) = inbound.gateway();
    let payload = marker(now).to_standard();
    let (first, frames) = outbound.send_to_tunnel(gw, tunnel, payload.clone());
    assert_eq!(first, RouterId::from(ids[0].0.to_vec()));
    let mut received = vec![];
    for frame in frames {
        let middle = pass(0, us, ids[1], frame);
        let endpoint = pass(1, ids[0], ids[2], middle);
        let gateway = pass(2, ids[1], us, endpoint);
        received.extend(inbound.handle_tunnel_data(&gateway).unwrap().map(|m| m.serialize_standard()));
    }
    assert_eq!(received, vec![payload]);
    for (_, c) in net.cores {
        let stats = c.counters().transit;
        assert_eq!(stats.accepted, 1);
        assert_eq!((stats.builds_queued, stats.active_total, stats.forward_failures), (1, 1, 0));
        assert!(stats.bytes > 0);
    }
}

use i2p::tunnel::{
    build::{Build, Direction, Hop},
    gateway::{Assembler, Delivery, Packer},
    layer::peel,
};
type Relay = TestTransitTunnelManager;
fn request(build: &Build, now: u64) -> Message {
    encode(Frame::new(now + 30000, Body::ShortBuild(build.records.clone())))
}
fn join(r: &mut Relay, msg: Message, next: &RouterId) -> Message {
    let (dest, reply, feedback) = r.handle_short_tunnel_build(msg).unwrap();
    assert_eq!(&dest, next);
    if let Some(tx) = feedback {
        tx.send(()).unwrap();
    }
    reply
}
async fn relay(r: &mut Relay, msg: Message, next: &RouterId) -> Message {
    assert!(r.subsystem_handle().send(&r.router(), msg).is_ok());
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            assert!((&mut *r).now_or_never().is_none());
            if let Some((dest, m)) = r.select_message() {
                assert_eq!(&dest, next);
                return m;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("no output from transit role")
}

#[tokio::test]
async fn frostwire_builds_through_emissary() {
    let now = MockRuntime::time_since_epoch().as_millis() as u64;
    let seconds = (now / 1000) as u32;
    let us = Hash(i2p::crypto::random());
    let local = RouterId::from(us.0.to_vec());
    let mut routers = [Relay::new(true), Relay::new(true), Relay::new(true)];
    connect_routers(routers.iter_mut());
    let [mid, end, gw] = &mut routers;
    gw.connect_router(&local);
    end.connect_router(&local);
    tokio::task::yield_now().await;
    let hop = |r: &Relay| Hop {
        router: hash(&r.router_hash()),
        key: AsRef::<[u8]>::as_ref(&r.public_key()).try_into().unwrap(),
    };
    // The bandwidth options our builds carry (proposal 168): a limit for an inbound gateway, a
    // minimum and a requested bandwidth for a busy pool's hops. Emissary must take them.
    let limit = [i2p::data::Mapping::of(&[("l", "25")])];
    let inbound = Build::with_options(&[hop(gw)], Direction::Inbound { us, tunnel: 42 }, seconds, &limit).unwrap();
    let response = decode(join(gw, request(&inbound, now), &local));
    assert_eq!(response.id, inbound.reply_id);
    let Body::ShortBuild(records) = response.body else { panic!("missing inbound reply") };
    assert_eq!(inbound.read_replies(&records).unwrap(), [true]);
    let asked = i2p::data::Mapping::of(&[("m", "8"), ("r", "16")]);
    let outbound = Build::with_options(
        &[hop(mid), hop(end)],
        Direction::Outbound { reply_gateway: us, reply_tunnel: 43 },
        seconds,
        &[asked.clone(), asked],
    )
    .unwrap();
    let onward = join(mid, request(&outbound, now), &end.router());
    let response = decode(join(end, onward, &local));
    let Body::TunnelGateway { inner, tunnel: 43 } = response.body else { panic!("reply gateway") };
    let Body::Garlic(data) = Frame::from_standard(&inner).unwrap().body else { panic!("reply envelope") };
    let (key, _) = outbound.reply_garlic.as_ref().unwrap();
    let reply = i2p::garlic::open_tagged(key, &data).unwrap();
    let answer = &reply.cloves[0].message;
    assert_eq!(answer.id, outbound.reply_id);
    let Body::BuildReply(records) = &answer.body else { panic!("reply records") };
    assert_eq!(outbound.read_replies(records).unwrap(), [true, true]);
    let payload = marker(now).to_standard();
    let mut packer = Packer::default();
    packer.push(Delivery::Tunnel(hop(gw).router, inbound.first_tunnel), &payload).unwrap();
    let tunnel = outbound.first_tunnel;
    let layers = outbound.into_layers();
    let back = inbound.into_layers();
    let mut assembler = Assembler::default();
    let mut received = vec![];
    for mut cell in packer.finish() {
        peel(&layers, &mut cell);
        let frame = Frame::new(now + 30000, Body::TunnelData { tunnel, data: Box::new(cell) });
        let middle = relay(mid, encode(frame), &end.router()).await;
        let endpoint = relay(end, middle, &gw.router()).await;
        let gateway = decode(relay(gw, endpoint, &local).await);
        let Body::TunnelData { tunnel: 42, mut data } = gateway.body else { panic!("wrong inbound tunnel") };
        peel(&back, &mut data);
        received.extend(assembler.push(&data, now).unwrap());
    }
    assert_eq!(received, vec![(Delivery::Local, payload)]);
}

// Keep the input generator, reply checks and payload validation identical. The two
// dispatch paths differ by design: Emissary uses async channels and FrostWire a Core.
#[tokio::test]
#[ignore = "run using scripts/interop/bench.py"]
async fn gateway_benchmark() {
    use std::time::Instant;
    let mode = std::env::var("GATEWAY").unwrap();
    let count: u32 = std::env::var("COUNT").unwrap().parse().unwrap();
    let mut net = common::net::Net::new(40, 1, 40);
    assert!(net.run(120, |n| n.cores[0].1.ready()));
    let now = net.now;
    MockRuntime::set_time(Some(Duration::from_millis(now)));
    let core = &mut net.cores[0].1;
    let mut other = Relay::new(true);
    let us = Hash(i2p::crypto::random());
    let local = RouterId::from(us.0.to_vec());
    let sender = Hash(i2p::crypto::random());
    core.set_share(1_000_000);
    assert!(core.link_offered(us, now));
    core.link_up(us, now);
    core.take_actions();
    other.connect_router(&local);
    tokio::task::yield_now().await;
    let ours = mode == "frostwire";
    let hop = if ours {
        Hop { router: core.router_info().hash(), key: *core.router_info().identity().x25519().unwrap() }
    } else {
        assert_eq!(mode, "emissary");
        Hop {
            router: hash(&other.router_hash()),
            key: AsRef::<[u8]>::as_ref(&other.public_key()).try_into().unwrap(),
        }
    };
    let build = Build::new(&[hop], Direction::Inbound { us, tunnel: 42 }, (now / 1000) as u32).unwrap();
    let mut run = |m: Frame| {
        core.receive(sender, m, now);
        core.take_actions()
            .into_iter()
            .find_map(|a| match a {
                Action::Send(dest, m, _) if dest == us => Some(m),
                _ => None,
            })
            .unwrap()
    };
    let message = request(&build, now);
    let answer = if ours { run(decode(message)) } else { decode(join(&mut other, message, &local)) };
    let Body::ShortBuild(records) = answer.body else { panic!("reply") };
    assert_eq!(build.read_replies(&records).unwrap(), [true]);
    let tunnel = build.first_tunnel;
    let layers = build.into_layers();
    let mut assembler = Assembler::default();
    // The build feedback and initial registration run on the local executor.
    if !ours {
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!((&mut other).now_or_never().is_none());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut begin = Instant::now();
    for seq in 0..count + 256 {
        if seq == 256 {
            begin = Instant::now();
        }
        let mut payload = vec![42; 768];
        payload[..4].copy_from_slice(&seq.to_be_bytes());
        let inner = Frame::new(now + 60000, Body::Garlic(payload)).to_standard();
        let input =
            Frame::new(now + 60000, Body::TunnelGateway { tunnel, inner: inner.clone() }).to_standard();
        let wire = if ours {
            run(Frame::from_standard(&input).unwrap()).to_standard()
        } else {
            relay(&mut other, Message::parse_standard(&input).unwrap(), &local).await.serialize_standard()
        };
        let Body::TunnelData { tunnel: 42, mut data } = Frame::from_standard(&wire).unwrap().body else {
            panic!("wrong gateway")
        };
        peel(&layers, &mut data);
        assert_eq!(assembler.push(&data, now).unwrap(), vec![(Delivery::Local, inner)]);
    }
    println!("BENCH {}", begin.elapsed().as_secs_f64());
}
