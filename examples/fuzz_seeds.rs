//! Writes valid inputs into the fuzz corpora, so that fuzzing starts behind the signature checks:
//! `cargo run --example fuzz_seeds -- fuzz/corpus`, then minimise (`make fuzz-cmin TARGET=...`).
#![allow(clippy::unwrap_used)]

use i2p::crypto::{KeyPair, random};
use i2p::data::{Address, Hash, Keys, Lease, LeaseSet, Mapping, RouterInfo};
use i2p::garlic::{Clove, NextKey, Payload, Target};
use i2p::i2np::{Body, Entry, Lookup, LookupKind, Message, Store};
use i2p::streaming::packet::{CLOSE, Packet, SYN};
use i2p::transport::ssu2::blocks::{self, Block};
use i2p::tunnel::gateway::{Delivery, Packer};

const NOW: u32 = 1_797_336_000;
/// The endpoint target's clock, which a message must not have expired by.
const NOW_MS: u64 = 1_800_000_060_000;

fn main() {
    let root = std::path::PathBuf::from(std::env::args().nth(1).expect("usage: fuzz_seeds CORPUS_DIR"));
    let save = |target: &str, name: &str, data: &[u8]| {
        std::fs::create_dir_all(root.join(target)).unwrap();
        std::fs::write(root.join(target).join(format!("seed-{name}")), data).unwrap();
    };
    let pick = |kind: u8, data: &[u8]| [&[kind], data].concat();
    let keys = Keys::destination();
    let options = Mapping::of(&[("host", "9.8.7.6"), ("port", "80"), ("v", "2")]);
    let address = Address { cost: 1, style: "NTCP2".into(), options };
    let info = RouterInfo::create(&Keys::router(), 1, &[address], &Mapping::of(&[("caps", "R")])).unwrap();
    let lease = Lease { gateway: Hash([1; 32]), tunnel: 2, expires: NOW + 9 };
    let set = LeaseSet::create(&keys, KeyPair::generate().public(), &[lease], NOW).unwrap();
    save("data", "destination", &pick(0, keys.public().as_bytes()));
    save("data", "router", &pick(1, info.as_bytes()));
    save("data", "lease-set", &pick(2, set.as_bytes()));
    save("data", "keys", &pick(3, &Keys::router().to_bytes()));
    save("data", "name", &pick(4, Hash([1; 32]).b32().as_bytes()));
    for kind in [0, 1, 2, 7, 11] {
        save("signature", &kind.to_string(), &[&[kind], &random::<200>()[..]].concat());
    }
    let (key, to) = (Hash([3; 32]), Hash([4; 32]));
    let encrypt = Some(([5; 32], [6; 8]));
    let lookup =
        Lookup { key, reply_to: (to, Some(7)), kind: LookupKind::LeaseSet, excluded: vec![to], encrypt };
    let bodies = [
        Body::Store(Store::router(&info, Some((1, 2, to))).unwrap()),
        Body::Store(Store { key, reply: None, entry: Entry::LeaseSet(set.as_bytes().to_vec()) }),
        Body::Lookup(lookup),
        Body::SearchReply { key, peers: vec![to], from: to },
        Body::DeliveryStatus { id: 1, time: 2 },
        Body::Garlic(vec![1; 40]),
        Body::TunnelGateway { tunnel: 1, inner: vec![1; 40] },
        Body::Data(vec![1; 40]),
        Body::ShortBuild(vec![[1; 218]; 4]),
    ];
    for (at, body) in bodies.into_iter().enumerate() {
        let message = Message::new(u64::from(NOW) * 1000, body);
        save("i2np", &at.to_string(), &message.to_short());
        let block =
            [&[3], &u16::try_from(message.to_short().len()).unwrap().to_be_bytes()[..], &message.to_short()];
        save("ntcp2_frame", &at.to_string(), &block.concat());
        let payload = Payload {
            time: Some(NOW),
            cloves: vec![Clove { target: Target::Tunnel(to, 5), message }],
            next_keys: vec![NextKey { id: 1, key: Some([1; 32]), reverse: false, wants_reverse: true }],
            acks: vec![(1, 2)],
            ack_requested: true,
            terminated: false,
        };
        save("garlic", &at.to_string(), &payload.encode());
    }
    let mut packer = Packer::default();
    packer.push(Delivery::Tunnel(to, 1), &[1; 60]).unwrap();
    packer.push(Delivery::Router(to), &[1; 2500]).unwrap();
    let bodies: Vec<u8> = packer.finish().iter().flat_map(|cell| cell[21..].to_vec()).collect();
    save("tunnel_cell", "fragments", &bodies);
    // The archive alone, whose offsets count from its own start.
    let file = std::fs::read("tests/data/reseed.su3").unwrap();
    let start = file.windows(4).position(|window| window == b"PK\x03\x04").unwrap();
    save("su3", "signed", &file);
    save("su3", "archive", &file[start..file.len() - 512]);
    let sender = Some(keys.public().clone());
    let syn = Packet { from: 5, flags: SYN, sender, max_size: Some(1730), ..Packet::default() };
    let data =
        Packet { from: 5, seq: 1, ack_through: 3, nacks: vec![2], payload: vec![1; 50], ..Packet::default() };
    let close = Packet { from: 5, seq: 2, flags: CLOSE, ..Packet::default() };
    let packets: Vec<u8> = [syn.encode(Some(&keys)), data.encode(None), close.encode(Some(&keys))]
        .iter()
        .flat_map(|raw| [&u16::try_from(raw.len()).unwrap().to_be_bytes()[..], raw].concat())
        .collect();
    save("streaming", "stream", &packets);
    save("streaming", "message", &i2p::streaming::wrap(b"hello", 1, 2).unwrap());
    save("sam_line", "create", br#"SESSION CREATE STYLE=STREAM ID="a b" inbound.length=3 X="\"""#);
    // A request to be the gateway of a tunnel, as the plaintext of its record.
    let mut request = Vec::new();
    for part in [&5u32.to_be_bytes()[..], &6u32.to_be_bytes(), &[9; 32], &[0x80, 0, 0, 0]] {
        request.extend_from_slice(part);
    }
    for number in [NOW / 60, 600, 42] {
        request.extend_from_slice(&number.to_be_bytes());
    }
    request.extend_from_slice(&[0, 0]);
    save("build_record", "gateway", &request);
    let answer = "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
    save("upnp", "search", &pick(0, answer.as_bytes()));
    save(
        "upnp",
        "chunked",
        &pick(1, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n"),
    );
    let description = "<URLBase>http://192.168.1.1:49000/</URLBase><service><serviceType>\
                       urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn\
                       </controlURL></service><errorCode>725</errorCode>";
    save("upnp", "description", &pick(2, description.as_bytes()));
    save("upnp", "url", &pick(3, b"http://192.168.1.1:5000/rootDesc.xml"));
    // Peers of an endpoint: the number of peers, then steps of a kind, an argument and bytes.
    let step = |kind: u8, arg: u8, bytes: &[u8]| {
        [&[kind, arg][..], &u16::try_from(bytes.len()).unwrap().to_be_bytes(), bytes].concat()
    };
    let sealed = |arg: u8, list: &[Block]| step(0, arg, &blocks::write(list));
    let message = Block::I2np(Message::new(NOW_MS, Body::Data(vec![1; 40])).to_short());
    let end = Block::Termination { received: 0, reason: 0 };
    let peers = |two: u8, steps: &[Vec<u8>]| [vec![two], steps.concat()].concat();
    let ends = sealed(0, &[end.clone(), end.clone(), message.clone()]);
    save("ssu2_endpoint", "termination", &peers(0, &[ends]));
    let first = Block::FirstFragment { id: 9, data: vec![20; 40] };
    let follow = Block::FollowOn { id: 9, number: 1, last: true, data: vec![1; 40] };
    let asks = [Block::RelayTagRequest, Block::NewToken { expires: NOW + 60, token: 5 }];
    let talk = [
        sealed(8, &[message, first]),
        sealed(1, &[follow, Block::Ack { through: 0, count: 0, ranges: vec![] }]),
        sealed(3, &asks),
        step(3, 12, &[]),
        sealed(0, &[Block::RouterInfo { data: info.as_bytes().to_vec(), flood: false }]),
        step(3, 19, &[]),
        // Its length says "all that is left", so that mutations can add blocks behind it.
        [vec![0, 1, 0xff, 0xff], blocks::write(&[end])].concat(),
    ];
    save("ssu2_endpoint", "talk", &peers(1, &talk));
    let test = Block::PeerTest { number: 6, code: 0, hash: None, data: vec![2; 80] };
    let response = Block::RelayResponse { code: 0, data: vec![2; 80] };
    let outside =
        [step(1, 0, &blocks::write(&[test])), step(1, 8, &blocks::write(&[response])), step(2, 0, &[7; 64])];
    save("ssu2_endpoint", "outside", &peers(0, &outside));
}
