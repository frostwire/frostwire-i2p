// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The SAM bridge, spoken to over TCP as libtorrent does, with a network in memory behind it; and
//! the router's public face.
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::net::Net;
use i2p::data::{Destination, Keys};
use i2p::handle::{Command, Handle};
use i2p::sam::{self, Line};
use i2p::{Config, Router, State};

/// A bridge on a network in memory whose clock runs fast.
struct Bridge {
    handle: Handle,
    at: SocketAddr,
    dir: PathBuf,
    stop: Arc<AtomicBool>,
    driver: Option<std::thread::JoinHandle<()>>,
    runtime: tokio::runtime::Runtime,
}

impl Bridge {
    fn new(name: &str) -> Self {
        Self::start(name, None, None).unwrap()
    }

    /// With SAM over UDP, and its address. Another test can take the port between our choice and the bind.
    fn with_udp(name: &str) -> (Self, SocketAddr) {
        for _ in 0..50 {
            let at = std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
            match Self::start(name, Some(at), None) {
                Err(i2p::Error::Io(e)) if e.kind() == std::io::ErrorKind::AddrInUse => {}
                started => return (started.unwrap(), at),
            }
        }
        panic!("no free UDP port");
    }

    fn start(
        name: &str,
        udp: Option<SocketAddr>,
        hold: Option<std::sync::mpsc::Sender<Command>>,
    ) -> i2p::Result<Self> {
        let dir = std::env::temp_dir().join(format!("i2p-sam-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (commands, mut receiver) = tokio::sync::mpsc::channel(1024);
        let at = "127.0.0.1:0".parse().unwrap();
        let handle = Handle::new(commands);
        let at = runtime.block_on(sam::listen_udp(at, udp, handle.clone(), &dir))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let driver = std::thread::spawn(move || {
            let mut net = Net::new(60, 1, 60);
            while !stopping.load(Ordering::Acquire) {
                while let Ok(command) = receiver.try_recv() {
                    if let Some(held) = &hold
                        && matches!(command, Command::Resolve(..))
                    {
                        held.send(command).unwrap();
                        continue;
                    }
                    let now = net.now;
                    command.run(&mut net.cores[0].1, now);
                }
                net.run(1, |_| true);
                // 50 ms pass in half a millisecond.
                std::thread::sleep(Duration::from_micros(500));
            }
        });
        Ok(Self { handle, at, dir, stop, driver: Some(driver), runtime })
    }

    fn i2cp(&self) -> SocketAddr {
        self.runtime
            .block_on(sam::i2cp::listen("127.0.0.1:0".parse().unwrap(), self.handle.clone(), &self.dir))
            .unwrap()
    }

    fn client(&self) -> Client {
        let mut client = self.raw();
        assert_eq!(client.ask("HELLO VERSION MIN=3.1 MAX=3.1"), "HELLO REPLY RESULT=OK VERSION=3.1");
        client
    }

    fn raw(&self) -> Client {
        let socket = TcpStream::connect(self.at).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        Client(BufReader::new(socket))
    }

    /// A session, and its destination.
    fn session(&self, id: &str) -> (Client, String) {
        let mut session = self.client();
        let reply = session.ask(&format!(
            "SESSION CREATE STYLE=STREAM ID={id} DESTINATION=TRANSIENT SIGNATURE_TYPE=7 \
             i2cp.leaseSetEncType=4,0 inbound.quantity=1 outbound.quantity=1 inbound.length=2 outbound.length=2"
        ));
        assert!(reply.starts_with("SESSION STATUS RESULT=OK DESTINATION="), "{reply}");
        let me = session.ask("NAMING LOOKUP NAME=ME");
        (session, me.strip_prefix("NAMING REPLY RESULT=OK NAME=ME VALUE=").unwrap().to_owned())
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.driver.take().unwrap().join().unwrap();
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

struct Client(BufReader<TcpStream>);

impl Client {
    fn send(&mut self, text: &str) {
        self.0.get_mut().write_all(format!("{text}\n").as_bytes()).unwrap();
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.0.read_line(&mut line).unwrap();
        line.trim_end().to_owned()
    }

    fn ask(&mut self, text: &str) -> String {
        self.send(text);
        self.line()
    }

    fn finish(&mut self) {
        self.0.get_mut().shutdown(Shutdown::Write).unwrap();
    }

    fn rest(&mut self) -> Vec<u8> {
        let mut data = Vec::new();
        self.0.read_to_end(&mut data).unwrap();
        data
    }
}

#[test]
fn test_streams_connect_accept_and_forward() {
    let bridge = Bridge::new("streams");
    let (_alice, _) = bridge.session("alice");
    let (bob, address) = bridge.session("bob");
    let host = Destination::from_base64(&address).unwrap().hash().b32();

    let mut accepting = bridge.client();
    assert_eq!(accepting.ask("STREAM ACCEPT ID=bob SILENT=false"), "STREAM STATUS RESULT=OK");
    let mut calling = bridge.client();
    let reply = calling.ask(&format!("STREAM CONNECT ID=alice DESTINATION={host} SILENT=false"));
    assert_eq!(reply, "STREAM STATUS RESULT=OK");
    assert!(Destination::from_base64(&accepting.line()).is_ok());
    calling.0.get_mut().write_all(&vec![5; 100_000]).unwrap();
    calling.finish();
    assert!(accepting.rest() == vec![5; 100_000]);
    accepting.0.get_mut().write_all(b"bye").unwrap();
    accepting.finish();
    assert_eq!(calling.rest(), b"bye");

    // Forwarding: the bridge calls our own server.
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    let mut forwarding = bridge.client();
    assert_eq!(forwarding.ask(&format!("STREAM FORWARD ID=bob PORT={port}")), "STREAM STATUS RESULT=OK");
    let mut calling = bridge.client();
    calling.send(&format!("STREAM CONNECT ID=alice DESTINATION={address} SILENT=true"));
    calling.0.get_mut().write_all(b"hello").unwrap();
    calling.finish();
    let mut visitor = Client(BufReader::new(server.accept().unwrap().0));
    assert!(Destination::from_base64(&visitor.line()).is_ok());
    assert_eq!(visitor.rest(), b"hello");
    visitor.0.get_mut().write_all(b"world").unwrap();
    drop(visitor);
    assert_eq!(calling.rest(), b"world");

    // The session ends with its connection.
    drop(bob);
    let mut gone = String::new();
    for _ in 0..100 {
        gone = bridge.client().ask("STREAM ACCEPT ID=bob SILENT=true");
        if gone.contains("INVALID_ID") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(gone.contains("RESULT=INVALID_ID"), "{gone}");
}

#[test]
fn test_names_come_from_the_address_book_or_the_network() {
    let bridge = Bridge::new("names");
    let known = Keys::destination().public().to_base64();
    std::fs::write(bridge.dir.join("hosts.txt"), format!("# mine\nexample.i2p={known}#!sig=abc\n")).unwrap();
    let mut client = bridge.client();
    let reply = client.ask("NAMING LOOKUP NAME=Example.i2p");
    assert_eq!(reply, format!("NAMING REPLY RESULT=OK NAME=Example.i2p VALUE={known}"));
    assert!(client.ask(&format!("NAMING LOOKUP NAME={known}")).contains("RESULT=OK"));
    assert!(client.ask("NAMING LOOKUP NAME=unknown.i2p").contains("RESULT=KEY_NOT_FOUND"));
    assert!(client.ask("NAMING LOOKUP NAME=nonsense").contains("RESULT=INVALID_KEY"));
    assert!(client.ask("NAMING LOOKUP NAME=ME").contains("RESULT=INVALID_KEY"));
    let nobody = Keys::destination().public().hash().b32();
    assert!(client.ask(&format!("NAMING LOOKUP NAME={nobody}")).contains("RESULT=KEY_NOT_FOUND"));
}

#[test]
fn test_bad_commands_get_the_replies_the_protocol_names() {
    let bridge = Bridge::new("errors");
    for (hello, reply) in [
        ("HELLO VERSION MIN=3.2 MAX=3.4", "HELLO REPLY RESULT=OK VERSION=3.3"),
        ("HELLO VERSION MIN=3.1 MAX=3.2", "HELLO REPLY RESULT=OK VERSION=3.2"),
        ("HELLO VERSION MIN=3.4 MAX=3.4", "HELLO REPLY RESULT=NOVERSION"),
        ("HELLO VERSION MIN=x", "HELLO REPLY RESULT=NOVERSION"),
        ("HELLO VERSION", "HELLO REPLY RESULT=OK VERSION=3.1"),
        ("HELLO VERSION MIN=3.0 MAX=3.0", "HELLO REPLY RESULT=OK VERSION=3.0"),
    ] {
        assert_eq!(bridge.raw().ask(hello), reply);
    }
    assert!(bridge.raw().ask("SESSION CREATE").contains("RESULT=I2P_ERROR"));
    assert!(bridge.client().ask("DANCE").starts_with("DANCE STATUS RESULT=I2P_ERROR"));
    let mut client = bridge.client();
    assert_eq!(client.ask("PING 123"), "PONG 123");
    assert_eq!(client.ask("PING MiXeD case=1"), "PONG MiXeD case=1");
    for (options, result) in [
        ("STYLE=STREAM DESTINATION=TRANSIENT", "I2P_ERROR"),
        ("STYLE=INVALID ID=a DESTINATION=TRANSIENT", "I2P_ERROR"),
        ("STYLE=STREAM ID=a DESTINATION=TRANSIENT SIGNATURE_TYPE=1", "I2P_ERROR"),
        ("STYLE=STREAM ID=a DESTINATION=junk", "INVALID_KEY"),
        ("STYLE=STREAM ID=a", "INVALID_KEY"),
    ] {
        let reply = client.ask(&format!("SESSION CREATE {options}"));
        assert!(reply.starts_with(&format!("SESSION STATUS RESULT={result}")), "{options}: {reply}");
    }
    let generated = client.ask("DEST GENERATE SIGNATURE_TYPE=7");
    let private = generated.split_once("PRIV=").unwrap().1.to_owned();
    assert!(client.ask("DEST GENERATE SIGNATURE_TYPE=0").contains("I2P_ERROR"));
    let mut session = bridge.client();
    let reply = session.ask(&format!("SESSION CREATE STYLE=STREAM ID=\"my id\" DESTINATION={private}"));
    assert_eq!(reply, format!("SESSION STATUS RESULT=OK DESTINATION={private}"));
    let reply = client.ask("SESSION CREATE STYLE=STREAM ID=\"my id\" DESTINATION=TRANSIENT");
    assert!(reply.contains("RESULT=DUPLICATED_ID"), "{reply}");
    let command = "STREAM CONNECT ID=\"my id\" DESTINATION=";
    assert!(bridge.client().ask(&format!("{command}junk")).contains("RESULT=INVALID_KEY"));
    let nobody = Keys::destination().public().to_base64();
    assert!(bridge.client().ask(&format!("{command}{nobody}")).contains("RESULT=CANT_REACH_PEER"));
    assert!(bridge.client().ask("STREAM FORWARD ID=\"my id\" PORT=1 HOST=9.9.9.9").contains("I2P_ERROR"));
    assert!(bridge.client().ask("STREAM FORWARD ID=\"my id\"").contains("I2P_ERROR"));
    let mut long = bridge.client();
    long.send(&"x".repeat(9000));
    assert!(long.0.read_line(&mut String::new()).unwrap_or(0) == 0, "an endless line ends the connection");
}

#[test]
fn test_command_lines_parse_quotes_and_repeated_options() {
    let line = Line::parse(r#"stream  connect A=1 B="two words" C="say \"hi\\\"" A=3 flag"#).unwrap();
    assert!(line.is("STREAM", "CONNECT"));
    assert_eq!(
        (line.get("A"), line.get("B"), line.get("C")),
        (Some("3"), Some("two words"), Some(r#"say "hi\""#))
    );
    assert_eq!((line.get("flag"), line.get("D")), (Some(""), None));
    assert!(Line::parse("A B C=\"open").is_err());
    assert!(Line::parse(&"X=1 ".repeat(65)).is_err());
    assert_eq!(Line::parse("").unwrap(), Line::default());
}

#[test]
fn test_a_router_starts_keeps_its_identity_and_stops() {
    let dir = std::env::temp_dir().join(format!("i2p-router-{}", std::process::id()));
    let config = Config::new(&dir).ipv6(false).reseed(false).sam("127.0.0.1:0".parse().unwrap());
    let router = Router::start(config.clone()).unwrap();
    let at = router.sam_address().unwrap();
    assert!(format!("{router:?}").contains("Router"));
    let status = router.status();
    assert!(status.state == State::Starting && !status.tunnels_ready && status.peers == 0);
    let mut client = Client(BufReader::new(TcpStream::connect(at).unwrap()));
    assert!(client.ask("HELLO VERSION").contains("RESULT=OK"));
    // A session that waits for tunnels ends when the router stops.
    client.send("SESSION CREATE STYLE=STREAM ID=a DESTINATION=TRANSIENT");
    std::thread::sleep(Duration::from_millis(1200));
    let status = router.status();
    assert!(status.destinations == 1 && status.uptime > Duration::from_millis(500), "{status:?}");
    router.stop();
    let mut rest = String::new();
    let _ = client.0.read_to_string(&mut rest); // Some systems report a reset.
    assert!(!rest.contains("RESULT=OK"), "{rest}");
    assert!(TcpStream::connect(at).is_err(), "nobody listens any more");

    let keys = std::fs::read(dir.join("router.keys")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(dir.join("router.keys")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(dir.join("netdb.dat").exists());
    drop(Router::start(config.clone()).unwrap());
    assert_eq!(std::fs::read(dir.join("router.keys")).unwrap(), keys);
    std::fs::write(dir.join("router.keys"), b"damaged").unwrap();
    assert!(Router::start(config.clone()).is_err(), "never silently a new identity");
    assert!(Router::start(config.sam("0.0.0.0:0".parse().unwrap())).is_err(), "SAM has no passwords");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn test_signed_and_raw_datagrams_cross_the_network() {
    let bridge = Bridge::new("datagrams");
    for style in ["DATAGRAM", "RAW"] {
        let open = |id: &str| {
            let mut c = bridge.raw();
            assert!(c.ask("HELLO VERSION MIN=3.2 MAX=3.2").ends_with("VERSION=3.2"));
            let reply=c.ask(&format!("SESSION CREATE STYLE={style} ID={id}{style} DESTINATION=TRANSIENT inbound.quantity=1 outbound.quantity=1"));
            assert!(reply.starts_with("SESSION STATUS RESULT=OK"), "{reply}");
            let name = c.ask("NAMING LOOKUP NAME=ME");
            (c, name.split_once("VALUE=").unwrap().1.to_string())
        };
        let (mut a, alice) = open("alice");
        let (mut b, bob) = open("bob");
        a.send(&format!("{style} SEND DESTINATION={bob} FROM_PORT=12 TO_PORT=34 SIZE=5"));
        a.0.get_mut().write_all(b"a\n\0bc").unwrap();
        let header = b.line();
        assert!(header.starts_with(&format!("{style} RECEIVED")), "{header}");
        assert!(header.contains("SIZE=5") && header.contains("FROM_PORT=12 TO_PORT=34"));
        if style == "DATAGRAM" {
            assert!(header.contains(&alice));
        } else {
            assert!(header.contains("PROTOCOL=18"));
        }
        let mut body = [0; 5];
        b.0.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"a\n\0bc");
    }
}

#[test]
fn test_repliable_datagrams_verify_the_entire_body() {
    let keys = Keys::destination();
    let mut data = keys.public().as_bytes().to_vec();
    data.extend(keys.sign(b"hi"));
    data.extend(b"hi");
    assert_eq!(sam::datagram::verify(&data).unwrap().1, b"hi");
    data.push(1);
    assert!(sam::datagram::verify(&data).is_err());
    assert!(sam::datagram::verify(&data[..50]).is_err());
}

#[test]
fn test_udp_forwarding_headers_and_binary_body() {
    use std::net::UdpSocket;
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let (bridge, at) = Bridge::with_udp("samudp");
    let mut sender = bridge.client();
    assert!(sender.ask("SESSION CREATE STYLE=DATAGRAM ID=send DESTINATION=TRANSIENT").contains("RESULT=OK"));
    let mut receiver = bridge.raw();
    receiver.ask("HELLO VERSION MAX=3.2");
    let port = client.local_addr().unwrap().port();
    assert!(
        receiver
            .ask(&format!("SESSION CREATE STYLE=DATAGRAM ID=recv PORT={port} DESTINATION=TRANSIENT"))
            .contains("RESULT=OK")
    );
    let me = receiver.ask("NAMING LOOKUP NAME=ME");
    let dest = me.split_once("VALUE=").unwrap().1;
    client.send_to(format!("3.2 send {dest} FROM_PORT=123 TO_PORT=456\nHi!").as_bytes(), at).unwrap();
    let mut bytes = [0; 1024];
    let n = client.recv(&mut bytes).unwrap();
    assert!(bytes[..n].ends_with(b" FROM_PORT=123 TO_PORT=456\nHi!"));
}

#[test]
fn test_proxies_exchange_data_with_a_sam_destination() {
    let bridge = Bridge::new("proxies");
    let (_server, address) = bridge.session("server");
    std::fs::write(bridge.dir.join("hosts.txt"), format!("site.i2p={address}\n")).unwrap();
    for mode in 0..3 {
        let at = bridge
            .runtime
            .block_on(sam::proxy::listen(
                "127.0.0.1:0".parse().unwrap(),
                bridge.handle.clone(),
                &bridge.dir,
                mode == 2,
            ))
            .unwrap();
        let mut accept = bridge.raw();
        accept.ask("HELLO VERSION MAX=3.2");
        assert_eq!(accept.ask("STREAM ACCEPT ID=server"), "STREAM STATUS RESULT=OK");
        let mut socket = TcpStream::connect(at).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
        if mode == 0 {
            socket.write_all(b"GET http://site.i2p/page HTTP/1.1\r\nCookie: local\r\n\r\n").unwrap();
        } else if mode == 1 {
            socket.write_all(b"CONNECT site.i2p:80 HTTP/1.1\r\n\r\n").unwrap();
            let mut reply = [0; 39];
            socket.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        } else {
            socket.write_all(b"\x05\x01\0\x05\x01\0\x03\x08site.i2p\0P").unwrap();
            let mut reply = [0; 12];
            socket.read_exact(&mut reply).unwrap();
            assert_eq!(&reply[..4], &[5, 0, 5, 0]);
        }
        assert!(accept.line().ends_with("FROM_PORT=0 TO_PORT=80"));
        if mode != 0 {
            socket.write_all(b"hello").unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
        }
        let request = accept.rest();
        if mode == 0 {
            assert_eq!(request, b"GET /page HTTP/1.0\r\nHost: site.i2p\r\nConnection: close\r\n\r\n");
        } else {
            assert_eq!(request, b"hello");
        }
        accept.0.get_mut().write_all(b"answer").unwrap();
        accept.finish();
        let mut answer = [0; 6];
        socket.read_exact(&mut answer).unwrap();
        assert_eq!(&answer, b"answer");
    }
}

#[test]
fn test_proxy_rejects_non_i2p_targets() {
    for name in ["127.0.0.1", "example.com", "a@site.i2p", "site.i2p.example", "[::1]", "bad..i2p"] {
        assert!(sam::proxy::http(&format!("CONNECT {name}:443 HTTP/1.1\r\n\r\n")).is_err());
    }
}

fn i2cp_write(socket: &mut TcpStream, kind: u8, data: &[u8]) {
    let mut bytes = (data.len() as u32).to_be_bytes().to_vec();
    bytes.push(kind);
    bytes.extend(data);
    socket.write_all(&bytes).unwrap();
}

fn i2cp_read(socket: &mut TcpStream, kind: u8) -> Vec<u8> {
    let mut len = [0; 4];
    socket.read_exact(&mut len).unwrap();
    let mut tag = [0];
    socket.read_exact(&mut tag).unwrap();
    assert_eq!(tag, [kind]);
    let mut data = vec![0; u32::from_be_bytes(len) as usize];
    socket.read_exact(&mut data).unwrap();
    data
}

fn i2cp_config(keys: &Keys, fast: bool) -> Vec<u8> {
    use i2p::wire::Put;
    let mut data = keys.public().as_bytes().to_vec();
    i2p::data::Mapping::of(&[
        ("i2cp.fastReceive", if fast { "true" } else { "false" }),
        ("inbound.quantity", "1"),
        ("outbound.quantity", "1"),
    ])
    .write(&mut data);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    data.put_u64(now.as_millis() as u64);
    data.extend(keys.sign(&data));
    data
}

fn i2cp_open(at: SocketAddr) -> TcpStream {
    let mut socket = TcpStream::connect(at).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    socket.write_all(&[42]).unwrap();
    i2cp_write(&mut socket, 32, b"\x060.9.71");
    let date = i2cp_read(&mut socket, 33);
    assert_eq!(&date[8..], b"\x060.9.71");
    i2cp_write(&mut socket, 8, &[]);
    assert_eq!(i2cp_read(&mut socket, 23).len(), 64);
    socket
}

fn i2cp_session(at: SocketAddr, owner: &Keys, fast: bool) -> TcpStream {
    use i2p::data::{Hash, Lease, LeaseSet, LeaseSetKeys};
    use i2p::wire::Reader;
    let mut socket = i2cp_open(at);
    i2cp_write(&mut socket, 1, &i2cp_config(owner, fast));
    assert_eq!(i2cp_read(&mut socket, 20), [0, 1, 1]);
    let request = i2cp_read(&mut socket, 37);
    let mut r = Reader::new(&request);
    assert_eq!(r.u16().unwrap(), 1);
    let leases: Vec<_> = (0..r.u8().unwrap())
        .map(|_| Lease {
            gateway: Hash(r.array().unwrap()),
            tunnel: r.u32().unwrap(),
            expires: (r.u64().unwrap() / 1000) as u32,
        })
        .collect();
    assert!(r.is_empty());
    let key = LeaseSetKeys::generate();
    let now = leases[0].expires - 600;
    let set = LeaseSet::create(owner, key.public(), &leases, now).unwrap();
    let mut answer = vec![0, 1, 3];
    answer.extend(set.as_bytes());
    answer.extend([1, 0, 4, 0, 32]);
    answer.extend(*key.secret());
    for len in [0, 1, 36, 37, 80] {
        assert!(sam::i2cp::keys(&answer[3..3 + len], now).is_err());
    }
    let mut wrong = answer.clone();
    let n = wrong.len();
    wrong[n - 10] ^= 1;
    assert!(sam::i2cp::keys(&wrong[3..], now).is_err());
    i2cp_write(&mut socket, 41, &answer);
    socket
}

fn packet_session(bridge: &Bridge, style: &str, id: &str) -> (Client, Destination) {
    let mut sam = bridge.client();
    assert!(
        sam.ask(&format!("SESSION CREATE STYLE={style} ID={id} DESTINATION=TRANSIENT")).contains("RESULT=OK")
    );
    let reply = sam.ask("NAMING LOOKUP NAME=ME");
    let dest = Destination::from_base64(reply.split_once("VALUE=").unwrap().1).unwrap();
    (sam, dest)
}

fn i2cp_send(socket: &mut TcpStream, sam: &mut Client, dest: &Destination) {
    use i2p::wire::Put;
    let mut payload = i2p::streaming::wrap(b"hello", 0, 0).unwrap();
    payload[9] = 18;
    let mut message = vec![0, 1];
    message.extend(dest.as_bytes());
    message.put_u32(payload.len() as u32);
    message.extend(payload);
    message.put_u32(59);
    let mut stale = message.clone();
    stale.put_u64(1);
    i2cp_write(socket, 36, &stale);
    assert_eq!(i2cp_read(socket, 22)[6], 3);
    i2cp_write(socket, 5, &message);
    let status = i2cp_read(socket, 22);
    assert_eq!(status[6], 1);
    assert_eq!(&status[11..], 59u32.to_be_bytes());
    assert_eq!(sam.line(), "RAW RECEIVED SIZE=5");
    let mut body = [0; 5];
    sam.0.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"hello");
}

#[test]
fn test_sam_traffic_during_lookup() {
    let (hold, pending) = std::sync::mpsc::channel();
    let bridge = Bridge::start("sam-lookup", None, Some(hold)).unwrap();
    for style in ["RAW", "DATAGRAM"] {
        let (mut receiver, dest) = packet_session(&bridge, style, style);
        let (mut sender, peer) = packet_session(&bridge, style, &format!("send-{style}"));
        let name = peer.hash().b32();
        receiver.send(&format!("NAMING LOOKUP NAME={name}"));
        let Command::Resolve(hash, reply) = pending.recv_timeout(Duration::from_secs(10)).unwrap() else {
            unreachable!()
        };
        assert_eq!(hash, peer.hash());
        receiver.send("PING later");
        sender.send(&format!("{style} SEND DESTINATION={} SIZE=5", dest.to_base64()));
        sender.0.get_mut().write_all(b"hello").unwrap();
        let header = if style == "RAW" {
            "RAW RECEIVED SIZE=5".to_owned()
        } else {
            format!("DATAGRAM RECEIVED DESTINATION={} SIZE=5", peer.to_base64())
        };
        assert_eq!(receiver.line(), header);
        let mut body = [0; 5];
        receiver.0.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"hello");

        let expected = format!("NAMING REPLY RESULT=OK NAME={name} VALUE={}", peer.to_base64());
        assert!(reply.send(Ok(peer)).is_ok());
        assert_eq!(receiver.line(), expected);
        assert_eq!(receiver.line(), "PONG later");
    }
}

#[test]
fn test_i2cp_traffic_during_lookups() {
    use i2p::wire::Put;
    let (hold, pending) = std::sync::mpsc::channel();
    let bridge = Bridge::start("held", None, Some(hold)).unwrap();
    let at = bridge.i2cp();
    let (mut sam, dest) = packet_session(&bridge, "RAW", "raw");
    let owner = Keys::destination();
    let mut socket = i2cp_session(at, &owner, true);
    i2cp_send(&mut socket, &mut sam, &dest);
    let lookup = |socket: &mut TcpStream, id: u32| {
        let mut request = vec![0, 1];
        request.put_u32(id);
        request.put_u32(60_000);
        request.push(0);
        request.extend(owner.public().hash().0);
        i2cp_write(socket, 38, &request);
    };
    lookup(&mut socket, 42);
    let Command::Resolve(hash, reply) = pending.recv_timeout(Duration::from_secs(10)).unwrap() else {
        unreachable!()
    };
    assert_eq!(hash, owner.public().hash());
    i2cp_write(&mut socket, 8, &[]);
    assert_eq!(i2cp_read(&mut socket, 23).len(), 64);

    sam.send(&format!("RAW SEND DESTINATION={} SIZE=4", owner.public().to_base64()));
    sam.0.get_mut().write_all(b"ping").unwrap();
    let packet = i2cp_read(&mut socket, 31);
    assert_eq!(i2p::streaming::unwrap(&packet[10..]).unwrap().3, b"ping");
    assert!(reply.send(Ok(owner.public().clone())).is_ok());
    let answer = i2cp_read(&mut socket, 39);
    assert_eq!(&answer[..7], &[0, 1, 0, 0, 0, 42, 0]);
    assert_eq!(&answer[7..], owner.public().as_bytes());

    for id in 1..=129 {
        lookup(&mut socket, id);
    }
    assert_eq!(i2cp_read(&mut socket, 39), [0, 1, 0, 0, 0, 129, 1]);
    i2cp_write(&mut socket, 34, &hash.0);
    assert_eq!(i2cp_read(&mut socket, 35), hash.0);
    i2cp_write(&mut socket, 34, &[0; 31]);
    assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn test_client_signed_i2cp_session_and_two_way_raw_sam_delivery() {
    for fast in [true, false] {
        i2cp_delivery(fast);
    }
}

fn i2cp_delivery(fast: bool) {
    let bridge = Bridge::new("i2cp");
    let at = bridge.i2cp();
    let (mut sam, dest) = packet_session(&bridge, "RAW", "raw");
    let owner = Keys::destination();
    let mut invalid = i2cp_open(at);
    let mut bad = i2cp_config(&owner, fast);
    *bad.last_mut().unwrap() ^= 1;
    i2cp_write(&mut invalid, 1, &bad);
    assert_eq!(i2cp_read(&mut invalid, 20), [0, 1, 3]);
    let mut socket = i2cp_session(at, &owner, fast);
    // A legacy lookup has no session ID, even on an established socket.
    i2cp_write(&mut socket, 34, &dest.hash().0);
    assert_eq!(i2cp_read(&mut socket, 35), dest.as_bytes());
    i2cp_write(&mut socket, 34, &[0; 32]);
    assert_eq!(i2cp_read(&mut socket, 35), [0; 32]);
    i2cp_write(&mut socket, 8, &[]);
    assert_eq!(i2cp_read(&mut socket, 23).len(), 64);
    i2cp_send(&mut socket, &mut sam, &dest);
    sam.send(&format!("RAW SEND DESTINATION={} SIZE=4", owner.public().to_base64()));
    sam.0.get_mut().write_all(b"pong").unwrap();
    if !fast {
        let available = i2cp_read(&mut socket, 22);
        assert_eq!(available[6], 0);
        i2cp_write(&mut socket, 6, &available[..6]);
    }
    let reply = i2cp_read(&mut socket, 31);
    assert_eq!(i2p::streaming::unwrap(&reply[10..]).unwrap().3, b"pong");
    i2cp_write(&mut socket, 3, &[0, 1]);
    assert_eq!(i2cp_read(&mut socket, 20), [0, 1, 0]);
}

#[test]
fn test_i2cp_lookups_and_connection_limits() {
    use i2p::wire::Put;
    let bridge = Bridge::new("lookup-i2cp");
    let at = bridge.i2cp();
    let (_session, name) = bridge.session("lookup");
    let dest = Destination::from_base64(&name).unwrap();
    std::fs::write(bridge.dir.join("hosts.txt"), format!("found.i2p={name}\n")).unwrap();
    let mut socket = i2cp_open(at);
    for kind in [0, 1, 7] {
        let mut request = vec![255, 255, 0, 0, 0, 2];
        request.put_u32(5000);
        request.push(kind);
        if kind == 0 {
            request.extend(dest.hash().0);
        } else {
            request.put_string("found.i2p");
        }
        i2cp_write(&mut socket, 38, &request);
        let reply = i2cp_read(&mut socket, 39);
        assert_eq!(&reply[..6], &request[..6]);
        if kind == 7 {
            assert_eq!(reply[6], 1);
        } else {
            assert_eq!(&reply[7..], dest.as_bytes());
        }
    }
    i2cp_write(&mut socket, 34, &dest.hash().0);
    assert_eq!(i2cp_read(&mut socket, 35), dest.as_bytes());
    i2cp_write(&mut socket, 34, &[0; 32]);
    assert_eq!(i2cp_read(&mut socket, 35), [0; 32]);
    i2cp_write(&mut socket, 30, &[]);
    assert_eq!(socket.read(&mut [0; 1]).unwrap(), 0);
    for invalid in [&[0; 31][..], &[0; 33][..]] {
        let mut s = i2cp_open(at);
        i2cp_write(&mut s, 34, invalid);
        assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
    }
    for bytes in [&[1u8][..], &[42, 0, 2, 0, 0], &[42, 0, 0, 0, 0, 254]] {
        let mut s = TcpStream::connect(at).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(bytes).unwrap();
        assert_eq!(s.read(&mut [0; 1]).unwrap(), 0);
    }
}

#[test]
fn test_no_listener_accepts_a_public_bind() {
    let bridge = Bridge::new("localonly");
    let bad = "0.0.0.0:0".parse().unwrap();
    let h = &bridge.handle;
    let dir = &bridge.dir;
    bridge.runtime.block_on(async {
        assert!(sam::i2cp::listen(bad, h.clone(), dir).await.is_err());
        assert!(sam::proxy::listen(bad, h.clone(), dir, false).await.is_err());
        assert!(sam::listen_udp(bridge.at, Some(bad), h.clone(), dir).await.is_err());
    });
    let mut cfg = Config::new(dir).listen(false).reseed(false);
    cfg.sam_udp = Some(bridge.at);
    assert!(Router::start(cfg.clone()).is_err());
    cfg.sam_udp = None;
    cfg.i2cp = Some(bad);
    assert!(Router::start(cfg.clone()).is_err());
    cfg.i2cp = Some("127.0.0.1:0".parse().unwrap());
    cfg.http_proxy = cfg.i2cp;
    cfg.socks_proxy = cfg.i2cp;
    let router = Router::start(cfg.transit_limit(0)).unwrap();
    assert!(router.i2cp_address().is_some());
    let (http, socks) = router.proxy_addresses();
    let mut web = TcpStream::connect(http.unwrap()).unwrap();
    web.write_all(b"GET http://example.com/ HTTP/1.1\r\n\r\n").unwrap();
    let mut response = String::new();
    web.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 502"));
    for input in [&[5, 1, 1][..], &[5, 1, 0, 5, 1, 0, 1], &[5, 1, 0, 5, 1, 0, 3, 3, b'a', b':', b'1', 0, 80]]
    {
        let mut s = TcpStream::connect(socks.unwrap()).unwrap();
        s.write_all(input).unwrap();
        let mut buf = vec![];
        s.read_to_end(&mut buf).unwrap();
        assert!(buf == [5, 255] || buf.starts_with(&[5, 0, 5, 4]));
    }
    router.stop();
}

#[test]
fn test_sam_rejects_bad_datagram_options_and_udp_targets() {
    use std::net::UdpSocket;
    let (bridge, at) = Bridge::with_udp("malformed");
    let mut c = bridge.client();
    for options in [
        "HOST=10.0.0.1 PORT=80",
        "PORT=0",
        "PROTOCOL=6",
        "PROTOCOL=17",
        "PROTOCOL=256",
        "FROM_PORT=-1",
        "TO_PORT=65536",
    ] {
        assert!(
            c.ask(&format!("SESSION CREATE STYLE=RAW DESTINATION=TRANSIENT ID=raw {options}"))
                .contains("RESULT=I2P_ERROR")
        );
    }
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let port = udp.local_addr().unwrap().port();
    assert!(
        c.ask(&format!("SESSION CREATE STYLE=RAW DESTINATION=TRANSIENT ID=raw PORT={port} HOST=127.0.0.1"))
            .contains("RESULT=OK")
    );
    let name = c.ask("NAMING LOOKUP NAME=ME");
    let dest = Destination::from_base64(name.split_once("VALUE=").unwrap().1).unwrap();
    let mut sender = bridge.client();
    assert!(sender.ask("SESSION CREATE STYLE=RAW DESTINATION=TRANSIENT ID=s").contains("RESULT=OK"));
    for bytes in [&b"x"[..], b"\xff\n", b"3.2\n", b"2.0 s a\n", b"3.2 x invalid\n", b"3.2 s invalid\n"] {
        udp.send_to(bytes, at).unwrap();
    }
    udp.send_to(format!("3.2 s {}\nhello", dest.hash().b32()).as_bytes(), at).unwrap();
    let mut bytes = [0; 128];
    let n = udp.recv(&mut bytes).unwrap();
    assert_eq!(&bytes[..n], b"hello");
    let mut stream = bridge.client();
    assert!(stream.ask("STREAM ACCEPT ID=raw").contains("INVALID_ID"));
}

#[test]
fn test_http_proxy_rebuilds_headers_and_rejects_ambiguous_requests() {
    let (_, port, req) =
        sam::proxy::http("HEAD http://site.i2p:8080?q HTTP/1.0\r\nAuthorization: omitted\r\n\r\n").unwrap();
    assert_eq!(port, 8080);
    assert_eq!(req.unwrap(), "HEAD /?q HTTP/1.0\r\nHost: site.i2p:8080\r\nConnection: close\r\n\r\n");
    for first in [
        "HEAD /path HTTP/1.1",
        "POST http://x.i2p HTTP/1.1",
        "GET http://x.i2p/a#b HTTP/1.1",
        "CONNECT x.i2p:x HTTP/1.1",
        "GET http://x.i2p/ HTTP/3",
        "GET http://x.i2p HTTP/1.1\r\nTransfer-Encoding: chunked",
        "GET http://x.i2p HTTP/1.1\r\nbroken",
    ] {
        assert!(sam::proxy::http(&format!("{first}\r\n\r\n")).is_err());
    }
    assert!(sam::proxy::http("GET").is_err());
}

#[test]
fn test_stream_session_port_defaults_and_override() {
    let bridge = Bridge::new("streamports");
    let (_server, dest) = bridge.session("server");
    let mut owner = bridge.client();
    assert!(
        owner
            .ask("SESSION CREATE STYLE=STREAM ID=src FROM_PORT=81 TO_PORT=82 DESTINATION=TRANSIENT")
            .contains("RESULT=OK")
    );
    for (opts, expected) in [("", 82), ("TO_PORT=83", 83)] {
        let mut server = bridge.raw();
        server.ask("HELLO VERSION MAX=3.2");
        server.ask("STREAM ACCEPT ID=server");
        let mut call = bridge.client();
        assert!(call.ask(&format!("STREAM CONNECT ID=src DESTINATION={dest} {opts}")).contains("RESULT=OK"));
        assert!(server.line().ends_with(&format!("FROM_PORT=81 TO_PORT={expected}")));
    }
}

/// Regression: one datagram that could not be sent ended the session and its tunnels.
#[test]
fn test_datagrams_that_cannot_be_sent_do_not_end_the_session() {
    let bridge = Bridge::new("unsendable");
    let mut client = bridge.client();
    assert!(client.ask("SESSION CREATE STYLE=RAW ID=r DESTINATION=TRANSIENT").contains("RESULT=OK"));
    let offline = Keys::destination().public().to_base64();
    client.0.get_mut().write_all(b"RAW SEND DESTINATION=nonsense SIZE=1\nx").unwrap();
    assert_eq!(client.ask("PING one"), "PONG one");
    // More than may wait for a lease set.
    for _ in 0..100 {
        let line = format!("RAW SEND DESTINATION={offline} SIZE=1\nx");
        client.0.get_mut().write_all(line.as_bytes()).unwrap();
    }
    assert_eq!(client.ask("PING two"), "PONG two");
}

#[test]
fn test_a_destination_is_refused_while_it_is_in_use_and_free_again_after() {
    let bridge = Bridge::new("twice");
    let private = Keys::destination().to_base64();
    let create = |id: &str| format!("SESSION CREATE STYLE=STREAM ID={id} DESTINATION={private}");
    let mut first = bridge.client();
    assert!(first.ask(&create("a")).contains("RESULT=OK"));
    // Somebody who waits for a stream does not keep the destination.
    let mut accept = bridge.client();
    assert_eq!(accept.ask("STREAM ACCEPT ID=a"), "STREAM STATUS RESULT=OK");
    let mut second = bridge.client();
    assert!(second.ask(&create("b")).contains("RESULT=DUPLICATED_DEST"));
    // A program that starts again does not wait for us to notice that it left.
    drop(first);
    let mut again = bridge.client();
    assert!(again.ask(&create("c")).contains("RESULT=OK"));
    assert!(accept.line().starts_with("STREAM STATUS RESULT=I2P_ERROR"));
}

/// A PRIMARY session without subsessions, and its destination.
fn primary(bridge: &Bridge, id: &str, style: &str) -> (Client, String) {
    let mut control = bridge.raw();
    assert_eq!(control.ask("HELLO VERSION MIN=3.1 MAX=3.3"), "HELLO REPLY RESULT=OK VERSION=3.3");
    let reply = control.ask(&format!(
        "SESSION CREATE STYLE={style} ID={id} DESTINATION=TRANSIENT inbound.quantity=1 outbound.quantity=1"
    ));
    assert!(reply.starts_with("SESSION STATUS RESULT=OK DESTINATION="), "{reply}");
    let me = control.ask("NAMING LOOKUP NAME=ME");
    (control, me.strip_prefix("NAMING REPLY RESULT=OK NAME=ME VALUE=").unwrap().to_owned())
}

fn udp_client() -> (std::net::UdpSocket, u16) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

fn received(socket: &std::net::UdpSocket) -> Vec<u8> {
    let mut bytes = [0; 2048];
    let len = socket.recv(&mut bytes).unwrap();
    bytes[..len].to_vec()
}

fn added(control: &mut Client, options: &str) {
    let reply = control.ask(&format!("SESSION ADD {options}"));
    assert!(reply.starts_with("SESSION STATUS RESULT=OK"), "{options}: {reply}");
}

/// What a torrent client with a DHT does: streams, signed and raw datagrams, one destination.
#[test]
fn test_one_destination_carries_streams_and_datagrams() {
    let (bridge, sam_udp) = Bridge::with_udp("primary");
    let (signed, signed_port) = udp_client();
    let (raw, raw_port) = udp_client();
    let (mut server, address) = primary(&bridge, "server", "PRIMARY");
    added(&mut server, "STYLE=STREAM ID=server-s");
    added(&mut server, &format!("STYLE=DATAGRAM ID=server-d PORT={signed_port} FROM_PORT=7000"));
    added(&mut server, &format!("STYLE=RAW ID=server-r PORT={raw_port} LISTEN_PORT=7001 HEADER=true"));
    // The older name.
    let (mut caller, from) = primary(&bridge, "caller", "MASTER");
    added(&mut caller, "STYLE=STREAM ID=caller-s");
    added(&mut caller, &format!("STYLE=DATAGRAM ID=caller-d PORT={signed_port} FROM_PORT=6000 TO_PORT=7000"));
    added(&mut caller, &format!("STYLE=RAW ID=caller-r PORT={raw_port} FROM_PORT=6001 TO_PORT=7001"));

    let mut accepting = bridge.client();
    assert_eq!(accepting.ask("STREAM ACCEPT ID=server-s"), "STREAM STATUS RESULT=OK");
    let mut calling = bridge.client();
    let reply = calling.ask(&format!("STREAM CONNECT ID=caller-s DESTINATION={address}"));
    assert_eq!(reply, "STREAM STATUS RESULT=OK");
    assert_eq!(accepting.line(), from);

    // Datagrams while the stream is open.
    signed.send_to(format!("3.3 caller-d {address}\nsigned").as_bytes(), sam_udp).unwrap();
    assert_eq!(received(&signed), format!("{from} FROM_PORT=6000 TO_PORT=7000\nsigned").into_bytes());
    raw.send_to(format!("3.3 caller-r {address}\nraw").as_bytes(), sam_udp).unwrap();
    assert_eq!(received(&raw), b"PROTOCOL=18 FROM_PORT=6001 TO_PORT=7001\nraw");

    calling.0.get_mut().write_all(&vec![5; 100_000]).unwrap();
    calling.finish();
    assert!(accepting.rest() == vec![5; 100_000]);
}

/// Each subsession gets what its listen port and protocol say; port 0 gets the rest.
#[test]
fn test_subsessions_are_told_apart_by_protocol_and_port() {
    let (bridge, sam_udp) = Bridge::with_udp("routing");
    let (mut server, address) = primary(&bridge, "server", "PRIMARY");
    let (one, one_port) = udp_client();
    let (rest, rest_port) = udp_client();
    let (any, any_port) = udp_client();
    added(&mut server, &format!("STYLE=RAW ID=one PORT={one_port} LISTEN_PORT=1"));
    added(&mut server, &format!("STYLE=RAW ID=rest PORT={rest_port}"));
    added(&mut server, &format!("STYLE=RAW ID=any PORT={any_port} LISTEN_PROTOCOL=0"));
    added(&mut server, "STYLE=STREAM ID=web FROM_PORT=80");
    added(&mut server, "STYLE=STREAM ID=other");
    let (mut caller, _) = primary(&bridge, "caller", "PRIMARY");
    added(&mut caller, &format!("STYLE=RAW ID=out PORT={one_port} FROM_PORT=5"));
    added(&mut caller, "STYLE=STREAM ID=call");
    for (options, to, body) in
        [("TO_PORT=1", &one, "a"), ("TO_PORT=2", &rest, "b"), ("PROTOCOL=99 TO_PORT=1", &any, "c")]
    {
        one.send_to(format!("3.3 out {address} {options}\n{body}").as_bytes(), sam_udp).unwrap();
        assert_eq!(received(to), body.as_bytes(), "{options}");
    }
    for (port, id) in [(80, "web"), (81, "other")] {
        let mut accepting = bridge.client();
        assert_eq!(accepting.ask(&format!("STREAM ACCEPT ID={id}")), "STREAM STATUS RESULT=OK");
        let mut calling = bridge.client();
        let command = format!("STREAM CONNECT ID=call DESTINATION={address} TO_PORT={port}");
        assert_eq!(calling.ask(&command), "STREAM STATUS RESULT=OK");
        assert!(Destination::from_base64(&accepting.line()).is_ok(), "{port}");
    }
}

#[test]
fn test_a_removed_subsession_ends_and_leaves_the_others() {
    let (bridge, sam_udp) = Bridge::with_udp("removed");
    let (mut server, address) = primary(&bridge, "server", "PRIMARY");
    let (socket, port) = udp_client();
    added(&mut server, "STYLE=STREAM ID=gone FROM_PORT=1");
    added(&mut server, "STYLE=STREAM ID=stays");
    added(&mut server, &format!("STYLE=RAW ID=packets PORT={port}"));
    let (_caller, _) = bridge.session("caller");
    let call = |port: u16, id: &str| {
        let mut accepting = bridge.client();
        assert_eq!(accepting.ask(&format!("STREAM ACCEPT ID={id}")), "STREAM STATUS RESULT=OK");
        let mut calling = bridge.client();
        let command = format!("STREAM CONNECT ID=caller DESTINATION={address} TO_PORT={port}");
        assert_eq!(calling.ask(&command), "STREAM STATUS RESULT=OK");
        accepting.line();
        (accepting, calling)
    };
    let (mut ended, _far) = call(1, "gone");
    let (mut open, mut writer) = call(2, "stays");
    assert!(server.ask("SESSION REMOVE ID=gone").starts_with("SESSION STATUS RESULT=OK"));
    assert_eq!(ended.rest(), b"", "its stream ends");
    assert!(bridge.client().ask("STREAM ACCEPT ID=gone").contains("RESULT=INVALID_ID"));
    assert!(server.ask("SESSION REMOVE ID=gone").contains("RESULT=I2P_ERROR"), "only once");
    writer.0.get_mut().write_all(b"still here").unwrap();
    writer.finish();
    assert_eq!(open.rest(), b"still here");
    // Its place is free again.
    added(&mut server, "STYLE=STREAM ID=gone FROM_PORT=1");
    let _again = call(1, "gone");

    // Nothing of a session outlives its control connection.
    drop(server);
    for _ in 0..200 {
        if bridge.client().ask("STREAM ACCEPT ID=stays").contains("RESULT=INVALID_ID") {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(bridge.client().ask("STREAM CONNECT ID=gone DESTINATION=x").contains("RESULT=INVALID_ID"));
    socket.send_to(format!("3.3 packets {address}\nx").as_bytes(), sam_udp).unwrap();
    let (mut next, _) = primary(&bridge, "server", "PRIMARY");
    added(&mut next, "STYLE=STREAM ID=stays");
    added(&mut next, &format!("STYLE=RAW ID=packets PORT={port}"));
}

#[test]
fn test_subsession_commands_that_are_refused() {
    let (bridge, _) = Bridge::with_udp("refused");
    let mut old = bridge.client();
    let create = "SESSION CREATE STYLE=PRIMARY ID=old DESTINATION=TRANSIENT";
    assert!(old.ask(create).contains("RESULT=I2P_ERROR"), "needs 3.3");
    assert!(old.ask("SESSION ADD STYLE=STREAM ID=x").contains("RESULT=I2P_ERROR"));
    let (mut plain, _) = bridge.session("plain");
    assert!(plain.ask("SESSION ADD STYLE=STREAM ID=x").contains("RESULT=I2P_ERROR"), "not a primary");
    assert!(plain.ask("SESSION REMOVE ID=plain").contains("RESULT=I2P_ERROR"));

    let mut ports = bridge.raw();
    ports.ask("HELLO VERSION MAX=3.3");
    assert!(ports.ask(&format!("{create} FROM_PORT=1")).contains("RESULT=I2P_ERROR"));
    let (mut control, address) = primary(&bridge, "main", "PRIMARY");
    let connect = format!("STREAM CONNECT ID=main DESTINATION={address}");
    assert!(bridge.client().ask(&connect).contains("RESULT=INVALID_ID"), "only subsessions carry data");
    added(&mut control, "STYLE=STREAM ID=s");
    added(&mut control, "STYLE=RAW ID=r PORT=9 LISTEN_PORT=5");
    for (options, result) in [
        ("STYLE=STREAM", "I2P_ERROR"),
        ("STYLE=STREAM ID=s", "DUPLICATED_ID"),
        ("STYLE=STREAM ID=plain", "DUPLICATED_ID"),
        ("STYLE=STREAM ID=main", "DUPLICATED_ID"),
        ("STYLE=STREAM ID=t", "I2P_ERROR"),
        ("STYLE=STREAM ID=t FROM_PORT=1 LISTEN_PORT=2", "I2P_ERROR"),
        ("STYLE=STREAM ID=t FROM_PORT=1 DESTINATION=TRANSIENT", "I2P_ERROR"),
        ("STYLE=PRIMARY ID=t", "I2P_ERROR"),
        ("STYLE=DATAGRAM2 ID=t PORT=9", "I2P_ERROR"),
        ("STYLE=DATAGRAM ID=t", "I2P_ERROR"),
        ("STYLE=DATAGRAM ID=t PORT=9 HOST=10.0.0.1", "I2P_ERROR"),
        ("STYLE=RAW ID=t PORT=9 LISTEN_PORT=5", "I2P_ERROR"),
        ("STYLE=RAW ID=t PORT=9 LISTEN_PORT=65536", "I2P_ERROR"),
        ("STYLE=RAW ID=t PORT=9 LISTEN_PROTOCOL=6", "I2P_ERROR"),
        ("STYLE=RAW ID=t PORT=9 LISTEN_PROTOCOL=17", "I2P_ERROR"),
        ("STYLE=RAW ID=t PORT=9 PROTOCOL=19", "I2P_ERROR"),
        ("STYLE=RAW ID=t PORT=9 PROTOCOL=20", "I2P_ERROR"),
    ] {
        let reply = control.ask(&format!("SESSION ADD {options}"));
        assert!(reply.contains(&format!("RESULT={result}")), "{options}: {reply}");
    }
    assert!(control.ask("SESSION REMOVE ID=main").contains("RESULT=I2P_ERROR"));
    assert!(control.ask("SESSION REMOVE ID=plain").contains("RESULT=I2P_ERROR"), "somebody else's");
    // None of it ended the session, and none of it left anything behind.
    added(&mut control, "STYLE=STREAM ID=t FROM_PORT=1");
    // Streams belong on connections of their own: here they would end the session.
    for command in
        ["ACCEPT ID=t".into(), "FORWARD ID=t PORT=9".into(), format!("CONNECT ID=t DESTINATION={address}")]
    {
        for suffix in ["", " SILENT=true"] {
            let reply = control.ask(&format!("STREAM {command}{suffix}"));
            assert!(reply.starts_with("STREAM STATUS RESULT=I2P_ERROR"), "{command}{suffix}: {reply}");
        }
    }
    assert!(control.ask("SESSION REMOVE ID=t").contains("RESULT=OK"));
}

/// Protocol 0 means any only to the subsessions of 3.3.
#[test]
fn test_a_plain_raw_session_hears_only_its_own_protocol() {
    let bridge = Bridge::new("protocol0");
    let mut session = bridge.raw();
    session.ask("HELLO VERSION MAX=3.2");
    let create = "SESSION CREATE STYLE=RAW ID=r DESTINATION=TRANSIENT PROTOCOL=0";
    assert!(session.ask(create).contains("RESULT=OK"));
    let me = session.ask("NAMING LOOKUP NAME=ME");
    let me = me.split_once("VALUE=").unwrap().1;
    let mut sender = bridge.raw();
    sender.ask("HELLO VERSION MAX=3.2");
    assert!(sender.ask("SESSION CREATE STYLE=RAW ID=s DESTINATION=TRANSIENT").contains("RESULT=OK"));
    for (protocol, body) in [(99, "x"), (0, "y")] {
        let packet = format!("RAW SEND DESTINATION={me} PROTOCOL={protocol} SIZE=1\n{body}");
        sender.0.get_mut().write_all(packet.as_bytes()).unwrap();
    }
    assert!(session.line().contains("PROTOCOL=0 "), "only the second");
}

/// Regression: a session may not grow without bounds.
#[test]
fn test_subsessions_are_limited() {
    let (bridge, _) = Bridge::with_udp("many");
    let (mut control, _) = primary(&bridge, "main", "PRIMARY");
    let ok = (1..=100)
        .filter(|port| {
            control.ask(&format!("SESSION ADD STYLE=STREAM ID=s{port} FROM_PORT={port}")).contains("=OK")
        })
        .count();
    assert_eq!(ok, 32);
    assert!(control.ask("SESSION REMOVE ID=s1").contains("=OK"));
    added(&mut control, "STYLE=STREAM ID=more FROM_PORT=200");
}

/// Windows reports a datagram to a closed port as an error of the next receive. Other clients need
/// the socket after that.
#[test]
fn test_a_client_that_is_gone_does_not_end_udp_for_the_others() {
    let (bridge, sam_udp) = Bridge::with_udp("gone");
    let (gone, gone_port) = udp_client();
    let (stays, stays_port) = udp_client();
    let (mut server, address) = primary(&bridge, "server", "PRIMARY");
    added(&mut server, &format!("STYLE=RAW ID=gone PORT={gone_port} LISTEN_PORT=1"));
    added(&mut server, &format!("STYLE=RAW ID=stays PORT={stays_port} LISTEN_PORT=2"));
    added(&mut server, &format!("STYLE=RAW ID=out PORT={stays_port} LISTEN_PORT=3"));
    drop(gone);
    for _ in 0..3 {
        // The second one is behind the first in every queue: when it is here, the first was sent.
        for to in [1, 2] {
            let header = format!("3.3 out {address} TO_PORT={to}");
            stays.send_to(format!("{header}\nstill here").as_bytes(), sam_udp).unwrap();
        }
        assert_eq!(received(&stays), b"still here");
    }
}
