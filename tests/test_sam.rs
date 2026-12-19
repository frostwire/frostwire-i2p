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
use i2p::handle::Handle;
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
        Self::with_udp(name, None)
    }
    fn with_udp(name: &str, udp: Option<SocketAddr>) -> Self {
        let dir = std::env::temp_dir().join(format!("i2p-sam-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let runtime =
            tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let (commands, mut receiver) = tokio::sync::mpsc::channel(1024);
        let at = "127.0.0.1:0".parse().unwrap();
        let handle = Handle::new(commands);
        let at = runtime.block_on(sam::listen_udp(at, udp, handle.clone(), &dir)).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let driver = std::thread::spawn(move || {
            let mut net = Net::new(60, 1, 60);
            while !stopping.load(Ordering::Acquire) {
                while let Ok(command) = receiver.try_recv() {
                    let now = net.now;
                    command.run(&mut net.cores[0].1, now);
                }
                net.run(1, |_| true);
                // 50 ms pass in half a millisecond.
                std::thread::sleep(Duration::from_micros(500));
            }
        });
        Self { handle, at, dir, stop, driver: Some(driver), runtime }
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
        ("HELLO VERSION MIN=3.2 MAX=3.3", "HELLO REPLY RESULT=OK VERSION=3.2"),
        ("HELLO VERSION MIN=3.3 MAX=3.3", "HELLO REPLY RESULT=NOVERSION"),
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
    let at = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let bridge = Bridge::with_udp("samudp", Some(at));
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
