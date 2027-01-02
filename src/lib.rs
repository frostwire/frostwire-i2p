// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! An I2P router that runs inside your program, with a SAM v3 bridge for programs that speak I2P
//! through one, such as BitTorrent clients.
//!
//! This page is the manual: what I2P is, the words it uses, how to start, watch and stop a router,
//! how to carry traffic over it, and what to do when it does not work. The crate is **experimental**.
//! Nobody has reviewed it for anonymity, so do not rely on it where that matters.
//!
//! 1. [What I2P is](#what-i2p-is)
//! 2. [Concepts](#concepts)
//! 3. [Quick start](#quick-start)
//! 4. [Watching the router](#watching-the-router)
//! 5. [Stopping](#stopping)
//! 6. [Carrying traffic through SAM](#carrying-traffic-through-sam)
//! 7. [Traffic for others](#traffic-for-others)
//! 8. [Settings](#settings)
//! 9. [Troubleshooting](#troubleshooting)
//! 10. [Limits](#limits)
//!
//! # What I2P is
//!
//! I2P is a network on top of the internet in which both ends of a conversation stay hidden from each
//! other and from those in between. Every participant runs a router. Traffic passes through several
//! routers run by strangers, in layers of encryption, so that no single one knows both who speaks and
//! who listens. Services live inside the network: web sites in it are called eepsites, and BitTorrent
//! works there too.
//!
//! I2P hides *whom you talk to*. It does not hide *that you use I2P*: your internet provider, the
//! routers you link to and the hosts that hand out the first router addresses all see your IP address.
//!
//! # Concepts
//!
//! | Word | Meaning | In this crate |
//! |---|---|---|
//! | Router | A program that takes part in the network. Its identity is public and tied to an IP address. | [`Router`] |
//! | Destination | An endpoint of anonymous traffic, like an address and port. It is a public key, and it is not tied to a router in public. | [`data::Destination`], made by [`data::Keys`] |
//! | `.b32.i2p` name | A short name for a destination: the hash of its key in base32. | [`data::Hash::b32`] |
//! | Tunnel | A one-way path through a few routers, rebuilt every ten minutes. Traffic leaves through outbound tunnels and arrives through inbound ones, so a conversation needs both. | counted in [`Status`] |
//! | NetDB | The network's distributed directory of routers and destinations. Routers called floodfills keep it. | [`Status::known_routers`], [`Status::floodfills`] |
//! | Reseeding | Fetching the first routers over HTTPS from a few public hosts, as a signed file. | [`Config::reseed`] |
//! | SAM | A line-based protocol on a local TCP port, through which other programs open destinations and streams. | [`Config::sam`] |
//!
//! # Quick start
//!
//! Add the crate with `cargo add frostwire-i2p`, or by hand:
//!
//! ```toml
//! [dependencies]
//! frostwire-i2p = "0.1.9"
//! ```
//!
//! The library is called `i2p`. Start a router, wait for its tunnels, use it, stop it:
//!
//! ```no_run
//! use std::time::{Duration, Instant};
//! use i2p::{Config, Router};
//!
//! // Keys and known routers are kept here. Use the same directory every time.
//! let config = Config::new("i2p-data").sam("127.0.0.1:0".parse().unwrap());
//! let router = Router::start(config)?;
//!
//! let deadline = Instant::now() + Duration::from_secs(300);
//! while !router.status().tunnels_ready {
//!     if Instant::now() > deadline {
//!         eprintln!("no tunnels: {:?}", router.status().last_error);
//!         break;
//!     }
//!     std::thread::sleep(Duration::from_secs(1));
//! }
//! println!("SAM bridge at {:?}", router.sam_address());
//!
//! router.stop();
//! # Ok::<(), i2p::Error>(())
//! ```
//!
//! The API is synchronous. The router brings its own threads, so your program needs no async runtime.
//!
//! # Watching the router
//!
//! [`Router::status`] returns a snapshot and never waits for the network. Two fields matter most:
//! [`Status::state`] says whether the router has met others, and [`Status::tunnels_ready`] whether it
//! can carry traffic.
//!
//! ```
//! use i2p::{State, Status};
//!
//! /// One line for people.
//! fn describe(status: &Status) -> String {
//!     match status.state {
//!         State::Started if status.tunnels_ready => format!(
//!             "ready: {} tunnels in, {} out, {} routers known",
//!             status.inbound_tunnels, status.outbound_tunnels, status.known_routers
//!         ),
//!         State::Started => "connected, building tunnels".to_owned(),
//!         State::Starting => "looking for other routers".to_owned(),
//!         _ => "off".to_owned(),
//!     }
//! }
//! assert_eq!(describe(&Status::default()), "off");
//! ```
//!
//! # Stopping
//!
//! [`Router::stop`] closes streams and links, saves the NetDB and ends the router's threads before it
//! returns, which takes up to a few seconds. Dropping the router does the same. Afterwards a new router
//! can start in the same data directory, with the same identity:
//!
//! ```
//! use i2p::{Config, Router};
//!
//! # let dir = std::env::temp_dir().join(format!("i2p-guide-stop-{}", std::process::id()));
//! let config = Config::new(&dir).reseed(false); // Offline, for this example.
//! Router::start(config.clone())?.stop();
//!
//! let again = Router::start(config)?;
//! drop(again); // As good as `stop`.
//! # std::fs::remove_dir_all(dir)?;
//! # Ok::<(), i2p::Error>(())
//! ```
//!
//! # Carrying traffic through SAM
//!
//! The crate has no API of its own for streams yet: use the SAM bridge, from your program or from
//! another one. A client connects to [`Router::sam_address`] and sends one command per line. The first
//! is always `HELLO VERSION`. These commands need no network, so this example runs as it stands:
//!
//! ```
//! use std::io::{BufRead, BufReader, Write};
//! use std::net::TcpStream;
//! use i2p::{Config, Router, data::Keys};
//!
//! /// Sends a command and returns the reply.
//! fn ask(sam: &mut BufReader<TcpStream>, command: &str) -> std::io::Result<String> {
//!     sam.get_mut().write_all(format!("{command}\n").as_bytes())?;
//!     let mut reply = String::new();
//!     sam.read_line(&mut reply)?;
//!     Ok(reply.trim_end().to_owned())
//! }
//!
//! # let dir = std::env::temp_dir().join(format!("i2p-guide-sam-{}", std::process::id()));
//! let router = Router::start(Config::new(&dir).reseed(false).sam("127.0.0.1:0".parse().unwrap()))?;
//! let mut sam = BufReader::new(TcpStream::connect(router.sam_address().unwrap())?);
//!
//! let hello = ask(&mut sam, "HELLO VERSION MIN=3.0 MAX=3.1")?;
//! assert_eq!(hello, "HELLO REPLY RESULT=OK VERSION=3.1");
//!
//! // New keys for a destination. Keep PRIV secret, and give it back later to have the same address.
//! let made = ask(&mut sam, "DEST GENERATE SIGNATURE_TYPE=7")?;
//! let private = made.split_once("PRIV=").unwrap().1;
//! println!("my address: {}", Keys::from_base64(private)?.public().hash().b32());
//!
//! router.stop();
//! # std::fs::remove_dir_all(dir)?;
//! # Ok::<(), i2p::Error>(())
//! ```
//!
//! With tunnels up, a *session* opens a destination and a *stream* connects it to another. The session
//! lasts as long as the connection that created it, and each stream takes a connection of its own:
//!
//! ```no_run
//! use std::io::{BufRead, BufReader, Read, Write};
//! use std::net::{SocketAddr, TcpStream};
//!
//! /// Connects to the bridge and sends commands; returns the connection and the last reply.
//! fn sam(at: SocketAddr, command: &str) -> std::io::Result<(BufReader<TcpStream>, String)> {
//!     let mut sam = BufReader::new(TcpStream::connect(at)?);
//!     let mut reply = String::new();
//!     for line in ["HELLO VERSION MIN=3.0 MAX=3.1", command] {
//!         sam.get_mut().write_all(format!("{line}\n").as_bytes())?;
//!         reply.clear();
//!         sam.read_line(&mut reply)?;
//!     }
//!     Ok((sam, reply))
//! }
//!
//! /// Fetches the front page of an eepsite.
//! fn fetch(at: SocketAddr, host: &str) -> std::io::Result<String> {
//!     // Keep `_session`: closing it closes the destination and its streams.
//!     let (_session, reply) = sam(at, "SESSION CREATE STYLE=STREAM ID=demo DESTINATION=TRANSIENT")?;
//!     if !reply.contains("RESULT=OK") {
//!         return Err(std::io::Error::other(reply));
//!     }
//!     let (mut stream, reply) = sam(at, &format!("STREAM CONNECT ID=demo DESTINATION={host}"))?;
//!     if !reply.contains("RESULT=OK") {
//!         return Err(std::io::Error::other(reply));
//!     }
//!     // From here on the connection is the stream.
//!     write!(stream.get_mut(), "GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")?;
//!     let mut page = String::new();
//!     stream.read_to_string(&mut page)?;
//!     Ok(page)
//! }
//! ```
//!
//! | Command | What it does here |
//! |---|---|
//! | `HELLO VERSION` | Agrees on 3.0 through 3.3. Defaults to 3.1 without MAX. |
//! | `DEST GENERATE` | Makes Ed25519 keys (`SIGNATURE_TYPE=7`, the only type we make). |
//! | `SESSION CREATE STYLE=STREAM` | Opens a destination, `TRANSIENT` or from private keys. Replies once others can reach it. |
//! | `SESSION CREATE STYLE=PRIMARY` | Opens a destination for subsessions, with 3.3. `MASTER` is its older name. |
//! | `SESSION ADD`, `SESSION REMOVE` | Adds a STREAM, DATAGRAM or RAW subsession to it, or ends one and its streams. |
//! | `STREAM CONNECT` | Connects to a `.b32.i2p` name, a name in `hosts.txt` or a whole destination. |
//! | `STREAM ACCEPT` | Waits for one incoming stream. |
//! | `STREAM FORWARD` | Hands every incoming stream to a local server on PORT. |
//! | `NAMING LOOKUP` | Turns a name into a destination; `NAME=ME` is the session's own. |
//! | `PING`, `QUIT` | Keep a connection alive, end it. |
//!
//! `SESSION CREATE` understands `inbound.quantity` and `outbound.quantity` (tunnels each way, 1 to 6, 2
//! unless given) and `inbound.length` and `outbound.length` (hops, 1 to 4, 3 unless given). The larger
//! of the two counts for both directions. Other tunnel options are ignored.
//!
//! For both stream and datagram forwarding, `HOST` must be a loopback IP address.
//!
//! After `STREAM STATUS RESULT=OK`, `STREAM ACCEPT` waits for a caller. If the session ends while
//! it waits, it sends `STREAM STATUS RESULT=I2P_ERROR`. Otherwise it sends the caller's destination
//! on one line, then the stream data. With SAM 3.2 or 3.3 the line ends in `FROM_PORT=n TO_PORT=n`.
//! `STREAM FORWARD` starts each connection to the local server with the same line.
//! Use `SILENT=true` to omit it when the server knows nothing of SAM, as with a web server.
//! On dedicated stream connections, silent ACCEPT and CONNECT send `STREAM STATUS` only to report
//! `RESULT=INVALID_ID` for an unknown session. FORWARD still replies on the control connection.
//!
//! ```no_run
//! use std::io::{self, BufRead, BufReader, Read, Write};
//! use std::net::TcpStream;
//!
//! // Keep the demo session open and pass a fresh connection after HELLO VERSION.
//! fn accept(stream: &mut BufReader<TcpStream>, buf: &mut [u8]) -> io::Result<usize> {
//!     writeln!(stream.get_mut(), "STREAM ACCEPT ID=demo")?;
//!     let mut status = String::new();
//!     stream.by_ref().take(8192).read_line(&mut status)?;
//!     if status.trim_end() != "STREAM STATUS RESULT=OK" {
//!         return Err(io::Error::other(status));
//!     }
//!     let mut caller = String::new();
//!     stream.by_ref().take(8192).read_line(&mut caller)?;
//!     if !caller.ends_with('\n') {
//!         return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete SAM caller line"));
//!     }
//!     if caller.starts_with("STREAM STATUS ") {
//!         return Err(io::Error::other(caller));
//!     }
//!     stream.read(buf) // Keep using the same reader for any data it already buffered.
//! }
//! ```
//!
//! With `STYLE=DATAGRAM` or `STYLE=RAW`, send `DATAGRAM SEND` or `RAW SEND` with `DESTINATION`,
//! `SIZE` and exactly that many bytes after the newline (at most 30 KiB). Use a `.b32.i2p` name
//! or a whole destination. For a name in `hosts.txt`, use `NAMING LOOKUP` first. Sends get no reply.
//! `FROM_PORT` and `TO_PORT` set stream and packet ports. `PROTOCOL` is for RAW and defaults to 18.
//! DATAGRAM verifies the sender signature but does not prevent replay. RAW has no sender authentication.
//!
//! Set [`Config::sam_udp`] to a fixed loopback address to enable UDP. Send it one packet containing
//! `3.x ID DESTINATION [options]`, a newline and the data. Set `PORT` on the session to receive
//! packets over UDP instead of TCP. Anyone on that computer can use the bridge.
//!
//! Each header below ends with a newline, followed by the data. `sender` is the sender's destination
//! in base64. Bracketed fields appear only with SAM 3.2 or 3.3. In those versions, set `HEADER=true`
//! on a RAW session to get the UDP header. Otherwise RAW over UDP carries only the data.
//!
//! | Transport | Style | Header |
//! |---|---|---|
//! | TCP | DATAGRAM | `DATAGRAM RECEIVED DESTINATION=sender SIZE=n [FROM_PORT=n TO_PORT=n]` |
//! | TCP | RAW | `RAW RECEIVED SIZE=n [PROTOCOL=n FROM_PORT=n TO_PORT=n]` |
//! | UDP | DATAGRAM | `sender [FROM_PORT=n TO_PORT=n]` |
//! | UDP | RAW | `[PROTOCOL=n FROM_PORT=n TO_PORT=n]` |
//!
//! A PRIMARY session carries streams and datagrams on one destination, as a torrent client with a
//! DHT needs. Add its subsessions, at most 32, on the connection that made it, and use their IDs
//! from other connections or over UDP. Incoming traffic goes by protocol and `LISTEN_PORT`, which is
//! `FROM_PORT` unless given; 0 takes what no other subsession does. RAW ones may also choose a
//! `LISTEN_PROTOCOL`, 0 for any but streams. Datagram subsessions need [`Config::sam_udp`] and a
//! `PORT`. DATAGRAM2, DATAGRAM3 and the per-datagram options of 3.3 (`SEND_TAGS`, `TAG_THRESHOLD`,
//! `EXPIRES`, `SEND_LEASESET`) are not supported: those styles are refused, those options ignored.
//!
//! ## I2CP sessions
//!
//! Set [`Config::i2cp`] to a loopback address and read [`Router::i2cp_address`] after startup.
//! One destination per socket. The client signs its SessionConfig and LeaseSet2 and
//! supplies one X25519 decryption key. The signing secret stays with the client.
//! Host and legacy destination hash lookups work before and during a session.
//! The bridge handles date negotiation, tunnel renewal,
//! 32 KiB payloads, fast and queued receive, local send acknowledgement and teardown.
//! It does not implement legacy lease sets, multisession, encrypted lease sets,
//! delivery receipts, TLS or user authentication. Only enable it on a trusted host.
//!
//! ## Local proxies
//!
//! Set [`Config::http_proxy`] or [`Config::socks_proxy`] to a loopback socket address.
//! Both default to off. Each listener shares one transient identity across connections.
//! HTTP accepts absolute HTTP GET and HEAD requests, rebuilding the headers with only
//! Host and Connection, and CONNECT tunnels. SOCKS5 supports unauthenticated CONNECT
//! with a domain name (use socks5h). Only .i2p names resolve. There is no outproxy or
//! system DNS fallback. Local programs can use the listeners without authentication.
//!
//! ## BitTorrent
//!
//! libtorrent brings its own SAM client: set `i2p_hostname` and `i2p_port` to
//! [`Router::sam_address`]. It finds peers through HTTP trackers that are I2P destinations themselves,
//! and through peer exchange. It has no UDP trackers and no DHT over I2P yet; the router already carries
//! the datagrams they need. A
//! download between two libtorrent sessions on two routers has been seen to work. Expect tens of
//! KiB/s for each peer.
//!
//! To try it without writing a program, run the router from the repository and point the client at
//! port 7656:
//!
//! ```sh
//! cargo run --release --example router -- i2p-data 127.0.0.1:7656
//! ```
//!
//! # Traffic for others
//!
//! I2P lives on its users: every tunnel runs through other people's routers. This router does its
//! part, as the Java router does unless told otherwise. Once it has tunnels of its own, it agrees to
//! be a hop of other routers' tunnels, within the bandwidth that [`Config::share`] grants: 64 KiB/s
//! each way unless you choose. Your own traffic then hides among theirs. The traffic is encrypted
//! for others; this router can read none of it.
//!
//! To be useful, a router must also be reachable. Once it has met others, it listens on a port of its
//! own ([`Config::listen`], [`Config::port`]) and finds out where others can dial it
//! ([`Config::upnp`]): at its own address if that is public, or at the home gateway's, which it asks
//! with UPnP to forward the port, and to stop again when the router stops. This also works when the
//! gateway keeps the connection open after a complete reply. Behind a gateway without UPnP,
//! you can forward the port by hand and give it to [`Config::incoming`].
//!
//! Over UDP, a configured or mapped address is advertised until a test finds it unreachable.
//! Addresses learned from other routers and IPv6 addresses require a successful test first.
//! A firewalled router can publish IPv4 introducers. [`Status::udp_reachability`] reports
//! the last test. Inconclusive tests retry in a minute and keep the previous decision for
//! that address. Turn off [`Config::listen`] to keep both transports outbound-only.
//!
//! Each SSU2 helper table counts requests from a peer across all its sessions. A peer can
//! hold up to 16 places in each introduction table and 8 in each peer test table. As Charlie,
//! the router accepts up to four introductions to the same Alice in 15 seconds.
//!
//! When packets arrive in bursts, the router reads up to 64 SSU2 datagrams at a time
//! from either the IPv4 or the IPv6 socket before returning to other work.
//!
//! [`Status::public_address`] says where others dial, [`Status::transit_tunnels`] and
//! [`Status::transit_bytes`] show current tunnels and the bytes charged before forwarding.
//! [`Status::transit_builds_queued`] counts build responses admitted by a transport,
//! [`Status::transit_tunnels_used`] counts tunnels that admitted data at least once and
//! [`Status::transit_forward_failures`] counts local send failures before queue admission.
//! These local counters cannot confirm delivery at the next router. Tunnels last ten minutes, and those that run
//! through a router break when it stops. [`Router::stop_gracefully`] lets them end first:
//!
//! ```
//! use std::time::Duration;
//! use i2p::{Config, Router};
//!
//! # let dir = std::env::temp_dir().join(format!("i2p-guide-share-{}", std::process::id()));
//! // A fast line can give more; 0 takes part in no tunnel of others, and tells the network so.
//! let router = Router::start(Config::new(&dir).reseed(false).share(256))?;
//! let status = router.status();
//! println!("carrying {} tunnels, {} bytes so far", status.transit_tunnels, status.transit_bytes);
//! router.stop_gracefully(Duration::from_mins(11));
//! # std::fs::remove_dir_all(dir)?;
//! # Ok::<(), i2p::Error>(())
//! ```
//!
//! # Settings
//!
//! | Setting | Default | Meaning |
//! |---|---|---|
//! | [`Config::data_dir`] | none, you choose | Where the files below live. Give each running router its own. |
//! | [`Config::sam`] | off | Address of the SAM bridge. Loopback only: SAM has no passwords, so every program on the computer may use it. |
//! | [`Config::sam_udp`] | off | Optional UDP listener for SAM. Requires SAM TCP. |
//! | [`Config::i2cp`] | off | Local client sessions with externally signed lease sets. |
//! | [`Config::http_proxy`], [`Config::socks_proxy`] | off | Loopback proxies for I2P destinations. |
//! | [`Config::transit_limit`] | 1,000 | Additional tunnel ceiling. Zero disables participation. |
//! | [`Config::transit_budget`] | unset | Set share as a percentage of a KiB/s budget. |
//! | [`Config::reseed`] | on | Whether to fetch routers over HTTPS when fewer than 40 current ones are known. |
//! | [`Config::share`] | 64 KiB/s | Bandwidth for other routers' tunnels. Below 12, none. |
//! | [`Config::listen`] | on | Whether others may dial us. |
//! | [`Config::port`] | chosen once | The port for that, between 9111 and 30777 unless you choose. |
//! | [`Config::upnp`] | on | Whether to find out the public address, and open the port at the gateway with UPnP. |
//! | [`Config::ipv6`] | on | Use IPv6 only if this computer has a public IPv6 address. Publish it only after a peer test finds it reachable. Off with `incoming`. |
//! | [`Config::incoming`] | off | Where to listen and the public address that leads there. Replaces `port` and `upnp` and turns off IPv6. `listen(false)` overrides this setting. |
//!
//! | File in the data directory | Content |
//! |---|---|
//! | `router.keys` | The router's private keys, readable by its owner only (on Unix). Without it the router gets a new identity. |
//! | `netdb.dat` | Known routers. Saves the next start from reseeding. |
//! | `netdb.profiles` | How well each of them has served us. |
//! | `router.port` | The port chosen for links from others, kept so that the address others know stays right. |
//! | `hosts.txt` | Yours to write: one `name.i2p=destination` per line, for names that do not end in `.b32.i2p`. |
//!
//! # Troubleshooting
//!
//! | What you see | Likely cause and what to do |
//! |---|---|
//! | [`Router::start`] fails | The data directory cannot be written, the SAM port is taken (use port 0), the SAM address is not loopback, or `router.keys` is damaged. The [`Error`] says which. |
//! | `known_routers` stays 0 | No reseed host could be reached or used. [`Status::last_error`] starts with `reseeding failed`. The router tries again after 15 minutes; HTTPS to the internet must be allowed. With `reseed(false)` and an empty data directory this is expected. |
//! | Routers are known, but `peers` stays 0 | A firewall blocks outgoing TCP and UDP to arbitrary ports, or the computer's clock is wrong: links fail when two clocks differ by more than 60 seconds. The router asks those it dials for the time and corrects its own clock once five agree, or ten if it is off by more than a day. |
//! | `peers` grows, but `tunnels_ready` stays false | Builds are refused or lost. Some always are: compare `builds_succeeded` with `builds_sent` and give it a few minutes. |
//! | `SESSION STATUS RESULT=DUPLICATED_ID` | Another connection holds a session with this `ID`. |
//! | `NAMING REPLY RESULT=KEY_NOT_FOUND` | The destination is offline, or the name is not in `hosts.txt`. |
//! | `STREAM STATUS RESULT=CANT_REACH_PEER` or `TIMEOUT` | The other side is offline or slow. Try again. |
//! | `public_address` stays `None` | The gateway does not speak UPnP, has it turned off, or has no public address of its own (a provider's NAT). `last_error` starts with `UPnP` if a gateway answered but could not help. The router works all the same; forward the port by hand to let others dial it. |
//! | `transit_tunnels` stays 0 | Normal for the first minutes, and with a share below 12 KiB/s. Others pick routers they have known for a while. |
//! | `last_error` is `the router crashed` | A bug. The state is [`State::Stopped`]; start a new router, and please report it. |
//!
//! # Limits
//!
//! What the router does not do today:
//!
//! - Behind a firewall, others reach it over UDP through introducers, in IPv4 only; over TCP,
//!   behind a gateway without UPnP, nobody can dial it. Peer tests check the UDP port only; whether
//!   others reach the TCP port, the router learns once somebody has, and in IPv6 it publishes the
//!   TCP port when peer tests find the UDP port reachable.
//! - It finds no path MTU: SSU2 datagrams are as large as a 1500-byte MTU allows, or as the other
//!   router publishes.
//! - It carries traffic for others, but keeps no part of the NetDB for them: it is never a floodfill.
//! - SAM omits TLS, authentication, Datagram2 and Datagram3.
//! - There are no encrypted lease sets (the long `.b32.i2p` names), no post-quantum handshakes, and no
//!   subscriptions to address books.
//! - Destinations of our own always use Ed25519 signatures.
//!
//! Fixed bounds keep memory in check, among them the links to other routers (300 with
//! the usual share, from 120 to 1400 with others), 1000 tunnels of others, 1024 streams and 4096 remembered
//! peers per destination and 1024 connections to the SAM bridge.
//!
//! # The rest of the API
//!
//! [`data`] holds destinations, their keys and their names. [`encoding`] holds I2P's base64 and base32.
//! Everything that can fail returns [`Error`].
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

pub mod clock;
#[doc(hidden)]
pub mod core;
#[doc(hidden)]
pub mod crypto;
pub mod data;
pub mod encoding;
mod error;
#[doc(hidden)]
pub mod garlic;
#[doc(hidden)]
pub mod handle;
#[doc(hidden)]
pub mod i2np;
#[doc(hidden)]
pub mod netdb;
#[doc(hidden)]
pub mod reseed;
mod router;
#[doc(hidden)]
pub mod sam;
#[doc(hidden)]
pub mod streaming;
#[doc(hidden)]
pub mod transport;
#[doc(hidden)]
pub mod tunnel;
#[doc(hidden)]
pub mod upnp;
#[doc(hidden)]
pub mod wire;

pub use error::{Error, Result};
pub use router::{Config, Router, State, Status};
#[doc(hidden)]
pub use router::{neighborhood, write_link};
pub use transport::ssu2::peer_test::Reachability;

/// The README's example, compiled by `cargo test --doc` so that it stays true.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
