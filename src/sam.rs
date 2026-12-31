// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! The SAM v3 bridge: how programs in other languages use the router.
//!
//! See <https://i2p.net/en/docs/api/samv3/>. Streams, Datagram1 and RAW, also
//! together on one destination, through 3.3.

pub mod datagram;
pub mod i2cp;
mod line;
pub mod proxy;
use datagram::Mode;
type Session = (Arc<Endpoint>, Kind);

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::core::ClientSettings;
use crate::data::{Destination, Hash, Keys};
use crate::error::{Error, Result};
use crate::handle::{Endpoint, Handle, IN_USE, StreamIo};
pub use line::Line;

/// The longest command we read. Private keys in base64 take about 900 bytes.
const MAX_LINE: usize = 8 * 1024;
/// The most clients at a time.
const MAX_CLIENTS: usize = 1024;
/// How long a new client may take for its first commands.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a stream may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
/// How long to wait for a destination that is in use, and how often to look. A program that starts
/// again may be back before we have noticed that it left.
const IN_USE_PATIENCE: (Duration, Duration) = (Duration::from_secs(1), Duration::from_millis(50));
/// Our only signature type: Ed25519.
const ED25519: &str = "7";
/// Options that a session without subsessions has, but not a primary one.
const OF_SUBSESSIONS: [&str; 8] =
    ["PORT", "HOST", "FROM_PORT", "TO_PORT", "PROTOCOL", "LISTEN_PORT", "LISTEN_PROTOCOL", "HEADER"];
/// What we say to an ID that another session has.
const DUPLICATED: &str = "this ID is in use";
/// Tunnels of a session that does not ask for a number.
const DEFAULT_QUANTITY: usize = 2;
/// Hops of a session that does not ask for a number.
const DEFAULT_LENGTH: usize = 3;

/// What a session is for.
#[derive(Clone, Copy)]
enum Kind {
    /// Streams.
    Streams,
    /// Datagrams.
    Packets(Mode),
    /// Only to hold subsessions.
    Primary,
}

/// What all clients share.
struct Bridge {
    /// Reaches the router.
    handle: Handle,
    /// Sessions by ID.
    sessions: Mutex<HashMap<String, Session>>,
    udp: Option<Arc<tokio::net::UdpSocket>>,
    /// The address book: lines of `name=destination`.
    hosts: PathBuf,
}

/// Starts to listen and returns the real address. Ends with the runtime it runs in.
pub async fn listen(at: SocketAddr, handle: Handle, data_dir: &Path) -> Result<SocketAddr> {
    listen_udp(at, None, handle, data_dir).await
}

/// Start SAM with an optional loopback datagram port.
pub async fn listen_udp(
    at: SocketAddr,
    udp: Option<SocketAddr>,
    handle: Handle,
    data_dir: &Path,
) -> Result<SocketAddr> {
    if !at.ip().is_loopback() || udp.is_some_and(|a| !a.ip().is_loopback()) {
        return Err(Error::Invalid("SAM requires loopback"));
    }
    let listener = TcpListener::bind(at).await?;
    let udp = match udp {
        Some(addr) => Some(Arc::new(tokio::net::UdpSocket::bind(addr).await?)),
        None => None,
    };
    let at = listener.local_addr()?;
    let sessions = Mutex::new(HashMap::new());
    let bridge = Arc::new(Bridge { handle, sessions, udp: udp.clone(), hosts: data_dir.join("hosts.txt") });
    if let Some(socket) = udp {
        tokio::spawn(datagram::udp(bridge.clone(), socket));
    }
    let room = Arc::new(Semaphore::new(MAX_CLIENTS));
    tokio::spawn(async move {
        loop {
            let Ok(permit) = room.clone().acquire_owned().await else { return };
            let Ok((socket, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await; // Out of file descriptors.
                continue;
            };
            let bridge = bridge.clone();
            tokio::spawn(async move {
                // Whatever went wrong, the client has been told or is gone.
                let _ = Client::new(bridge, socket).serve().await;
                drop(permit);
            });
        }
    });
    Ok(at)
}

/// One connection to the bridge.
struct Client {
    /// What all clients share.
    bridge: Arc<Bridge>,
    /// Commands, and later data.
    reader: BufReader<OwnedReadHalf>,
    /// Replies, and later data.
    writer: OwnedWriteHalf,
    /// The client's own address, to which it may forward streams.
    from: Option<IpAddr>,
    /// The session this connection keeps open.
    session: Option<String>,
    /// The subsessions of that.
    parts: Vec<String>,
    /// The version agreed on.
    version: &'static str,
    /// Whether that has ports, since 3.2.
    extended: bool,
    partial: Vec<u8>,
    incoming: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
}

impl Drop for Client {
    fn drop(&mut self) {
        for id in self.parts.drain(..).chain(self.session.take()) {
            self.bridge.close(&id);
        }
    }
}

impl Client {
    /// Wraps a new connection.
    fn new(bridge: Arc<Bridge>, socket: TcpStream) -> Self {
        let from = socket.peer_addr().ok().map(|at| at.ip());
        let _ = socket.set_nodelay(true); // Only a matter of speed.
        let (reader, writer) = socket.into_split();
        Self {
            bridge,
            reader: BufReader::new(reader),
            writer,
            from,
            session: None,
            parts: Vec::new(),
            version: "",
            extended: false,
            partial: vec![],
            incoming: None,
        }
    }

    /// Reads one command; `None` when the client is gone.
    async fn command(&mut self) -> Result<Option<Line>> {
        let raw = &mut self.partial;
        let limit = u64::try_from(MAX_LINE).unwrap_or(u64::MAX);
        (&mut self.reader).take(limit.saturating_sub(raw.len() as u64)).read_until(b'\n', raw).await?;
        let raw = std::mem::take(raw);
        if raw.last() != Some(&b'\n') {
            return if raw.len() >= MAX_LINE {
                Err(Error::Invalid("SAM command is too long"))
            } else {
                Ok(None)
            };
        }
        let text = std::str::from_utf8(&raw).map_err(|_| Error::Invalid("SAM command is not UTF-8"))?;
        let text = text.trim_end_matches(['\r', '\n']);
        if let Some((verb, rest)) = text.split_once(' ')
            && verb.eq_ignore_ascii_case("PING")
        {
            let mut line = Line::parse("PING")?;
            rest.clone_into(&mut line.action);
            return Ok(Some(line));
        }
        Line::parse(text.trim_end()).map(Some)
    }

    /// Sends one reply.
    async fn reply(&mut self, text: &str) -> Result<()> {
        Ok(self.writer.write_all(format!("{text}\n").as_bytes()).await?)
    }

    /// Handles commands until the client leaves or the connection becomes a stream.
    async fn serve(mut self) -> Result<()> {
        let first =
            tokio::time::timeout(COMMAND_TIMEOUT, self.command()).await.map_err(|_| Error::Timeout)??;
        let Some(hello) = first.filter(|line| line.is("HELLO", "VERSION")) else {
            return self.reply("HELLO REPLY RESULT=I2P_ERROR MESSAGE=\"HELLO VERSION expected\"").await;
        };
        let Some(version) = version(hello.get("MIN"), hello.get("MAX")) else {
            return self.reply("HELLO REPLY RESULT=NOVERSION").await;
        };
        self.version = version;
        self.extended = matches!(version, "3.2" | "3.3");
        self.reply(&format!("HELLO REPLY RESULT=OK VERSION={version}")).await?;
        loop {
            let line = if let Some(mut rx) = self.incoming.take() {
                let event = tokio::select! {
                    line=self.command()=>Ok(line?),
                    frame=rx.recv()=>Err(frame.ok_or(Error::Stopped)?),
                };
                self.incoming = Some(rx);
                match event {
                    Ok(line) => line,
                    Err(frame) => {
                        self.deliver(&frame).await?;
                        continue;
                    }
                }
            } else if self.session.is_some() {
                self.command().await?
            } else {
                tokio::time::timeout(COMMAND_TIMEOUT, self.command()).await.map_err(|_| Error::Timeout)??
            };
            let Some(line) = line else { return Ok(()) };
            match (line.verb.as_str(), line.action.as_str()) {
                ("RAW" | "DATAGRAM", "SEND") => {
                    let (ep, Kind::Packets(mode)) = self.own()? else {
                        return Err(Error::Invalid("session style"));
                    };
                    if mode.raw != (line.verb == "RAW") {
                        return Err(Error::Invalid("session style"));
                    }
                    let len = line
                        .get("SIZE")
                        .and_then(|n| n.parse::<usize>().ok())
                        .filter(|n| *n <= datagram::MAX)
                        .ok_or(Error::Invalid("datagram size"))?;
                    let mut bytes = vec![0; len];
                    tokio::time::timeout(COMMAND_TIMEOUT, self.reader.read_exact(&mut bytes))
                        .await
                        .map_err(|_| Error::Timeout)??;
                    // Like UDP: there is no reply, and one that cannot be sent, for example because
                    // too many wait for the same offline destination, does not end the session.
                    let to = line.get("DESTINATION").unwrap_or_default();
                    let _ = mode.send(&ep, &line, to, &bytes).await;
                }
                ("DEST", "GENERATE") => self.generate(&line).await?,
                ("SESSION", "CREATE") => self.create_session(&line).await?,
                ("SESSION", action @ ("ADD" | "REMOVE")) => {
                    let done = if action == "ADD" { self.add(&line).await } else { self.remove(&line) };
                    let reply = match done {
                        Ok(id) => format!("RESULT=OK ID=\"{id}\" MESSAGE=\"{action} {id}\""),
                        Err(Error::Invalid(DUPLICATED)) => {
                            format!("RESULT=DUPLICATED_ID MESSAGE=\"{DUPLICATED}\"")
                        }
                        Err(error) => format!("RESULT=I2P_ERROR MESSAGE=\"{error}\""),
                    };
                    self.reply(&format!("SESSION STATUS {reply}")).await?;
                }
                ("NAMING", "LOOKUP") => self.lookup(&line).await?,
                ("STREAM", _) if matches!(self.own(), Ok((_, Kind::Primary))) => {
                    let why = "streams need a connection of their own";
                    self.reply(&format!("STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"{why}\"")).await?;
                }
                ("STREAM", "CONNECT") => return self.connect(&line).await,
                ("STREAM", "ACCEPT") => return self.accept(&line).await,
                ("STREAM", "FORWARD") => return self.forward(&line).await,
                ("PING", text) => {
                    let pong = format!("PONG {text}");
                    self.reply(pong.trim_end()).await?;
                }
                ("QUIT" | "STOP" | "EXIT", _) => return Ok(()),
                (verb, _) => {
                    let text = format!("{verb} STATUS RESULT=I2P_ERROR MESSAGE=\"unknown command\"");
                    return self.reply(&text).await;
                }
            }
        }
    }

    /// `DEST GENERATE`.
    async fn generate(&mut self, line: &Line) -> Result<()> {
        if !is_ed25519(line.get("SIGNATURE_TYPE")) {
            return self.reply("DEST REPLY RESULT=I2P_ERROR MESSAGE=\"only SIGNATURE_TYPE=7\"").await;
        }
        let keys = Keys::destination();
        let text = format!("DEST REPLY PUB={} PRIV={}", keys.public().to_base64(), keys.to_base64());
        self.reply(&text).await
    }

    fn own(&self) -> Result<Session> {
        self.session.as_deref().and_then(|s| self.bridge.entry(s)).ok_or(Error::Invalid("no session"))
    }

    /// `SESSION CREATE`: answers once others can reach the destination.
    async fn create_session(&mut self, line: &Line) -> Result<()> {
        let refuse = |result: &str, why: &str| format!("SESSION STATUS RESULT={result} MESSAGE=\"{why}\"");
        let id = line.get("ID").unwrap_or_default().to_owned();
        if id.is_empty() || self.session.is_some() {
            return self.reply(&refuse("I2P_ERROR", "one session per connection, with an ID")).await;
        }
        let style = line.get("STYLE").unwrap_or_default().to_ascii_uppercase();
        let mode = match style.as_str() {
            "STREAM" => Kind::Streams,
            "PRIMARY" | "MASTER" if self.version == "3.3" => {
                if OF_SUBSESSIONS.iter().any(|option| line.get(option).is_some()) {
                    return self.reply(&refuse("I2P_ERROR", "ports are for SESSION ADD")).await;
                }
                Kind::Primary
            }
            "RAW" | "DATAGRAM" => {
                if line.get("PORT").is_some() && self.bridge.udp.is_none() {
                    return self.reply(&refuse("I2P_ERROR", "enable SAM UDP first")).await;
                }
                let Ok(mode) = Mode::new(line, style == "RAW", self.extended, self.from) else {
                    return self.reply(&refuse("I2P_ERROR", "bad datagram options")).await;
                };
                Kind::Packets(mode)
            }
            _ => return self.reply(&refuse("I2P_ERROR", "unsupported STYLE")).await,
        };
        if self.bridge.session(&id).is_some() {
            return self.reply(&refuse("DUPLICATED_ID", DUPLICATED)).await;
        }
        let keys = match line.get("DESTINATION") {
            Some("TRANSIENT") if is_ed25519(line.get("SIGNATURE_TYPE")) => Ok(Keys::destination()),
            Some("TRANSIENT") => return self.reply(&refuse("I2P_ERROR", "only SIGNATURE_TYPE=7")).await,
            Some(key) => Keys::from_base64(key),
            None => Err(Error::Truncated),
        };
        let Ok(keys) = keys else {
            return self.reply(&refuse("INVALID_KEY", "bad private key")).await;
        };
        let number = |names: [&str; 2], default| {
            names.iter().filter_map(|name| line.get(name)?.parse::<usize>().ok()).max().unwrap_or(default)
        };
        let settings = ClientSettings {
            quantity: number(["inbound.quantity", "outbound.quantity"], DEFAULT_QUANTITY),
            length: number(["inbound.length", "outbound.length"], DEFAULT_LENGTH),
        };
        let Ok(ports) = datagram::ports(line, (0, 0)) else {
            return self.reply(&refuse("I2P_ERROR", "invalid port")).await;
        };
        let private = keys.to_base64();
        // A client that hangs up meanwhile gets its tunnels torn down.
        let opened = tokio::select! {
            opened = self.bridge.open(&keys, settings, matches!(mode, Kind::Primary)) => opened,
            _ = self.reader.fill_buf() => return Err(Error::Stopped),
        };
        match opened {
            Ok(mut endpoint) => {
                endpoint.ports = ports;
                if matches!(mode, Kind::Packets(_)) {
                    self.incoming = Some(endpoint.subscribe().await?);
                }
                if !self.bridge.insert(&id, (Arc::new(endpoint), mode)) {
                    return self.reply(&refuse("DUPLICATED_ID", DUPLICATED)).await;
                }
                self.session = Some(id);
                self.reply(&format!("SESSION STATUS RESULT=OK DESTINATION={private}")).await
            }
            Err(Error::Invalid(IN_USE)) => self.reply(&refuse("DUPLICATED_DEST", IN_USE)).await,
            Err(error) => self.reply(&refuse("I2P_ERROR", &error.to_string())).await,
        }
    }

    /// `SESSION ADD`: another session on the destination of ours, which must be a primary one.
    async fn add(&mut self, line: &Line) -> Result<String> {
        let Ok((primary, Kind::Primary)) = self.own() else {
            return Err(Error::Invalid("not a PRIMARY session"));
        };
        let id = line.get("ID").filter(|id| !id.is_empty()).ok_or(Error::Invalid("an ID is needed"))?;
        if line.get("DESTINATION").is_some() {
            return Err(Error::Invalid("a subsession has the DESTINATION of its session"));
        }
        if self.bridge.session(id).is_some() {
            return Err(Error::Invalid(DUPLICATED));
        }
        let ports = datagram::ports(line, (0, 0))?;
        let style = line.get("STYLE").unwrap_or_default().to_ascii_uppercase();
        let (mut endpoint, kind) = match style.as_str() {
            "STREAM" => {
                let port = datagram::listen_port(line)?;
                if port != 0 && port != ports.0 {
                    return Err(Error::Invalid("LISTEN_PORT of streams is FROM_PORT or 0"));
                }
                (primary.streams(port).await?, Kind::Streams)
            }
            "RAW" | "DATAGRAM" => {
                let mut mode = Mode::new(line, style == "RAW", self.extended, self.from)?;
                let (protocol, port) = mode.listen(line)?;
                let socket = self.bridge.udp.clone().ok_or(Error::Invalid("enable SAM UDP first"))?;
                let (endpoint, packets) = primary.packets(protocol, port).await?;
                tokio::spawn(datagram::forward(mode, packets, socket));
                (endpoint, Kind::Packets(mode))
            }
            _ => return Err(Error::Invalid("unsupported STYLE")),
        };
        endpoint.ports = ports;
        if !self.bridge.insert(id, (Arc::new(endpoint), kind)) {
            return Err(Error::Invalid(DUPLICATED));
        }
        self.parts.push(id.to_owned());
        Ok(id.to_owned())
    }

    /// `SESSION REMOVE`: ends one of our subsessions.
    fn remove(&mut self, line: &Line) -> Result<String> {
        let id = line.get("ID").unwrap_or_default();
        let at = self.parts.iter().position(|part| part == id).ok_or(Error::Invalid("no such subsession"))?;
        let id = self.parts.swap_remove(at);
        self.bridge.close(&id);
        Ok(id)
    }

    /// Delivers one frame over TCP or to the session's UDP port.
    async fn deliver(&mut self, frame: &[u8]) -> Result<()> {
        let (_, Kind::Packets(mode)) = self.own()? else { return Err(Error::Stopped) };
        if let Ok((target, packet)) = mode.receive(frame) {
            if let Some(at) = target {
                if let Some(socket) = &self.bridge.udp {
                    let _ = socket.send_to(&packet, at).await;
                }
            } else {
                self.writer.write_all(&packet).await?;
            }
        }
        Ok(())
    }

    /// `NAMING LOOKUP`.
    async fn lookup(&mut self, line: &Line) -> Result<()> {
        let name = line.get("NAME").unwrap_or_default();
        let found = if name == "ME" {
            let session = self.session.as_deref().and_then(|id| self.bridge.session(id));
            session.map(|session| session.keys.public().clone()).ok_or(Error::Invalid("no session"))
        } else {
            // Keep delivering packets, but leave later commands queued so replies stay in order.
            let bridge = self.bridge.clone();
            let find = bridge.find(name);
            tokio::pin!(find);
            loop {
                let Some(rx) = &mut self.incoming else { break find.await };
                tokio::select! {
                    result = &mut find => break result,
                    frame = rx.recv() => self.deliver(&frame.ok_or(Error::Stopped)?).await?,
                }
            }
        };
        let text = match found {
            Ok(destination) => {
                format!("NAMING REPLY RESULT=OK NAME={name} VALUE={}", destination.to_base64())
            }
            Err(Error::Invalid(_) | Error::Truncated) => {
                format!("NAMING REPLY RESULT=INVALID_KEY NAME={name}")
            }
            Err(_) => format!("NAMING REPLY RESULT=KEY_NOT_FOUND NAME={name}"),
        };
        self.reply(&text).await
    }

    /// The session a command names, or a reply that there is none.
    async fn session_of(&mut self, line: &Line) -> Result<Option<Arc<Endpoint>>> {
        let session = self
            .bridge
            .entry(line.get("ID").unwrap_or_default())
            .and_then(|(endpoint, kind)| matches!(kind, Kind::Streams).then_some(endpoint));
        if session.is_none() {
            self.reply("STREAM STATUS RESULT=INVALID_ID MESSAGE=\"no such session\"").await?;
        }
        Ok(session)
    }

    /// `STREAM CONNECT`.
    async fn connect(mut self, line: &Line) -> Result<()> {
        let Some(session) = self.session_of(line).await? else { return Ok(()) };
        let silent = is_true(line.get("SILENT"));
        let opening = async {
            let to = self.bridge.find(line.get("DESTINATION").unwrap_or_default()).await?;
            session.connect_ports(to, datagram::ports(line, session.ports)?).await
        };
        let opened = tokio::time::timeout(CONNECT_TIMEOUT, opening).await.unwrap_or(Err(Error::Timeout));
        drop(session);
        match opened {
            Ok(stream) => {
                if !silent {
                    self.reply("STREAM STATUS RESULT=OK").await?;
                }
                self.pipe(stream).await
            }
            Err(_) if silent => Ok(()),
            Err(error) => {
                let result = match error {
                    Error::Invalid(_) | Error::Truncated => "INVALID_KEY",
                    Error::Timeout => "TIMEOUT",
                    Error::Stopped => "I2P_ERROR",
                    _ => "CANT_REACH_PEER",
                };
                self.reply(&format!("STREAM STATUS RESULT={result} MESSAGE=\"{error}\"")).await
            }
        }
    }

    /// `STREAM ACCEPT`: one stream.
    async fn accept(mut self, line: &Line) -> Result<()> {
        let Some(session) = self.session_of(line).await? else { return Ok(()) };
        let silent = is_true(line.get("SILENT"));
        if !silent {
            self.reply("STREAM STATUS RESULT=OK").await?;
        }
        // Do not keep the session open: that is the job of the connection that made it.
        let session = Arc::downgrade(&session);
        let stream = tokio::select! {
            stream = accept_weak(&session) => stream,
            _ = self.reader.fill_buf() => return Ok(()), // Gone before anybody came.
        };
        match stream {
            Ok(stream) => {
                if !silent {
                    let peer = peer_label(&stream, self.extended);
                    self.reply(&peer).await?;
                }
                self.pipe(stream).await
            }
            Err(error) if !silent => {
                self.reply(&format!("STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"{error}\"")).await
            }
            Err(_) => Ok(()),
        }
    }

    /// `STREAM FORWARD`: every stream becomes a connection to the client's own server, for as long
    /// as this connection lasts.
    async fn forward(mut self, line: &Line) -> Result<()> {
        let Some(session) = self.session_of(line).await? else { return Ok(()) };
        let silent = is_true(line.get("SILENT"));
        let host = line.get("HOST").map_or(Ok(self.from), |host| host.parse().map(Some));
        let target = match (host, line.get("PORT").and_then(|port| port.parse::<u16>().ok())) {
            // Streams of strangers go to this computer only.
            (Ok(Some(host)), Some(port)) if host.is_loopback() => SocketAddr::new(host, port),
            _ => {
                return self.reply("STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"loopback HOST and PORT\"").await;
            }
        };
        self.reply("STREAM STATUS RESULT=OK").await?;
        let session = Arc::downgrade(&session);
        let extended = self.extended;
        let serving = async {
            while let Ok(stream) = accept_weak(&session).await {
                tokio::spawn(async move {
                    let mut socket = TcpStream::connect(target).await?;
                    if !silent {
                        let line = format!("{}\n", peer_label(&stream, extended));
                        socket.write_all(line.as_bytes()).await?;
                    }
                    let (reader, writer) = socket.into_split();
                    pipe(BufReader::new(reader), writer, stream).await
                });
            }
        };
        tokio::select! {
            () = serving => {}
            _ = self.reader.fill_buf() => {}
        }
        Ok(())
    }

    /// Turns the connection into a stream.
    async fn pipe(mut self, stream: StreamIo) -> Result<()> {
        let (reader, writer) = (&mut self.reader, &mut self.writer);
        pipe(reader, writer, stream).await
    }
}

/// Waits for a stream of a session without keeping the session alive for longer than a moment.
async fn accept_weak(session: &std::sync::Weak<Endpoint>) -> Result<StreamIo> {
    loop {
        let session = session.upgrade().ok_or(Error::Stopped)?;
        if let Ok(stream) = tokio::time::timeout(Duration::from_secs(1), session.accept()).await {
            return stream;
        }
    }
}

/// Copies both ways until both are done.
async fn pipe(
    mut reader: impl tokio::io::AsyncBufRead + Unpin,
    mut writer: impl tokio::io::AsyncWrite + Unpin,
    mut stream: StreamIo,
) -> Result<()> {
    let (mut from_net, to_net) = stream.split();
    let upload = async {
        loop {
            let data = reader.fill_buf().await?;
            if data.is_empty() {
                return to_net.finish().await;
            }
            let len = data.len();
            to_net.write(data).await?;
            reader.consume(len);
        }
    };
    let download = async {
        while let Some(data) = from_net.read().await? {
            writer.write_all(&data).await?;
        }
        writer.shutdown().await?;
        Ok::<_, Error>(())
    };
    tokio::try_join!(upload, download)?;
    Ok(())
}

fn peer_label(stream: &StreamIo, extended: bool) -> String {
    let peer = stream.peer().to_base64();
    let (to, from) = stream.ports();
    if extended { format!("{peer} FROM_PORT={from} TO_PORT={to}") } else { peer }
}

impl Bridge {
    /// A session by ID.
    fn session(&self, id: &str) -> Option<Arc<Endpoint>> {
        self.entry(id).map(|s| s.0)
    }
    fn entry(&self, id: &str) -> Option<Session> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner).get(id).cloned()
    }

    /// Adds a session unless its ID is taken.
    fn insert(&self, id: &str, session: Session) -> bool {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let free = !sessions.contains_key(id);
        if free {
            sessions.insert(id.to_owned(), session);
        }
        free
    }

    /// Ends a session. Whoever waits for a stream of it must not keep the destination in use.
    fn close(&self, id: &str) {
        let session = self.sessions.lock().unwrap_or_else(PoisonError::into_inner).remove(id);
        session.inspect(|(endpoint, _)| endpoint.close());
    }

    /// Opens a destination, for subsessions only if it is shared, and waits a little if it is in use.
    async fn open(&self, keys: &Keys, settings: ClientSettings, shared: bool) -> Result<Endpoint> {
        let start = tokio::time::Instant::now();
        loop {
            let opened = if shared {
                self.handle.open_shared(keys.clone(), settings).await
            } else {
                self.handle.open(keys.clone(), settings).await
            };
            match opened {
                Err(Error::Invalid(IN_USE)) if start.elapsed() < IN_USE_PATIENCE.0 => {
                    tokio::time::sleep(IN_USE_PATIENCE.1).await;
                }
                outcome => return outcome,
            }
        }
    }

    /// The destination behind a `.b32.i2p` name, an address book name, or itself in base64.
    async fn find(&self, name: &str) -> Result<Destination> {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".b32.i2p") {
            return self.handle.resolve(Hash::from_b32(&lower)?).await;
        }
        if lower.strip_suffix(".i2p").is_some() {
            let hosts = tokio::fs::read_to_string(&self.hosts).await.unwrap_or_default();
            let entry = hosts.lines().find_map(|line| {
                let (host, value) = line.split_once('=')?;
                host.trim().eq_ignore_ascii_case(&lower).then_some(value)
            });
            // Newer address books add signed properties after `#!`.
            let value = entry.and_then(|value| value.split('#').next()).map(str::trim);
            return Destination::from_base64(value.ok_or(Error::Network("unknown host".into()))?);
        }
        Destination::from_base64(name)
    }
}

/// The version both sides speak.
fn version(min: Option<&str>, max: Option<&str>) -> Option<&'static str> {
    let number = |text: &str| -> Option<(u32, u32)> {
        let (major, minor) = text.split_once('.')?;
        Some((major.parse().ok()?, minor.parse().ok()?))
    };
    let min = min.map_or(Some((3, 0)), number)?;
    let max = max.map_or(Some((3, 1)), number)?;
    [("3.3", (3, 3)), ("3.2", (3, 2)), ("3.1", (3, 1)), ("3.0", (3, 0))]
        .into_iter()
        .find(|(_, ours)| (min..=max).contains(ours))
        .map(|(name, _)| name)
}

/// Whether a signature type is the one we make; also if none is named.
fn is_ed25519(kind: Option<&str>) -> bool {
    kind.is_none_or(|kind| kind == ED25519 || kind.eq_ignore_ascii_case("EdDSA_SHA512_Ed25519"))
}

/// Whether an option is set to true.
fn is_true(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.eq_ignore_ascii_case("true"))
}
