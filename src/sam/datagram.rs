// SPDX-License-Identifier: MIT
//! SAM 3.x datagrams. Keep authentication outside the streaming state machine.
use super::{Bridge, Endpoint, Kind, Line};
use crate::{
    data::Destination,
    error::{Error, Result},
    streaming,
    wire::Reader,
};
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::UdpSocket, sync::mpsc};

/// Maximum local datagram size, leaving room for a signed destination and tunnel framing.
pub const MAX: usize = 30 * 1024;

/// Decode a Datagram1. DSA signs the digest, all newer algorithms sign the payload.
pub fn verify(bytes: &[u8]) -> Result<(Destination, &[u8])> {
    let mut r = Reader::new(bytes);
    let sender = Destination::read(&mut r)?;
    let signature = r.bytes(sender.sig_type().signature_len())?;
    let body = r.take_rest();
    if sender.sig_type().code() == 0 {
        sender.verify(&crate::crypto::sha256(&[body]), signature)?;
    } else {
        sender.verify(body, signature)?;
    }
    Ok((sender, body))
}

pub(super) fn ports(line: &Line, defaults: (u16, u16)) -> Result<(u16, u16)> {
    let port = |name, default| {
        line.get(name).map_or(Ok(default), |p| p.parse::<u16>().map_err(|_| Error::Invalid("SAM port")))
    };
    Ok((port("FROM_PORT", defaults.0)?, port("TO_PORT", defaults.1)?))
}

#[derive(Clone, Copy)]
pub(super) struct Mode {
    pub raw: bool,
    ports: (u16, u16),
    protocol: u8,
    /// The protocol it receives; none for any but streaming.
    listen: Option<u8>,
    target: Option<SocketAddr>,
    header: bool,
    extended: bool,
}

fn protocol(line: &Line, default: u8) -> Result<u8> {
    let value = line
        .get("PROTOCOL")
        .map_or(Ok(default), |v| v.parse().map_err(|_| Error::Invalid("SAM protocol")))?;
    unreserved(value)
}

/// Refuses the protocols of streams and of the repliable kinds of datagrams.
const fn unreserved(protocol: u8) -> Result<u8> {
    if matches!(protocol, 6 | 17 | 19 | 20) {
        return Err(Error::Invalid("reserved RAW protocol"));
    }
    Ok(protocol)
}

/// The port a subsession listens on: `LISTEN_PORT`, or else its `FROM_PORT`.
pub(super) fn listen_port(line: &Line) -> Result<u16> {
    let port = line.get("LISTEN_PORT").or_else(|| line.get("FROM_PORT"));
    port.map_or(Ok(0), |port| port.parse().map_err(|_| Error::Invalid("SAM port")))
}

impl Mode {
    pub fn new(line: &Line, raw: bool, extended: bool, peer: Option<std::net::IpAddr>) -> Result<Self> {
        let target = if let Some(port) = line.get("PORT") {
            let ip = line
                .get("HOST")
                .map_or(peer, |v| v.parse().ok())
                .filter(std::net::IpAddr::is_loopback)
                .ok_or(Error::Invalid("loopback only"))?;
            let port = port.parse().ok().filter(|p| *p != 0).ok_or(Error::Invalid("SAM UDP port"))?;
            Some(SocketAddr::new(ip, port))
        } else {
            None
        };
        let protocol = if raw { protocol(line, 18)? } else { 17 };
        Ok(Self {
            raw,
            ports: ports(line, (0, 0))?,
            protocol,
            listen: Some(protocol),
            target,
            header: super::is_true(line.get("HEADER")),
            extended,
        })
    }
    /// What a subsession of this kind listens to: a protocol and a port.
    pub fn listen(&mut self, line: &Line) -> Result<(u8, u16)> {
        if self.target.is_none() {
            return Err(Error::Invalid("a datagram subsession needs a PORT"));
        }
        let mut protocol = self.protocol;
        if self.raw
            && let Some(wanted) = line.get("LISTEN_PROTOCOL")
        {
            protocol = unreserved(wanted.parse().map_err(|_| Error::Invalid("SAM protocol"))?)?;
        }
        self.listen = (protocol != 0).then_some(protocol);
        Ok((protocol, listen_port(line)?))
    }
    pub async fn send(self, ep: &Endpoint, line: &Line, dest: &str, data: &[u8]) -> Result<()> {
        if data.len() > MAX {
            return Err(Error::Invalid("oversized datagram"));
        }
        let to = if dest.ends_with(".b32.i2p") {
            crate::data::Hash::from_b32(dest)?
        } else {
            Destination::from_base64(dest)?.hash()
        };
        let (from, port) = ports(line, self.ports)?;
        let mut payload = Vec::new();
        if !self.raw {
            payload.extend(ep.keys.public().as_bytes());
            payload.extend(ep.keys.sign(data));
        }
        payload.extend_from_slice(data);
        let protocol = if self.raw { protocol(line, self.protocol)? } else { 17 };
        let mut wrapped = streaming::wrap(&payload, from, port)?;
        *wrapped.get_mut(9).ok_or(Error::Truncated)? = protocol;
        ep.send_payload(to, wrapped).await
    }
    pub fn receive(self, frame: &[u8]) -> Result<(Option<SocketAddr>, Vec<u8>)> {
        let (proto, from, to, packet) = streaming::unwrap(frame)?;
        if self.listen.is_some_and(|protocol| protocol != proto) {
            return Err(Error::Invalid("protocol mismatch"));
        }
        let mut header = String::new();
        let data = if self.raw {
            if self.target.is_none() {
                header.push_str("RAW RECEIVED ");
            }
            &packet[..]
        } else {
            let (sender, body) = verify(&packet)?;
            if self.target.is_none() {
                header.push_str("DATAGRAM RECEIVED DESTINATION=");
            }
            header.push_str(&sender.to_base64());
            body
        };
        if data.len() > MAX {
            return Err(Error::Invalid("oversized datagram"));
        }
        if self.target.is_none() {
            use std::fmt::Write as _;
            if !self.raw {
                header.push(' ');
            }
            let _ = write!(header, "SIZE={}", data.len());
        }
        if self.extended && (!self.raw || self.header || self.target.is_none()) {
            use std::fmt::Write as _;
            if !header.is_empty() {
                header.push(' ');
            }
            if self.raw {
                let _ = write!(header, "PROTOCOL={proto} ");
            }
            let _ = write!(header, "FROM_PORT={from} TO_PORT={to}");
        }
        if !header.is_empty() {
            header.push('\n');
        }
        let mut bytes = header.into_bytes();
        bytes.extend_from_slice(data);
        Ok((self.target, bytes))
    }
}

/// Hands a subsession's datagrams to its client until the subsession ends.
pub(super) async fn forward(mode: Mode, mut packets: mpsc::Receiver<Vec<u8>>, socket: Arc<UdpSocket>) {
    while let Some(frame) = packets.recv().await {
        if let Ok((Some(at), packet)) = mode.receive(&frame) {
            let _ = socket.send_to(&packet, at).await; // Like UDP: it may get lost.
        }
    }
}

/// Reads the datagrams that clients send, as long as the bridge runs.
pub(super) async fn udp(bridge: Arc<Bridge>, socket: Arc<UdpSocket>) {
    let mut buf = vec![0; 65536];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            // Windows says so here if a client we sent to is gone. The others still need the socket.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => continue,
            // Whatever else it is, do not spin on it.
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        if !from.ip().is_loopback() {
            continue;
        }
        let Some(packet) = buf.get(..n) else { continue };
        let Some(at) = packet.iter().position(|b| *b == b'\n').filter(|n| *n < super::MAX_LINE) else {
            continue;
        };
        let (header, data) = packet.split_at(at);
        let Ok(header) = std::str::from_utf8(header) else { continue };
        let mut words = header.split_ascii_whitespace();
        let (Some(version), Some(id), Some(dest)) = (words.next(), words.next(), words.next()) else {
            continue;
        };
        if version.strip_prefix("3.").is_none_or(|v| v.parse::<u8>().is_err()) {
            continue;
        }
        let Some((ep, Kind::Packets(mode))) = bridge.entry(id) else { continue };
        let Ok(line) = Line::parse(&format!("UDP SEND {}", words.collect::<Vec<_>>().join(" "))) else {
            continue;
        };
        if let Some((_, body)) = data.split_first() {
            let _ = mode.send(&ep, &line, dest, body).await;
        }
    }
}
