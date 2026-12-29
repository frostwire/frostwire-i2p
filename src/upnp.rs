// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Asking the home gateway to forward a port to us, with UPnP.
//!
//! Written from the UPnP Device Architecture 1.1 and the WANIPConnection:1 and :2 service
//! specifications. A search goes out by multicast (SSDP); the gateway answers with the address of
//! its description; the description names the URL that takes SOAP calls; two calls tell the
//! gateway's public address and forward a TCP or UDP port.
//!
//! Everything a gateway says is untrusted: answers are bounded, and the description must come from
//! the address that answered the search, on the local network.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UdpSocket};

use crate::error::{Error, Result};

/// Where SSDP searches go.
pub const SSDP: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900));
/// The devices we search for.
const DEVICES: [&str; 2] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
];
/// The services that forward ports, the one we prefer first.
const SERVICES: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];
/// How long we listen for answers to a search.
const SEARCH_TIME: Duration = Duration::from_secs(3);
/// How long one HTTP exchange with the gateway may take.
const HTTP_TIME: Duration = Duration::from_secs(5);
/// The largest answer we read. Descriptions are a few KiB.
const MAX_RESPONSE: usize = 64 * 1024;
/// The SOAP fault of a gateway that only keeps mappings without end.
pub const ONLY_PERMANENT: u16 = 725;
/// What the mapping is called on the gateway's pages.
const DESCRIPTION: &str = "I2P";

/// An HTTP URL on the local network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// The address, always an IPv4 literal.
    pub host: Ipv4Addr,
    /// The port.
    pub port: u16,
    /// The path, starting with `/`.
    pub path: String,
}

/// A gateway that forwards ports.
#[derive(Debug, Clone)]
pub struct Gateway {
    /// Where its SOAP calls go.
    pub control: Url,
    /// The service type the calls name.
    pub service: String,
    /// Our own address on the network between us and the gateway.
    pub local: Ipv4Addr,
}

/// The value of the `LOCATION` header of an answer to a search, if it is a good answer.
pub fn location(answer: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(answer).ok()?;
    let mut lines = text.split("\r\n");
    let status = lines.next()?;
    if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
        return None;
    }
    lines.find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim().eq_ignore_ascii_case("location").then(|| value.trim())
    })
}

/// Parses `http://a.b.c.d[:port]/path`; a path alone is resolved against `base`, one without a
/// leading `/` from the directory of its path.
pub fn parse_url(text: &str, base: Option<&Url>) -> Option<Url> {
    let text = text.trim();
    if text.starts_with('/') {
        let base = base?;
        return Some(Url { path: text.to_owned(), ..base.clone() });
    }
    let Some(rest) = text.strip_prefix("http://").or_else(|| text.strip_prefix("HTTP://")) else {
        // A colon in the first part of a path would make it a scheme.
        let first = text.split(['/', '?', '#']).next()?;
        if text.is_empty() || first.contains(':') {
            return None;
        }
        let base = base?;
        let path = base.path.split(['?', '#']).next()?;
        let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
        return Some(Url { path: format!("{directory}/{text}"), ..base.clone() });
    };
    let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, 80),
    };
    Some(Url { host: host.parse().ok()?, port, path: path.to_owned() })
}

/// The text between `<name>` and `</name>`, at the first place it occurs. Namespace prefixes, such
/// as in `<u:name>`, are not looked at: SOAP answers put their values in unprefixed elements.
pub fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)?.checked_add(open.len())?;
    let rest = xml.get(start..)?;
    let end = rest.find(&close)?;
    rest.get(..end).map(str::trim)
}

/// The service in a device description that forwards ports, and the URL of its calls, resolved
/// against `origin`, where the description came from. The calls may only go to that host, which
/// must be on the local network: a description cannot send us anywhere else.
pub fn control_url(description: &str, origin: &Url) -> Option<(String, Url)> {
    if crate::data::is_public(IpAddr::V4(origin.host)) {
        return None;
    }
    let base = element(description, "URLBase")
        .and_then(|text| parse_url(text, None))
        .unwrap_or_else(|| origin.clone());
    let mut found: Vec<(usize, Url)> = Vec::new();
    for block in description.split("<service>").skip(1) {
        let block = block.split("</service>").next().unwrap_or_default();
        let Some(kind) = element(block, "serviceType") else { continue };
        let Some(rank) = SERVICES.iter().position(|service| *service == kind) else { continue };
        let Some(url) = element(block, "controlURL").and_then(|text| parse_url(text, Some(&base))) else {
            continue;
        };
        // A description may only send us to the gateway itself.
        if url.host == origin.host {
            found.push((rank, url));
        }
    }
    let (rank, url) = found.into_iter().min_by_key(|(rank, _)| *rank)?;
    SERVICES.get(rank).map(|service| ((*service).to_owned(), url))
}

enum Framing {
    Chunked,
    Plain(Option<usize>),
}

fn http_parts(answer: &[u8]) -> Option<(u16, Framing, &[u8])> {
    let split = answer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(answer.get(..split)?).ok()?;
    let body = answer.get(split.checked_add(4)?..)?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let mut length = None;
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        let value = value.trim();
        if name.trim().eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked") {
            return Some((status, Framing::Chunked, body));
        }
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = value.parse().ok().filter(|_| value.bytes().all(|b| b.is_ascii_digit()));
        }
    }
    Some((status, Framing::Plain(length), body))
}

// The data range relative to the start of this chunk. An empty range is the last chunk.
fn chunk(rest: &[u8]) -> Option<std::ops::Range<usize>> {
    let end = rest.windows(2).position(|window| window == b"\r\n")?;
    let size = std::str::from_utf8(rest.get(..end)?).ok()?;
    let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
    let start = end.checked_add(2)?;
    Some(start..start.checked_add(size)?)
}

/// What to wait for as the gateway's HTTP answer grows.
#[derive(Default, Debug, PartialEq, Eq)]
pub enum HttpProgress {
    /// The end of the headers.
    #[default]
    Headers,
    /// The declared end of the body, counted from the start of the answer.
    Length(usize),
    /// The next chunk size at this offset in the answer.
    Chunk(usize),
    /// Only closing the connection can end this answer.
    Close,
    /// The whole answer has arrived.
    Complete,
}

/// Checks the accumulated answer, skipping chunks whose sizes we already know.
pub fn http_progress(answer: &[u8], mut next: HttpProgress) -> HttpProgress {
    use HttpProgress::{Chunk, Close, Complete, Headers, Length};
    loop {
        next = match next {
            Headers => {
                let Some((_, framing, body)) = http_parts(answer) else { return Headers };
                let start = answer.len().saturating_sub(body.len());
                match framing {
                    Framing::Chunked => Chunk(start),
                    Framing::Plain(Some(size)) => Length(start.saturating_add(size)),
                    Framing::Plain(None) => Close,
                }
            }
            Length(end) if answer.len() >= end => Complete,
            Chunk(at) => {
                let Some(data) = answer.get(at..).and_then(chunk) else { return Chunk(at) };
                if data.is_empty() {
                    return Complete;
                }
                Chunk(at.saturating_add(data.end).saturating_add(2))
            }
            other => return other,
        };
    }
}

/// Splits an HTTP answer into its status code and body, undoing chunked transfer encoding.
pub fn http_body(answer: &[u8]) -> Option<(u16, Vec<u8>)> {
    let (status, framing, mut body) = http_parts(answer)?;
    if let Framing::Plain(length) = framing {
        // Keep a short answer on EOF, as for gateways that send no length.
        return Some((status, length.and_then(|n| body.get(..n)).unwrap_or(body).to_vec()));
    }
    let mut out = Vec::new();
    loop {
        let data = chunk(body)?;
        if data.is_empty() {
            return Some((status, out));
        }
        out.extend_from_slice(body.get(data.clone())?);
        body = body.get(data.end.checked_add(2)?..)?;
    }
}

/// The SOAP fault code in an answer, if it is one.
pub fn fault(body: &str) -> Option<u16> {
    element(body, "errorCode")?.parse().ok()
}

/// Asks the local network for gateways and returns the URL of the first description, from the
/// address that answered. Searches go to `target`, normally [`SSDP`].
pub async fn discover(target: SocketAddr) -> Option<Url> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    for device in DEVICES {
        let search = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {device}\r\n\r\n"
        );
        socket.send_to(search.as_bytes(), target).await.ok()?;
    }
    let mut buffer = vec![0; 2048];
    let deadline = tokio::time::Instant::now().checked_add(SEARCH_TIME)?;
    loop {
        let (len, from) =
            tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await.ok()?.ok()?;
        let Some(url) = buffer.get(..len).and_then(location).and_then(|text| parse_url(text, None)) else {
            continue;
        };
        // Only the gateway itself may say where its description is, and it is on our network.
        if from.ip() == IpAddr::V4(url.host) && !crate::data::is_public(from.ip()) {
            return Some(url);
        }
    }
}

/// One HTTP exchange; returns the status, the body and our own address on the way there.
async fn http(url: &Url, method: &str, headers: &str, body: &str) -> Result<(u16, String, Ipv4Addr)> {
    let exchange = async {
        let mut socket = TcpStream::connect((url.host, url.port)).await?;
        let local = match socket.local_addr()?.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => return Err(Error::Unsupported("UPnP over IPv6")),
        };
        let request = format!(
            "{method} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
            url.path,
            url.host,
            url.port,
            body.len()
        );
        socket.write_all(request.as_bytes()).await?;
        let mut answer = Vec::new();
        let limit = u64::try_from(MAX_RESPONSE).unwrap_or(u64::MAX);
        let mut reader = socket.take(limit);
        let mut progress = HttpProgress::Headers;
        while reader.read_buf(&mut answer).await? != 0 {
            progress = http_progress(&answer, progress);
            if progress == HttpProgress::Complete {
                break;
            }
        }
        let (status, body) = http_body(&answer).ok_or(Error::Invalid("HTTP answer of the gateway"))?;
        Ok((status, String::from_utf8_lossy(&body).into_owned(), local))
    };
    tokio::time::timeout(HTTP_TIME, exchange).await.map_err(|_| Error::Timeout)?
}

/// Finds a gateway that forwards ports, searching at `target`, normally [`SSDP`].
pub async fn find_gateway(target: SocketAddr) -> Option<Gateway> {
    let url = discover(target).await?;
    let (status, description, local) = http(&url, "GET", "", "").await.ok()?;
    if status != 200 {
        return None;
    }
    let (service, control) = control_url(&description, &url)?;
    Some(Gateway { control, service, local })
}

/// Makes one SOAP call and returns the body of the answer. A fault is [`Error::Network`] with its
/// code.
async fn call(gateway: &Gateway, action: &str, arguments: &str) -> Result<String> {
    let service = &gateway.service;
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{service}\">{arguments}</u:{action}></s:Body></s:Envelope>\r\n"
    );
    let headers =
        format!("Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{service}#{action}\"\r\n");
    let (status, answer, _) = http(&gateway.control, "POST", &headers, &body).await?;
    if status == 200 {
        return Ok(answer);
    }
    let code = fault(&answer).map_or_else(|| format!("HTTP {status}"), |code| code.to_string());
    Err(Error::Network(format!("UPnP {action} failed: {code}")))
}

/// The gateway's public address, as it says.
pub async fn external_address(gateway: &Gateway) -> Result<Ipv4Addr> {
    let answer = call(gateway, "GetExternalIPAddress", "").await?;
    element(&answer, "NewExternalIPAddress")
        .and_then(|text| text.parse().ok())
        .ok_or(Error::Invalid("external address of the gateway"))
}

/// The protocol of a port to forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// For NTCP2.
    Tcp,
    /// For SSU2.
    Udp,
}

impl Protocol {
    /// Its name in UPnP.
    const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// A mapping acknowledged by the gateway. A failed renewal does not revoke an
/// earlier lease. Do not delete a timed lease after it could have been reassigned.
struct Lease {
    gateway: Gateway,
    port: u16,
    started: Instant,
    seconds: u32,
}

/// The two mappings of one router, kept independently of address publication.
#[derive(Default)]
pub struct Mappings {
    tcp: Mutex<Option<Lease>>,
    udp: Mutex<Option<Lease>>,
}

impl Mappings {
    fn slot(&self, protocol: Protocol) -> &Mutex<Option<Lease>> {
        match protocol {
            Protocol::Tcp => &self.tcp,
            Protocol::Udp => &self.udp,
        }
    }

    /// Remember each success immediately, even if the next request fails or is cancelled.
    pub async fn forward(&self, gateway: &Gateway, protocol: Protocol, port: u16, lease: u32) -> Result<()> {
        let started = Instant::now();
        add_mapping(gateway, protocol, port, lease).await?;
        let owned = Lease { gateway: gateway.clone(), port, started, seconds: lease };
        *self.slot(protocol).lock().unwrap_or_else(PoisonError::into_inner) = Some(owned);
        Ok(())
    }

    /// Best effort at shutdown, after the renewal task has stopped.
    pub async fn remove(&self, protocol: Protocol) {
        let owned = self.slot(protocol).lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(lease) = owned
            && (lease.seconds == 0 || lease.started.elapsed().as_secs() < u64::from(lease.seconds))
        {
            let _ = delete_mapping(&lease.gateway, protocol, lease.port).await;
        }
    }
}

/// Asks the gateway to forward a port to the same port here, for `lease` seconds; 0 asks for no
/// end. A gateway that only keeps permanent mappings answers with [`ONLY_PERMANENT`].
pub async fn add_mapping(gateway: &Gateway, protocol: Protocol, port: u16, lease: u32) -> Result<()> {
    let protocol = protocol.name();
    let arguments = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol}</NewProtocol>\
         <NewInternalPort>{port}</NewInternalPort><NewInternalClient>{}</NewInternalClient>\
         <NewEnabled>1</NewEnabled><NewPortMappingDescription>{DESCRIPTION}</NewPortMappingDescription>\
         <NewLeaseDuration>{lease}</NewLeaseDuration>",
        gateway.local
    );
    call(gateway, "AddPortMapping", &arguments).await.map(drop)
}

/// Asks the gateway to stop forwarding the port.
pub async fn delete_mapping(gateway: &Gateway, protocol: Protocol, port: u16) -> Result<()> {
    let protocol = protocol.name();
    let arguments = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol}</NewProtocol>"
    );
    call(gateway, "DeletePortMapping", &arguments).await.map(drop)
}

/// Whether an error is the fault of a gateway that only keeps permanent mappings.
pub fn only_permanent(error: &Error) -> bool {
    matches!(error, Error::Network(text) if text.ends_with(&format!(": {ONLY_PERMANENT}")))
}
