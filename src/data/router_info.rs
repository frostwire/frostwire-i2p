// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! RouterInfo: what a router publishes about itself.
#![deny(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use super::{Hash, Identity, Keys, Mapping};
use crate::encoding::base64_decode;
use crate::error::{Error, Result};
use crate::wire::{Put, Reader};

/// The most addresses a router may list. Real ones list at most six or so.
const MAX_ADDRESSES: u8 = 32;

/// One transport address of a router.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    /// Lower is preferred.
    pub cost: u8,
    /// `NTCP2` or `SSU2`.
    pub style: String,
    /// Host, port, keys and capabilities.
    pub options: Mapping,
}

impl Address {
    /// Where to dial this address, when it is published with a literal IP address.
    pub fn socket(&self) -> Option<SocketAddr> {
        let ip: IpAddr = self.options.get("host")?.parse().ok()?;
        let port: u16 = self.options.get("port")?.parse().ok()?;
        (port != 0).then(|| SocketAddr::new(ip, port))
    }

    /// The transport's static public key.
    pub fn static_key(&self) -> Option<[u8; 32]> {
        base64_decode(self.options.get("s")?).ok()?.try_into().ok()
    }

    /// The IV that hides NTCP2's ephemeral keys.
    pub fn iv(&self) -> Option<[u8; 16]> {
        base64_decode(self.options.get("i")?).ok()?.try_into().ok()
    }

    /// Whether this is an NTCP2 address we can dial: a public IPv4 address, version 2, with keys.
    pub fn dialable_ntcp2(&self) -> bool {
        self.dialable_ntcp2_on(false)
    }

    /// Whether this is an NTCP2 address we can dial, a public IPv6 address too with `ipv6`.
    pub fn dialable_ntcp2_on(&self, ipv6: bool) -> bool {
        matches!(self.style.as_str(), "NTCP2" | "NTCP")
            && self.options.get("v").is_some_and(|versions| versions.split(',').any(|v| v == "2"))
            && self.static_key().is_some()
            && self.iv().is_some()
            && self.socket().is_some_and(|at| usable(at, ipv6))
    }

    /// The intro key of an SSU2 address. (In NTCP2 addresses the same option holds a 16-byte IV.)
    pub fn intro_key(&self) -> Option<[u8; 32]> {
        base64_decode(self.options.get("i")?).ok()?.try_into().ok()
    }

    /// Whether this address speaks SSU2 and has its keys, with or without a host.
    pub fn is_ssu2(&self) -> bool {
        matches!(self.style.as_str(), "SSU2" | "SSU")
            && self.options.get("v").is_some_and(|versions| versions.split(',').any(|v| v == "2"))
            && self.static_key().is_some()
            && self.intro_key().is_some()
    }

    /// Whether this is an SSU2 address we can dial: a public IPv4 address, version 2, with keys.
    pub fn dialable_ssu2(&self) -> bool {
        self.dialable_ssu2_on(false)
    }

    /// Whether this is an SSU2 address we can dial, a public IPv6 address too with `ipv6`.
    pub fn dialable_ssu2_on(&self, ipv6: bool) -> bool {
        self.is_ssu2() && self.socket().is_some_and(|at| usable(at, ipv6))
    }

    /// The introducers an SSU2 address names, for a router that nobody can dial: router, relay
    /// tag, and when it expires in seconds, if it says. At most three.
    pub fn introducers(&self) -> Vec<(Hash, u32, Option<u32>)> {
        (0..3)
            .filter_map(|n| {
                let router: [u8; 32] =
                    base64_decode(self.options.get(&format!("ih{n}"))?).ok()?.try_into().ok()?;
                let tag = self.options.get(&format!("itag{n}"))?.parse().ok().filter(|tag| *tag != 0)?;
                let expires = self.options.get(&format!("iexp{n}")).and_then(|expires| expires.parse().ok());
                Some((Hash(router), tag, expires))
            })
            .collect()
    }

    /// The MTU an address publishes, if it says.
    pub fn mtu(&self) -> Option<usize> {
        self.options.get("mtu")?.parse().ok()
    }
}

/// Whether we can send to an address: public, and IPv6 only if we have it.
fn usable(at: SocketAddr, ipv6: bool) -> bool {
    (at.is_ipv4() || ipv6) && is_public(at.ip())
}

/// Whether an address can exist on the public internet. A RouterInfo is untrusted, and must not be
/// able to point us at the local network.
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && (b == 18 || b == 19)))
        }
        IpAddr::V6(v6) => v6.segments().first().is_some_and(|first| first & 0xe000 == 0x2000),
    }
}

/// A router's signed self-description. Cheap to clone.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct RouterInfo(Arc<Inner>);

/// The parsed fields of a [`RouterInfo`].
#[derive(Debug)]
struct Inner {
    /// The exact signed bytes.
    raw: Vec<u8>,
    /// Who it describes.
    identity: Identity,
    /// When it was published, in milliseconds since the epoch.
    published: u64,
    /// How to reach it.
    addresses: Vec<Address>,
    /// Capabilities, version and so on.
    options: Mapping,
    /// What its text says, once somebody asked.
    facts: OnceLock<Facts>,
}

/// What we ask about every router we know each time we choose a hop: read from the text of the
/// addresses and options once, not each time.
#[derive(Debug)]
struct Facts {
    /// Which address [`RouterInfo::ntcp2_on`] gives, over IPv4 alone and over both.
    ntcp2: [Option<usize>; 2],
    /// Which address [`RouterInfo::ssu2_on`] gives, likewise.
    ssu2: [Option<usize>; 2],
    /// Which address [`RouterInfo::introduced`] gives.
    introduced: Option<usize>,
    /// See [`RouterInfo::version`].
    version: (u16, u16, u16),
    /// See [`RouterInfo::restrictions`].
    restrictions: Vec<String>,
}

impl Facts {
    /// Reads them.
    fn of(addresses: &[Address], options: &Mapping) -> Self {
        // The first address that `usable` takes, IPv4 before IPv6.
        let preferred = |usable: &dyn Fn(&Address) -> bool| {
            let usable = addresses.iter().enumerate().filter(|(_, address)| usable(address));
            usable
                .min_by_key(|(_, address)| address.socket().is_some_and(|at| at.is_ipv6()))
                .map(|(at, _)| at)
        };
        let mut parts = options.get("router.version").unwrap_or_default().splitn(3, '.');
        let mut next = || parts.next().and_then(|part| part.parse().ok()).unwrap_or(0);
        Self {
            ntcp2: [false, true].map(|ipv6| preferred(&|address| address.dialable_ntcp2_on(ipv6))),
            ssu2: [false, true].map(|ipv6| preferred(&|address| address.dialable_ssu2_on(ipv6))),
            introduced: addresses
                .iter()
                .position(|address| address.is_ssu2() && !address.introducers().is_empty()),
            version: (next(), next(), next()),
            restrictions: restrictions(addresses, options),
        }
    }
}

/// See [`RouterInfo::restrictions`].
fn restrictions(addresses: &[Address], options: &Mapping) -> Vec<String> {
    let mut out = Vec::new();
    for address in addresses {
        match address.options.get("host").and_then(|host| host.parse::<IpAddr>().ok()) {
            Some(IpAddr::V4(v4)) => {
                let [a, b, ..] = v4.octets();
                out.push(format!("4.{a}.{b}"));
            }
            Some(IpAddr::V6(v6)) => {
                let [a, b, c, d, ..] = v6.octets();
                out.push(format!("6.{a:02x}{b:02x}{c:02x}{d:02x}"));
            }
            None => {}
        }
        let port = address.options.get("port").and_then(|port| port.parse::<u16>().ok());
        out.extend(port.filter(|port| *port > 0).map(|port| format!("p{port}")));
    }
    out.extend(options.get("family").map(|family| format!("x{family}")));
    // Most routers publish one host and port for both transports.
    out.sort_unstable();
    out.dedup();
    out.shrink_to_fit();
    out
}

impl RouterInfo {
    /// Parses a RouterInfo and checks its signature.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        let identity = Identity::read(&mut reader)?;
        let published = reader.u64()?;
        let count = reader.u8()?;
        if count > MAX_ADDRESSES {
            return Err(Error::Invalid("too many router addresses"));
        }
        let mut addresses = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let cost = reader.u8()?;
            reader.u64()?; // Expiration, always zero.
            let style = reader.string()?.to_owned();
            let options = Mapping::read(&mut reader)?;
            addresses.push(Address { cost, style, options });
        }
        let peers = usize::from(reader.u8()?);
        reader.bytes(peers.saturating_mul(32))?;
        let options = Mapping::read(&mut reader)?;
        let signed_len = data.len().saturating_sub(reader.remaining());
        let signature = reader.bytes(identity.sig_type().signature_len())?;
        if !reader.is_empty() {
            return Err(Error::Invalid("bytes after the router info"));
        }
        identity.verify(data.get(..signed_len).ok_or(Error::Truncated)?, signature)?;
        Ok(Self(Arc::new(Inner {
            raw: data.to_vec(),
            identity,
            published,
            addresses,
            options,
            facts: OnceLock::new(),
        })))
    }

    /// Signs a RouterInfo for our own router.
    pub fn create(keys: &Keys, published: u64, addresses: &[Address], options: &Mapping) -> Result<Self> {
        let mut raw = keys.public().as_bytes().to_vec();
        raw.put_u64(published);
        raw.put_u8(u8::try_from(addresses.len()).map_err(|_| Error::Invalid("too many addresses"))?);
        for address in addresses {
            raw.put_u8(address.cost);
            raw.put_u64(0);
            raw.put_string(&address.style);
            address.options.write(&mut raw);
        }
        raw.put_u8(0);
        options.write(&mut raw);
        let signature = keys.sign(&raw);
        raw.put(&signature);
        Self::parse(&raw)
    }

    /// The exact signed bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0.raw
    }

    /// The router's hash.
    pub fn hash(&self) -> Hash {
        self.0.identity.hash()
    }

    /// The router's identity.
    pub fn identity(&self) -> &Identity {
        &self.0.identity
    }

    /// When it was published, in milliseconds since the epoch.
    pub fn published(&self) -> u64 {
        self.0.published
    }

    /// How to reach it.
    pub fn addresses(&self) -> &[Address] {
        &self.0.addresses
    }

    /// Its options.
    pub fn options(&self) -> &Mapping {
        &self.0.options
    }

    /// Its capability letters.
    pub fn caps(&self) -> &str {
        self.0.options.get("caps").unwrap_or_default()
    }

    /// Whether it has a capability letter.
    pub fn has_cap(&self, cap: char) -> bool {
        self.caps().contains(cap)
    }

    /// Whether it stores NetDB entries for others.
    pub fn is_floodfill(&self) -> bool {
        self.has_cap('f')
    }

    /// What its text says.
    fn facts(&self) -> &Facts {
        self.0.facts.get_or_init(|| Facts::of(&self.0.addresses, &self.0.options))
    }

    /// The protocol version it claims, as `(major, minor, patch)`.
    pub fn version(&self) -> (u16, u16, u16) {
        self.facts().version
    }

    /// The first NTCP2 address we can dial.
    pub fn ntcp2(&self) -> Option<&Address> {
        self.ntcp2_on(false)
    }

    /// The NTCP2 address we can dial, IPv6 too with `ipv6`; IPv4 if it has both.
    pub fn ntcp2_on(&self, ipv6: bool) -> Option<&Address> {
        let [v4, both] = self.facts().ntcp2;
        self.0.addresses.get(if ipv6 { both } else { v4 }?)
    }

    /// The first SSU2 address we can dial.
    pub fn ssu2(&self) -> Option<&Address> {
        self.ssu2_on(false)
    }

    /// The SSU2 address we can dial, IPv6 too with `ipv6`; IPv4 if it has both.
    pub fn ssu2_on(&self, ipv6: bool) -> Option<&Address> {
        let [v4, both] = self.facts().ssu2;
        self.0.addresses.get(if ipv6 { both } else { v4 }?)
    }

    /// Whether we can dial this router over either transport, over IPv4.
    pub fn dialable(&self) -> bool {
        self.dialable_on(false)
    }

    /// Whether we can dial this router over either transport, over IPv6 too with `ipv6`.
    pub fn dialable_on(&self, ipv6: bool) -> bool {
        self.ntcp2_on(ipv6).is_some() || self.ssu2_on(ipv6).is_some()
    }

    /// An SSU2 address without a host but with introducers, through which to reach the router.
    pub fn introduced(&self) -> Option<&Address> {
        self.0.addresses.get(self.facts().introduced?)
    }

    /// Whether we can reach this router: by dialing it, or through an introducer.
    pub fn reachable(&self) -> bool {
        self.reachable_on(false)
    }

    /// Whether we can reach this router, over IPv6 too with `ipv6`.
    pub fn reachable_on(&self, ipv6: bool) -> bool {
        self.dialable_on(ipv6) || self.introduced().is_some()
    }

    /// What a tunnel must not share among its hops, as Java I2P's `MaskedIPSet`: the /16 of each
    /// IPv4 address and the /32 of each IPv6 address, each port, since routers on one port are
    /// likely run by one operator, and the declared family. Sorted, each once.
    ///
    /// ```
    /// use i2p::data::{Address, Keys, Mapping, RouterInfo};
    ///
    /// let address = Address {
    ///     cost: 10,
    ///     style: "NTCP2".into(),
    ///     options: Mapping::of(&[("host", "11.22.33.44"), ("port", "12345")]),
    /// };
    /// let options = Mapping::of(&[("netId", "2"), ("caps", "PR"), ("family", "acme")]);
    /// let info = RouterInfo::create(&Keys::router(), 0, &[address], &options).unwrap();
    /// assert_eq!(info.restrictions(), ["4.11.22", "p12345", "xacme"]);
    /// ```
    pub fn restrictions(&self) -> &[String] {
        &self.facts().restrictions
    }

    /// The network of the address we would dial, so that a tunnel never takes two hops from one:
    /// a /16 in IPv4, a /32 in IPv6, told apart by the first byte.
    pub fn network(&self) -> Option<[u8; 5]> {
        match self.ntcp2_on(true).or_else(|| self.ssu2_on(true))?.socket()?.ip() {
            IpAddr::V4(v4) => {
                let [a, b, ..] = v4.octets();
                Some([4, a, b, 0, 0])
            }
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.octets();
                Some([6, a, b, c, d])
            }
        }
    }
}
