// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! A link to a router over TCP: dialing or answering, the handshake's round trip, and the frames after it.
#![expect(clippy::arithmetic_side_effects, reason = "Clock skew, probe delay and frame size.")]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;

use super::ntcp2::{Block, FIXED_LEN, Initiator, MAX_SKEW, Opener, Peer, Responder, Sealer};
use crate::crypto::{KeyPair, random_below};
use crate::data::{Hash, RouterInfo};
use crate::error::{Error, Result};

/// How long dialing may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// How long the answer to message 1 may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);

/// First messages to remember, against replays. Beyond that, nobody gets in for a while.
const MAX_SEEN: usize = 16_384;
/// How long we go on reading from a stranger who proved nothing, in milliseconds: at least the
/// first, and up to the second more.
const PROBE_DELAY: (usize, usize) = (1_000, 3_000);

/// The receiving side of an open link.
pub struct LinkReader {
    /// The socket.
    socket: tokio::io::BufReader<OwnedReadHalf>,
    /// Decrypts.
    opener: Opener,
}

/// The sending side of an open link.
pub struct LinkWriter {
    /// The socket.
    socket: OwnedWriteHalf,
    /// Encrypts.
    pub sealer: Sealer,
}

/// Dials a router and shakes hands. Returns both sides of the link and how many seconds its clock
/// is ahead of ours. `now` gives our clock in seconds since the epoch.
pub async fn dial(
    at: SocketAddr,
    peer: &Peer,
    ours: &KeyPair,
    info: &RouterInfo,
    now: impl Fn() -> u32,
) -> Result<(LinkReader, LinkWriter, i64)> {
    let mut socket = timeout(CONNECT_TIMEOUT, TcpStream::connect(at)).await.map_err(|_| Error::Timeout)??;
    socket.set_nodelay(true)?;
    let handshake = async {
        let (mut state, message1) = Initiator::new(ours, info, peer, now())?;
        socket.write_all(&message1).await?;
        let mut fixed = [0; FIXED_LEN];
        socket.read_exact(&mut fixed).await?;
        let (time, padding) = state.read_reply(&fixed)?;
        let skew = i64::from(time) - i64::from(now());
        let mut padding = vec![0; padding];
        socket.read_exact(&mut padding).await?;
        if skew.unsigned_abs() > u64::from(MAX_SKEW) {
            return Err(Error::Skew(skew));
        }
        let (message3, sealer, opener) = state.finish(&padding)?;
        socket.write_all(&message3).await?;
        Ok((sealer, opener, skew))
    };
    let (sealer, opener, skew) =
        timeout(HANDSHAKE_TIMEOUT, handshake).await.map_err(|_| Error::Timeout)??;
    let (reader, writer) = open_link(socket, sealer, opener);
    Ok((reader, writer, skew))
}

/// What we need to answer dialers.
pub struct Door {
    /// Our transport's static key.
    pub keys: KeyPair,
    /// Our hash.
    pub us: Hash,
    /// The IV we publish.
    pub iv: [u8; 16],
    /// The start of each first message and when it came, in seconds since the epoch.
    seen: Mutex<HashMap<[u8; 32], u32>>,
}

impl Door {
    /// A door that nobody has come to yet.
    pub fn new(keys: KeyPair, us: Hash, iv: [u8; 16]) -> Self {
        Self { keys, us, iv, seen: Mutex::default() }
    }

    /// Whether a first message is new. A replayed one proves nothing about its sender.
    fn is_new(&self, message: &[u8; FIXED_LEN], now: u32) -> bool {
        let mut start = [0; 32];
        start.copy_from_slice(&message[..32]);
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.len() >= MAX_SEEN {
            // Older ones fail the check of their clock.
            seen.retain(|_, at| at.saturating_add(2 * MAX_SKEW) >= now);
        }
        seen.len() < MAX_SEEN && seen.insert(start, now).is_none()
    }

    /// Answers a router that dialed us. Returns its router info and both sides of the link.
    ///
    /// Whoever does not prove to know our keys gets no answer and no hint: we go on reading for a
    /// random time, as a service that never heard of I2P might.
    pub async fn answer(
        &self,
        mut socket: TcpStream,
        now: impl Fn() -> u32,
    ) -> Result<(RouterInfo, LinkReader, LinkWriter)> {
        socket.set_nodelay(true)?;
        let opening = timeout(HANDSHAKE_TIMEOUT, async {
            let mut fixed = [0; FIXED_LEN];
            socket.read_exact(&mut fixed).await?;
            let state = Responder::new(&self.keys, &self.us, &self.iv, &fixed, now())?;
            if self.is_new(&fixed, now()) { Ok(state) } else { Err(Error::Crypto("replayed handshake")) }
        });
        let mut state = match opening.await.map_err(|_| Error::Timeout)? {
            Ok(state) => state,
            Err(error) => {
                stall(&mut socket).await;
                return Err(error);
            }
        };
        let rest = timeout(HANDSHAKE_TIMEOUT, async {
            let mut padding = vec![0; state.padding()];
            socket.read_exact(&mut padding).await?;
            socket.write_all(&state.reply(&padding, now())?).await?;
            let mut message = vec![0; state.message3_len()];
            socket.read_exact(&mut message).await?;
            state.finish(&message)
        });
        let (info, sealer, opener) = rest.await.map_err(|_| Error::Timeout)??;
        let (reader, writer) = open_link(socket, sealer, opener);
        Ok((info, reader, writer))
    }
}

/// Reads and forgets for a random time.
async fn stall(socket: &mut TcpStream) {
    let wait = PROBE_DELAY.0 + random_below(PROBE_DELAY.1);
    let wait = Duration::from_millis(u64::try_from(wait).unwrap_or(0));
    // Running out of time is the point, and the stranger may leave earlier.
    let _ = timeout(wait, async {
        let mut sink = [0; 512];
        while socket.read(&mut sink).await.is_ok_and(|len| len > 0) {}
    })
    .await;
}

/// Splits a socket whose handshake is over.
fn open_link(socket: TcpStream, sealer: Sealer, opener: Opener) -> (LinkReader, LinkWriter) {
    let (reader, writer) = socket.into_split();
    let socket = tokio::io::BufReader::with_capacity(16 * 1024, reader);
    (LinkReader { socket, opener }, LinkWriter { socket: writer, sealer })
}

impl LinkReader {
    /// Waits for the next frame; returns its blocks and its size on the wire.
    pub async fn next(&mut self) -> Result<(Vec<Block>, usize)> {
        let mut len = [0; 2];
        self.socket.read_exact(&mut len).await?;
        let len = self.opener.length(len)?;
        let mut frame = vec![0; len];
        self.socket.read_exact(&mut frame).await?;
        Ok((self.opener.open(&frame)?, len + 2))
    }

    /// How many frames were read.
    pub const fn received(&self) -> u64 {
        self.opener.received()
    }
}

impl LinkWriter {
    /// Sends one sealed frame.
    pub async fn send(&mut self, frame: &[u8]) -> Result<()> {
        Ok(self.socket.write_all(frame).await?)
    }

    /// Closes the sending direction.
    pub async fn shutdown(&mut self) {
        // The peer may be gone already; there is nothing left to do about it.
        let _ = self.socket.shutdown().await;
    }
}
