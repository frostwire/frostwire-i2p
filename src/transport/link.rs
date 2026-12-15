// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! A link to a router over TCP: dialing, the handshake's round trip, and the frames after it.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;

use super::ntcp2::{Block, FIXED_LEN, Initiator, MAX_SKEW, Opener, Peer, Sealer};
use crate::crypto::KeyPair;
use crate::data::RouterInfo;
use crate::error::{Error, Result};

/// How long dialing may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// How long the answer to message 1 may take.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(12);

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
            return Err(Error::Network(format!("clocks differ by {skew} s")));
        }
        let (message3, sealer, opener) = state.finish(&padding)?;
        socket.write_all(&message3).await?;
        Ok((sealer, opener, skew))
    };
    let (sealer, opener, skew) =
        timeout(HANDSHAKE_TIMEOUT, handshake).await.map_err(|_| Error::Timeout)??;
    let (reader, writer) = socket.into_split();
    let socket = tokio::io::BufReader::with_capacity(16 * 1024, reader);
    Ok((LinkReader { socket, opener }, LinkWriter { socket: writer, sealer }, skew))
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
