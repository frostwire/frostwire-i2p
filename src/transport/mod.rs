// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Transports: encrypted links to other routers.

use std::net::SocketAddr;

use tokio::net::UdpSocket;

pub mod link;
pub mod ntcp2;
pub mod ssu2;

/// Datagrams read in one go before the driver looks at anything else.
const DATAGRAMS_AT_ONCE: usize = 64;

/// Delivers the first datagram and any waiting on the socket, up to the batch limit.
#[doc(hidden)]
pub fn receive_batch(
    socket: &UdpSocket,
    buffer: &mut [u8],
    (len, from): (usize, SocketAddr),
    mut deliver: impl FnMut(SocketAddr, &[u8]),
) {
    deliver(from, buffer.get(..len).unwrap_or_default());
    for _ in 1..DATAGRAMS_AT_ONCE {
        let Ok((len, from)) = socket.try_recv_from(buffer) else { break };
        deliver(from, buffer.get(..len).unwrap_or_default());
    }
}
