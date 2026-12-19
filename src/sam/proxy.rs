// SPDX-License-Identifier: MIT
//! Narrow, I2P-only local proxies. No DNS or outproxy path.
use crate::{
    core::ClientSettings,
    data::Keys,
    error::{Error, Result},
    handle::{Endpoint, Handle},
};
use std::{net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader},
    net::{TcpListener, TcpStream},
    sync::{OnceCell, Semaphore},
};

fn authority(text: &str, default: u16) -> Result<(&str, u16)> {
    let (host, port) = if let Some((host, port)) = text.split_once(':') {
        (host, port.parse::<u16>().map_err(|_| Error::Invalid("port"))?)
    } else {
        (text, default)
    };
    if port == 0
        || host.len() > 253
        || !host.to_ascii_lowercase().ends_with(".i2p")
        || !host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Error::Invalid("only .i2p names"));
    }
    Ok((host, port))
}

/// Parse one bounded proxy request. Rebuild ordinary requests without identifying headers.
pub fn http(header: &str) -> Result<(String, u16, Option<String>)> {
    let bad = Error::Invalid("HTTP request");
    if header.len() > 16384 || !header.ends_with("\r\n\r\n") {
        return Err(bad);
    }
    let mut lines = header.split("\r\n");
    let mut first = lines.next().ok_or(Error::Truncated)?.split(' ');
    let (Some(method), Some(uri), Some("HTTP/1.0" | "HTTP/1.1"), None) =
        (first.next(), first.next(), first.next(), first.next())
    else {
        return Err(bad);
    };
    if !uri.bytes().all(|b| b.is_ascii_graphic()) || uri.contains('#') {
        return Err(bad);
    }
    if method == "CONNECT" {
        let (host, port) = authority(uri, 0)?;
        return Ok((host.to_owned(), port, None));
    }
    if !matches!(method, "GET" | "HEAD") {
        return Err(bad);
    }
    let url = uri.strip_prefix("http://").ok_or(Error::Invalid("absolute HTTP URL"))?;
    let end = url.find(['/', '?']).unwrap_or(url.len());
    let (name, path) = url.split_at(end);
    let (host, port) = authority(name, 80)?;
    for line in lines.take_while(|l| !l.is_empty()) {
        let Some((key, _)) = line.split_once(':') else { return Err(bad) };
        if matches!(key.trim().to_ascii_lowercase().as_str(), "content-length" | "transfer-encoding") {
            return Err(bad);
        }
    }
    let slash = if path.starts_with('/') { "" } else { "/" };
    Ok((
        host.to_owned(),
        port,
        Some(format!("{method} {slash}{path} HTTP/1.0\r\nHost: {name}\r\nConnection: close\r\n\r\n")),
    ))
}

async fn handshake(s: &mut TcpStream, socks: bool) -> Result<(String, u16, Option<String>)> {
    if !socks {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") && bytes.len() < 16384 {
            bytes.push(s.read_u8().await?);
        }
        return http(std::str::from_utf8(&bytes).map_err(|_| Error::Invalid("HTTP header"))?);
    }
    if s.read_u8().await? != 5 {
        return Err(Error::Invalid("SOCKS version"));
    }
    let mut methods = vec![0; usize::from(s.read_u8().await?)];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 255]).await?;
        s.shutdown().await?;
        return Err(Error::Invalid("SOCKS auth"));
    }
    s.write_all(&[5, 0]).await?;
    let mut prefix = [0; 4];
    s.read_exact(&mut prefix).await?;
    if prefix != [5, 1, 0, 3] {
        return Err(Error::Invalid("SOCKS requires CONNECT by name"));
    }
    let mut bytes = vec![0; usize::from(s.read_u8().await?)];
    s.read_exact(&mut bytes).await?;
    let host = String::from_utf8(bytes).map_err(|_| Error::Invalid("SOCKS name"))?;
    let port = s.read_u16().await?;
    if host.contains(':') {
        return Err(Error::Invalid("SOCKS host"));
    }
    authority(&host, port)?;
    Ok((host, port, None))
}

struct Service {
    bridge: super::Bridge,
    endpoint: OnceCell<Endpoint>,
    socks: bool,
}

impl Service {
    async fn serve(&self, mut socket: TcpStream) -> Result<()> {
        let open = async {
            let (host, port, request) =
                tokio::time::timeout(Duration::from_secs(10), handshake(&mut socket, self.socks))
                    .await
                    .map_err(|_| Error::Timeout)??;
            let dest = self.bridge.find(&host).await?;
            let endpoint = self
                .endpoint
                .get_or_try_init(|| {
                    self.bridge.handle.open(Keys::destination(), ClientSettings { quantity: 2, length: 3 })
                })
                .await?;
            Ok::<_, Error>((endpoint.connect_ports(dest, (0, port)).await?, request))
        };
        let Ok(Ok((mut stream, request))) = tokio::time::timeout(Duration::from_secs(120), open).await else {
            if self.socks {
                socket.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            } else {
                socket
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                    .await?;
            }
            return Ok(());
        };
        if let Some(request) = request {
            let (mut read, write) = stream.split();
            write.write(request.as_bytes()).await?;
            write.finish().await?;
            while let Some(bytes) = read.read().await? {
                socket.write_all(&bytes).await?;
            }
            return Ok(());
        }
        if self.socks {
            socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        } else {
            socket.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        }
        let (rx, tx) = socket.into_split();
        super::pipe(BufReader::new(rx), tx, stream).await
    }
}

/// Bind one local service, with one transient destination shared by its connections.
pub async fn listen(at: SocketAddr, handle: Handle, dir: &Path, socks: bool) -> Result<SocketAddr> {
    if !at.ip().is_loopback() {
        return Err(Error::Invalid("loopback proxy only"));
    }
    let listener = TcpListener::bind(at).await?;
    let address = listener.local_addr()?;
    let service = Arc::new(Service {
        bridge: super::Bridge {
            handle,
            sessions: std::sync::Mutex::default(),
            hosts: dir.join("hosts.txt"),
            udp: None,
        },
        endpoint: OnceCell::new(),
        socks,
    });
    let slots = Arc::new(Semaphore::new(64));
    tokio::spawn(async move {
        while let Ok(permit) = slots.clone().acquire_owned().await {
            let Ok((socket, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let service = service.clone();
            tokio::spawn(async move {
                let _ = service.serve(socket).await;
                drop(permit);
            });
        }
    });
    Ok(address)
}
