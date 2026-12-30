// SPDX-License-Identifier: MIT
//! Loopback I2CP. One session per socket, client-signed LeaseSet2, X25519.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    reason = "Two-option windows and session deadlines."
)]
use super::Bridge;
use crate::{
    core::ClientSettings,
    crypto::KeyPair,
    data::{Destination, Hash, Lease, LeaseSet, Mapping},
    error::{Error, Result},
    handle::{External, Handle},
    router::now_ms,
    wire::{Put, Reader},
};
use std::{collections::HashMap, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{
        TcpListener, TcpStream,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};

const MAX_LOOKUPS: usize = 128; // Match MAX_SEARCHES per owner in the core.
const SID: u16 = 1;
const LIMIT: usize = 65536;
const WAIT: Duration = Duration::from_secs(60);

async fn frame(rx: &mut OwnedReadHalf) -> Result<(u8, zeroize::Zeroizing<Vec<u8>>)> {
    let size = rx.read_u32().await? as usize;
    if size > LIMIT {
        return Err(Error::Invalid("I2CP frame too large"));
    }
    let kind = rx.read_u8().await?;
    let mut body = zeroize::Zeroizing::new(vec![0; size]);
    rx.read_exact(&mut body).await?;
    Ok((kind, body))
}
async fn write(tx: &mut OwnedWriteHalf, kind: u8, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len()).map_err(|_| Error::Invalid("I2CP frame"))?;
    timeout(WAIT, async {
        tx.write_u32(len).await?;
        tx.write_u8(kind).await?;
        tx.write_all(data).await
    })
    .await
    .map_err(|_| Error::Timeout)??;
    Ok(())
}

/// Verify a SessionConfig before starting any tunnels.
pub fn config(bytes: &[u8], now: u64) -> Result<(Hash, Mapping)> {
    let mut r = Reader::new(bytes);
    let owner = Destination::read(&mut r)?;
    let options = Mapping::read(&mut r)?;
    if r.u64()?.abs_diff(now) > 30_000 || !options.0.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(Error::Invalid("I2CP date or options"));
    }
    let signed = bytes.get(..bytes.len().saturating_sub(r.remaining())).ok_or(Error::Truncated)?;
    owner.verify(signed, r.take_rest())?;
    Ok((owner.hash(), options))
}

/// Decode a client-signed LeaseSet2 with exactly one X25519 encryption key.
pub fn keys(data: &[u8], now: u32) -> Result<(LeaseSet, KeyPair)> {
    let (raw, tail) =
        data.split_at_checked(data.len().checked_sub(37).ok_or(Error::Truncated)?).ok_or(Error::Truncated)?;
    let mut r = Reader::new(tail);
    if r.u8()? != 1 || r.u16()? != 4 || r.u16()? != 32 {
        return Err(Error::Unsupported("I2CP lease key type"));
    }
    let pair = KeyPair::from_secret(&r.array()?);
    let set = LeaseSet::parse(raw, now)?;
    if set.x25519.as_ref() != Some(pair.public()) {
        return Err(Error::Invalid("I2CP lease key"));
    }
    Ok((set, pair))
}

async fn request(tx: &mut OwnedWriteHalf, leases: Vec<Lease>) -> Result<()> {
    let mut data = SID.to_be_bytes().to_vec();
    data.put_u8(u8::try_from(leases.len()).map_err(|_| Error::Invalid("lease count"))?);
    for l in leases {
        data.put(&l.gateway.0);
        data.put_u32(l.tunnel);
        data.put_u64(u64::from(l.expires) * 1000);
    }
    write(tx, 37, &data).await
}

async fn status(tx: &mut OwnedWriteHalf, id: u32, code: u8, size: u32, nonce: u32) -> Result<()> {
    let mut body = SID.to_be_bytes().to_vec();
    body.put_u32(id);
    body.put_u8(code);
    body.put_u32(size);
    body.put_u32(nonce);
    write(tx, 22, &body).await
}
async fn deliver(tx: &mut OwnedWriteHalf, id: u32, packet: &[u8]) -> Result<()> {
    let mut body = SID.to_be_bytes().to_vec();
    body.put_u32(id);
    body.put_u32(u32::try_from(packet.len()).map_err(|_| Error::Truncated)?);
    body.put(packet);
    write(tx, 31, &body).await
}

// Without a free slot, return the usual negative reply without asking the core.
async fn lookup(bridge: Option<&Bridge>, kind: u8, data: &[u8]) -> Result<(u8, Vec<u8>)> {
    if kind == 34 {
        let hash = Hash(data.try_into().map_err(|_| Error::Invalid("destination hash length"))?);
        if let Some(bridge) = bridge
            && let Ok(Ok(dest)) = timeout(WAIT, bridge.handle.resolve(hash)).await
        {
            return Ok((35, dest.as_bytes().to_vec()));
        }
        return Ok((35, hash.0.to_vec()));
    }
    let mut r = Reader::new(data);
    let mut body = r.bytes(6)?.to_vec();
    let wait = Duration::from_millis(u64::from(r.u32()?.clamp(1, 60000)));
    let query = async {
        let bridge = bridge.ok_or(Error::Stopped)?;
        match r.u8()? {
            0 => bridge.handle.resolve(Hash(r.array()?)).await,
            1 => bridge.find(r.string()?).await,
            _ => Err(Error::Unsupported("I2CP lookup")),
        }
    };
    if let Ok(Ok(dest)) = timeout(wait, query).await {
        body.push(0);
        body.put(dest.as_bytes());
    } else {
        body.push(1);
    }
    Ok((39, body))
}

async fn send(
    session: &External,
    tx: &mut OwnedWriteHalf,
    id: u32,
    kind: u8,
    r: &mut Reader<'_>,
) -> Result<()> {
    let to = Destination::read(r)?.hash();
    let size = r.u32()?;
    let data = r.bytes(size as usize)?;
    let nonce = r.u32()?;
    let expired = if kind == 36 {
        let deadline = r.u64()? & 0xffff_ffff_ffff;
        deadline != 0 && deadline <= now_ms()
    } else {
        false
    };
    if !r.is_empty() {
        return Err(Error::Invalid("extra I2CP data"));
    }
    let ok = !expired && session.send(to, data.to_vec()).await.is_ok();
    if nonce != 0 {
        status(tx, id, if ok { 1 } else { 3 }, size, nonce).await?;
    }
    Ok(())
}

async fn session(
    bridge: &Arc<Bridge>,
    rx: &mut OwnedReadHalf,
    tx: &mut OwnedWriteHalf,
    owner: Hash,
    options: &Mapping,
) -> Result<()> {
    let setting = |a, b, default| {
        [a, b].into_iter().filter_map(|k| options.get(k)?.parse::<usize>().ok()).max().unwrap_or(default)
    };
    let settings = ClientSettings {
        quantity: setting("inbound.quantity", "outbound.quantity", 2),
        length: setting("inbound.length", "outbound.length", 3),
    };
    let (requests, mut leases) = mpsc::channel(2);
    let (payloads, mut packets) = mpsc::channel(32);
    let client = bridge.handle.external(owner, settings, requests, payloads).await?;
    write(tx, 20, &[0, 1, 1]).await?;
    let fast = super::is_true(options.get("i2cp.fastReceive"));
    let mut lookups = JoinSet::<Result<(u8, Vec<u8>)>>::new();
    let mut waiting = HashMap::new();
    let mut id = 0u32;
    let mut installed = false;
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(180);
    loop {
        // Keep partial frame reads alive while the core delivers packets and renewals.
        let next = frame(rx);
        tokio::pin!(next);
        let (kind, body) = loop {
            tokio::select! {
                result=&mut next=>break result?,
                ()=tokio::time::sleep_until(deadline), if !installed=>return Err(Error::Timeout),
                Some(result)=lookups.join_next()=>{
                    let (kind, body) = result.map_err(|_| Error::Stopped)??;
                    write(tx, kind, &body).await?;
                }
                Some(list)=leases.recv()=>{
                    request(tx,list).await?;
                    installed=false;
                    deadline=tokio::time::Instant::now()+WAIT;
                }
                Some(packet)=packets.recv()=>{
                    id=id.wrapping_add(1);
                    if fast{deliver(tx,id,&packet).await?;}
                    else if waiting.len()<32{
                        status(tx,id,0,u32::try_from(packet.len()).map_err(|_|Error::Truncated)?,0).await?;
                        waiting.insert(id,packet);
                    }
                }
            }
        };
        if matches!(kind, 34 | 38) {
            if lookups.len() < MAX_LOOKUPS {
                let bridge = bridge.clone();
                lookups.spawn(async move { lookup(Some(&bridge), kind, &body).await });
            } else {
                let (kind, body) = lookup(None, kind, &body).await?;
                write(tx, kind, &body).await?;
            }
            continue;
        }
        if kind == 8 {
            write(tx, 23, &[0; 64]).await?;
            continue;
        }
        if kind == 30 {
            return Ok(());
        }
        let mut r = Reader::new(&body);
        if r.u16()? != SID {
            return Err(Error::Invalid("session id"));
        }
        match kind {
            3 => return write(tx, 20, &[0, 1, 0]).await,
            41 if !installed && r.u8()? == 3 => {
                let (mut set, key) = keys(r.take_rest(), crate::i2np::seconds(now_ms()))?;
                set.unpublished |= super::is_true(options.get("i2cp.dontPublishLeaseSet"));
                client.install(set, key).await?;
                installed = true;
            }
            5 | 36 => {
                id = id.wrapping_add(1);
                send(&client, tx, id, kind, &mut r).await?;
            }
            6 | 7 => {
                let number = r.u32()?;
                if let Some(packet) = waiting.remove(&number)
                    && kind == 6
                {
                    deliver(tx, number, &packet).await?;
                }
            }
            _ => return Err(Error::Unsupported("I2CP message")),
        }
    }
}

async fn serve(bridge: &Arc<Bridge>, socket: TcpStream) -> Result<()> {
    let (mut rx, mut tx) = socket.into_split();
    if timeout(WAIT, rx.read_u8()).await.map_err(|_| Error::Timeout)?? != 42 {
        return Err(Error::Invalid("I2CP preamble"));
    }
    let mut dated = false;
    loop {
        let (kind, data) = timeout(WAIT, frame(&mut rx)).await.map_err(|_| Error::Timeout)??;
        match kind {
            32 => {
                let mut body = now_ms().to_be_bytes().to_vec();
                if !data.is_empty() {
                    body.put_string(crate::router::ROUTER_VERSION);
                }
                write(&mut tx, 33, &body).await?;
                dated = true;
            }
            8 => write(&mut tx, 23, &[0; 64]).await?,
            34 | 38 => {
                let (kind, body) = lookup(Some(bridge), kind, &data).await?;
                write(&mut tx, kind, &body).await?;
            }
            1 if dated => {
                let Ok((owner, options)) = config(&data, now_ms()) else {
                    return write(&mut tx, 20, &[0, 1, 3]).await;
                };
                return session(bridge, &mut rx, &mut tx, owner, &options).await;
            }
            30 => return Ok(()),
            _ => return Err(Error::Unsupported("I2CP request")),
        }
    }
}

/// Listen on loopback only. Each connection may own one destination.
pub async fn listen(at: SocketAddr, handle: Handle, dir: &Path) -> Result<SocketAddr> {
    if !at.ip().is_loopback() {
        return Err(Error::Invalid("I2CP loopback only"));
    }
    let listener = TcpListener::bind(at).await?;
    let address = listener.local_addr()?;
    let bridge = Arc::new(Bridge {
        handle,
        hosts: dir.join("hosts.txt"),
        sessions: std::sync::Mutex::default(),
        udp: None,
    });
    let slots = Arc::new(Semaphore::new(32));
    tokio::spawn(async move {
        while let Ok(permit) = slots.clone().acquire_owned().await {
            let Ok((socket, _)) = listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            };
            let bridge = bridge.clone();
            tokio::spawn(async move {
                let _ = serve(&bridge, socket).await;
                drop(permit);
            });
        }
    });
    Ok(address)
}
