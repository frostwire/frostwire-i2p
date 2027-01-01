// Created by Angel Leon (@gubatron)
// Copyright (c) 2026 FrostWire LLC. SPDX-License-Identifier: MIT

//! Talking to the router's core from other tasks.

use std::sync::atomic::Ordering;

use tokio::sync::{mpsc, oneshot};

use crate::core::{ClientId, ClientSettings, Core, Inbound, Sink, StreamHandle};
use crate::crypto::KeyPair;
use crate::data::{Destination, Hash, Keys, Lease, LeaseSet};
use crate::error::{Error, Result};

/// What [`Error::Invalid`] says when a destination is opened that is open already.
pub const IN_USE: &str = "destination in use";

/// Something to do in the core.
pub enum Command {
    /// Open a local destination.
    Open {
        /// Its keys.
        keys: Box<Keys>,
        /// Its tunnels.
        settings: ClientSettings,
        /// Where streams from others go.
        inbound: Inbound,
        /// Hears its number at once.
        id: oneshot::Sender<ClientId>,
        /// Hears when others can reach it.
        ready: oneshot::Sender<Result<()>>,
    },
    /// An I2CP client owns the signing key.
    External(
        Hash,
        ClientSettings,
        mpsc::Sender<Vec<Lease>>,
        mpsc::Sender<Vec<u8>>,
        oneshot::Sender<ClientId>,
    ),
    /// Signed lease set and its decryption key.
    Install(ClientId, Box<LeaseSet>, KeyPair, oneshot::Sender<Result<()>>),
    /// Receive complete non-streaming payloads.
    Subscribe(ClientId, mpsc::Sender<Vec<u8>>),
    /// Deliver complete I2CP data.
    Payload(ClientId, Hash, Vec<u8>, oneshot::Sender<Result<()>>),
    /// Close a local destination.
    Close(ClientId),
    /// Listen on another port of a local destination.
    Listen(ClientId, u16, Sink, oneshot::Sender<Result<u32>>),
    /// Stop that, and end its streams.
    Unlisten(ClientId, u32),
    /// Open a stream of a listener.
    Connect(ClientId, u32, Destination, (u16, u16), oneshot::Sender<Result<StreamHandle>>),
    /// Send data down a stream.
    Write(ClientId, u32, Vec<u8>),
    /// End our side of a stream.
    CloseStream(ClientId, u32),
    /// Find the destination behind a hash.
    Resolve(Hash, oneshot::Sender<Result<Destination>>),
    /// Describe all destinations, streams and tunnels, for measurements.
    Trace(oneshot::Sender<Vec<String>>),
    /// Take no new tunnels of others, before stopping.
    Drain,
    /// Stop the router.
    Stop,
}

impl Command {
    /// Does it.
    pub fn run(self, core: &mut Core, now: u64) {
        match self {
            Self::Open { keys, settings, inbound, id, ready } => {
                let number = core.open_client(*keys, settings, inbound, ready, now);
                if id.send(number).is_err() {
                    core.close_client(number);
                }
            }
            Self::External(owner, settings, leases, payloads, reply) => {
                // Streaming is disabled. Neither the local signing key nor its identity
                // is published. The external client supplies all signed lease sets.
                let id = core.open_client(
                    Keys::destination(),
                    settings,
                    mpsc::channel(1).0,
                    oneshot::channel().0,
                    now,
                );
                core.external_signer(id, owner, leases);
                core.subscribe(id, payloads);
                if reply.send(id).is_err() {
                    core.close_client(id);
                }
            }
            Self::Install(id, set, key, reply) => drop(reply.send(core.install_external(id, *set, key))),
            Self::Close(client) => core.close_client(client),
            Self::Subscribe(id, tx) => core.subscribe(id, tx),
            Self::Payload(id, to, data, reply) => drop(reply.send(core.send_payload(id, to, data, now))),
            Self::Listen(client, port, sink, reply) => {
                if let Err(Ok(listener)) = reply.send(core.add_listener(client, port, sink)) {
                    core.remove_listener(client, listener, now); // Nobody waits for it any more.
                }
            }
            Self::Unlisten(client, listener) => core.remove_listener(client, listener, now),
            Self::Connect(client, listener, to, ports, reply) => {
                core.connect_ports(client, listener, to, ports, reply, now);
            }
            Self::Write(client, stream, data) => core.write(client, stream, &data, now),
            Self::CloseStream(client, stream) => core.close_stream(client, stream, now),
            Self::Resolve(key, reply) => core.resolve(key, reply, now),
            Self::Trace(reply) => drop(reply.send(core.trace())),
            Self::Drain => core.drain_transit(),
            Self::Stop => {}
        }
    }
}

/// Sends commands to the core. Cheap to clone.
#[derive(Clone)]
pub struct Handle(mpsc::Sender<Command>);

impl Handle {
    /// Wraps the sending side of the command queue.
    pub const fn new(commands: mpsc::Sender<Command>) -> Self {
        Self(commands)
    }

    /// Sends a command and waits for its answer.
    async fn call<T>(&self, command: Command, reply: oneshot::Receiver<T>) -> Result<T> {
        self.0.send(command).await.map_err(|_| Error::Stopped)?;
        reply.await.map_err(|_| Error::Stopped)
    }

    /// Opens a local destination and waits until others can reach it.
    pub async fn open(&self, keys: Keys, settings: ClientSettings) -> Result<Endpoint> {
        self.open_with(keys, settings, mpsc::channel(64)).await
    }

    /// Opens a local destination that takes nothing itself, only through [`Endpoint::streams`] and
    /// [`Endpoint::packets`].
    pub async fn open_shared(&self, keys: Keys, settings: ClientSettings) -> Result<Endpoint> {
        let (inbound, mut incoming) = mpsc::channel(1);
        incoming.close(); // Nobody can get in before the first listener.
        self.open_with(keys, settings, (inbound, incoming)).await
    }

    /// Opens a local destination whose streams go to a channel.
    async fn open_with(
        &self,
        keys: Keys,
        settings: ClientSettings,
        (inbound, incoming): (Inbound, mpsc::Receiver<StreamHandle>),
    ) -> Result<Endpoint> {
        let (id, id_reply) = oneshot::channel();
        let (ready, is_ready) = oneshot::channel();
        let command = Command::Open { keys: Box::new(keys.clone()), settings, inbound, id, ready };
        let id = self.call(command, id_reply).await?;
        // From here on, dropping the endpoint closes the destination.
        let endpoint = Endpoint {
            handle: self.clone(),
            id,
            keys,
            ports: (0, 0),
            listener: 0,
            incoming: tokio::sync::Mutex::new(incoming),
        };
        is_ready.await.map_err(|_| Error::Stopped)??;
        Ok(endpoint)
    }

    pub(crate) async fn external(
        &self,
        owner: Hash,
        settings: ClientSettings,
        leases: mpsc::Sender<Vec<Lease>>,
        data: mpsc::Sender<Vec<u8>>,
    ) -> Result<External> {
        let (tx, rx) = oneshot::channel();
        let id = self.call(Command::External(owner, settings, leases, data, tx), rx).await?;
        Ok(External { handle: self.clone(), id })
    }

    /// Finds the destination behind a hash.
    pub async fn resolve(&self, key: Hash) -> Result<Destination> {
        let (reply, answer) = oneshot::channel();
        self.call(Command::Resolve(key, reply), answer).await?
    }

    /// Describes all destinations, streams and tunnels. Blocks; for use outside of the runtime.
    pub fn trace(&self) -> Vec<String> {
        let (reply, answer) = oneshot::channel();
        // A stopped router has none.
        let sent = self.0.blocking_send(Command::Trace(reply));
        sent.ok().and_then(|()| answer.blocking_recv().ok()).unwrap_or_default()
    }

    /// Asks the driver to stop.
    pub fn stop(&self) {
        // Outside of the runtime, so blocking is fine; a closed queue means it has stopped.
        let _ = self.0.blocking_send(Command::Stop);
    }

    /// Takes no new tunnels of others, before stopping; from outside the runtime.
    pub fn drain(&self) {
        // A closed queue means it has stopped, and carries nothing.
        let _ = self.0.blocking_send(Command::Drain);
    }

    /// Sends a command without waiting for room, for use in `drop`.
    fn send_later(&self, command: Command) {
        if let Err(mpsc::error::TrySendError::Full(command)) = self.0.try_send(command)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let queue = self.0.clone();
            runtime.spawn(async move {
                let _ = queue.send(command).await;
            });
        }
    }
}

/// An open local destination, or a listener on one. Dropping it closes it.
pub struct Endpoint {
    pub(crate) ports: (u16, u16),
    /// Reaches the core.
    handle: Handle,
    /// Its number in the core.
    id: ClientId,
    /// Its listener; 0 for the destination itself.
    listener: u32,
    /// Its keys.
    pub keys: Keys,
    /// Streams that others opened.
    incoming: tokio::sync::Mutex<mpsc::Receiver<StreamHandle>>,
}

impl Endpoint {
    /// Opens a stream.
    pub async fn connect(&self, to: Destination) -> Result<StreamIo> {
        self.connect_ports(to, (0, 0)).await
    }
    /// Open a stream specifying the local and remote port.
    pub async fn connect_ports(&self, to: Destination, ports: (u16, u16)) -> Result<StreamIo> {
        let (reply, answer) = oneshot::channel();
        let stream =
            self.handle.call(Command::Connect(self.id, self.listener, to, ports, reply), answer).await??;
        Ok(StreamIo { handle: self.handle.clone(), stream })
    }

    /// Listens for streams to a port of this destination, or with 0 to any that nobody else takes.
    pub async fn streams(&self, port: u16) -> Result<Self> {
        let (inbound, incoming) = mpsc::channel(64);
        self.listen(port, Sink::Streams(inbound), incoming).await
    }

    /// Listens for data messages of a protocol other than streaming to a port. 0 stands for any
    /// that nobody else takes, for both.
    pub async fn packets(&self, protocol: u8, port: u16) -> Result<(Self, mpsc::Receiver<Vec<u8>>)> {
        let (sender, receiver) = mpsc::channel(32);
        let nothing = mpsc::channel(1).1;
        Ok((self.listen(port, Sink::Packets(protocol, sender), nothing).await?, receiver))
    }

    /// Adds a listener.
    async fn listen(&self, port: u16, sink: Sink, incoming: mpsc::Receiver<StreamHandle>) -> Result<Self> {
        let (reply, answer) = oneshot::channel();
        let listener = self.handle.call(Command::Listen(self.id, port, sink, reply), answer).await??;
        Ok(Self {
            handle: self.handle.clone(),
            id: self.id,
            listener,
            keys: self.keys.clone(),
            ports: (0, 0),
            incoming: tokio::sync::Mutex::new(incoming),
        })
    }

    /// Subscribe once before making the endpoint available to clients.
    pub async fn subscribe(&self) -> Result<mpsc::Receiver<Vec<u8>>> {
        let (tx, rx) = mpsc::channel(32);
        self.handle.0.send(Command::Subscribe(self.id, tx)).await.map_err(|_| Error::Stopped)?;
        Ok(rx)
    }
    /// Send a framed packet to a destination.
    pub async fn send_payload(&self, to: Hash, data: Vec<u8>) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.handle.call(Command::Payload(self.id, to, data, tx), rx).await?
    }
    /// Closes the destination or listener at once, although others may still hold this endpoint.
    pub fn close(&self) {
        self.handle.send_later(match self.listener {
            0 => Command::Close(self.id),
            listener => Command::Unlisten(self.id, listener),
        });
    }

    /// Waits for a stream that somebody else opens.
    pub async fn accept(&self) -> Result<StreamIo> {
        let stream = self.incoming.lock().await.recv().await.ok_or(Error::Stopped)?;
        Ok(StreamIo { handle: self.handle.clone(), stream })
    }
}

impl Drop for Endpoint {
    fn drop(&mut self) {
        self.close();
    }
}

/// An open stream. Dropping it ends our side.
pub struct StreamIo {
    /// Reaches the core.
    handle: Handle,
    /// The channels.
    stream: StreamHandle,
}

impl StreamIo {
    /// The other side.
    pub const fn peer(&self) -> &Destination {
        &self.stream.peer
    }

    /// Local and remote ports.
    pub const fn ports(&self) -> (u16, u16) {
        self.stream.ports
    }
    /// Splits the stream into a side to read and a side to write.
    pub fn split(&mut self) -> (ReadSide<'_>, WriteSide<'_>) {
        let StreamHandle { client, id, incoming, buffered, permits, broken, .. } = &mut self.stream;
        let write = WriteSide { handle: &self.handle, client: *client, id: *id, permits };
        (ReadSide { incoming, buffered, broken }, write)
    }
}

impl Drop for StreamIo {
    fn drop(&mut self) {
        self.handle.send_later(Command::CloseStream(self.stream.client, self.stream.id));
    }
}

/// Reads a stream.
pub struct ReadSide<'a> {
    /// Received data.
    incoming: &'a mut mpsc::UnboundedReceiver<Vec<u8>>,
    /// Counts what waits to be read.
    buffered: &'a std::sync::atomic::AtomicUsize,
    /// Whether the stream broke.
    broken: &'a std::sync::atomic::AtomicBool,
}

impl ReadSide<'_> {
    /// Waits for more data; `None` at the end.
    pub async fn read(&mut self) -> Result<Option<Vec<u8>>> {
        match self.incoming.recv().await {
            Some(data) => {
                self.buffered.fetch_sub(data.len(), Ordering::AcqRel);
                Ok(Some(data))
            }
            None if self.broken.load(Ordering::Acquire) => Err(Error::Network("the stream broke".into())),
            None => Ok(None),
        }
    }
}

/// Writes a stream.
pub struct WriteSide<'a> {
    /// Reaches the core.
    handle: &'a Handle,
    /// The local destination.
    client: ClientId,
    /// The stream.
    id: u32,
    /// One permit per byte.
    permits: &'a tokio::sync::Semaphore,
}

impl WriteSide<'_> {
    /// Sends data, waiting while too much is on its way.
    pub async fn write(&self, data: &[u8]) -> Result<()> {
        for piece in data.chunks(32 * 1024) {
            let wanted = u32::try_from(piece.len()).unwrap_or(u32::MAX);
            self.permits
                .acquire_many(wanted)
                .await
                .map_err(|_| Error::Network("the stream is closed".into()))?
                .forget();
            let command = Command::Write(self.client, self.id, piece.to_vec());
            self.handle.0.send(command).await.map_err(|_| Error::Stopped)?;
        }
        Ok(())
    }

    /// Ends our side: the peer reads everything, then the end.
    pub async fn finish(&self) -> Result<()> {
        self.handle.0.send(Command::CloseStream(self.client, self.id)).await.map_err(|_| Error::Stopped)
    }
}

pub(crate) struct External {
    handle: Handle,
    id: ClientId,
}
impl External {
    pub async fn install(&self, set: LeaseSet, key: KeyPair) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.handle.call(Command::Install(self.id, Box::new(set), key, tx), rx).await?
    }
    pub async fn send(&self, to: Hash, data: Vec<u8>) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.handle.call(Command::Payload(self.id, to, data, tx), rx).await?
    }
}
impl Drop for External {
    fn drop(&mut self) {
        self.handle.send_later(Command::Close(self.id));
    }
}
