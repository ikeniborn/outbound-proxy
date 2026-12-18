use crate::{
    state::{decode_key, Record, State},
    Peers,
};
use gateway_api::{Instance, Rejection, Status};
use gotatun::{
    device::{Device, DeviceBuilder, Peer},
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
    udp::{
        socket::{UdpSocket, UdpSocketFactory},
        UdpTransportFactory, UdpTransportFactoryParams,
    },
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    sync::Arc,
};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};

pub(crate) const CAPACITY: usize = 256;
pub(crate) const MTU: u16 = 1420;

pub struct PacketEvent {
    pub peer: Instance,
    pub bytes: Vec<u8>,
}

// Move one ticket with each packet, including the per-flow queue.
pub(crate) struct Queued {
    pub source: Ipv4Addr,
    pub packet: PacketEvent,
    _ticket: OwnedSemaphorePermit,
}

#[derive(Clone)]
pub(crate) struct Queue {
    tx: mpsc::Sender<Queued>,
    budget: Arc<Semaphore>,
}

impl Queue {
    pub(crate) fn new() -> (Self, mpsc::Receiver<Queued>) {
        let (tx, rx) = mpsc::channel(CAPACITY);
        (
            Self {
                tx,
                budget: Arc::new(Semaphore::new(CAPACITY)),
            },
            rx,
        )
    }

    pub(crate) fn enqueue(&self, source: Ipv4Addr, packet: PacketEvent) {
        if let Ok(ticket) = self.budget.clone().try_acquire_owned() {
            let _ = self.tx.try_send(Queued {
                source,
                packet,
                _ticket: ticket,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn push(&self, source: Ipv4Addr, peer: Instance, bytes: &[u8]) {
        self.enqueue(
            source,
            PacketEvent {
                peer,
                bytes: bytes.to_vec(),
            },
        );
    }
}

pub struct Packets {
    incoming: mpsc::Receiver<Queued>,
    peers: Peers,
}

impl Packets {
    pub(crate) fn channel(peers: Peers) -> (Queue, Self) {
        let (tx, incoming) = Queue::new();
        (tx, Self { incoming, peers })
    }

    pub async fn recv(&mut self) -> Option<PacketEvent> {
        self.next().await.map(|input| input.packet)
    }

    pub(crate) async fn next(&mut self) -> Option<Queued> {
        while let Some(packet) = self.incoming.recv().await {
            if self.peers.owner(packet.source) == Some(packet.packet.peer) {
                return Some(packet);
            }
        }
        None
    }

    pub fn try_send(&self, packet: PacketEvent) -> bool {
        self.peers.try_send(packet)
    }
}

impl Peers {
    pub(crate) fn try_send(&self, packet: PacketEvent) -> bool {
        if !(20..=usize::from(MTU)).contains(&packet.bytes.len()) || packet.bytes[0] >> 4 != 4 {
            return false;
        }
        let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&packet.bytes[16..20]).unwrap());
        self.reply(dst, packet)
    }
}

struct Incoming {
    peers: Peers,
    packets: Queue,
}

impl IpSend for Incoming {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        // GotaTun checks the authenticated peer against its unique /32 before
        // calling this adapter. Reject addresses revoked since that check.
        if let Some(IpAddr::V4(src)) = packet.source() {
            let bytes = packet.into_bytes();
            if bytes.len() <= usize::from(MTU) {
                self.peers.receive(src, &self.packets, &bytes);
            }
        }
        Ok(())
    }
}

struct Outgoing {
    peers: Peers,
    replies: mpsc::Receiver<PacketEvent>,
}

impl IpRecv for Outgoing {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        while let Some(reply) = self.replies.recv().await {
            let mut buf = pool.get();
            buf.truncate(reply.bytes.len());
            buf.buf_mut().copy_from_slice(&reply.bytes);
            if let Ok(packet) = buf.try_into_ip() {
                if let Some(IpAddr::V4(dst)) = packet.destination() {
                    if self.peers.owner(dst) == Some(reply.peer) {
                        return Ok(std::iter::once(packet));
                    }
                }
            }
        }
        Err(io::ErrorKind::BrokenPipe.into())
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(MTU)
    }
}

// Retain the single IPv4 socket when GotaTun resets its transport queues.
pub(crate) struct Bound(UdpSocket);

impl Bound {
    pub(crate) async fn open(addr: SocketAddrV4) -> Result<Self, Rejection> {
        let (socket, _) = UdpSocketFactory::default()
            .bind(&UdpTransportFactoryParams {
                addr: Some((*addr.ip()).into()),
                port: addr.port(),
                fwmark: None,
            })
            .await
            .map_err(|_| Rejection::Unavailable)?;
        Ok(Self(socket))
    }
}

impl UdpTransportFactory for Bound {
    type Send = UdpSocket;
    type Recv = UdpSocket;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(UdpSocket, UdpSocket)> {
        if params.port != self.0.local_addr()?.port() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok((self.0.clone(), self.0.clone()))
    }
}

pub(crate) struct WireGuard {
    device: Device<(Bound, Incoming, Outgoing)>,
    pub(crate) replies: mpsc::Sender<PacketEvent>,
}

fn config(record: &Record) -> Peer {
    let key = decode_key(&record.public).expect("validated public key");
    Peer::new(key).with_allowed_ip(IpAddr::V4(record.ipv4).into())
}

impl WireGuard {
    pub(crate) async fn start(
        socket: Bound,
        state: &State,
        port: u16,
        peers: Peers,
        packets: Queue,
    ) -> Result<Self, Rejection> {
        let (replies, rx) = mpsc::channel(CAPACITY);
        let device = DeviceBuilder::new()
            .with_udp(socket)
            .with_ip_pair(
                Incoming {
                    peers: peers.clone(),
                    packets,
                },
                Outgoing { peers, replies: rx },
            )
            .with_private_key(state.secret())
            .with_listen_port(port)
            .with_peers(state.devices.iter().filter(|d| d.enabled).map(config))
            .build()
            .await
            .map_err(|_| Rejection::Unavailable)?;
        // GotaTun does not start its I/O tasks on build with no peers.
        if !state.devices.iter().any(|d| d.enabled) {
            device
                .write(async |d| {
                    d.set_listen_port(0);
                    d.set_listen_port(port);
                })
                .await
                .map_err(|_| Rejection::Unavailable)?;
        }
        Ok(Self { device, replies })
    }

    pub(crate) async fn add(&self, record: &Record) -> Result<(), Rejection> {
        match self.device.add_peer(config(record)).await {
            Ok(true) => Ok(()),
            _ => Err(Rejection::Unavailable),
        }
    }

    pub(crate) async fn remove(&self, record: &Record) -> Result<(), Rejection> {
        let key = decode_key(&record.public).ok_or(Rejection::Unavailable)?;
        let removed = self
            .device
            .write(async |d| {
                let removed = d.remove_peer(&key).await;
                // In 0.11 remove_peer drops the session, but buffered IP packets
                // no longer identify it. Request one queue reset in the same write.
                // Only the final port is bound. Other peer sessions remain intact.
                let port = d.listen_port();
                d.set_listen_port(0);
                d.set_listen_port(port);
                removed
            })
            .await
            .map_err(|_| Rejection::Unavailable)?;
        removed.then_some(()).ok_or(Rejection::Unavailable)
    }

    pub(crate) async fn stats(&self, state: &State, status: &mut Status) -> Result<(), Rejection> {
        let stats = self.device.peers().await;
        for (record, device) in state.devices.iter().zip(&mut status.devices) {
            if !record.enabled {
                continue;
            }
            let key = decode_key(&record.public).ok_or(Rejection::Unavailable)?;
            let stats = &stats
                .iter()
                .find(|p| p.peer.public_key == key)
                .ok_or(Rejection::Unavailable)?
                .stats;
            device.handshake_age_secs = stats.last_handshake.map(|age| age.as_secs());
            device.rx_bytes = stats.rx_bytes as u64;
            device.tx_bytes = stats.tx_bytes as u64;
        }
        Ok(())
    }

    pub(crate) async fn wait(&mut self) {
        self.device.wait().await;
    }
    pub(crate) async fn stop(self) {
        self.device.stop().await;
        // Device::drop releases the last transport state asynchronously.
        // Wait for that state's IpRecv to disappear before reporting shutdown.
        self.replies.closed().await;
    }
}
