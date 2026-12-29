use crate::{
    device::{Queued, MTU},
    dns, PacketEvent, Peers, Service,
};
use gateway_api::{connect, start_tcp, Instance, Role};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State},
    time::Instant,
    wire::{HardwareAddress, IpCidr},
};
use std::{
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::UnixStream,
    sync::{mpsc, Semaphore},
    time::{sleep, timeout, timeout_at},
};

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(crate) struct Key {
    pub peer: Instance,
    pub src: SocketAddrV4,
    pub dst: SocketAddrV4,
}

const BUFFER: usize = 32 * 1024;
// A 32 KiB receive window limits a single upload to about 8.7 Mbps at 30 ms RTT.
// Reserve at most 24 MiB extra across the 256 admitted flows.
const TCP_RECEIVE_BUFFER: usize = 128 * 1024;
const SETUP: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_secs(600);

struct IpDevice {
    input: Option<Queued>,
    peers: Peers,
    peer: Instance,
}

impl Device for IpDevice {
    type RxToken<'a> = Queued;
    type TxToken<'a> = &'a Self;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU.into();
        caps
    }

    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((self.input.take()?, self))
    }

    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        Some(self)
    }
}

impl RxToken for Queued {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.packet.bytes)
    }
}

impl TxToken for &IpDevice {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut bytes = vec![0; len];
        let result = f(&mut bytes);
        self.peers.try_send(PacketEvent {
            peer: self.peer,
            bytes,
        });
        result
    }
}

fn now() -> Instant {
    tokio::time::Instant::now().into_std().into()
}

// Each tuple owns its listener and timers. A stalled proxy cannot block another socket.
pub(crate) struct Flow {
    key: Key,
    service: Service,
    device: IpDevice,
    packets: mpsc::Receiver<Queued>,
    interface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
}

impl Flow {
    pub(crate) fn new(
        key: Key,
        service: Service,
        local: Ipv4Addr,
        peers: Peers,
        packets: mpsc::Receiver<Queued>,
    ) -> io::Result<Self> {
        let mut device = IpDevice {
            input: None,
            peers,
            peer: key.peer,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = getrandom::u64().map_err(io::Error::other)?;
        let mut interface = Interface::new(config, &mut device, now());
        interface.update_ip_addrs(|ips| ips.push(IpCidr::new(local.into(), 32)).unwrap());
        interface
            .routes_mut()
            .add_default_ipv4_route(local)
            .unwrap();
        interface.set_any_ip(true);
        let receive = match service {
            Service::Tcp => TCP_RECEIVE_BUFFER,
            Service::Dns => BUFFER,
        };
        let mut socket = Socket::new(
            SocketBuffer::new(vec![0; receive]),
            SocketBuffer::new(vec![0; BUFFER]),
        );
        socket.set_timeout(Some(IDLE.into()));
        socket
            .listen(key.dst)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        Ok(Self {
            key,
            service,
            device,
            packets,
            interface,
            sockets,
            handle,
        })
    }

    fn socket(&mut self) -> &mut Socket<'static> {
        self.sockets.get_mut(self.handle)
    }

    fn poll(&mut self) {
        self.interface
            .poll(now(), &mut self.device, &mut self.sockets);
    }

    async fn step(&mut self) -> io::Result<()> {
        let delay = self
            .interface
            .poll_delay(now(), &self.sockets)
            .map(Duration::from)
            .unwrap_or(IDLE);
        tokio::select! {
            packet = self.packets.recv() => self.device.input = Some(packet.ok_or(io::ErrorKind::BrokenPipe)?),
            _ = sleep(delay) => (),
        }
        self.poll();
        Ok(())
    }

    pub(crate) async fn run(mut self, limit: &Semaphore) {
        let result = async {
            self.handshake().await?;
            match self.service {
                Service::Tcp => self.bridge(connect(Role::Data)).await,
                Service::Dns => self.dns(limit, dns::exchange).await,
            }
        }
        .await;
        if result.is_err() {
            self.abort();
        }
    }

    async fn handshake(&mut self) -> io::Result<()> {
        timeout(SETUP, async {
            self.step().await?;
            while self.socket().state() == State::SynReceived {
                self.step().await?;
            }
            if !self.socket().may_send() {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            Ok(())
        })
        .await?
    }

    async fn read_exact(&mut self, mut bytes: &mut [u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if !self.socket().may_recv() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if self.socket().can_recv() {
                let n = self.socket().recv_slice(bytes).unwrap();
                bytes = &mut bytes[n..];
                self.poll();
            } else {
                self.step().await?;
            }
        }
        Ok(())
    }

    async fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            if !self.socket().may_send() {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            if self.socket().can_send() {
                let n = self.socket().send_slice(bytes).unwrap();
                bytes = &bytes[n..];
                self.poll();
            } else {
                self.step().await?;
            }
        }
        Ok(())
    }

    async fn dns<F: Future<Output = io::Result<Vec<u8>>>>(
        &mut self,
        limit: &Semaphore,
        resolve: impl Fn(Instance, Vec<u8>) -> F,
    ) -> io::Result<()> {
        while self.socket().may_recv() {
            if !self.socket().can_recv() {
                self.step().await?;
                continue;
            }
            let deadline = tokio::time::Instant::now() + SETUP;
            let mut length = [0; 2];
            timeout_at(deadline, self.read_exact(&mut length)).await??;
            let n = usize::from(u16::from_be_bytes(length));
            if n < 12 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let _slot = limit.try_acquire().map_err(|_| io::ErrorKind::WouldBlock)?;
            let mut query = vec![0; n];
            timeout_at(deadline, self.read_exact(&mut query)).await??;
            let reply = self.during(resolve(self.key.peer, query)).await?;
            // Bound the entire response while the DNS slot accounts for its buffer.
            timeout(SETUP, async {
                self.write_all(&(reply.len() as u16).to_be_bytes()).await?;
                self.write_all(&reply).await
            })
            .await??;
        }
        self.socket().close();
        self.poll();
        while self.socket().is_active() {
            self.step().await?;
        }
        Ok(())
    }

    fn abort(&mut self) {
        self.socket().abort();
        self.poll();
    }

    // Keep serving ACKs, window changes and resets during IPC setup and resolution.
    async fn during<T>(&mut self, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        tokio::pin!(work);
        loop {
            if !self.socket().is_active() {
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            tokio::select! {
                result = &mut work => return result,
                next = self.step() => next?,
            }
        }
    }

    async fn bridge(
        &mut self,
        connect: impl Future<Output = io::Result<UnixStream>>,
    ) -> io::Result<()> {
        let key = self.key;
        let mut data = self
            .during(async {
                timeout(SETUP, async {
                    let mut stream = connect.await?;
                    start_tcp(&mut stream, key.peer, key.dst).await?;
                    Ok(stream)
                })
                .await?
            })
            .await?;
        let mut closed = false;
        // A final FIN+ACK may enter TIME-WAIT with unread client bytes.
        while self.socket().is_active()
            || (self.socket().state() == State::TimeWait && self.socket().can_recv())
        {
            if !closed && !self.socket().may_recv() {
                data.shutdown().await?;
                closed = true;
            }
            let can_read = self.socket().can_send();
            let can_write = self.socket().can_recv();
            tokio::select! {
                next = self.step() => {
                    next?;
                    continue;
                }
                ready = data.readable(), if can_read => {
                    ready?;
                    let n = self.socket().send(|buf| transfer(data.try_read(buf))).unwrap()?;
                    if n == Some(0) {
                        // Send the ACK for the client's FIN before retiring the socket.
                        self.socket().set_ack_delay(None);
                        self.socket().close();
                    }
                }
                ready = data.writable(), if can_write => {
                    ready?;
                    let n = self.socket().recv(|buf| transfer(data.try_write(buf))).unwrap()?;
                    if n == Some(0) {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                }
            }
            self.poll();
        }
        Ok(())
    }
}

fn transfer(result: io::Result<usize>) -> (usize, io::Result<Option<usize>>) {
    match result {
        Ok(n) => (n, Ok(Some(n))),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => (0, Ok(None)),
        Err(e) => (0, Err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::Lifetime;
    use gateway_api::{read_request, write_frame, Ack, Data};
    use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, TcpSeqNumber};
    use tokio::io::AsyncReadExt;

    const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 83, 0, 2);
    const DNS: Ipv4Addr = Ipv4Addr::new(10, 83, 0, 1);
    const PEER: Instance = Instance {
        id: 1,
        nonce: [1; 16],
    };

    fn segment(key: Key, seq: i32, ack: Option<i32>, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; 40 + payload.len()];
        let src_addr = *key.src.ip();
        let dst_addr = *key.dst.ip();
        Ipv4Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Tcp,
            payload_len: 20 + payload.len(),
            hop_limit: 64,
        }
        .emit(
            &mut Ipv4Packet::new_unchecked(&mut bytes),
            &Default::default(),
        );
        bytes[33] = flags;
        let mut tcp = TcpPacket::new_unchecked(&mut bytes[20..]);
        tcp.set_header_len(20);
        tcp.set_seq_number(TcpSeqNumber(seq));
        tcp.set_src_port(key.src.port());
        tcp.set_dst_port(key.dst.port());
        tcp.set_window_len(8192);
        if let Some(ack) = ack {
            tcp.set_ack_number(TcpSeqNumber(ack));
            tcp.set_ack(true);
        }
        tcp.payload_mut().copy_from_slice(payload);
        tcp.fill_checksum(&src_addr.into(), &dst_addr.into());
        bytes
    }

    struct Client {
        key: Key,
        ack: i32,
        packets: crate::device::Queue,
        replies: mpsc::Receiver<PacketEvent>,
    }

    impl Client {
        async fn handshake(&mut self) {
            self.send(10, 2, &[]).await;
            let bytes = self.receive().await;
            let syn = TcpPacket::new_checked(&bytes[20..]).unwrap();
            assert!(syn.syn());
            assert_eq!(syn.ack_number(), TcpSeqNumber(11));
            self.ack = syn.seq_number().0.wrapping_add(1);
            self.send(11, 0, &[]).await;
        }

        async fn send(&self, seq: i32, flags: u8, payload: &[u8]) {
            self.packets.push(
                *self.key.src.ip(),
                self.key.peer,
                &segment(
                    self.key,
                    seq,
                    (flags != 2).then_some(self.ack),
                    flags,
                    payload,
                ),
            );
        }

        async fn receive(&mut self) -> Vec<u8> {
            let packet = timeout(Duration::from_secs(2), self.replies.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(packet.peer, self.key.peer);
            let ip = Ipv4Packet::new_checked(&packet.bytes).unwrap();
            assert_eq!(ip.src_addr(), *self.key.dst.ip());
            assert!(ip.verify_checksum());
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert!(tcp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
            packet.bytes
        }

        async fn read(&mut self, n: usize) -> Vec<u8> {
            let mut data = Vec::new();
            while data.len() < n {
                let bytes = self.receive().await;
                let packet = TcpPacket::new_checked(&bytes[20..]).unwrap();
                assert!(!packet.rst());
                data.extend_from_slice(packet.payload());
                self.ack = self.ack.wrapping_add(packet.payload().len() as i32);
            }
            data
        }
    }

    async fn connected(target: &str) -> (Flow, Client) {
        connected_as(target, SOURCE, PEER).await
    }

    async fn connected_as(target: &str, source: Ipv4Addr, peer: Instance) -> (Flow, Client) {
        let key = Key {
            peer,
            src: SocketAddrV4::new(source, 32000),
            dst: target.parse().unwrap(),
        };
        let peers = Peers::default();
        let (tx, replies) = mpsc::channel(256);
        peers.admit(source, Lifetime::new(peer, tx));
        let (packets, rx) = crate::device::Queue::new();
        let mut client = Client {
            key,
            ack: 0,
            packets,
            replies,
        };
        let service = if key.dst == SocketAddrV4::new(DNS, 53) {
            Service::Dns
        } else {
            Service::Tcp
        };
        let mut flow = Flow::new(key, service, DNS, peers, rx).unwrap();
        let (result, ()) = tokio::join!(flow.handshake(), client.handshake());
        result.unwrap();
        (flow, client)
    }

    #[tokio::test]
    async fn hold_an_upload_burst_while_the_proxy_is_not_reading() {
        let (mut flow, client) = connected("1.1.1.1:443").await;
        // A 48 KiB burst fits even without TCP window scaling.
        for i in 0..48 {
            client.send(11 + i * 1024, 0, &[1; 1024]).await;
            flow.step().await.unwrap();
        }
        assert_eq!(flow.socket().recv_queue(), 48 * 1024);
        assert_eq!(flow.socket().recv_capacity(), 128 * 1024);
        assert_eq!(flow.socket().send_capacity(), 32 * 1024);

        let (mut dns, _) = connected("10.83.0.1:53").await;
        assert_eq!(dns.socket().recv_capacity(), 32 * 1024);
        assert_eq!(dns.socket().send_capacity(), 32 * 1024);
    }

    #[tokio::test]
    async fn delay_payload_until_ack_and_relay_the_last_bytes_before_client_fin() {
        let (mut flow, mut client) = connected("1.1.1.1:443").await;
        let (stream, mut proxy) = UnixStream::pair().unwrap();
        let work = tokio::spawn(async move { flow.bridge(std::future::ready(Ok(stream))).await });
        client.send(11, 1, b"last").await;
        assert_eq!(
            read_request::<Data>(&mut proxy).await.unwrap(),
            Data::Tcp {
                peer: PEER,
                dst: client.key.dst
            }
        );
        assert!(timeout(Duration::from_millis(30), proxy.read_u8())
            .await
            .is_err());
        write_frame(&mut proxy, &Ack::Tcp).await.unwrap();
        let mut data = Vec::new();
        timeout(Duration::from_secs(1), proxy.read_to_end(&mut data))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data, b"last");
        proxy.write_all(b"reply").await.unwrap();
        assert_eq!(client.read(5).await, b"reply");
        proxy.shutdown().await.unwrap();
        let bytes = client.receive().await;
        assert!(TcpPacket::new_checked(&bytes[20..]).unwrap().fin());
        client.ack = client.ack.wrapping_add(1);
        client.send(16, 0, &[]).await;
        timeout(Duration::from_secs(1), work)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn reset_cancels_pending_ipc() {
        let (mut flow, client) = connected("1.1.1.1:80").await;
        let (stream, mut proxy) = UnixStream::pair().unwrap();
        let work = tokio::spawn(async move { flow.bridge(std::future::ready(Ok(stream))).await });
        read_request::<Data>(&mut proxy).await.unwrap();
        client.send(11, 4, &[]).await;
        assert_eq!(
            timeout(Duration::from_secs(1), proxy.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        work.await.unwrap().unwrap_err();
    }

    #[tokio::test]
    async fn split_dns_frame_survives_client_half_close() {
        let (mut flow, mut client) = connected("10.83.0.1:53").await;
        let work = tokio::spawn(async move {
            flow.dns(&Semaphore::new(1), |peer, mut query| async move {
                assert_eq!(peer, PEER);
                query[2] |= 128;
                Ok(query)
            })
            .await
        });
        let wire =
            b"\x00\x13\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        client.send(11, 0, &wire[..1]).await;
        client.send(12, 0, &wire[1..7]).await;
        client.send(18, 1, &wire[7..]).await;
        let mut expected = wire.to_vec();
        expected[4] = 0x81;
        assert_eq!(client.read(expected.len()).await, expected);
        client.ack = client.ack.wrapping_add(1);
        client.send(33, 0, &[]).await;
        timeout(Duration::from_secs(1), work)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_deadline_releases_a_stream() {
        let (mut flow, _client) = connected("1.1.1.1:443").await;
        let (stream, mut proxy) = UnixStream::pair().unwrap();
        let work = tokio::spawn(async move { flow.bridge(std::future::ready(Ok(stream))).await });
        read_request::<Data>(&mut proxy).await.unwrap();
        write_frame(&mut proxy, &Ack::Tcp).await.unwrap();
        tokio::time::advance(Duration::from_secs(599)).await;
        assert!(!work.is_finished());
        tokio::time::advance(Duration::from_secs(2)).await;
        timeout(Duration::from_secs(1), work)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn upstream_half_close_still_allows_a_final_client_segment() {
        let (mut flow, mut client) = connected("1.1.1.1:80").await;
        let (stream, mut proxy) = UnixStream::pair().unwrap();
        let work = tokio::spawn(async move { flow.bridge(std::future::ready(Ok(stream))).await });
        read_request::<Data>(&mut proxy).await.unwrap();
        write_frame(&mut proxy, &Ack::Tcp).await.unwrap();
        proxy.shutdown().await.unwrap();
        let bytes = client.receive().await;
        assert!(TcpPacket::new_checked(&bytes[20..]).unwrap().fin());
        client.ack = client.ack.wrapping_add(1);
        client.send(11, 1, b"last").await;
        let mut last = Vec::new();
        timeout(Duration::from_secs(1), proxy.read_to_end(&mut last))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(last, b"last");
        let bytes = client.receive().await;
        assert_eq!(
            TcpPacket::new_checked(&bytes[20..]).unwrap().ack_number(),
            TcpSeqNumber(16)
        );
        work.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn slow_client_applies_backpressure_and_reset_stops_a_saturated_stream() {
        let (mut flow, mut client) = connected("1.1.1.1:80").await;
        let (stream, mut proxy) = UnixStream::pair().unwrap();
        let work = tokio::spawn(async move { flow.bridge(std::future::ready(Ok(stream))).await });
        read_request::<Data>(&mut proxy).await.unwrap();
        write_frame(&mut proxy, &Ack::Tcp).await.unwrap();
        assert!(timeout(
            Duration::from_millis(100),
            proxy.write_all(&vec![1; 4 * 1024 * 1024])
        )
        .await
        .is_err());
        let bytes = client.receive().await;
        let data = TcpPacket::new_checked(&bytes[20..]).unwrap();
        assert!(!data.payload().is_empty());
        client.send(11, 4, &[]).await;
        timeout(Duration::from_secs(1), work)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn incomplete_dns_frame_cannot_hold_a_query_slot_past_setup() {
        let (mut flow, client) = connected("10.83.0.1:53").await;
        client.send(11, 0, &[255, 255]).await;
        let slots = Semaphore::new(1);
        let result = timeout(
            Duration::from_secs(16),
            flow.dns(&slots, |_, _| async { panic!("incomplete DNS query") }),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn blocked_dns_reader_releases_the_last_slot_for_another_peer() {
        let slots = Semaphore::new(32);
        let _busy = slots.acquire_many(31).await.unwrap();
        let wire =
            b"\x00\x13\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        let (mut blocked, mut first) = connected("10.83.0.1:53").await;
        first.send(11, 0, wire).await;
        let pending = blocked.dns(&slots, |_, mut reply| async move {
            reply[2] |= 128;
            reply[7] = 1;
            reply.extend_from_slice(b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x01\x80\x00");
            reply.extend_from_slice(&[0; 32768]);
            Ok(reply)
        });
        let (result, ()) = tokio::join!(timeout(Duration::from_secs(16), pending), async {
            // Withhold all acknowledgments after the first response bytes.
            first.read(2).await;
            assert_eq!(slots.available_permits(), 0);
        });
        assert_eq!(result.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(slots.available_permits(), 1);

        let other = Instance {
            id: 2,
            nonce: [2; 16],
        };
        let (mut flow, mut second) =
            connected_as("10.83.0.1:53", Ipv4Addr::new(10, 83, 0, 3), other).await;
        second.send(11, 1, wire).await;
        let resolve = flow.dns(&slots, |peer, mut reply| async move {
            assert_eq!(peer, other);
            reply[2] |= 128;
            Ok(reply)
        });
        let (result, ()) = tokio::join!(timeout(Duration::from_secs(2), resolve), async {
            let mut expected = wire.to_vec();
            expected[4] = 0x81;
            assert_eq!(second.read(expected.len()).await, expected);
            second.ack = second.ack.wrapping_add(1);
            second.send(33, 0, &[]).await;
        });
        result.unwrap().unwrap();
        assert_eq!(slots.available_permits(), 1);
    }
}
