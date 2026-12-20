use crate::{
    device::{Queued, CAPACITY, MTU},
    dns,
    flow::{Flow, Key},
    PacketEvent, Packets, Peers,
};
use gateway_api::{dns_question, Policy};
use smoltcp::wire::{
    IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
};
use tokio::{
    sync::{mpsc, Semaphore},
    task::JoinSet,
};

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Service {
    Dns,
    Tcp,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Tcp {
        src: SocketAddrV4,
        dst: SocketAddrV4,
        syn: bool,
        service: Service,
    },
    Dns {
        src: SocketAddrV4,
        wire: &'a [u8],
    },
}

pub fn classify(policy: &Policy, dst: SocketAddrV4, tcp: bool) -> Option<Service> {
    if dst == SocketAddrV4::new(policy.dns, 53) {
        Some(Service::Dns)
    } else {
        (tcp && policy.allows_tcp(dst)).then_some(Service::Tcp)
    }
}

/// Validate the complete IP datagram against the authenticated source before admission.
pub fn inspect<'a>(policy: &Policy, source: Ipv4Addr, bytes: &'a [u8]) -> Option<Packet<'a>> {
    let checks = Default::default();
    let ip = Ipv4Packet::new_checked(bytes).ok()?;
    if ip.header_len() != 20
        || usize::from(ip.total_len()) != bytes.len()
        || ip.total_len() > MTU
        || bytes[6] & 0x80 != 0
        || ip.hop_limit() == 0
        || ip.more_frags()
        || ip.frag_offset() != 0
        || ip.src_addr() != source
    {
        return None;
    }
    let header = Ipv4Repr::parse(&ip, &checks).ok()?;
    let src = source.into();
    let dst = header.dst_addr.into();
    match header.next_header {
        IpProtocol::Tcp => {
            let packet = TcpPacket::new_checked(ip.payload()).ok()?;
            let tcp = TcpRepr::parse(&packet, &src, &dst, &checks).ok()?;
            let dst = SocketAddrV4::new(header.dst_addr, tcp.dst_port);
            Some(Packet::Tcp {
                src: SocketAddrV4::new(source, tcp.src_port),
                dst,
                syn: tcp.control == TcpControl::Syn && tcp.ack_number.is_none(),
                service: classify(policy, dst, true)?,
            })
        }
        IpProtocol::Udp => {
            let packet = UdpPacket::new_checked(ip.payload()).ok()?;
            let udp = UdpRepr::parse(&packet, &src, &dst, &checks).ok()?;
            if udp.src_port == 0 || usize::from(packet.len()) != header.payload_len {
                return None;
            }
            classify(
                policy,
                SocketAddrV4::new(header.dst_addr, udp.dst_port),
                false,
            )?;
            dns_question(packet.payload())?;
            Some(Packet::Dns {
                src: SocketAddrV4::new(source, udp.src_port),
                wire: packet.payload(),
            })
        }
        _ => None,
    }
}

struct Stack {
    policy: Policy,
    peers: Peers,
    tcp: HashMap<Key, mpsc::Sender<Queued>>,
    dns: Arc<Semaphore>,
    jobs: JoinSet<Option<Key>>,
}

impl Stack {
    fn new(policy: Policy, peers: Peers) -> Self {
        Self {
            policy,
            peers,
            tcp: HashMap::new(),
            dns: Arc::new(Semaphore::new(32)),
            jobs: JoinSet::new(),
        }
    }

    fn dispatch(&mut self, input: Queued) {
        let Some(packet) = inspect(&self.policy, input.source, &input.packet.bytes) else {
            return;
        };
        let peer = input.packet.peer;
        let dns = self.policy.dns;
        match packet {
            Packet::Tcp {
                src,
                dst,
                syn,
                service,
            } => {
                let key = Key { peer, src, dst };
                if let Some(tx) = self.tcp.get(&key) {
                    let _ = tx.try_send(input);
                    return;
                }
                if !syn
                    || self.tcp.len() >= 256
                    || self.tcp.keys().filter(|k| k.peer == peer).count() >= 32
                {
                    return;
                }
                let Some(mut revoked) = self.peers.subscribe(input.source, peer) else {
                    return;
                };
                let (tx, rx) = mpsc::channel(CAPACITY);
                let Ok(flow) = Flow::new(key, dns, self.peers.clone(), rx) else {
                    return;
                };
                let _ = tx.try_send(input);
                self.tcp.insert(key, tx);
                let limit = self.dns.clone();
                self.jobs.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = revoked.changed() => (),
                        _ = flow.run(service, &limit) => (),
                    }
                    Some(key)
                });
            }
            Packet::Dns { src, wire } => {
                let Some(mut revoked) = self.peers.subscribe(input.source, peer) else {
                    return;
                };
                let Ok(slot) = self.dns.clone().try_acquire_owned() else {
                    return;
                };
                let query = wire.to_vec();
                let peers = self.peers.clone();
                self.jobs.spawn(async move {
                    let _slot = slot;
                    tokio::select! {
                        biased;
                        _ = revoked.changed() => (),
                        reply = dns::udp(peer, dns, src, query) => {
                            if let Some(bytes) = reply {
                                peers.try_send(PacketEvent { peer, bytes });
                            }
                        },
                    }
                    None
                });
            }
        }
    }
}

pub(crate) async fn run(policy: Policy, peers: Peers, mut packets: Packets) -> std::io::Result<()> {
    let mut stack = Stack::new(policy, peers);
    loop {
        tokio::select! {
            biased;
            Some(result) = stack.jobs.join_next() => {
                if let Some(key) = result? {
                    stack.tcp.remove(&key);
                }
            }
            packet = packets.next() => stack.dispatch(packet.ok_or(std::io::ErrorKind::BrokenPipe)?),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{device::Queue, peers::Lifetime};
    use gateway_api::Instance;
    use tokio::time::{timeout, Duration};

    fn syn(src: Ipv4Addr, port: u16) -> Vec<u8> {
        let dst = Ipv4Addr::new(1, 1, 1, 1);
        let mut bytes = vec![0; 40];
        Ipv4Repr {
            src_addr: src,
            dst_addr: dst,
            next_header: IpProtocol::Tcp,
            payload_len: 20,
            hop_limit: 64,
        }
        .emit(
            &mut Ipv4Packet::new_unchecked(&mut bytes),
            &Default::default(),
        );
        let mut tcp = TcpPacket::new_unchecked(&mut bytes[20..]);
        tcp.set_src_port(port);
        tcp.set_dst_port(443);
        tcp.set_header_len(20);
        tcp.set_window_len(8192);
        tcp.set_syn(true);
        tcp.fill_checksum(&src.into(), &dst.into());
        bytes
    }

    #[tokio::test]
    async fn isolate_tuples_and_drain_only_the_revoked_peer_under_load() {
        let peers = Peers::default();
        let policy = Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32").unwrap();
        let mut stack = Stack::new(policy, peers.clone());
        let (queue, mut rx) = Queue::new();
        let mut outputs = Vec::new();
        for slot in 2..=10 {
            let ip = Ipv4Addr::new(10, 83, 0, slot);
            let peer = Instance {
                id: slot.into(),
                key_fingerprint: [0; 32],
                nonce: [slot; 16],
            };
            let (tx, replies) = mpsc::channel(256);
            outputs.push(replies);
            peers.admit(ip, Lifetime::new(peer, tx));
            for port in [0, 1, 1].into_iter().chain(2..=33) {
                queue.push(ip, peer, &syn(ip, port));
                stack.dispatch(rx.try_recv().unwrap());
                if slot == 2 && port <= 1 {
                    assert_eq!(stack.tcp.len(), usize::from(port));
                }
                // Let each flow consume its first queued packet.
                tokio::task::yield_now().await;
            }
            assert_eq!(stack.tcp.len(), usize::from(slot - 1).min(8) * 32);
        }
        assert_eq!(stack.jobs.len(), 256);
        assert!(outputs[8].try_recv().is_err());
        let first = Ipv4Addr::new(10, 83, 0, 2);
        let retired = peers.revoke(first).unwrap();
        timeout(Duration::from_secs(1), retired.drain())
            .await
            .unwrap()
            .unwrap();
        for _ in 0..32 {
            let key = timeout(Duration::from_secs(1), stack.jobs.join_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(key.peer.id, 2);
        }
        assert_eq!(outputs[1].recv().await.unwrap().peer.id, 3);
        assert_eq!(stack.jobs.len(), 224);
    }

    #[tokio::test]
    async fn dns_limit_and_delayed_output_are_fenced_by_the_instance() {
        let peers = Peers::default();
        let policy = Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32").unwrap();
        let ip = Ipv4Addr::new(10, 83, 0, 2);
        let src = SocketAddrV4::new(ip, 5300);
        let dns = policy.dns;
        let mut stack = Stack::new(policy, peers.clone());
        let old = Instance {
            id: 1,
            key_fingerprint: [0; 32],
            nonce: [1; 16],
        };
        let new = Instance {
            id: 1,
            key_fingerprint: [0; 32],
            nonce: [2; 16],
        };
        let (tx, mut outputs) = mpsc::channel(256);
        peers.admit(ip, Lifetime::new(old, tx.clone()));
        let (queue, mut rx) = Queue::new();
        let wire = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        let mut query = vec![0; 28 + wire.len()];
        Ipv4Repr {
            src_addr: ip,
            dst_addr: dns,
            next_header: IpProtocol::Udp,
            payload_len: 8 + wire.len(),
            hop_limit: 64,
        }
        .emit(
            &mut Ipv4Packet::new_unchecked(&mut query),
            &Default::default(),
        );
        UdpRepr {
            src_port: src.port(),
            dst_port: 53,
        }
        .emit(
            &mut UdpPacket::new_unchecked(&mut query[20..]),
            &ip.into(),
            &dns.into(),
            wire.len(),
            |buf| buf.copy_from_slice(wire),
            &Default::default(),
        );
        for _ in 0..33 {
            queue.push(ip, old, &query);
            stack.dispatch(rx.try_recv().unwrap());
        }
        assert_eq!(stack.jobs.len(), 32);
        assert_eq!(stack.dns.available_permits(), 0);
        // Revoke before pending queries have a chance to issue IPC.
        let retired = peers.revoke(ip).unwrap();
        timeout(Duration::from_secs(1), retired.drain())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stack.dns.available_permits(), 32);
        peers.admit(ip, Lifetime::new(new, tx));
        let mut bytes = query;
        bytes[16..20].copy_from_slice(&ip.octets());
        assert!(!peers.try_send(PacketEvent {
            peer: old,
            bytes: bytes.clone()
        }));
        assert!(outputs.try_recv().is_err());
        assert!(peers.try_send(PacketEvent { peer: new, bytes }));
        assert_eq!(outputs.try_recv().unwrap().peer, new);
    }

    #[test]
    fn queued_flow_packets_still_count_against_the_global_budget() {
        let (queue, mut rx) = Queue::new();
        let ip = Ipv4Addr::new(10, 83, 0, 2);
        let peer = Instance {
            id: 1,
            key_fingerprint: [0; 32],
            nonce: [1; 16],
        };
        let mut held = Vec::new();
        for _ in 0..256 {
            queue.push(ip, peer, &syn(ip, 443));
            held.push(rx.try_recv().unwrap());
        }
        queue.push(ip, peer, &syn(ip, 80));
        assert!(rx.try_recv().is_err());
        held.pop();
        queue.push(ip, peer, &syn(ip, 80));
        assert!(rx.try_recv().is_ok());
    }
}
