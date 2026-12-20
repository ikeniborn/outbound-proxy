use crate::{
    device::{PacketEvent, Queue},
    pacing::Pacer,
};
use gateway_api::{grant, write_frame, Ack, Instance, Limits, Rejection};
use std::{
    collections::HashMap,
    io,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};
use tokio::{
    net::UnixStream,
    sync::{mpsc, watch},
};

pub(crate) struct Lifetime {
    instance: Instance,
    replies: mpsc::Sender<PacketEvent>,
    upload: Option<Pacer>,
    download: Option<Pacer>,
    revoked: watch::Sender<bool>,
    failed: Arc<AtomicBool>,
}

impl Lifetime {
    pub(crate) fn prepare(id: u64, key_fingerprint: [u8; 32]) -> Result<Instance, Rejection> {
        #[cfg(test)]
        if tests::FAIL_ID.get() == Some(id) {
            tests::FAIL_ID.set(None);
            return Err(Rejection::Unavailable);
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| Rejection::Unavailable)?;
        Ok(Instance {
            id,
            nonce,
            key_fingerprint,
        })
    }

    pub(crate) fn new(instance: Instance, replies: mpsc::Sender<PacketEvent>) -> Self {
        Self {
            instance,
            replies,
            upload: None,
            download: None,
            revoked: watch::Sender::new(false),
            failed: Arc::default(),
        }
    }

    pub(crate) fn set_limits(&mut self, ip: Ipv4Addr, limits: Limits, packets: &Queue) {
        let incoming = packets.clone();
        let outgoing = self.replies.clone();
        Pacer::configure(
            &mut self.upload,
            limits.upload_mbps,
            self.revoked.subscribe(),
            move |packet| incoming.enqueue(ip, packet),
        );
        Pacer::configure(
            &mut self.download,
            limits.download_mbps,
            self.revoked.subscribe(),
            move |packet| {
                let _ = outgoing.try_send(packet);
            },
        );
    }

    pub(crate) async fn drain(self) -> Result<(), Rejection> {
        self.revoked.closed().await;
        if self.failed.load(Ordering::Acquire) {
            return Err(Rejection::Unavailable);
        }
        Ok(())
    }
}

// An aborted task did not prove that the proxy dropped its upstream work.
struct Grant {
    revoked: watch::Receiver<bool>,
    failed: Arc<AtomicBool>,
    confirmed: bool,
}

impl Drop for Grant {
    fn drop(&mut self) {
        if !self.confirmed {
            self.failed.store(true, Ordering::Release);
        }
    }
}

#[derive(Default, Clone)]
pub struct Peers(Arc<Mutex<HashMap<Ipv4Addr, Lifetime>>>);

impl Peers {
    pub fn active(&self, peer: &Instance) -> bool {
        self.0.lock().unwrap().values().any(|l| l.instance == *peer)
    }

    pub(crate) fn owner(&self, ip: Ipv4Addr) -> Option<Instance> {
        self.0.lock().unwrap().get(&ip).map(|l| l.instance)
    }

    // The receiver remains alive until all local work and its socket have dropped.
    pub(crate) fn subscribe(&self, ip: Ipv4Addr, peer: Instance) -> Option<watch::Receiver<bool>> {
        let peers = self.0.lock().unwrap();
        let live = peers.get(&ip)?;
        (live.instance == peer).then(|| live.revoked.subscribe())
    }

    pub(crate) fn admit(&self, ip: Ipv4Addr, live: Lifetime) {
        self.0.lock().unwrap().insert(ip, live);
    }

    pub(crate) fn revoke(&self, ip: Ipv4Addr) -> Option<Lifetime> {
        let live = self.0.lock().unwrap().remove(&ip)?;
        live.revoked.send_replace(true);
        Some(live)
    }

    pub(crate) fn close(&self) {
        self.0.lock().unwrap().clear();
    }

    pub(crate) fn set_limits(
        &self,
        ip: Ipv4Addr,
        limits: Limits,
        packets: &Queue,
    ) -> Result<(), Rejection> {
        let mut peers = self.0.lock().unwrap();
        let live = peers.get_mut(&ip).ok_or(Rejection::Unavailable)?;
        live.set_limits(ip, limits, packets);
        Ok(())
    }

    pub(crate) fn receive(&self, ip: Ipv4Addr, packets: &Queue, bytes: &[u8]) {
        if let Some(live) = self.0.lock().unwrap().get(&ip) {
            let packet = PacketEvent {
                peer: live.instance,
                bytes: bytes.to_vec(),
            };
            if let Some(pacer) = Pacer::active(&live.upload) {
                pacer.push(packet);
            } else {
                packets.enqueue(ip, packet);
            }
        }
    }

    pub(crate) fn reply(&self, ip: Ipv4Addr, packet: PacketEvent) -> bool {
        self.0.lock().unwrap().get(&ip).is_some_and(|live| {
            live.instance == packet.peer
                && match Pacer::active(&live.download) {
                    Some(pacer) => pacer.push(packet),
                    None => live.replies.try_send(packet).is_ok(),
                }
        })
    }

    pub async fn grant(&self, peer: Instance, mut stream: UnixStream) -> io::Result<()> {
        // Subscribe under the admission lock. Revocation waits for this receiver
        // to drop after the proxy has confirmed the end of its upstream work.
        let live = self
            .0
            .lock()
            .unwrap()
            .values()
            .find(|l| l.instance == peer)
            .map(|l| Grant {
                revoked: l.revoked.subscribe(),
                failed: l.failed.clone(),
                confirmed: false,
            });
        let Some(mut live) = live else {
            return write_frame(&mut stream, &Ack::Rejected(Rejection::Denied)).await;
        };
        let result = grant(stream, async {
            let _ = live.revoked.changed().await;
        })
        .await;
        live.confirmed = result.is_ok();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Gateway, Store};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use gateway_api::Mutation;
    use gotatun::x25519::{PublicKey, StaticSecret};
    use std::{
        cell::Cell,
        fs,
        net::{SocketAddrV4, UdpSocket},
        os::unix::fs::PermissionsExt,
    };

    thread_local! {
        pub(super) static FAIL_ID: Cell<Option<u64>> = const { Cell::new(None) };
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_flows_share_each_direction_but_not_other_devices() {
        let peers = Peers::default();
        let (packets, mut received) = Queue::new();
        let (replies, mut sent) = mpsc::channel(256);
        let first = Ipv4Addr::new(10, 83, 0, 2);
        let second = Ipv4Addr::new(10, 83, 0, 3);
        let phone = Lifetime::prepare(1, [0; 32]).unwrap();
        let tablet = Lifetime::prepare(2, [0; 32]).unwrap();
        peers.admit(first, Lifetime::new(phone, replies.clone()));
        peers.admit(second, Lifetime::new(tablet, replies));
        let limits = Limits {
            download_mbps: 2,
            upload_mbps: 1,
        };
        peers.set_limits(first, limits, &packets).unwrap();
        let push = |ip, peer, tag| {
            let mut bytes = vec![0; 1250];
            // Alternate two ports, with a sequence number to check FIFO order.
            bytes[21] = tag % 2;
            bytes[24] = tag;
            peers.receive(ip, &packets, &bytes);
            peers.reply(ip, PacketEvent { peer, bytes })
        };
        for n in 0..50 {
            assert!(push(first, phone, n));
        }
        assert!(push(second, tablet, 0));
        assert_eq!(sent.try_recv().unwrap().peer, tablet);
        assert_eq!(received.try_recv().unwrap().packet.peer, tablet);
        let start = tokio::time::Instant::now();
        for n in 0..50 {
            assert_eq!(sent.recv().await.unwrap().bytes[24], n);
        }
        let elapsed = start.elapsed().as_millis();
        assert!((238..=245).contains(&elapsed), "down: {elapsed} ms");
        for n in 0..50 {
            assert_eq!(received.recv().await.unwrap().packet.bytes[24], n);
        }
        let elapsed = start.elapsed().as_millis();
        assert!((477..=500).contains(&elapsed), "up: {elapsed} ms");
        // Lift the caps while packets are waiting. Preserve order and peer identity.
        for n in 50..60 {
            assert!(push(first, phone, n));
        }
        tokio::task::yield_now().await;
        assert!(sent.len() < 10 && received.len() < 10);
        peers
            .set_limits(first, Limits::default(), &packets)
            .unwrap();
        let cleared = tokio::time::Instant::now();
        for n in 50..60 {
            assert_eq!(sent.recv().await.unwrap().bytes[24], n);
            assert_eq!(received.recv().await.unwrap().packet.bytes[24], n);
        }
        assert!(cleared.elapsed().is_zero());
        assert_eq!(peers.owner(first), Some(phone));
        // After the FIFO drains, unlimited peers regain the full shared capacity.
        for n in 0..=255 {
            assert!(push(first, phone, n));
        }
        for n in 0..=255 {
            assert_eq!(sent.try_recv().unwrap().bytes[24], n);
            assert_eq!(received.try_recv().unwrap().packet.bytes[24], n);
        }
        peers.set_limits(first, limits, &packets).unwrap();
        for n in 0..64 {
            assert!(push(first, phone, n));
        }
        assert!(!push(first, phone, 64));
        assert!(push(second, tablet, 1));
        assert_eq!(sent.try_recv().unwrap().peer, tablet);
        assert_eq!(received.try_recv().unwrap().packet.peer, tablet);
        peers.revoke(first).unwrap().drain().await.unwrap();
        assert!(sent.try_recv().is_err() && received.try_recv().is_err());
        assert!(push(second, tablet, 1));
        assert_eq!(sent.try_recv().unwrap().peer, tablet);
    }

    #[tokio::test]
    async fn second_nonce_failure_leaves_enable_uncommitted_and_the_port_closed() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let public = Store::provision(dir.path()).unwrap();
        let mut store = Store::open(dir.path(), &public).unwrap();
        let local = Ipv4Addr::LOCALHOST;
        let port = UdpSocket::bind((local, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        store.set_endpoint(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), port));
        for revision in 0..2 {
            store
                .change(
                    revision,
                    Mutation::Add {
                        name: revision.to_string(),
                        public: STANDARD
                            .encode(PublicKey::from(&StaticSecret::random()).as_bytes()),
                    },
                )
                .unwrap();
        }
        let (mut owner, _queue) = Gateway::new(store, local).await.unwrap();
        let peers = owner.peers();
        FAIL_ID.set(Some(2));
        let result = owner.apply(2, Mutation::Gateway { enabled: true }).await;
        assert!(FAIL_ID.get().is_none());
        assert_eq!(result, Err(Rejection::Unavailable));
        assert!(peers.0.lock().unwrap().is_empty());
        assert!(UdpSocket::bind((local, port)).is_ok());
        let status = owner.status().await.unwrap();
        assert!(!status.enabled);
        assert_eq!(status.revision, 2);
        drop(owner);
        let store = Store::open(dir.path(), &public).unwrap();
        assert!(!store.status().enabled);
        assert_eq!(store.status().revision, 2);
    }
}
