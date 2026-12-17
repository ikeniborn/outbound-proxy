use crate::device::PacketEvent;
use gateway_api::{grant, write_frame, Ack, Instance, Rejection};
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
    revoked: watch::Sender<bool>,
    failed: Arc<AtomicBool>,
}

impl Lifetime {
    pub(crate) fn prepare(id: u64) -> Result<Instance, Rejection> {
        #[cfg(test)]
        if tests::FAIL_ID.get() == Some(id) {
            tests::FAIL_ID.set(None);
            return Err(Rejection::Unavailable);
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| Rejection::Unavailable)?;
        Ok(Instance { id, nonce })
    }

    pub(crate) fn new(instance: Instance, replies: mpsc::Sender<PacketEvent>) -> Self {
        Self {
            instance,
            replies,
            revoked: watch::Sender::new(false),
            failed: Arc::default(),
        }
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

    pub(crate) fn reply(&self, ip: Ipv4Addr, packet: PacketEvent) -> bool {
        self.0.lock().unwrap().get(&ip).is_some_and(|live| {
            live.instance == packet.peer && live.replies.try_send(packet).is_ok()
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
