use crate::{
    device::{Bound, Queue, WireGuard},
    peers::Lifetime,
    state::State,
    Packets, Peers, Store,
};
use gateway_api::{
    read_request, write_frame, Ack, Control, Instance, Listener, Mutation, Rejection, Role, Status,
};
use std::{
    future::pending,
    io,
    net::{Ipv4Addr, SocketAddrV4},
};
use tokio::{
    net::UnixStream,
    sync::{mpsc, oneshot},
    task::JoinSet,
};

pub struct Gateway {
    store: Store,
    bind: SocketAddrV4,
    peers: Peers,
    packets: Queue,
    wire: Option<WireGuard>,
    available: bool,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.peers.close();
    }
}

impl Gateway {
    pub async fn new(store: Store, local: Ipv4Addr) -> Result<(Self, Packets), Rejection> {
        let endpoint = store.status().endpoint;
        let ip = endpoint.ip();
        if endpoint.port() == 0
            || ip.octets()[0] == 0
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_loopback()
        {
            return Err(Rejection::Invalid);
        }
        let bind = SocketAddrV4::new(local, endpoint.port());
        let peers = Peers::default();
        let (tx, packets) = Packets::channel(peers.clone());
        let mut gateway = Self {
            store,
            bind,
            peers,
            packets: tx,
            wire: None,
            available: true,
        };
        if gateway.store.state.enabled {
            let prepared = gateway.prepare(&gateway.store.state)?;
            gateway
                .activate(Some(Bound::open(bind).await?), prepared)
                .await?;
        }
        Ok((gateway, packets))
    }

    pub fn peers(&self) -> Peers {
        self.peers.clone()
    }

    pub async fn status(&self) -> Result<Status, Rejection> {
        if !self.available {
            return Err(Rejection::Unavailable);
        }
        let mut status = self.store.status();
        if let Some(device) = &self.wire {
            device.stats(&self.store.state, &mut status).await?;
        }
        Ok(status)
    }

    // Prepare all new identities before binding, retiring peers or committing.
    // The store commits this exact ordered device list.
    fn prepare(&self, next: &State) -> Result<Vec<(usize, Instance)>, Rejection> {
        next.devices
            .iter()
            .enumerate()
            .filter(|(_, d)| next.enabled && d.enabled && self.peers.owner(d.ipv4).is_none())
            .map(|(index, d)| {
                Ok((
                    index,
                    Lifetime::prepare(d.id, crate::state::fingerprint(&d.public))?,
                ))
            })
            .collect()
    }

    async fn activate(
        &mut self,
        socket: Option<Bound>,
        prepared: Vec<(usize, Instance)>,
    ) -> Result<(), Rejection> {
        let state = &self.store.state;
        let starting = socket.is_some();
        if let Some(socket) = socket {
            self.wire = Some(
                WireGuard::start(
                    socket,
                    state,
                    self.bind.port(),
                    self.peers.clone(),
                    self.packets.clone(),
                )
                .await?,
            );
        }
        if let Some(wire) = &self.wire {
            for (index, instance) in prepared {
                let record = &state.devices[index];
                if !starting {
                    wire.add(record).await?;
                }
                let mut live = Lifetime::new(instance, wire.replies.clone());
                live.set_limits(record.ipv4, record.limits, &self.packets);
                self.peers.admit(record.ipv4, live);
            }
        }
        Ok(())
    }

    async fn revoke(&mut self, next: &State) -> Result<(), Rejection> {
        let Some(wire) = &self.wire else {
            return Ok(());
        };
        let mut retired = Vec::new();
        for record in &self.store.state.devices {
            if record.enabled
                && (!next.enabled
                    || !next
                        .devices
                        .iter()
                        .any(|d| d.enabled && d.ipv4 == record.ipv4))
            {
                retired.push(
                    self.peers
                        .revoke(record.ipv4)
                        .ok_or(Rejection::Unavailable)?,
                );
                if next.enabled {
                    wire.remove(record).await?;
                }
            }
        }
        if !next.enabled {
            self.wire.take().unwrap().stop().await;
        }
        let mut result = Ok(());
        for lifetime in retired {
            result = result.and(lifetime.drain().await);
        }
        result
    }

    pub async fn apply(&mut self, revision: u64, action: Mutation) -> Result<Status, Rejection> {
        if !self.available {
            return Err(Rejection::Unavailable);
        }
        let live_edit = match action {
            Mutation::Limits { id, limits } if self.store.state.enabled => self
                .store
                .state
                .devices
                .iter()
                .find(|d| d.id == id && d.enabled)
                .map(|d| (d.ipv4, limits)),
            _ => None,
        };
        let next = self.store.state.changed(revision, action)?;
        let prepared = self.prepare(&next)?;
        let socket = if next.enabled && !self.store.state.enabled {
            Some(Bound::open(self.bind).await?)
        } else {
            None
        };
        // Keep the admission closed on any ambiguous write or drain. Never
        // expose the stale durable view as a successful live status.
        self.available = false;
        let drain = self.revoke(&next).await;
        if let Err(error) = self.store.commit(next) {
            // A limit edit normally preserves the live peer. On ambiguous storage
            // it must not keep sending at a potentially obsolete rate.
            if let Some(live) = live_edit.and_then(|(ip, _)| self.peers.revoke(ip)) {
                live.drain().await?;
            }
            return Err(error);
        }
        drain?;
        if let Some((ip, limits)) = live_edit {
            self.peers.set_limits(ip, limits, &self.packets)?;
        }
        self.activate(socket, prepared).await?;
        self.available = true;
        self.status().await
    }

    async fn request(&mut self, request: Control) -> Ack {
        match request {
            Control::Status { instance: None } => self.status().await.map(Ack::Status),
            Control::Status { instance: Some(_) } => Err(Rejection::Denied),
            Control::Change(change) => {
                let id = match &change.action {
                    Mutation::Gateway { .. } | Mutation::Add { .. } => None,
                    Mutation::Enable { id, .. }
                    | Mutation::Limits { id, .. }
                    | Mutation::Rekey { id, .. }
                    | Mutation::Delete { id } => Some(*id),
                };
                let add = matches!(change.action, Mutation::Add { .. });
                self.apply(change.revision, change.action)
                    .await
                    .map(|status| {
                        let id = if add {
                            status.devices.last().map(|d| d.id)
                        } else {
                            id
                        };
                        Ack::Changed { status, id }
                    })
            }
        }
        .unwrap_or_else(Ack::Rejected)
    }

    async fn run(&mut self, mut rx: mpsc::Receiver<Request>) -> io::Result<()> {
        loop {
            tokio::select! {
                biased;
                _ = async {
                    match &mut self.wire {
                        Some(wire) => wire.wait().await,
                        None => pending().await,
                    }
                } => return Err(io::ErrorKind::BrokenPipe.into()),
                Some((request, response)) = rx.recv() => {
                    let _ = response.send(self.request(request).await);
                }
            }
        }
    }

    pub async fn serve(mut self, listener: Listener) -> io::Result<()> {
        let (tx, rx) = mpsc::channel(32);
        let peers = self.peers();
        tokio::select! {
            result = self.run(rx) => result,
            result = accept(listener, peers, tx) => result,
        }
    }
}

type Request = (Control, oneshot::Sender<Ack>);

async fn serve_one(
    mut stream: UnixStream,
    peers: Peers,
    tx: mpsc::Sender<Request>,
) -> io::Result<()> {
    let request = read_request::<Control>(&mut stream).await?;
    if let Control::Status {
        instance: Some(peer),
    } = request
    {
        return peers.grant(peer, stream).await;
    }
    let (reply, response) = oneshot::channel();
    let ack = if tx.try_send((request, reply)).is_err() {
        Ack::Rejected(Rejection::Unavailable)
    } else {
        response.await.map_err(|_| io::ErrorKind::BrokenPipe)?
    };
    write_frame(&mut stream, &ack).await
}

async fn accept(listener: Listener, peers: Peers, tx: mpsc::Sender<Request>) -> io::Result<()> {
    // Allow the 256 TCP and 32 DNS lifetimes plus bounded control requests.
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            stream = listener.accept(), if requests.len() < 320 => match stream {
                Ok(stream) => { requests.spawn(serve_one(stream, peers.clone(), tx.clone())); }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (),
                Err(e) => return Err(e),
            },
            Some(result) = requests.join_next() => { let _ = result?; }
        }
    }
}

pub async fn serve(store: Store, policy: gateway_api::Policy) -> io::Result<()> {
    let listener = Listener::bind(Role::Control)?;
    let (gateway, packets) = Gateway::new(store, Ipv4Addr::UNSPECIFIED)
        .await
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let peers = gateway.peers();
    tokio::select! {
        result = gateway.serve(listener) => result,
        result = crate::stack::run(policy, peers, packets) => result,
    }
}
