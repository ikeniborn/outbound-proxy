use crate::{Ack, Control, Data, Instance};
use rustix::fs::{Mode, OFlags};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    fs::{self, File, Metadata, Permissions},
    future::Future,
    io::{self, ErrorKind, Result},
    net::SocketAddrV4,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    },
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::timeout,
};

const MAX_FRAME: usize = 256 * 1024;
const VERSION: u8 = 1;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Frame<T> {
    version: u8,
    message: T,
}

async fn bounded<T>(f: impl Future<Output = Result<T>>) -> Result<T> {
    timeout(Duration::from_secs(15), f)
        .await
        .map_err(|_| ErrorKind::TimedOut)?
}

pub async fn read_frame<T: DeserializeOwned + Serialize>(s: &mut UnixStream) -> Result<T> {
    bounded(async {
        let len = s.read_u32().await? as usize;
        if !(1..=MAX_FRAME).contains(&len) {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut bytes = vec![0; len];
        s.read_exact(&mut bytes).await?;
        // Parse typed first to reject duplicates. Compare shapes to reject positional
        // structs and omitted nullable fields accepted by Serde. Keep diagnostics fixed.
        let frame: Frame<T> = serde_json::from_slice(&bytes).map_err(|_| ErrorKind::InvalidData)?;
        if frame.version != VERSION
            || serde_json::to_value(&frame).map_err(|_| ErrorKind::InvalidData)?
                != serde_json::from_slice::<serde_json::Value>(&bytes)
                    .map_err(|_| ErrorKind::InvalidData)?
        {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(frame.message)
    })
    .await
}

pub async fn write_frame<T: Serialize>(s: &mut UnixStream, value: &T) -> Result<()> {
    let bytes = serde_json::to_vec(&Frame {
        version: VERSION,
        message: value,
    })
    .map_err(|_| ErrorKind::InvalidData)?;
    if bytes.len() > MAX_FRAME {
        return Err(ErrorKind::InvalidData.into());
    }
    bounded(async {
        s.write_u32(bytes.len() as u32).await?;
        s.write_all(&bytes).await
    })
    .await
}

/// Switch to a byte stream only after the proxy confirms a successful tunnel.
pub async fn start_tcp(s: &mut UnixStream, peer: Instance, dst: SocketAddrV4) -> Result<()> {
    bounded(async {
        write_frame(s, &Data::Tcp { peer, dst }).await?;
        match read_frame::<Ack>(s).await? {
            Ack::Tcp => Ok(()),
            _ => Err(io::ErrorKind::ConnectionRefused.into()),
        }
    })
    .await
}

pub trait Request: DeserializeOwned + Serialize {
    fn duplex(&self) -> bool;
}

impl Request for Control {
    fn duplex(&self) -> bool {
        matches!(self, Self::Status { instance: Some(_) })
    }
}

impl Request for Data {
    fn duplex(&self) -> bool {
        matches!(self, Self::Tcp { .. })
    }
}

/// Consume one request. Require EOF for unary calls. Reject pipelined bytes
/// before accepting a tunnel or a lifetime check.
pub async fn read_request<T: Request>(s: &mut UnixStream) -> Result<T> {
    bounded(async {
        let value: T = read_frame(s).await?;
        let mut byte = [0];
        if value.duplex() {
            if !matches!(s.try_read(&mut byte), Err(e) if e.kind()==ErrorKind::WouldBlock) {
                return Err(ErrorKind::InvalidData.into());
            }
        } else if s.read(&mut byte).await? != 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(value)
    })
    .await
}

const FINISHED: u8 = 1;

// Use the socket's own process handle. A numeric PID might already have
// been reused or be invisible in a sibling container's PID namespace.
async fn peer_exited(s: &UnixStream) -> Result<()> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut fd: libc::c_int = -1;
    let mut len = size_of_val(&fd) as libc::socklen_t;
    // SAFETY: The socket is live and fd has room for the requested integer.
    if unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &mut len,
        )
    } != 0
        || fd < 0
    {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    // SAFETY: SO_PEERPIDFD returned a new descriptor owned by this task.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: OwnedFd keeps the same pidfd alive until the registration drops.
    let pid = unsafe { tokio::io::unix::AsyncFd::register(fd)? };
    let _exit = timeout(Duration::from_secs(1), pid.readable())
        .await
        .map_err(|_| ErrorKind::UnexpectedEof)??;
    Ok(())
}

/// The gateway must verify the instance before granting and await this
/// result before reporting a successful revocation.
pub async fn grant(mut s: UnixStream, revoked: impl Future<Output = ()>) -> Result<()> {
    tokio::pin!(revoked);
    tokio::select! {
        biased;
        _ = &mut revoked => return Ok(()),
        result = write_frame(&mut s, &Ack::Active) => result?,
    }
    let reply = tokio::select! {
        _ = revoked => {
            s.shutdown().await?;
            bounded(s.read_u8()).await
        },
        reply = s.read_u8() => reply,
    };
    match reply {
        Ok(FINISHED) => Ok(()),
        Ok(_) => Err(ErrorKind::InvalidData.into()),
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
            ) =>
        {
            peer_exited(&s).await
        }
        Err(e) => Err(e),
    }
}

struct Completion(UnixStream);

impl Drop for Completion {
    fn drop(&mut self) {
        // The work future has already dropped, including on task cancellation.
        // A lost confirmation fails closed at the gateway.
        let _ = self.0.try_write(&[FINISHED]);
    }
}

async fn guard_on<T>(
    mut s: UnixStream,
    peer: Instance,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    let mut completion = bounded(async {
        write_frame(
            &mut s,
            &Control::Status {
                instance: Some(peer),
            },
        )
        .await?;
        let mut completion = Completion(s);
        if read_frame::<Ack>(&mut completion.0).await? != Ack::Active {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(completion)
    })
    .await?;
    tokio::select! {
        biased;
        _ = completion.0.read_u8() => Err(ErrorKind::PermissionDenied.into()),
        result = work => result,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Control,
    Data,
}

struct Endpoint<'a> {
    path: &'a Path,
    owner: u32,
    client: u32,
}

impl Role {
    fn endpoint(self) -> Endpoint<'static> {
        match self {
            Self::Control => Endpoint {
                path: Path::new("/run/op-control/gateway.sock"),
                owner: 10003,
                client: 10001,
            },
            Self::Data => Endpoint {
                path: Path::new("/run/op-data/proxy.sock"),
                owner: 10001,
                client: 10003,
            },
        }
    }
}

pub struct Listener {
    socket: UnixListener,
    client: u32,
    _lock: File,
}

fn require(valid: bool) -> Result<()> {
    if valid {
        Ok(())
    } else {
        Err(ErrorKind::PermissionDenied.into())
    }
}

fn verify_peer(s: &UnixStream, id: u32) -> Result<()> {
    let cred = s.peer_cred()?;
    require(cred.uid() == id && cred.gid() == id)
}

impl Endpoint<'_> {
    fn metadata(&self, m: &Metadata, mode: u32) -> Result<()> {
        require(m.uid() == self.owner && m.gid() == self.client && m.mode() & 0o7777 == mode)
    }

    fn directory(&self, owner: bool) -> Result<File> {
        // OpenOptions masks O_PATH on musl. Only the owner needs a readable fd for flock.
        let access = if owner { OFlags::RDONLY } else { OFlags::PATH };
        let flags = access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let dir = File::from(rustix::fs::open(
            self.path.parent().unwrap(),
            flags,
            Mode::empty(),
        )?);
        self.metadata(&dir.metadata()?, 0o2710)?;
        Ok(dir)
    }

    fn socket(&self) -> Result<(u64, u64)> {
        let m = self.path.symlink_metadata()?;
        require(m.file_type().is_socket() && m.nlink() == 1)?;
        self.metadata(&m, 0o660)?;
        Ok((m.dev(), m.ino()))
    }

    fn bind(&self) -> Result<Listener> {
        let dir = self.directory(true)?;
        // SAFETY: The listener retains the live descriptor and its lock.
        if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        match self.socket() {
            Ok(identity) => {
                // An older listener may not lock its directory. A full backlog
                // is not proof that the socket is stale.
                let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
                probe.set_nonblocking(true)?;
                match probe.connect(&SockAddr::unix(self.path)?) {
                    Ok(()) => return Err(ErrorKind::AddrInUse.into()),
                    Err(e) if e.raw_os_error() == Some(libc::ECONNREFUSED) => {
                        require(self.socket()? == identity)?;
                        fs::remove_file(self.path)?;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
        let socket = UnixListener::bind(self.path)?;
        fs::set_permissions(self.path, Permissions::from_mode(0o660))?;
        self.socket()?;
        Ok(Listener {
            socket,
            client: self.client,
            _lock: dir,
        })
    }

    async fn connect(&self) -> Result<UnixStream> {
        self.directory(false)?;
        self.socket()?;
        let stream = bounded(UnixStream::connect(self.path)).await?;
        verify_peer(&stream, self.owner)?;
        Ok(stream)
    }
}

impl Listener {
    pub fn bind(role: Role) -> Result<Self> {
        let endpoint = role.endpoint();
        // SAFETY: Neither credential accessor takes arguments or writes memory.
        require(unsafe { libc::geteuid() == endpoint.owner && libc::getegid() == endpoint.owner })?;
        endpoint.bind()
    }

    pub async fn accept(&self) -> Result<UnixStream> {
        let (stream, _) = self.socket.accept().await?;
        verify_peer(&stream, self.client)?;
        Ok(stream)
    }
}

pub async fn connect(role: Role) -> Result<UnixStream> {
    role.endpoint().connect().await
}

async fn unary(role: Role, request: &impl Request) -> Result<Ack> {
    require(!request.duplex())?;
    bounded(async {
        let mut s = connect(role).await?;
        write_frame(&mut s, request).await?;
        s.shutdown().await?;
        read_frame(&mut s).await
    })
    .await
}

pub async fn control(request: &Control) -> Result<Ack> {
    unary(Role::Control, request).await
}

pub async fn exchange_dns(peer: Instance, wire: Vec<u8>) -> Result<Vec<u8>> {
    match unary(Role::Data, &Data::Dns { peer, wire }).await? {
        Ack::Dns { wire } => Ok(wire),
        _ => Err(ErrorKind::ConnectionRefused.into()),
    }
}

/// Move the entire upstream operation into work, including its setup.
/// The proxy must not detach work or retain a live stream after it finishes.
pub async fn guarded<T>(peer: Instance, work: impl Future<Output = Result<T>>) -> Result<T> {
    guard_on(connect(Role::Control).await?, peer, work).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Control, Rejection};
    const PEER: Instance = Instance {
        id: 1,
        key_fingerprint: [0; 32],
        nonce: [7; 16],
    };
    #[tokio::test]
    async fn approval_is_required_before_work() {
        let (s, mut gateway) = UnixStream::pair().unwrap();
        let owner = async {
            assert_eq!(
                read_request::<Control>(&mut gateway).await.unwrap(),
                Control::Status {
                    instance: Some(PEER)
                }
            );
            write_frame(&mut gateway, &Ack::Rejected(Rejection::Denied))
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(
            guard_on::<()>(s, PEER, async { panic!("unauthorized") }),
            owner
        );
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn cancellation_drops_the_upstream_before_acknowledging() {
        for loss in [true, false] {
            let (s, mut gateway) = UnixStream::pair().unwrap();
            let (mut upstream, mut witness) = UnixStream::pair().unwrap();
            let (started, ready) = tokio::sync::oneshot::channel();
            let owner = async move {
                read_request::<Control>(&mut gateway).await.unwrap();
                if loss {
                    write_frame(&mut gateway, &Ack::Active).await.unwrap();
                    ready.await.unwrap();
                    drop(gateway);
                } else {
                    grant(gateway, async { ready.await.unwrap() })
                        .await
                        .unwrap();
                }
            };
            let work = async move {
                started.send(()).unwrap();
                upstream.read_u8().await
            };
            let (result, ()) = tokio::join!(guard_on(s, PEER, work), owner);
            assert_eq!(result.unwrap_err().kind(), ErrorKind::PermissionDenied);
            assert_eq!(witness.read(&mut [0]).await.unwrap(), 0);
        }
    }

    #[tokio::test]
    async fn abort_during_pending_dial_sends_completion() {
        let (s, mut gateway) = UnixStream::pair().unwrap();
        let (started, ready) = tokio::sync::oneshot::channel();
        let client = tokio::spawn(guard_on(s, PEER, async move {
            started.send(()).unwrap();
            std::future::pending::<Result<()>>().await
        }));
        read_request::<Control>(&mut gateway).await.unwrap();
        let owner = tokio::spawn(grant(gateway, std::future::pending()));
        ready.await.unwrap();
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
        owner.await.unwrap().unwrap();
    }
}

#[cfg(test)]
mod ownership {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    };

    #[test]
    fn client_checks_directory_without_read_access() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o2710)).unwrap();
        let meta = dir.path().metadata().unwrap();
        let endpoint = Endpoint {
            path: &dir.path().join("test.sock"),
            owner: meta.uid(),
            client: meta.gid(),
        };
        let client = endpoint.directory(false).unwrap();
        let flags = rustix::fs::fcntl_getfl(&client).unwrap();
        assert!(flags.contains(OFlags::PATH), "{flags:?}");
    }

    #[tokio::test]
    async fn preserves_a_live_socket_without_a_directory_lock_even_at_capacity() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o2710)).unwrap();
        let path = dir.path().join("live.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o660)).unwrap();
        let meta = path.metadata().unwrap();
        let endpoint = Endpoint {
            path: &path,
            owner: meta.uid(),
            client: meta.gid(),
        };

        // Linux queues one connection for listen(0). The first probe fills it.
        socket2::SockRef::from(&listener).listen(0).unwrap();
        assert!(matches!(endpoint.bind(), Err(e) if e.kind() == ErrorKind::AddrInUse));
        assert!(matches!(endpoint.bind(), Err(e) if e.kind() == ErrorKind::WouldBlock));
        assert_eq!(path.metadata().unwrap().ino(), meta.ino());
        let (mut probe, _) = listener.accept().await.unwrap();
        assert_eq!(probe.read(&mut [0]).await.unwrap(), 0);
        let mut client = UnixStream::connect(&path).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        client.write_u8(7).await.unwrap();
        assert_eq!(server.read_u8().await.unwrap(), 7);
    }

    #[tokio::test]
    async fn lock_and_validate_before_replacing_a_stale_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sock");
        let meta = dir.path().metadata().unwrap();
        let endpoint = Endpoint {
            path: &path,
            owner: meta.uid(),
            client: meta.gid(),
        };
        assert!(endpoint.bind().is_err());
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o2710)).unwrap();
        fs::write(&path, b"preserve").unwrap();
        assert!(endpoint.bind().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"preserve");
        fs::remove_file(&path).unwrap();
        symlink("missing", &path).unwrap();
        assert!(endpoint.bind().is_err());
        assert!(path.is_symlink());
        fs::remove_file(&path).unwrap();
        let first = endpoint.bind().unwrap();
        assert!(endpoint.bind().is_err());
        let before = path.metadata().unwrap();
        assert_eq!(before.mode() & 0o7777, 0o660);
        drop(first);
        let second = endpoint.bind().unwrap();
        let _client = UnixStream::connect(&path).await.unwrap();
        let _server = second.socket.accept().await.unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(endpoint.connect().await.is_err());
        drop(second);
        assert!(endpoint.bind().is_err());
        assert!(path.exists());
    }
}
