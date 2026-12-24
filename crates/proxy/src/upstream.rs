//! Count proxy stream bytes before encryption. Keep one private Xray helper
//! alive while overlapping connections use the same VLESS configuration.
use crate::{catalog::Entry, quality::ExitIo, Error};
use gateway_api::Vless;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    pin::Pin,
    process::Stdio,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        Arc, Mutex, Weak,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UnixStream,
    process::{Child, Command},
};
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Channels(Mutex<HashMap<[u8; 32], NamedChannel>>);

struct NamedChannel {
    name: String,
    channel: Arc<Channel>,
}

impl Channels {
    pub fn sync(&self, entries: &[Entry]) {
        let mut previous = self.0.lock().unwrap();
        *previous = entries
            .iter()
            .map(|entry| {
                let key = Sha256::digest(entry.uri.as_bytes()).into();
                let channel = previous
                    .remove(&key)
                    .map(|item| item.channel)
                    .unwrap_or_default();
                (
                    key,
                    NamedChannel {
                        name: entry.name.clone(),
                        channel,
                    },
                )
            })
            .collect();
    }

    // A rename keeps existing HTTP listeners and their original entry alive.
    pub fn current_name(&self, entry: &Entry) -> String {
        let key: [u8; 32] = Sha256::digest(entry.uri.as_bytes()).into();
        self.0
            .lock()
            .unwrap()
            .get(&key)
            .map_or_else(|| entry.name.clone(), |item| item.name.clone())
    }

    pub fn get(&self, entry: &Entry) -> Arc<Channel> {
        let key: [u8; 32] = Sha256::digest(entry.uri.as_bytes()).into();
        self.0
            .lock()
            .unwrap()
            .get(&key)
            .map(|item| item.channel.clone())
            .unwrap_or_default()
    }
}

#[derive(Default)]
pub(crate) struct Channel {
    unavailable: AtomicBool,
    rx: AtomicU64,
    tx: AtomicU64,
    helper: tokio::sync::Mutex<Weak<Helper>>,
}

struct Helper {
    _child: Child,
    dir: tempfile::TempDir,
}

fn config(endpoint: &Vless, path: &std::path::Path) -> serde_json::Value {
    let mut stream = json!({"network": "tcp"});
    if let Some((key, sid, path)) = &endpoint.reality {
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({
            "serverName": endpoint.sni,
            "fingerprint": endpoint.fingerprint,
            "password": key,
            "shortId": sid,
            "spiderX": path
        });
    } else {
        stream["security"] = json!("tls");
        stream["tlsSettings"] = json!({
            "serverName": endpoint.sni,
            "fingerprint": endpoint.fingerprint,
            "useSystemCA": true
        });
        if !endpoint.alpn.is_empty() {
            stream["tlsSettings"]["alpn"] = json!(endpoint.alpn);
        }
    }
    let user = json!({
        "id": endpoint.id,
        "encryption": "none",
        "flow": if endpoint.vision { "xtls-rprx-vision" } else { "" }
    });
    json!({
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": path, "protocol": "http"}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{
                "address": endpoint.host, "port": endpoint.port, "users": [user]
            }]},
            "streamSettings": stream
        }]
    })
}

impl Channel {
    pub(crate) fn observed(&self, available: bool) {
        self.unavailable.store(!available, Relaxed);
    }

    pub(crate) fn unavailable(&self) -> bool {
        self.unavailable.load(Relaxed)
    }

    pub fn totals(&self) -> (u64, u64) {
        (self.rx.load(Relaxed), self.tx.load(Relaxed))
    }

    pub async fn vless(self: Arc<Self>, endpoint: &Vless) -> Result<Stream, Error> {
        let mut slot = self.helper.lock().await;
        let (socket, helper) = if let Some(helper) = slot.upgrade() {
            let socket = UnixStream::connect(helper.dir.path().join("proxy.sock"))
                .await
                .map_err(|_| Error::Upstream)?;
            (socket, helper)
        } else {
            let pair = start(endpoint).await.map_err(|_| Error::Upstream)?;
            *slot = Arc::downgrade(&pair.1);
            pair
        };
        drop(slot);
        Ok(Stream {
            io: Box::new(socket),
            channel: Some(self),
            failure: None,
            _helper: Some(helper),
        })
    }
}

async fn start(endpoint: &Vless) -> io::Result<(UnixStream, Arc<Helper>)> {
    let dir = tempfile::Builder::new()
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let path = dir.path().join("proxy.sock");
    let data = Zeroizing::new(serde_json::to_vec(&config(endpoint, &path))?);
    let mut child = Command::new("/usr/local/bin/xray")
        .env_clear()
        .args(["run", "-c", "stdin:", "-format", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    child.stdin.take().unwrap().write_all(&data).await?;
    loop {
        if child.try_wait()?.is_some() {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        match UnixStream::connect(&path).await {
            Ok(socket) => return Ok((socket, Arc::new(Helper { _child: child, dir }))),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await
            }
            Err(e) => return Err(e),
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> Io for T {}

pub(crate) struct Stream {
    io: Box<dyn Io>,
    channel: Option<Arc<Channel>>,
    _helper: Option<Arc<Helper>>,
    pub(crate) failure: Option<ExitIo>,
}

impl Stream {
    // A direct socket and the local VLESS helper do not expose TLS shutdown.
    fn has_tls(&self) -> bool {
        self.channel.is_some() && self._helper.is_none()
    }

    pub fn direct(io: tokio::net::TcpStream) -> Self {
        Self {
            io: Box::new(io),
            channel: None,
            failure: None,
            _helper: None,
        }
    }

    pub fn https(
        io: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        channel: Arc<Channel>,
    ) -> Self {
        Self {
            io: Box::new(io),
            channel: Some(channel),
            failure: None,
            _helper: None,
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.io).poll_read(cx, buf)).inspect_err(|error| {
            self.failure = Some(
                if self.has_tls() && error.kind() == io::ErrorKind::UnexpectedEof {
                    ExitIo::TlsEof
                } else {
                    ExitIo::Read
                },
            );
        })?;
        if let Some(channel) = &self.channel {
            channel
                .rx
                .fetch_add((buf.filled().len() - before) as u64, Relaxed);
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = std::task::ready!(Pin::new(&mut self.io).poll_write(cx, buf));
        if result.is_err() || (matches!(result, Ok(0)) && !buf.is_empty()) {
            self.failure = Some(ExitIo::Write);
        }
        let n = result?;
        if let Some(channel) = &self.channel {
            channel.tx.fetch_add(n as u64, Relaxed);
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_flush(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failure = Some(ExitIo::Write);
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.failure = Some(if self.has_tls() {
                ExitIo::TlsShutdown
            } else {
                ExitIo::Shutdown
            });
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    struct FailedIo;

    impl AsyncRead for FailedIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
        }
    }

    impl AsyncWrite for FailedIo {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
    }

    #[tokio::test]
    async fn exit_io_identifies_the_failed_operation_and_only_labels_outer_tls() {
        for tls in [false, true] {
            let mut stream = Stream {
                io: Box::new(FailedIo),
                channel: tls.then(Arc::default),
                _helper: None,
                failure: None,
            };
            assert!(stream.read_u8().await.is_err());
            assert!(stream.failure.take() == Some(if tls { ExitIo::TlsEof } else { ExitIo::Read }));
            assert!(stream.write_u8(1).await.is_err());
            assert!(stream.failure.take() == Some(ExitIo::Write));
            assert!(stream.flush().await.is_err());
            assert!(stream.failure.take() == Some(ExitIo::Write));
            assert!(stream.shutdown().await.is_err());
            assert!(
                stream.failure.take()
                    == Some(if tls {
                        ExitIo::TlsShutdown
                    } else {
                        ExitIo::Shutdown
                    })
            );
        }
    }
}
