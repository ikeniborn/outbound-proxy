//! One HTTP transaction or one full-duplex CONNECT tunnel per admitted socket.

use crate::upstream::Stream;
use crate::{
    catalog::Entry,
    transport::{self, bounded, Transport, HEAD_LIMIT, SETUP},
    Error,
};
use http_body_util::{combinators::BoxBody, BodyExt, Empty};
use hyper::{
    body::{Body, Buf, Bytes, Frame, Incoming, SizeHint},
    header::{self, HeaderName, HeaderValue},
    http::uri::Authority,
    server::conn::http1,
    service::service_fn,
    HeaderMap, Method, Request, Response, StatusCode, Version,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    future::Future,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::{mpsc, oneshot, Semaphore},
    time::{timeout, timeout_at, Instant},
};

const IDLE: Duration = Duration::from_secs(600);
type Reply = Response<BoxBody<Bytes, hyper::Error>>;
type Upstream = TokioIo<Stream>;
type Tunnel = hyper::client::conn::http1::Parts<Upstream>;
type Driver = hyper::client::conn::http1::Connection<TokioIo<HttpUpstream>, Upload>;

pub fn tunnel_ready(status: u16) -> bool {
    (200..300).contains(&status)
}

#[derive(Clone)]
pub struct Frontend(Arc<Semaphore>);

impl Default for Frontend {
    fn default() -> Self {
        Self::new()
    }
}

impl Frontend {
    pub fn new() -> Self {
        Self(Arc::new(Semaphore::new(100)))
    }

    /// Call after the listener ACL check. Reserve capacity before spawning the session.
    /// Drop or abort the returned future to cancel the complete session.
    pub fn admit(
        &self,
        stream: TcpStream,
        entry: Arc<Entry>,
        transport: Transport,
    ) -> Result<impl Future<Output = ()> + Send + 'static, TcpStream> {
        let Ok(permit) = self.0.clone().try_acquire_owned() else {
            return Err(stream);
        };
        Ok(async move {
            let _permit = permit;
            let last = Mutex::new(Instant::now());
            until_idle(&last, serve(stream, &entry, &transport, &last)).await;
        })
    }
}

async fn until_idle(last: &Mutex<Instant>, session: impl Future<Output = ()>) {
    tokio::pin!(session);
    loop {
        let deadline = *last.lock().unwrap() + IDLE;
        if timeout_at(deadline, &mut session).await.is_ok()
            || Instant::now() >= *last.lock().unwrap() + IDLE
        {
            break;
        }
    }
}

pub(crate) async fn bridge(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    upstream: impl AsyncRead + AsyncWrite + Unpin,
    disconnected: impl Future<Output = io::Result<()>>,
) {
    let last = Mutex::new(Instant::now());
    let client = Client {
        stream,
        buffered: Bytes::new(),
        last: &last,
    };
    let (mut client_rx, mut client_tx) = tokio::io::split(client);
    let (mut upstream_rx, mut upstream_tx) = tokio::io::split(upstream);
    let upload = async {
        tokio::io::copy(&mut client_rx, &mut upstream_tx).await?;
        upstream_tx.shutdown().await
    };
    let download = async {
        // After our write half closes, the peer's final SHUT_WR can also
        // signal HUP. Let the upload drain its remaining bytes in that case.
        tokio::select! {
            _ = disconnected => return Err(io::ErrorKind::ConnectionAborted.into()),
            result = tokio::io::copy(&mut upstream_rx, &mut client_tx) => { result?; }
        }
        client_tx.shutdown().await
    };
    until_idle(&last, async {
        let _ = tokio::try_join!(upload, download);
    })
    .await;
}

// Hyper removes Content-Length when Transfer-Encoding is present in either
// direction. Check the original lines before exposing a head to its parser.
#[derive(Default)]
struct HeadCheck {
    line: Vec<u8>,
    started: bool,
    interim: bool,
    framed: bool,
}

impl HeadCheck {
    fn complete(&mut self, bytes: &[u8], response: bool) -> io::Result<bool> {
        for part in bytes.split_inclusive(|&byte| byte == b'\n') {
            if self.line.len() + part.len() > HEAD_LIMIT {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.line.extend_from_slice(part);
            if !part.ends_with(b"\n") {
                continue;
            }
            let field = self
                .line
                .strip_suffix(b"\r\n")
                .ok_or(io::ErrorKind::InvalidData)?;
            if !self.started {
                if field.is_empty() || (!response && field.contains(&b'#')) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.interim = response
                    && field
                        .split(|&b| b == b' ')
                        .filter(|s| !s.is_empty())
                        .nth(1)
                        .is_some_and(|s| s.starts_with(b"1"));
                self.started = true;
            } else if field.is_empty() {
                if !self.interim {
                    return Ok(true);
                }
                self.started = false;
                self.framed = false;
            } else if let Some(name) = field.split(|&b| b == b':').next() {
                if name.eq_ignore_ascii_case(b"content-length")
                    || name.eq_ignore_ascii_case(b"transfer-encoding")
                {
                    if self.framed {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    self.framed = true;
                }
            }
            self.line.clear();
        }
        Ok(false)
    }
}

async fn read_head(stream: &mut TcpStream) -> Option<Bytes> {
    let mut bytes = vec![0; HEAD_LIMIT];
    let mut check = HeadCheck::default();
    let mut offset = 0;
    while offset < HEAD_LIMIT {
        let read = stream.read(&mut bytes[offset..]).await.ok()?;
        if read == 0 {
            return None;
        }
        if check.complete(&bytes[offset..offset + read], false).ok()? {
            bytes.truncate(offset + read);
            return Some(bytes.into());
        }
        offset += read;
    }
    None
}

struct Upload {
    body: Incoming,
    ended: Arc<AtomicBool>,
}

impl Body for Upload {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        let frame = std::task::ready!(Pin::new(&mut self.body).poll_frame(cx));
        if self.body.is_end_stream()
            || frame.is_none()
            || matches!(&frame, Some(Ok(frame)) if frame.is_trailers())
        {
            self.ended.store(true, Ordering::Relaxed);
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

struct HttpUpstream<S = Stream> {
    tls: S,
    head: Option<HeadCheck>,
    ended: Arc<AtomicBool>,
    flushed: Option<oneshot::Sender<()>>,
}

/// Check the raw response headers for a single request without an upload timer.
pub(crate) fn checked_response<S: AsyncRead + AsyncWrite + Unpin>(
    tls: S,
) -> impl AsyncRead + AsyncWrite + Unpin {
    HttpUpstream {
        tls,
        head: Some(HeadCheck::default()),
        ended: Arc::default(),
        flushed: None,
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpUpstream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut self.tls).poll_read(cx, buf))?;
        if let Some(check) = self.head.as_mut() {
            match check.complete(&buf.filled()[before..], true) {
                Ok(true) => self.head = None,
                Ok(false) => {}
                Err(error) => {
                    buf.set_filled(before);
                    return Poll::Ready(Err(error));
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpUpstream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tls).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.tls).poll_flush(cx))?;
        // The last frame may still be buffered by hyper or TLS. Start the
        // response deadline only after that frame has cleared both buffers.
        if self.ended.load(Ordering::Relaxed) {
            if let Some(flushed) = self.flushed.take() {
                let _ = flushed.send(());
            }
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tls).poll_shutdown(cx)
    }
}

struct Client<'a, S> {
    stream: S,
    buffered: Bytes,
    last: &'a Mutex<Instant>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Client<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.buffered.has_remaining() {
            let count = self.buffered.remaining().min(buf.remaining());
            buf.put_slice(&self.buffered[..count]);
            self.buffered.advance(count);
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            *self.last.lock().unwrap() = Instant::now();
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Client<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            *self.last.lock().unwrap() = Instant::now();
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn serve(mut tcp: TcpStream, entry: &Entry, transport: &Transport, last: &Mutex<Instant>) {
    let Ok(Some(buffered)) = timeout(SETUP, read_head(&mut tcp)).await else {
        let _ = tcp
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            )
            .await;
        return;
    };
    *last.lock().unwrap() = Instant::now();
    let stream = Client {
        stream: tcp,
        buffered,
        last,
    };
    let tunnel = OnceLock::new();
    let (driver, mut drivers) = mpsc::channel(1);
    let service = service_fn(|request| async {
        let reply = match relay(request, entry, transport, &tunnel, &driver).await {
            Ok(reply) => reply,
            Err(Error::Timeout) => empty(StatusCode::GATEWAY_TIMEOUT),
            Err(Error::InvalidUri) => empty(StatusCode::BAD_REQUEST),
            Err(_) => empty(StatusCode::BAD_GATEWAY),
        };
        Ok::<_, Infallible>(reply)
    });
    let server = http1::Builder::new()
        .keep_alive(false)
        .max_header_size(HEAD_LIMIT)
        .max_buf_size(HEAD_LIMIT)
        .serve_connection(TokioIo::new(stream), service);
    // Poll both HTTP connections in this session. Cancellation drops both
    // sockets synchronously, before returning the frontend permit.
    let serve_http = async {
        let mut frontend = std::pin::pin!(server.without_shutdown());
        let upstream = async {
            if let Some(driver) = drivers.recv().await {
                let _ = driver.await;
            }
        };
        tokio::select! {
            result = &mut frontend => result,
            _ = upstream => frontend.await,
        }
    };
    let Ok(http1::Parts { io, read_buf, .. }) = serve_http.await else {
        return;
    };
    if let Some(remote) = tunnel.into_inner() {
        let mut client = io.into_inner();
        let mut upstream = remote.io.into_inner();
        if tokio::try_join!(
            upstream.write_all(&read_buf),
            client.write_all(&remote.read_buf)
        )
        .is_ok()
            && upstream.flush().await.is_ok()
        {
            let _ = copy_bidirectional(&mut client, &mut upstream).await;
        }
    }
}

fn empty(status: StatusCode) -> Reply {
    let mut reply = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    // The verified hop was never offered a protocol upgrade.
    *reply.status_mut() = if status.is_informational() {
        StatusCode::BAD_GATEWAY
    } else {
        status
    };
    reply
}

fn strip(headers: &mut HeaderMap) -> Result<(), Error> {
    // Hyper decodes the final chunk framing only. Other transfer codings
    // would leave encoded bytes without the corresponding metadata.
    if headers
        .get(header::TRANSFER_ENCODING)
        .is_some_and(|value| !value.as_bytes().eq_ignore_ascii_case(b"chunked"))
    {
        return Err(Error::InvalidUri);
    }
    let mut named = vec![];
    for field in ["connection", "proxy-connection"] {
        for value in headers.get_all(field) {
            for token in value.to_str().map_err(|_| Error::InvalidUri)?.split(',') {
                let name = HeaderName::from_bytes(token.trim().as_bytes())
                    .map_err(|_| Error::InvalidUri)?;
                if matches!(
                    name,
                    header::CONTENT_LENGTH | header::TRANSFER_ENCODING | header::HOST
                ) {
                    return Err(Error::InvalidUri);
                }
                named.push(name);
            }
        }
    }
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-authentication-info",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
    Ok(())
}

fn valid_authority(target: &Authority) -> bool {
    let port = target.port_u16();
    !target.host().is_empty()
        && !target.as_str().contains('@')
        && port != Some(0)
        && (port.is_some() || target.as_str() == target.host())
}

#[doc(hidden)]
pub fn prepare<B>(request: &mut Request<B>) -> Result<(), Error> {
    let mut hosts = request.headers().get_all(header::HOST).iter();
    match hosts.next() {
        None if request.version() == Version::HTTP_11 => return Err(Error::InvalidUri),
        Some(host) => {
            let host = Authority::try_from(host.as_bytes()).map_err(|_| Error::InvalidUri)?;
            if !valid_authority(&host) || hosts.next().is_some() {
                return Err(Error::InvalidUri);
            }
        }
        _ => {}
    }
    let uri = request.uri();
    let target = uri.authority().ok_or(Error::InvalidUri)?;
    if !valid_authority(target) {
        return Err(Error::InvalidUri);
    }
    let chunked = request.headers().get(header::TRANSFER_ENCODING);
    if request.method() == Method::CONNECT {
        if uri.scheme().is_some()
            || uri.path_and_query().is_some()
            || target.port_u16().is_none()
            || chunked.is_some()
            || request.headers().contains_key(header::CONTENT_LENGTH)
        {
            return Err(Error::InvalidUri);
        }
    } else if uri.scheme_str() != Some("http") {
        return Err(Error::InvalidUri);
    }
    let host = HeaderValue::from_str(target.as_str()).map_err(|_| Error::InvalidUri)?;
    let chunked = chunked.is_some();
    let headers = request.headers_mut();
    strip(headers)?;
    headers.insert(header::HOST, host);
    if chunked {
        headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
    }
    *request.version_mut() = Version::HTTP_11;
    request.extensions_mut().clear();
    Ok(())
}

async fn relay(
    mut request: Request<Incoming>,
    entry: &Entry,
    transport: &Transport,
    tunnel: &OnceLock<Tunnel>,
    driver: &mpsc::Sender<Driver>,
) -> Result<Reply, Error> {
    prepare(&mut request)?;
    let (tls, auth) = transport.authenticated(entry).await?;
    if request.method() == Method::CONNECT {
        let target = request.uri().authority().ok_or(Error::InvalidUri)?;
        let (status, upstream) =
            bounded(SETUP, transport::tunnel(tls, target.as_str(), auth)).await?;
        if tunnel_ready(status.as_u16()) {
            tunnel.set(upstream).map_err(|_| Error::Upstream)?;
        }
        return Ok(empty(status));
    }

    if let Some(auth) = auth {
        request
            .headers_mut()
            .insert(header::PROXY_AUTHORIZATION, auth);
    }
    let ended = Arc::new(AtomicBool::new(request.body().is_end_stream()));
    let (flushed, uploaded) = oneshot::channel();
    let stream = HttpUpstream {
        tls,
        head: Some(HeadCheck::default()),
        ended: ended.clone(),
        flushed: Some(flushed),
    };
    let request = request.map(|body| Upload { body, ended });
    let (mut sender, connection) = transport::client()
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Error::Upstream)?;
    driver.try_send(connection).map_err(|_| Error::Upstream)?;
    let send = async {
        sender
            .send_request(request)
            .await
            .map_err(|_| Error::Upstream)
    };
    tokio::pin!(send);
    let mut response = tokio::select! {
        response = &mut send => response?,
        _ = uploaded => bounded(SETUP, send).await?,
    };
    if response.status().is_informational()
        || response.status() == StatusCode::PROXY_AUTHENTICATION_REQUIRED
    {
        return Ok(empty(response.status()));
    }
    strip(response.headers_mut()).map_err(|_| Error::Upstream)?;
    Ok(response.map(|body| body.boxed()))
}
