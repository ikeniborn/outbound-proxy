//! Read only the initial client bytes. The relay replays them unchanged, including on timeout.
use hyper::http::uri::Authority;
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) async fn read(
    stream: &mut (impl AsyncRead + Unpin),
    prefix: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    // Server-first protocols must not wait for the full connection deadline.
    tokio::time::timeout(Duration::from_secs(1), inspect(stream, prefix))
        .await
        .unwrap_or(Ok(None))
}

async fn inspect(
    stream: &mut (impl AsyncRead + Unpin),
    prefix: &mut Vec<u8>,
) -> io::Result<Option<String>> {
    let mut tls = rustls::server::Acceptor::default();
    let mut buf = [0; 2048];
    while prefix.len() < crate::transport::HEAD_LIMIT {
        let available = buf.len().min(crate::transport::HEAD_LIMIT - prefix.len());
        let n = stream.read(&mut buf[..available]).await?;
        if n == 0 {
            break;
        }
        let old = prefix.len();
        prefix.extend_from_slice(&buf[..n]);
        if prefix[0] == 22 {
            let mut chunk = &buf[..n];
            while !chunk.is_empty() {
                if !matches!(tls.read_tls(&mut chunk), Ok(1..)) {
                    return Ok(None);
                }
                match tls.accept() {
                    Ok(Some(hello)) => {
                        return Ok(hello.client_hello().server_name().map(str::to_owned))
                    }
                    Ok(None) => {}
                    Err(_) => return Ok(None),
                }
            }
        } else if !prefix[0].is_ascii_uppercase() {
            break;
        } else if prefix[old.saturating_sub(3)..]
            .windows(4)
            .any(|w| w == b"\r\n\r\n")
        {
            return Ok(http_host(prefix));
        }
    }
    Ok(None)
}

fn http_host(data: &[u8]) -> Option<String> {
    let mut headers = [httparse::EMPTY_HEADER; 100];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(data).ok()?.is_complete() {
        return None;
    }
    let mut hosts = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    let host = Authority::try_from(hosts.next()?.value).ok()?;
    (hosts.next().is_none() && !host.as_str().contains('@')).then(|| host.host().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test(start_paused = true)]
    async fn fragmented_headers_and_unknown_protocols_never_lose_payload() {
        let (mut tx, mut rx) = tokio::io::duplex(8);
        let request = b"GET / HTTP/1.1\r\nHost: www.example.org:80\r\n\r\n";
        let mut bytes = Vec::new();
        let (_, name) = tokio::join!(tx.write_all(request), read(&mut rx, &mut bytes));
        assert_eq!(name.unwrap().as_deref(), Some("www.example.org"));
        assert_eq!(bytes, request);
        bytes.clear();
        tx.write_all(b"GET").await.unwrap();
        assert_eq!(read(&mut rx, &mut bytes).await.unwrap(), None);
        assert_eq!(bytes, b"GET");
        for request in [
            b"\x16\x03\x00\x00\x01x".as_slice(),
            b"GET / HTTP/1.1\r\nHost: x.org\r\nHost: y.org\r\n\r\n",
            b"\x00hello",
        ] {
            bytes.clear();
            assert_eq!(read(&mut &request[..], &mut bytes).await.unwrap(), None);
            assert_eq!(bytes, request);
        }
    }
}
