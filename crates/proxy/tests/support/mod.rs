use base64::{engine::general_purpose::STANDARD, Engine};
use proxy::{catalog::Entry, forward::Frontend, transport::Transport};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig};
use std::{future::Future, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    pub pem: String,
}

impl Ca {
    pub fn new() -> Self {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test Root");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let root = params.self_signed(&key).unwrap();
        let encoded = STANDARD.encode(root.der());
        Self {
            issuer: Issuer::new(params, key),
            pem: format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n"),
        }
    }

    pub fn issue(&self, name: &str) -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .signed_by(&key, &self.issuer)
            .unwrap();
        (leaf, key)
    }

    pub fn server(&self, name: &str) -> TlsAcceptor {
        let (leaf, key) = self.issue(name);
        let config = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
        TlsAcceptor::from(Arc::new(config))
    }

    #[allow(dead_code)] // Only tests with country rules need the database.
    pub fn geo_transport(&self) -> Transport {
        // Synthetic MMDB. Only 77.88.55/24 (RU, US), 8.8.8/24 (DE, absent)
        // and 8.8.9/24 (absent, FR) have location and registration fields.
        let db = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            db.path(),
            STANDARD.decode(include_str!("country.b64").trim()).unwrap(),
        )
        .unwrap();
        let mut transport = self.transport();
        transport.load_geoip(db.path()).unwrap();
        transport
    }

    pub fn transport(&self) -> Transport {
        Transport::from_pem(self.pem.as_bytes()).unwrap()
    }
}

pub async fn within<F: Future>(f: F) -> F::Output {
    timeout(Duration::from_secs(5), f)
        .await
        .expect("fixture timed out")
}

pub async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

pub async fn pair() -> (TcpStream, TcpStream) {
    let l = listener().await;
    let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
    (c, l.accept().await.unwrap().0)
}

pub async fn head(io: &mut (impl AsyncRead + Unpin)) -> String {
    let mut bytes = vec![];
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 32768);
        bytes.push(io.read_u8().await.unwrap());
    }
    String::from_utf8(bytes).unwrap()
}

pub fn authenticated(headers: &str) -> bool {
    let mut values = headers.lines().filter_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim())
    });
    values.next() == Some("Basic Zml4dHVyZTpmaXh0dXJlLXBhc3M=") && values.next().is_none()
}

pub struct Fixture {
    pub ca: Ca,
    pub entry: Arc<Entry>,
    pub frontend: Frontend,
    pub upstream: TcpListener,
    pub direct: TcpListener,
}

impl Fixture {
    pub async fn new() -> Self {
        let upstream = listener().await;
        let port = upstream.local_addr().unwrap().port();
        Self {
            ca: Ca::new(),
            entry: Arc::new(Entry {
                dns: Default::default(),
                name: "test".into(),
                uri: format!("https://fixture:fixture%2Dpass@localhost:{port}"),
            }),
            frontend: Frontend::new(),
            upstream,
            direct: listener().await,
        }
    }

    pub async fn session(&self) -> (TcpStream, JoinHandle<()>) {
        let (client, socket) = pair().await;
        let session = self
            .frontend
            .admit(socket, self.entry.clone(), self.ca.transport())
            .unwrap();
        (client, tokio::spawn(session))
    }

    pub async fn proxy(&self) -> TlsStream<TcpStream> {
        let (socket, _) = self.upstream.accept().await.unwrap();
        let tls = self.ca.server("localhost").accept(socket).await.unwrap();
        assert_eq!(tls.get_ref().1.server_name(), Some("localhost"));
        tls
    }

    pub fn connect(&self) -> String {
        let addr = self.direct.local_addr().unwrap();
        format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\nProxy-Authorization: Basic client-secret\r\n\r\n")
    }

    pub async fn no_extra_connections(&self) {
        tokio::select! {
            _ = self.direct.accept() => panic!("origin contacted directly"),
            _ = self.upstream.accept() => panic!("unexpected upstream connection"),
            _ = tokio::time::sleep(Duration::from_millis(30)) => {}
        }
    }
}
