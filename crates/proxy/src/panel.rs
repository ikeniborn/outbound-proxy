//! Single-request HTTP/1 connections on the filtered management listener.

use crate::{
    control::{Command, Service},
    health::Monitor,
    operations::Action,
    transport::HEAD_LIMIT,
    wireguard,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use gateway_api::Control;
use httparse::Header;
use hyper::StatusCode;
use serde::{
    de::{MapAccess, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::json;
use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Semaphore,
    task::AbortHandle,
    time::{timeout, Instant},
};
use zeroize::Zeroizing;

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_TTL: u64 = 1800;
const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

pub fn body_size(value: &str) -> Option<usize> {
    if value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|n| (1..=16384).contains(n))
}

struct Session {
    id: String,
    csrf: String,
    expiry: Instant,
}

fn token() -> Option<String> {
    let mut random = [0; 32];
    getrandom::fill(&mut random).ok()?;
    Some(URL_SAFE_NO_PAD.encode(random))
}

#[derive(Clone)]
pub struct Panel {
    service: Service,
    monitor: Monitor,
    worker: AbortHandle,
    sessions: Arc<Mutex<VecDeque<Session>>>,
    gateway: Arc<Semaphore>,
    internet: Arc<Semaphore>,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct MemberRequest {
    name: String,
    generation: String,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct ClearAnalytics {
    clear: bool,
}

enum Request {
    Access(Option<crate::password::Edit>, Instant),
    Analytics { clear: bool, expiry: Instant },
    Clients(Instant),
    Connections(Instant),
    Traffic { docker: bool, expiry: Instant },
    Quality { details: bool, expiry: Instant },
    RevealUri(MemberRequest, Instant),
    CompareDns(MemberRequest, Instant),
    Asset(&'static str, String),
    Session,
    Health,
    Check(Option<String>),
    Run(Action),
    WireGuard(Control, Instant),
    Internet(wireguard::InternetCheck, Instant),
    ProfileCheck(crate::internet::ProfileCheck, Instant),
    ProfileHealth(crate::internet::ProfileCheck, Instant),
    Routing(Option<Box<crate::operations::RoutingEdit>>, Instant),
    Dns(Box<crate::operations::DnsEdit>, Instant),
}

struct Reply {
    status: u16,
    mime: &'static str,
    extra_header: String,
    body: String,
}

impl Reply {
    fn json(status: u16, value: impl serde::Serialize) -> Self {
        Self {
            status,
            mime: "application/json",
            extra_header: String::new(),
            body: serde_json::to_string(&value).expect("serializable panel response"),
        }
    }

    fn error(status: u16, message: &str) -> Self {
        Self::json(status, json!({"error":message}))
    }

    async fn send(self, stream: &mut TcpStream) {
        let status = StatusCode::from_u16(self.status).unwrap();
        let body = Zeroizing::new(self.body);
        let reply = Zeroizing::new(format!(
            "HTTP/1.1 {status}\r\nContent-Type: {}\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n\
             Content-Security-Policy: {POLICY}\r\nConnection: close\r\n{}\r\n{}",
            self.mime, body.len(), self.extra_header, body.as_str()
        ));
        let _ = timeout(IO_TIMEOUT, stream.write_all(reply.as_bytes())).await;
    }
}

fn one<'a>(headers: &[Header<'a>], key: &str) -> Option<&'a str> {
    let mut fields = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(key));
    let value = std::str::from_utf8(fields.next()?.value).ok()?;
    fields.next().is_none().then_some(value)
}

impl Panel {
    pub fn new(service: Service, monitor: Monitor, worker: AbortHandle) -> Self {
        Self {
            service,
            monitor,
            worker,
            sessions: Arc::default(),
            gateway: Arc::new(Semaphore::new(8)),
            internet: Arc::new(Semaphore::new(1)),
        }
    }

    fn login(&self) -> Option<Reply> {
        let id = token()?;
        let csrf = token()?;
        let mut reply = Reply::json(200, json!({"csrf":csrf}));
        reply.extra_header = format!("Set-Cookie: outbound_proxy_18890={id}; Path=/api/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}\r\n");
        let mut sessions = self.sessions.lock().ok()?;
        let now = Instant::now();
        sessions.retain(|session| session.expiry > now);
        if sessions.len() == 256 {
            sessions.pop_front();
        }
        sessions.push_back(Session {
            id,
            csrf,
            expiry: now + Duration::from_secs(SESSION_TTL),
        });
        Some(reply)
    }

    fn authenticate(&self, headers: &[Header<'_>]) -> Result<Instant, u16> {
        let token = one(headers, "X-CSRF-Token").ok_or(403u16)?;
        let mut session = None;
        for cookie in headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("Cookie"))
        {
            for item in std::str::from_utf8(cookie.value)
                .map_err(|_| 403u16)?
                .split(';')
            {
                let (name, value) = item.trim().split_once('=').unwrap_or((item.trim(), ""));
                if name == "outbound_proxy_18890" && session.replace(value).is_some() {
                    return Err(403);
                }
            }
        }
        let id = session.ok_or(403u16)?;
        let sessions = self.sessions.lock().map_err(|_| 403u16)?;
        let now = Instant::now();
        if let Some(session) = sessions.iter().find(|s| {
            s.expiry > now
                && bool::from(
                    id.as_bytes().ct_eq(s.id.as_bytes())
                        & token.as_bytes().ct_eq(s.csrf.as_bytes()),
                )
        }) {
            return Ok(session.expiry);
        }
        Err(403)
    }

    fn get(&self, path: &str, headers: &[Header<'_>]) -> Result<Request, u16> {
        match path {
            "/" => Ok(Request::Asset(
                "text/html; charset=utf-8",
                include_str!("../../../scripts/outbound_proxy/web/index.html")
                    .replace("<body>", r#"<body data-local-session="true">"#)
                    .replace(r#"id="login" class="#, r#"id="login" hidden class="#),
            )),
            "/style.css" => Ok(Request::Asset(
                "text/css; charset=utf-8",
                include_str!("../../../scripts/outbound_proxy/web/style.css").into(),
            )),
            "/language.js" => Ok(Request::Asset(
                "text/javascript; charset=utf-8",
                include_str!("../../../scripts/outbound_proxy/web/language.js").into(),
            )),
            "/app.js" => Ok(Request::Asset(
                "text/javascript; charset=utf-8",
                include_str!("../../../scripts/outbound_proxy/web/app.js").into(),
            )),
            "/wireguard.js" => Ok(Request::Asset(
                "text/javascript; charset=utf-8",
                include_str!("../../../scripts/outbound_proxy/web/wireguard.js").into(),
            )),
            "/qrcodegen.js" => Ok(Request::Asset(
                "text/javascript; charset=utf-8",
                include_str!("../../../scripts/outbound_proxy/web/qrcodegen.js").into(),
            )),
            "/api/proxy/connections" => Ok(Request::Connections(self.authenticate(headers)?)),
            "/api/analytics/clients" => Ok(Request::Clients(self.authenticate(headers)?)),
            "/api/proxy/traffic" | "/api/docker/traffic" => Ok(Request::Traffic {
                docker: path == "/api/docker/traffic",
                expiry: self.authenticate(headers)?,
            }),
            "/api/access" => Ok(Request::Access(None, self.authenticate(headers)?)),
            "/api/quality" | "/api/quality/details" => Ok(Request::Quality {
                details: path == "/api/quality/details",
                expiry: self.authenticate(headers)?,
            }),
            "/api/analytics" => Ok(Request::Analytics {
                clear: false,
                expiry: self.authenticate(headers)?,
            }),
            "/api/routing" => Ok(Request::Routing(None, self.authenticate(headers)?)),
            "/api/state" => {
                self.authenticate(headers)?;
                Ok(Request::Run(Action::Status))
            }
            "/api/wireguard" => Ok(Request::WireGuard(
                Control::Status { instance: None },
                self.authenticate(headers)?,
            )),
            "/api/health" => {
                self.authenticate(headers)?;
                Ok(Request::Health)
            }
            _ => Err(404),
        }
    }

    async fn read(&self, stream: &mut TcpStream) -> Result<Request, u16> {
        let mut input = BufReader::new(stream);
        let mut head = Vec::new();
        let mut limited = (&mut input).take(HEAD_LIMIT as u64);
        loop {
            let count = limited
                .read_until(b'\n', &mut head)
                .await
                .map_err(|_| 400u16)?;
            if count < 2 || !head.ends_with(b"\r\n") {
                return Err(400);
            }
            if count == 2 {
                break;
            }
        }
        // Keep all original fields, including identical Content-Length lines.
        let mut fields = [httparse::EMPTY_HEADER; 100];
        let mut request = httparse::Request::new(&mut fields);
        if !request.parse(&head).is_ok_and(|s| s.is_complete()) {
            return Err(400);
        }
        let headers = request.headers;
        // httparse removes trailing spaces and tabs. The panel strips only
        // the whitespace after the colon and compares the remaining bytes.
        let lines = head.split(|&byte| byte == b'\n').skip(1);
        for (field, line) in headers.iter_mut().zip(lines) {
            field.value = line
                .get(field.name.len() + 1..)
                .and_then(|value| value.strip_suffix(b"\r"))
                .ok_or(400u16)?
                .trim_ascii_start();
        }
        if one(headers, "Host") != Some("127.0.0.1:18890") {
            return Err(403);
        }
        if headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("Transfer-Encoding"))
        {
            return Err(400);
        }
        let path = request.path.ok_or(400u16)?;
        match request.method {
            Some("GET") => return self.get(path, headers),
            Some("POST") => {}
            _ => return Err(501),
        }
        if one(headers, "Origin") != Some("http://127.0.0.1:18890") {
            return Err(403);
        }
        match path {
            "/api/session" => {}
            "/api/routing"
            | "/api/access"
            | "/api/routing/dns"
            | "/api/routing/check"
            | "/api/routing/health"
            | "/api/analytics"
            | "/api/upstream/uri"
            | "/api/action"
            | "/api/wireguard"
            | "/api/wireguard/check"
            | "/api/wireguard/dns" => {
                self.authenticate(headers)?;
            }
            _ => return Err(404),
        }
        if one(headers, "Content-Type") != Some("application/json") {
            return Err(400);
        }
        let length = one(headers, "Content-Length").ok_or(400u16)?;
        // A full edit carries both domain lists per profile, providers and member names.
        let size = if path == "/api/routing"
            && length.len() <= 7
            && length.bytes().all(|b| b.is_ascii_digit())
        {
            length
                .parse()
                .ok()
                .filter(|n| (1..=1024 * 1024).contains(n))
        } else {
            body_size(length)
        }
        .ok_or(400u16)?;
        let mut body = Zeroizing::new(vec![0; size]);
        input.read_exact(&mut body).await.map_err(|_| 400u16)?;
        if path == "/api/session" {
            return match serde_json::from_slice::<SessionBody>(&body) {
                Ok(SessionBody::Empty) => Ok(Request::Session),
                Ok(SessionBody::Extra) => Err(403),
                _ => Err(400),
            };
        }
        // A slow body can outlive a session or its place in the cache.
        let expiry = self.authenticate(headers)?;
        if path == "/api/access" {
            return Ok(Request::Access(
                Some(crate::strict_json(&body).ok_or(400u16)?),
                expiry,
            ));
        }
        if path == "/api/analytics" {
            let action: ClearAnalytics = crate::strict_json(&body).ok_or(400u16)?;
            if !action.clear {
                return Err(400);
            }
            return Ok(Request::Analytics {
                clear: true,
                expiry,
            });
        }
        if path == "/api/routing/dns" {
            return Ok(Request::CompareDns(
                crate::strict_json(&body).ok_or(400u16)?,
                expiry,
            ));
        }
        if path == "/api/upstream/uri" {
            return Ok(Request::RevealUri(
                crate::strict_json(&body).ok_or(400u16)?,
                expiry,
            ));
        }
        if path == "/api/routing" {
            return Ok(Request::Routing(
                Some(crate::strict_json(&body).ok_or(400u16)?),
                expiry,
            ));
        }
        if path == "/api/wireguard/dns" {
            return Ok(Request::Dns(
                crate::strict_json(&body).ok_or(400u16)?,
                expiry,
            ));
        }
        if matches!(path, "/api/routing/check" | "/api/routing/health") {
            let check: crate::internet::ProfileCheck = crate::strict_json(&body).ok_or(400u16)?;
            if check.profile.is_empty() || check.generation.is_empty() {
                return Err(400);
            }
            if path == "/api/routing/health" {
                return Ok(Request::ProfileHealth(check, expiry));
            }
            return Ok(Request::ProfileCheck(check, expiry));
        }
        if path == "/api/wireguard/check" {
            let check: wireguard::InternetCheck = crate::strict_json(&body).ok_or(400u16)?;
            if check.route_id.is_empty() {
                return Err(400);
            }
            return Ok(Request::Internet(check, expiry));
        }
        if path == "/api/wireguard" {
            let change = wireguard::parse(&body).ok_or(400u16)?;
            return Ok(Request::WireGuard(Control::Change(change), expiry));
        }
        Ok(match Command::parse_json(&body, true).ok_or(400u16)? {
            Command::CheckAll {} => Request::Check(None),
            Command::Check { name } => Request::Check(Some(name)),
            command => Request::Run(command.operation()),
        })
    }

    async fn respond(&self, request: Request) -> Reply {
        match request {
            Request::Asset(mime, body) => Reply {
                status: 200,
                mime,
                body,
                extra_header: String::new(),
            },
            Request::Session => self
                .login()
                .unwrap_or_else(|| Reply::error(503, "Browser authorization is unavailable.")),
            Request::Health | Request::Check(_) | Request::ProfileHealth(..)
                if self.worker.is_finished() =>
            {
                Reply::error(503, "Upstream measurements unavailable.")
            }
            Request::Health => Reply::json(200, self.service.owner.health(&self.monitor)),
            Request::Check(name) => match self.monitor.request(name.as_deref()) {
                Ok(()) => Reply::json(202, json!({"checking":true})),
                Err(error) => Reply::error(409, &error.to_string()),
            },
            Request::Connections(expiry) => {
                if Instant::now() >= expiry {
                    return Reply::error(403, "Request rejected.");
                }
                Reply::json(200, self.service.owner.connections())
            }
            Request::Traffic { docker, expiry } => {
                if Instant::now() >= expiry {
                    return Reply::error(403, "Request rejected.");
                }
                if docker {
                    let report = self.service.owner.docker_report().await;
                    if Instant::now() >= expiry {
                        return Reply::error(403, "Request rejected.");
                    }
                    Reply::json(200, report)
                } else {
                    Reply::json(200, &self.service.owner.analytics().proxy_traffic)
                }
            }
            Request::Clients(expiry) => {
                if Instant::now() >= expiry {
                    return Reply::error(403, "Request rejected.");
                }
                let rows = self
                    .service
                    .owner
                    .client_report(self.service.inventory.as_ref())
                    .await;
                if Instant::now() >= expiry {
                    return Reply::error(403, "Request rejected.");
                }
                Reply::json(200, rows)
            }
            Request::Access(edit, expiry) => {
                if Instant::now() >= expiry {
                    return Reply::error(403, "Request rejected.");
                }
                let users = self.service.owner.passwords();
                let Some(accounts) = users.filter(|users| users.writable()) else {
                    if edit.is_some() {
                        return Reply::error(409, "Password management is disabled.");
                    }
                    return Reply::json(
                        200,
                        json!({"mode":if users.is_some() {"external"} else {"off"}}),
                    );
                };
                match accounts.administer(edit, expiry).await {
                    _ if Instant::now() >= expiry => Reply::error(403, "Request rejected."),
                    Ok((view, password)) => {
                        #[derive(serde::Serialize)]
                        struct AccessResponse<'a> {
                            #[serde(flatten)]
                            view: &'a crate::password::View,
                            #[serde(skip_serializing_if = "Option::is_none")]
                            password: Option<&'a str>,
                        }
                        Reply::json(
                            200,
                            AccessResponse {
                                view: &view,
                                password: password.as_ref().map(|s| s.as_str()),
                            },
                        )
                    }
                    Err(crate::Error::Duplicate) => {
                        Reply::error(409, "That login is already in use.")
                    }
                    Err(crate::Error::InvalidGeneration) => {
                        Reply::error(409, "Settings changed. Refresh status and try again.")
                    }
                    Err(crate::Error::InvalidName | crate::Error::InvalidSettings) => {
                        Reply::error(400, "Request rejected.")
                    }
                    Err(crate::Error::Timeout) => {
                        Reply::error(429, "Password verification is busy. Try again shortly.")
                    }
                    Err(crate::Error::Refused) => Reply::error(403, "Request rejected."),
                    Err(_) => Reply::error(503, "Check the private account file before retrying."),
                }
            }
            Request::Quality { details, expiry } => {
                if Instant::now() >= expiry {
                    return Reply::error(403, "Request rejected.");
                }
                let stats = self.service.owner.analytics();
                Reply::json(
                    200,
                    if details {
                        stats.quality.detailed_rows()
                    } else {
                        stats.quality.rows()
                    },
                )
            }
            Request::Analytics { clear, expiry } => {
                if Instant::now() >= expiry {
                    return Reply::error(403, "Request rejected.");
                }
                let stats = self.service.owner.analytics();
                if clear {
                    stats.clear();
                    Reply::json(200, json!({"cleared":true}))
                } else {
                    Reply::json(200, stats.rows())
                }
            }
            Request::RevealUri(query, expiry) => {
                match self
                    .service
                    .owner
                    .saved_uri(query.generation, query.name)
                    .await
                {
                    _ if Instant::now() >= expiry => Reply::error(403, "Request rejected."),
                    Ok(uri) => Reply::json(200, uri.as_str()),
                    Err(crate::Error::InvalidGeneration | crate::Error::UnknownUpstream) => {
                        Reply::error(409, "Settings changed. Refresh status and try again.")
                    }
                    Err(_) => Reply::error(503, "Saved URI unavailable."),
                }
            }
            Request::Routing(None, expiry) => match self.service.owner.run(Action::Status).await {
                _ if Instant::now() >= expiry => Reply::error(403, "Request rejected."),
                Ok(view) if view.routing.is_some() => {
                    let mut data = json!(view.routing);
                    // Bind the rules-off confirmation to the same catalog generation.
                    data["selected"] = json!(view.selected);
                    data["dns_default"] = json!(view
                        .dns
                        .iter()
                        .find(|e| e.upstream.is_some() && e.upstream == view.selected)
                        .map(|e| e.rules.clone())
                        .unwrap_or_default());
                    data["upstreams"] =
                        json!(view.upstreams.iter().map(|u| &u.name).collect::<Vec<_>>());
                    data["errors"] = json!(self.service.owner.routing_errors());
                    let geoip = self.service.owner.geoip_status();
                    data["geoip_source"] = json!(geoip.source);
                    data["geoip_bytes"] = json!(geoip.bytes);
                    data["geoip_epoch"] = json!(geoip.epoch);
                    data["geoip_update"] = json!(geoip.update);
                    data["geoip_reload_failed"] = json!(geoip.failed);
                    data["country_codes"] = json!(gateway_api::country_codes().collect::<Vec<_>>());
                    Reply::json(200, data)
                }
                _ => Reply::error(503, "Routing settings unavailable. Check recovery status."),
            },
            Request::Routing(Some(edit), expiry) => {
                match self.service.owner.configure_routing(*edit, expiry).await {
                    Ok(()) => Reply::json(200, json!({"saved":true})),
                    Err(crate::Error::VpnMustStop) => Reply::json(
                        409,
                        json!({"code":"vpn_active","error":crate::Error::VpnMustStop.to_string()}),
                    ),
                    Err(crate::Error::GatewayUnavailable) => {
                        Reply::error(503, &crate::Error::GatewayUnavailable.to_string())
                    }
                    Err(crate::Error::GeoipUnavailable) => {
                        Reply::error(503, &crate::Error::GeoipUnavailable.to_string())
                    }
                    Err(crate::Error::InvalidDns) => {
                        Reply::error(400, &crate::Error::InvalidDns.to_string())
                    }
                    Err(crate::Error::InvalidSettings) => Reply::error(
                        400,
                        "Check profile names, domains, countries, public subnets and upstream membership. Manual subnets must not overlap.",
                    ),
                    Err(crate::Error::InvalidGeneration) => {
                        Reply::error(409, "Settings changed. Reopen routing profiles.")
                    }
                    Err(_) => {
                        Reply::error(503, "Reopen routing profiles to check the saved settings.")
                    }
                }
            }
            Request::Dns(edit, expiry) => {
                match self.service.owner.configure_dns(*edit, expiry).await {
                    Ok(()) => Reply::json(200, json!({"saved":true})),
                    Err(crate::Error::InvalidSettings) => {
                        Reply::error(400, "Invalid DNS settings or excluded address.")
                    }
                    Err(crate::Error::InvalidGeneration) => {
                        Reply::error(409, "Settings changed. Refresh and try again.")
                    }
                    Err(_) => Reply::error(503, "Check the current DNS settings."),
                }
            }
            Request::ProfileHealth(check, expiry) => {
                match self
                    .service
                    .owner
                    .queue_profile(check, self.monitor.clone(), expiry)
                    .await
                {
                    _ if Instant::now() >= expiry => Reply::error(403, "Request rejected."),
                    Ok(()) => Reply::json(202, json!({"checking": true})),
                    Err(crate::Error::InvalidGeneration | crate::Error::MissingProfile) => {
                        Reply::error(409, "Settings changed. Refresh status and try again.")
                    }
                    Err(_) => Reply::error(503, "Upstream measurements unavailable."),
                }
            }
            Request::CompareDns(query, expiry) => {
                let work = async {
                    let result = self
                        .service
                        .owner
                        .compare_dns(query.generation.clone(), query.name.clone())
                        .await;
                    match result {
                        Ok(results) => (
                            200,
                            json!({
                                "name": query.name,
                                "generation": query.generation,
                                "results": results,
                            }),
                        ),
                        Err(crate::Error::InvalidGeneration | crate::Error::UnknownUpstream) => (
                            409,
                            json!({"error":"Settings changed. Refresh status and try again."}),
                        ),
                        Err(_) => (503, json!({"error":"DNS check unavailable."})),
                    }
                };
                let (code, body) =
                    Box::pin(crate::internet::bounded_check(&self.internet, expiry, work)).await;
                Reply::json(code, body)
            }
            Request::ProfileCheck(check, expiry) => {
                let (code, body) = Box::pin(crate::internet::bounded_check(
                    &self.internet,
                    expiry,
                    crate::internet::check_profile(&self.service.owner, check, expiry),
                ))
                .await;
                Reply::json(code, body)
            }
            Request::Internet(check, expiry) => {
                // Keep the large probe future off the stack of ordinary panel requests.
                let (code, body) = Box::pin(wireguard::check(
                    &self.service.owner,
                    &self.gateway,
                    &self.internet,
                    check,
                    expiry,
                ))
                .await;
                Reply::json(code, body)
            }
            Request::WireGuard(operation, expiry) => {
                let (code, body) =
                    wireguard::request(&self.service.owner, &self.gateway, operation, expiry).await;
                Reply::json(code, body)
            }
            Request::Run(action) => match self.service.run(action).await {
                Ok(view) => {
                    // Preserve the status JSON. Omit the generation during recovery.
                    let mut reply = Reply::json(200, json!(view));
                    if let Some(edit) = view.routing {
                        reply.extra_header =
                            format!("X-Catalog-Generation: {}\r\n", edit.generation);
                    }
                    if view.running {
                        reply.extra_header.push_str(if view.https_running {
                            "X-Proxy-Listeners: HTTP + HTTPS\r\n"
                        } else {
                            "X-Proxy-Listeners: HTTP\r\n"
                        });
                    }
                    reply
                }
                Err(crate::Error::VpnMustStop) => Reply::json(
                    409,
                    json!({"code":"vpn_active","error":crate::Error::VpnMustStop.to_string()}),
                ),
                Err(error) => Reply::error(409, &error.to_string()),
            },
        }
    }

    pub async fn serve(&self, mut stream: TcpStream) {
        let reply = match timeout(IO_TIMEOUT, self.read(&mut stream)).await {
            Ok(Ok(request)) => self.respond(request).await,
            Ok(Err(code)) => Reply::error(code, "Request rejected."),
            Err(_) => Reply::error(400, "Request rejected."),
        };
        reply.send(&mut stream).await;
    }
}

// A valid session body is {}. The existing protocol distinguishes malformed
// input (including nested duplicate keys) from extra authorization fields.
enum SessionBody {
    Empty,
    Extra,
    Other,
}

impl<'de> Deserialize<'de> for SessionBody {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        input.deserialize_any(Self::Other)
    }
}

impl<'de> Visitor<'de> for SessionBody {
    type Value = Self;

    fn expecting(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        out.write_str("JSON without repeated keys")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(serde::de::Error::custom("Duplicate key"));
            }
            map.next_value::<Self>()?;
        }
        Ok(if keys.is_empty() {
            Self::Empty
        } else {
            Self::Extra
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self, A::Error> {
        while seq.next_element::<Self>()?.is_some() {}
        Ok(Self::Other)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(Self::Other)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(Self::Other)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(Self::Other)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(Self::Other)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(Self::Other)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(Self::Other)
    }
}
