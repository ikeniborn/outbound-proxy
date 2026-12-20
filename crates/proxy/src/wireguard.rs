//! Local administration of the optional WireGuard service.

use crate::{
    internet::Failure,
    operations::{Action, Owner},
    vpn::CheckRoute,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use gateway_api::{control, Ack, Change, Control, Mutation, Rejection, Status};
use serde_json::{json, Value};
use std::{collections::HashSet, future::Future, io, net::Ipv4Addr, time::Duration};
use tokio::{
    sync::Semaphore,
    time::{timeout, timeout_at, Instant},
};

fn name_valid(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= 64
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

// The gateway owns cryptographic verification, uniqueness and assignment.
fn public_valid(public: &str) -> bool {
    let mut bytes = [0; 32];
    public.len() == 44
        && STANDARD.decode_slice(public, &mut bytes) == Ok(32)
        && bytes != [0; 32]
        && bytes[31] < 128
}

pub(crate) fn parse(body: &[u8]) -> Option<Change> {
    let change: Change = crate::strict_json(body)?;
    let valid = match &change.action {
        Mutation::Gateway { .. } => true,
        Mutation::Add { name, public } => name_valid(name) && public_valid(public),
        Mutation::Rekey { id, public } => *id != 0 && public_valid(public),
        Mutation::Limits { id, limits } => *id != 0 && limits.valid(),
        Mutation::Delete { id } | Mutation::Enable { id, .. } => *id != 0,
    };
    valid.then_some(change)
}

fn valid_status(status: &Status) -> bool {
    let ip = status.endpoint.ip();
    if status.endpoint.port() == 0
        || ip.octets()[0] == 0
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || status.dns.octets() != [10, 83, 0, 1]
        || !public_valid(&status.server_public)
    {
        return false;
    }
    let mut names = HashSet::new();
    let mut addresses = HashSet::new();
    let mut previous = 0;
    for device in &status.devices {
        if device.id <= previous
            || !device.limits.valid()
            || device.key_fingerprint.len() != 44
            || STANDARD.decode_slice(&device.key_fingerprint, &mut [0; 32]) != Ok(32)
            || device.id > status.revision
            || !name_valid(&device.name)
            || device.name.trim() != device.name
            || !names.insert(device.name.to_lowercase())
            || !matches!(device.ipv4.octets(), [10, 83, 0, 2..=254])
            || !addresses.insert(device.ipv4)
            || device.ipv6.octets()[0] != 0xfd
            || device.ipv6.octets()[15] != device.ipv4.octets()[3]
        {
            return false;
        }
        previous = device.id;
    }
    true
}

fn matches_change(change: &Change, status: &Status, id: Option<u64>) -> bool {
    if Some(status.revision) != change.revision.checked_add(1) {
        return false;
    }
    let device = status.devices.iter().find(|d| Some(d.id) == id);
    match &change.action {
        Mutation::Gateway { enabled } => id.is_none() && status.enabled == *enabled,
        Mutation::Add { name, .. } => device.is_some_and(|d| d.enabled && d.name == name.trim()),
        Mutation::Enable {
            id: target,
            enabled,
        } => id == Some(*target) && device.is_some_and(|d| d.enabled == *enabled),
        Mutation::Limits { id: target, limits } => {
            id == Some(*target) && device.is_some_and(|d| d.limits == *limits)
        }
        Mutation::Rekey { id: target, .. } => id == Some(*target) && device.is_some(),
        Mutation::Delete { id: target } => id == Some(*target) && device.is_none(),
    }
}

async fn exchange(
    slots: &Semaphore,
    request: &Control,
    reply: impl Future<Output = io::Result<Ack>>,
) -> Result<(Status, Option<u64>), Rejection> {
    let unavailable = Rejection::Unavailable;
    let _permit = slots.try_acquire().map_err(|_| unavailable)?;
    // A lost reply can follow a durable write. Never repeat the request.
    let ack = timeout(Duration::from_secs(3), reply)
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(unavailable)?;
    match (request, ack) {
        (_, Ack::Rejected(reason)) => Err(reason),
        (Control::Status { instance: None }, Ack::Status(status)) if valid_status(&status) => {
            Ok((status, None))
        }
        (Control::Change(change), Ack::Changed { status, id })
            if valid_status(&status) && matches_change(change, &status, id) =>
        {
            Ok((status, id))
        }
        _ => Err(unavailable),
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternetCheck {
    pub route_id: String,
    pub revision: u64,
}

async fn bounded_check(
    slot: &Semaphore,
    expiry: Instant,
    work: impl Future<Output = (u16, Value)>,
) -> (u16, Value) {
    let start = Instant::now();
    if expiry <= start {
        return (403, json!({"error":"Request rejected."}));
    }
    let Ok(_permit) = slot.try_acquire() else {
        return (429, json!({"error":"Internet check already running."}));
    };
    let deadline = expiry.min(start + Duration::from_secs(15));
    // Tokio polls the work first, including when the timer is already ready.
    match timeout_at(deadline, work).await {
        Ok(reply) if Instant::now() < deadline => reply,
        _ if deadline == expiry => (403, json!({"error":"Request rejected."})),
        _ => (504, json!({"error":"Internet check timed out."})),
    }
}

const STATUS: Control = Control::Status { instance: None };

pub(crate) async fn check(
    owner: &Owner,
    gateway_slots: &Semaphore,
    check_slot: &Semaphore,
    command: InternetCheck,
    expiry: Instant,
) -> (u16, Value) {
    bounded_check(check_slot, expiry, async {
        if !owner.vpn_installed() {
            return (503, json!({"error":"WireGuard service unavailable."}));
        }
        observe(
            command,
            gateway_slots,
            || control(&STATUS),
            || async { owner.run(Action::Status).await.ok()?.vpn },
            |route| async move { crate::internet::probe(&route).await },
        )
        .await
    })
    .await
}

async fn observe<S, R, P>(
    command: InternetCheck,
    slots: &Semaphore,
    mut status: impl FnMut() -> S,
    mut snapshot: impl FnMut() -> R,
    probe: impl FnOnce(CheckRoute) -> P,
) -> (u16, Value)
where
    S: Future<Output = io::Result<Ack>>,
    R: Future<Output = Option<CheckRoute>>,
    P: Future<Output = Result<Ipv4Addr, Failure>>,
{
    let start = Instant::now();
    let changed = || (409, json!({"error":"Route changed."}));
    let unavailable = || (503, json!({"error":"WireGuard forwarding unavailable."}));
    let mut current = async || {
        // The catalog read can block. Read gateway status last and check the route watch after IPC.
        let route = snapshot().await.ok_or_else(unavailable)?;
        let (gateway, _) = exchange(slots, &STATUS, status())
            .await
            .map_err(|_| unavailable())?;
        if gateway.revision != command.revision
            || route.id != command.route_id
            || !matches!(route.paused.has_changed(), Ok(false))
        {
            return Err(changed());
        }
        if !gateway.enabled {
            return Err(unavailable());
        }
        Ok(route)
    };
    let route = match current().await {
        Ok(route) => route,
        Err(reply) => return reply,
    };
    let mut retired = route.paused.clone();
    let upstream = route.entry.name.clone();
    let split = route.entry.dns.mode == gateway_api::DnsMode::Split;
    let outcome = tokio::select! {
        biased;
        _ = retired.changed() => return changed(),
        result = async {
            let result = probe(route).await;
            current().await?;
            Ok(result)
        } => match result {
            Ok(outcome) => outcome,
            Err(reply) => return reply,
        },
    };
    // The route can retire during the final poll of the status future.
    if !matches!(retired.has_changed(), Ok(false)) {
        return changed();
    }
    let mut body = json!({
        "route_id": command.route_id,
        "revision": command.revision,
        "upstream": upstream,
        "elapsed_ms": start.elapsed().as_millis(),
    });
    if split {
        let (ordinary, smart) = match &outcome {
            Err(Failure::Groups { ordinary, smart }) => (*ordinary, *smart),
            Err(Failure::Dns) => (false, false),
            _ => (true, true),
        };
        body["groups"] = json!({"ordinary":ordinary, "smart":smart});
    }
    body["result"] = match outcome {
        Ok(ip) => {
            body["exit_ip"] = json!(ip);
            json!("passed")
        }
        Err(Failure::Dns | Failure::Groups { .. }) => json!("dns"),
        Err(Failure::Https) => json!("https"),
        Err(Failure::ExitIp) => json!("exit_ip"),
    };
    (200, body)
}

pub(crate) async fn gateway_enabled() -> Result<bool, crate::Error> {
    let request = Control::Status { instance: None };
    match timeout(Duration::from_secs(3), control(&request)).await {
        Ok(Ok(Ack::Status(status))) if valid_status(&status) => Ok(status.enabled),
        _ => Err(crate::Error::GatewayUnavailable),
    }
}

pub(crate) async fn request(
    owner: &Owner,
    slots: &Semaphore,
    operation: Control,
    expiry: Instant,
) -> (u16, Value) {
    let installed = owner.vpn_installed();
    // Serialize the enable check and control write against operations that
    // could remove the last usable route. Never hold the catalog lock over IPC.
    let change = if installed
        && matches!(
            operation,
            Control::Change(Change {
                action: Mutation::Gateway { .. },
                ..
            })
        ) {
        let Ok(guard) = timeout_at(expiry, owner.vpn_transition()).await else {
            return (403, json!({"error":"Request rejected."}));
        };
        if matches!(
            operation,
            Control::Change(Change {
                action: Mutation::Gateway { enabled: true },
                ..
            })
        ) {
            let Ok(view) = owner.run(Action::Status).await else {
                return (
                    503,
                    json!({"error":"Routing settings unavailable. Check recovery status."}),
                );
            };
            if !view.profile_ready() {
                return (
                    409,
                    json!({"error":"Enable domain rules and configure a profile with a domain and an upstream first."}),
                );
            }
        }
        if Instant::now() >= expiry {
            return (403, json!({"error":"Request rejected."}));
        }
        Some(guard)
    } else {
        None
    };
    let result = if installed {
        exchange(slots, &operation, control(&operation)).await
    } else {
        Err(Rejection::Unavailable)
    };
    drop(change);
    // Read the committed route after IPC. No inventory query or catalog lock spans the call.
    let view = owner.run(Action::Status).await.ok();
    let remaining = expiry.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return (403, json!({"error":"Request rejected."}));
    }
    let route_id = view
        .as_ref()
        .and_then(|v| v.vpn.as_ref())
        .map(|r| r.id.clone());
    let forwarding = route_id.is_some();
    let mut body = json!({
        "installed": installed,
        "available": result.is_ok(),
        "forwarding": forwarding,
        "route_id": route_id,
        "profile_ready": view.as_ref().is_some_and(|v|v.profile_ready()),
        "dns_settings": view.as_ref().map(|v| &v.dns),
        "selected": view.and_then(|v| v.selected),
        "session_remaining_secs": remaining.as_secs(),
        "status": null,
    });
    match result {
        Ok((status, id)) => {
            body["status"] = json!(status);
            if let Some(id) = id {
                body["id"] = json!(id);
            }
            (200, body)
        }
        Err(Rejection::Invalid) => (400, json!({"error":"Invalid WireGuard change."})),
        Err(Rejection::Conflict) => (
            409,
            json!({"error":"WireGuard settings changed. Refresh and try again."}),
        ),
        Err(Rejection::Denied) => (403, json!({"error":"Request rejected."})),
        Err(Rejection::Unavailable)
            if !installed && matches!(operation, Control::Status { .. }) =>
        {
            (200, body)
        }
        Err(Rejection::Unavailable) => {
            body["error"] = json!("WireGuard service unavailable.");
            (503, body)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use gateway_api::{read_frame, write_frame, Device};
    use std::time::Duration;
    use tokio::{io::AsyncWriteExt, net::UnixStream};

    pub(super) fn status() -> Status {
        Status {
            revision: 2,
            enabled: false,
            server_public: STANDARD.encode([13; 32]),
            dns: "10.83.0.1".parse().unwrap(),
            endpoint: "192.0.2.1:51821".parse().unwrap(),
            devices: vec![Device {
                id: 1,
                name: "phone".into(),
                key_fingerprint: STANDARD.encode([22; 32]),
                limits: gateway_api::Limits::default(),
                ipv4: "10.83.0.2".parse().unwrap(),
                ipv6: "fd0d:d0d:d0d::2".parse().unwrap(),
                enabled: true,
                handshake_age_secs: None,
                rx_bytes: 0,
                tx_bytes: 0,
            }],
        }
    }

    const GET: Control = Control::Status { instance: None };

    async fn send(request: &Control, ack: Ack) -> Result<(Status, Option<u64>), Rejection> {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        write_frame(&mut server, &ack).await.unwrap();
        exchange(&Semaphore::new(1), request, read_frame(&mut client)).await
    }

    #[tokio::test]
    async fn disabled_and_running_status_are_public_and_distinct_from_a_change() {
        for enabled in [false, true] {
            let mut state = status();
            state.enabled = enabled;
            if enabled {
                state.devices[0].handshake_age_secs = Some(42);
                state.devices[0].tx_bytes = 50;
            }
            assert_eq!(
                send(&GET, Ack::Status(state.clone())).await,
                Ok((state, None))
            );
        }
        let ack = Ack::Changed {
            status: status(),
            id: Some(1),
        };
        assert_eq!(send(&GET, ack.clone()).await, Err(Rejection::Unavailable));
        let public = STANDARD.encode([14; 32]);
        for action in [
            Mutation::Add {
                name: "phone".into(),
                public: public.clone(),
            },
            Mutation::Rekey {
                id: 1,
                public: public.clone(),
            },
            Mutation::Enable {
                id: 1,
                enabled: true,
            },
        ] {
            let change = Control::Change(Change {
                revision: 1,
                action,
            });
            let result = send(&change, ack.clone()).await;
            assert_eq!(result, Ok((status(), Some(1))));
            let body = serde_json::to_string(&result.unwrap().0).unwrap();
            assert!(
                !body.contains(&public) && !body.contains("instance") && !body.contains("private")
            );
            assert_eq!(
                send(&change, Ack::Status(status())).await,
                Err(Rejection::Unavailable)
            );
            for invalid in [
                Ack::Changed {
                    status: status(),
                    id: Some(2),
                },
                Ack::Changed {
                    status: Status {
                        revision: 1,
                        ..status()
                    },
                    id: Some(1),
                },
            ] {
                assert_eq!(send(&change, invalid).await, Err(Rejection::Unavailable));
            }
            for reason in [
                Rejection::Conflict,
                Rejection::Invalid,
                Rejection::Unavailable,
                Rejection::Denied,
            ] {
                assert_eq!(send(&change, Ack::Rejected(reason)).await, Err(reason));
            }
        }
    }

    #[tokio::test]
    async fn limits_acknowledge_only_the_requested_peer_rates() {
        let limits = gateway_api::Limits {
            download_mbps: 25,
            upload_mbps: 0,
        };
        let request = Control::Change(Change {
            revision: 1,
            action: Mutation::Limits { id: 1, limits },
        });
        let mut reply = status();
        let ack = |s: &Status| Ack::Changed {
            status: s.clone(),
            id: Some(1),
        };
        assert_eq!(
            send(&request, ack(&reply)).await,
            Err(Rejection::Unavailable)
        );
        reply.devices[0].limits = limits;
        assert_eq!(
            send(&request, ack(&reply)).await,
            Ok((reply.clone(), Some(1)))
        );
        reply.devices[0].limits.upload_mbps = 10_001;
        assert_eq!(
            send(&GET, Ack::Status(reply.clone())).await,
            Err(Rejection::Unavailable)
        );
        reply.devices[0].limits = limits;
        reply.devices[0].key_fingerprint = "invalid".into();
        assert_eq!(
            send(&request, ack(&reply)).await,
            Err(Rejection::Unavailable)
        );
    }

    #[tokio::test]
    async fn bad_public_fields_are_never_forwarded_to_a_profile() {
        for mutate in [
            (|s: &mut Status| s.server_public = "malformed".into()) as fn(&mut Status),
            |s| s.dns = "127.0.0.1".parse().unwrap(),
            |s| s.endpoint.set_port(0),
            |s| s.devices[0].ipv4 = "127.0.0.1".parse().unwrap(),
            |s| s.devices[0].ipv6 = "::1".parse().unwrap(),
            |s| s.devices[0].name = "bad\nname".into(),
            |s| s.devices.push(s.devices[0].clone()),
        ] {
            let mut state = status();
            mutate(&mut state);
            assert_eq!(
                send(&GET, Ack::Status(state)).await,
                Err(Rejection::Unavailable)
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_lost_reply_version_mismatch_and_busy_control_recover() {
        let slots = Semaphore::new(1);
        let change = Control::Change(Change {
            revision: 1,
            action: Mutation::Gateway { enabled: false },
        });
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let slow = exchange(&slots, &change, read_frame(&mut client));
        let concurrent = async {
            tokio::task::yield_now().await;
            assert_eq!(
                exchange(&slots, &GET, async { panic!("sent while busy") }).await,
                Err(Rejection::Unavailable)
            );
        };
        let start = tokio::time::Instant::now();
        let (result, ()) = tokio::join!(slow, concurrent);
        assert_eq!(result, Err(Rejection::Unavailable));
        assert!(start.elapsed() <= Duration::from_secs(4));
        let wrong =
            serde_json::to_vec(&serde_json::json!({"version":2,"message":Ack::Status(status())}))
                .unwrap();
        server.write_u32(wrong.len() as u32).await.unwrap();
        server.write_all(&wrong).await.unwrap();
        assert_eq!(
            exchange(&slots, &GET, read_frame(&mut client)).await,
            Err(Rejection::Unavailable)
        );
        drop(server);
        assert_eq!(
            exchange(&slots, &change, read_frame(&mut client)).await,
            Err(Rejection::Unavailable)
        );
        let ack = Ack::Changed {
            status: status(),
            id: None,
        };
        assert_eq!(
            exchange(&slots, &change, async { Ok(ack) }).await,
            Ok((status(), None))
        );
    }
}

#[cfg(test)]
mod check_tests {
    use super::*;
    use crate::catalog::Entry;
    use std::future::{pending, ready};
    use tokio::{sync::watch, time::sleep};

    #[allow(dead_code)]
    mod support {
        use crate as proxy;
        include!("../tests/support/mod.rs");
    }

    const IP: Ipv4Addr = Ipv4Addr::new(11, 22, 33, 44);

    fn command() -> InternetCheck {
        InternetCheck {
            route_id: "7".into(),
            revision: 4,
        }
    }

    fn status() -> Status {
        Status {
            enabled: true,
            revision: 4,
            ..super::tests::status()
        }
    }

    fn route(active: &watch::Sender<()>, id: &str) -> CheckRoute {
        CheckRoute {
            id: id.into(),
            entry: Entry {
                dns: Default::default(),
                name: "first".into(),
                uri: "https://user:secret@localhost:29999".into(),
            }
            .into(),
            paused: active.subscribe(),
            transport: support::Ca::new().transport(),
            policy: gateway_api::Policy::deployment("9.9.9.9:51821".parse().unwrap(), "9.9.9.9/32")
                .unwrap(),
        }
    }

    fn error_only(reply: (u16, Value), code: u16) {
        let (actual, body) = reply;
        assert_eq!(actual, code);
        assert_eq!(body.as_object().unwrap().len(), 1);
        assert!(body["error"].is_string());
        for private in ["11.22.33.44", "secret", "phone", "bad peer"] {
            assert!(!body.to_string().contains(private));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_checks_never_queue_and_deadlines_discard_even_a_ready_ip() {
        let slot = Semaphore::new(1);
        let start = Instant::now();
        let expires = start + Duration::from_secs(30);
        let (reply, ()) = tokio::join!(
            biased;
            bounded_check(&slot, expires, pending()),
            async {
                error_only(bounded_check(&slot, expires, async { panic!("queued") }).await, 429);
                assert_eq!(start.elapsed(), Duration::ZERO);
            }
        );
        error_only(reply, 504);
        assert_eq!(start.elapsed(), Duration::from_secs(15));
        assert_eq!(slot.available_permits(), 1);
        for (seconds, code) in [(2, 403), (30, 504)] {
            let start = Instant::now();
            let expiry = start + Duration::from_secs(seconds);
            let reply = bounded_check(&slot, expiry, async {
                sleep(Duration::from_secs(seconds.min(15))).await;
                (200, json!({"exit_ip":IP}))
            })
            .await;
            error_only(reply, code);
            assert_eq!(start.elapsed(), Duration::from_secs(seconds.min(15)));
            assert_eq!(slot.available_permits(), 1);
        }
        error_only(
            bounded_check(&slot, Instant::now(), async { panic!("expired") }).await,
            403,
        );
    }

    #[tokio::test(start_paused = true)]
    async fn check_returns_only_the_observation_and_includes_both_status_calls_in_elapsed_time() {
        let (active, _) = watch::channel(());
        for (result, stage) in [
            (Ok(IP), "passed"),
            (Err(Failure::Dns), "dns"),
            (Err(Failure::Https), "https"),
            (Err(Failure::ExitIp), "exit_ip"),
        ] {
            let reply = observe(
                command(),
                &Semaphore::new(1),
                async || {
                    sleep(Duration::from_millis(10)).await;
                    Ok(Ack::Status(status()))
                },
                async || Some(route(&active, "7")),
                async |_| {
                    sleep(Duration::from_millis(300)).await;
                    result
                },
            )
            .await;
            let mut expected = json!({
                "route_id":"7", "revision":4, "upstream":"first", "elapsed_ms":320, "result":stage
            });
            if stage == "passed" {
                expected["exit_ip"] = json!("11.22.33.44");
            }
            assert_eq!(reply, (200, expected));
        }
    }

    #[tokio::test]
    async fn stale_or_unavailable_state_blocks_admission_and_discards_late_success() {
        let (active, _) = watch::channel(());
        for before in [true, false] {
            for (ack, id, code) in [
                (
                    Ok(Ack::Status(Status {
                        revision: 5,
                        ..status()
                    })),
                    Some("7"),
                    409,
                ),
                (Ok(Ack::Status(status())), Some("8"), 409),
                (
                    Ok(Ack::Status(Status {
                        enabled: false,
                        ..status()
                    })),
                    Some("7"),
                    503,
                ),
                (Ok(Ack::Status(status())), None, 503),
                (
                    Ok(Ack::Status(Status {
                        server_public: "bad peer".into(),
                        ..status()
                    })),
                    Some("7"),
                    503,
                ),
                (Err(io::Error::other("bad peer")), Some("7"), 503),
            ] {
                let mut statuses = Some(Ok(Ack::Status(status())))
                    .filter(|_| !before)
                    .into_iter()
                    .chain([ack]);
                let mut routes = Some(Some("7")).filter(|_| !before).into_iter().chain([id]);
                let reply = observe(
                    command(),
                    &Semaphore::new(1),
                    || ready(statuses.next().unwrap()),
                    || ready(routes.next().unwrap().map(|id| route(&active, id))),
                    async |_| {
                        assert!(!before, "sent a probe for stale or unavailable state");
                        Ok(IP)
                    },
                )
                .await;
                error_only(reply, code);
            }
        }
    }

    async fn gateway_changes_during_snapshot(
        after_probe: bool,
        revision: u64,
        enabled: bool,
        code: u16,
    ) {
        use std::cell::Cell;

        let (active, _) = watch::channel(());
        let slots = Semaphore::new(1);
        let probed = Cell::new(false);
        let changed = Cell::new(false);
        let reply = observe(
            command(),
            &slots,
            || {
                let mut gateway = status();
                if changed.get() {
                    gateway.revision = revision;
                    gateway.enabled = enabled;
                }
                ready(Ok(Ack::Status(gateway)))
            },
            || async {
                let snapshot = route(&active, "7");
                if probed.get() == after_probe {
                    assert_eq!(slots.available_permits(), 1);
                    tokio::task::yield_now().await;
                    changed.set(true);
                }
                Some(snapshot)
            },
            |_| async {
                assert_eq!(slots.available_permits(), 1);
                probed.set(true);
                Ok(IP)
            },
        )
        .await;
        assert_eq!(
            probed.get(),
            after_probe,
            "probe started after gateway change"
        );
        error_only(reply, code);
        assert_eq!(slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn new_revision_during_snapshot_prevents_probe() {
        gateway_changes_during_snapshot(false, 5, true, 409).await;
    }

    #[tokio::test]
    async fn new_revision_during_final_snapshot_discards_ip() {
        gateway_changes_during_snapshot(true, 5, true, 409).await;
    }

    #[tokio::test]
    async fn disabled_gateway_during_snapshot_prevents_probe() {
        gateway_changes_during_snapshot(false, 4, false, 503).await;
    }

    #[tokio::test]
    async fn disabled_gateway_during_final_snapshot_discards_ip() {
        gateway_changes_during_snapshot(true, 4, false, 503).await;
    }

    #[tokio::test(start_paused = true)]
    async fn retirement_cancels_the_final_status_exchange_and_releases_control() {
        let (active, _) = watch::channel(());
        let mut routes = [route(&active, "7"), route(&active, "7")].into_iter();
        let mut replies = [None, Some(active)].into_iter();
        let slots = Semaphore::new(1);
        let start = Instant::now();
        let reply = observe(
            command(),
            &slots,
            || {
                let retire = replies.next().unwrap();
                async move {
                    if let Some(active) = retire {
                        drop(active);
                        return pending().await;
                    }
                    Ok(Ack::Status(status()))
                }
            },
            || ready(routes.next()),
            async |_| Ok(IP),
        )
        .await;
        error_only(reply, 409);
        assert_eq!(slots.available_permits(), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn retirement_drops_a_stalled_probe_without_blocking_ordinary_control() {
        let (active, _) = watch::channel(());
        let route = route(&active, "7");
        let mut snapshot = Some(route);
        let slots = Semaphore::new(1);
        let slot = Semaphore::new(1);
        let (started, running) = tokio::sync::oneshot::channel();
        let (dropped, receiver) = tokio::sync::oneshot::channel::<()>();
        let start = Instant::now();
        let work = observe(
            command(),
            &slots,
            async || Ok(Ack::Status(status())),
            || ready(snapshot.take()),
            async |_| {
                let _guard = dropped;
                started.send(()).unwrap();
                pending().await
            },
        );
        let (reply, ()) = tokio::join!(
            bounded_check(&slot, start + Duration::from_secs(30), work),
            async {
                running.await.unwrap();
                assert!(
                    exchange(&slots, &Control::Status { instance: None }, async {
                        Ok(Ack::Status(status()))
                    })
                    .await
                    .is_ok()
                );
                drop(active);
            }
        );
        error_only(reply, 409);
        assert!(receiver.await.is_err());
        assert_eq!(slot.available_permits(), 1);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
