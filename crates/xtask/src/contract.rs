//! Compatibility checks for synthetic responses from the pinned Docker edition.
//! Keep raw credentials, cookies and command output out of diagnostics.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::num::NonZeroU16;

pub const BASELINE_IMAGE: &str = "ghcr.io/ikeniborn/outbound-proxy@sha256:37861a4b564322d041ebfb663c75e36dc82bb3ce39340356c9a98ac7eb2c9c3b";
pub const AMD64_MANIFEST: &str =
    "sha256:e7ab6d831f315aa4ecada95739d562aaf48e48c7142f9b34662b98b8d7d85f3a";
pub const AMD64_CONFIG: &str =
    "sha256:f7a0a87f00597a4c59ac5e93248083e47380f24ca8bb54310ab5ef6f77341d1b";

/// The local ID depends on the image store. Check both immutable descriptors.
pub fn baseline_amd64(local_id: &str, manifest: &str, config: &str) -> bool {
    manifest == AMD64_MANIFEST
        && config == AMD64_CONFIG
        && matches!(local_id, AMD64_MANIFEST | AMD64_CONFIG)
}

pub const CLI_HELP: &str = r#"usage: outbound-proxy [-h]
                      {status,list,enable,disable,recover,tick,ui,add,update,use,remove,check,port,docker,failover}
                      ...

positional arguments:
  {status,list,enable,disable,recover,tick,ui,add,update,use,remove,check,port,docker,failover}

options:
  -h, --help            show this help message and exit
"#;

/// Accepted argument forms. Send credentials separately on protected stdin.
pub const CLI_ARGS: &[&[&str]] = &[
    &["-h"],
    &["--help"],
    &["status"],
    &["list"],
    &["enable"],
    &["disable"],
    &["recover"],
    &["tick"],
    &["ui"],
    &["add", "first"],
    &["update", "first"],
    &["use", "first"],
    &["remove", "first"],
    &["check", "first"],
    &["port", "19999"],
    &["docker", "on"],
    &["docker", "off"],
    &["failover", "on"],
    &["failover", "off"],
];

/// Exit codes on fresh storage with client access disabled.
pub const EMPTY_CATALOG_EXITS: &[(&str, i32)] = &[
    ("status", 0),
    ("ui", 0),
    ("port 19999", 1),
    ("enable", 1),
    ("use missing", 1),
    ("remove missing", 1),
    ("docker on", 1),
    ("port abc", 2),
    ("unknown", 2),
    ("failover other", 2),
    ("recover", 0),
    ("tick", 0),
    ("disable", 0),
];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Status {
    selected: Option<String>,
    port: NonZeroU16,
    enabled: bool,
    docker: bool,
    failover: bool,
    interval: u64,
    upstreams: Vec<Upstream>,
    running: Option<bool>,
    boot_enabled: Option<bool>,
    docker_supported: bool,
    recovery_pending: bool,
    deployment: Deployment,
    bridge: Bridge,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Upstream {
    name: String,
    host: String,
    port: NonZeroU16,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Deployment {
    image: String,
    endpoints: Vec<std::net::SocketAddrV4>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "lowercase", deny_unknown_fields)]
enum Bridge {
    Missing {
        name: String,
    },
    Unavailable {
        name: String,
    },
    Conflict {
        name: String,
    },
    Present {
        name: String,
        interface: String,
        link: String,
        subnet: String,
        gateway: String,
        members: Vec<Member>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    ip: String,
}

// The typed parse rejects duplicate and unknown keys. A round trip catches
// missing nullable keys and arrays that serde accepts as positional structs.
fn decode<T: DeserializeOwned + Serialize>(input: &[u8]) -> Option<Value> {
    let typed = serde_json::from_slice::<T>(input).ok()?;
    let value = serde_json::from_slice::<Value>(input).ok()?;
    (serde_json::to_value(typed).ok()? == value).then_some(value)
}

pub fn status(input: &[u8]) -> Result<Value, &'static str> {
    decode::<Status>(input).ok_or("Invalid public status")
}

/// Exit code, stdout and stderr captured from the container CLI.
pub type CliOutput<'a> = (i32, &'a [u8], &'a [u8]);

pub fn cli_matches(expected: CliOutput<'_>, actual: CliOutput<'_>) -> bool {
    let (exit, stdout, stderr) = expected;
    if exit != actual.0 || stderr != actual.2 {
        return false;
    }
    if exit == 0 && stdout.trim_ascii_start().starts_with(b"{") {
        return status(stdout).is_ok_and(|view| status(actual.1) == Ok(view));
    }
    stdout == actual.1
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ApiError {
    error: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Session {
    csrf: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Health {
    rows: Vec<HealthRow>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HealthRow {
    name: String,
    host: String,
    port: NonZeroU16,
    checking: bool,
    // The pinned baseline predates per-upstream traffic reporting.
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<Protocol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_bytes: Option<u64>,
    health: Option<Measurements>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Protocol {
    Https,
    Vless,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Measurements {
    tcp: Option<Measurement>,
    connect: Option<Measurement>,
    icmp: Option<Measurement>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Measurement {
    Milliseconds(serde_json::Number),
    Error(String),
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Check {
    checking: bool,
}

fn session_token(body: &[u8]) -> bool {
    decode::<Session>(body).is_some_and(|session| {
        let token = session["csrf"].as_str().unwrap();
        token.len() == 43
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

/// HTTP status and JSON body captured from the local panel.
pub type ApiOutput<'a> = (u16, &'a [u8]);

pub fn api_matches(path: &str, expected: ApiOutput<'_>, actual: ApiOutput<'_>) -> bool {
    if expected.0 != actual.0 {
        return false;
    }
    let (old, new) = (expected.1, actual.1);
    match (expected.0, path) {
        (400..=599, _) => {
            decode::<ApiError>(old).is_some_and(|error| decode::<ApiError>(new) == Some(error))
        }
        (200, "/api/session") => session_token(old) && session_token(new),
        (200, "/api/state" | "/api/action") => {
            status(old).is_ok_and(|view| status(new) == Ok(view))
        }
        (200, "/api/health") => {
            decode::<Health>(old).is_some_and(|body| decode::<Health>(new) == Some(body))
        }
        (202, "/api/action") => {
            decode::<Check>(old).is_some_and(|body| decode::<Check>(new) == Some(body))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const EMPTY: &[u8] = include_bytes!("../fixtures/status.json");

    fn one_upstream() -> Value {
        let mut view = status(EMPTY).unwrap();
        view["upstreams"] = json!([{"name":"first", "host":"proxy.invalid", "port":443}]);
        view
    }

    #[test]
    fn disabled_status_matches_an_empty_catalog() {
        let view = status(EMPTY).unwrap();
        assert_eq!(view["enabled"], false);
        assert!(view.get("last_check").is_none());
        assert_eq!(view["upstreams"], json!([]));
        assert_eq!(view["deployment"]["endpoints"], json!(["127.0.0.1:18888"]));
        assert_eq!(view["bridge"]["status"], "unavailable");
    }

    #[test]
    fn rejects_credentials_even_when_both_sides_leak() {
        let mut view = one_upstream();
        let keys = view["upstreams"][0].as_object().unwrap();
        assert_eq!(keys.len(), 3);
        assert!(["name", "host", "port"]
            .iter()
            .all(|key| keys.contains_key(*key)));
        view["upstreams"][0]["uri"] = json!("synthetic");
        let leaked = serde_json::to_vec(&view).unwrap();
        assert!(status(&leaked).is_err());
        assert!(!cli_matches((0, &leaked, b""), (0, &leaked, b"")));
        assert!(!api_matches("/api/state", (200, &leaked), (200, &leaked)));
    }

    #[test]
    fn rejects_missing_extra_duplicate_or_mistyped_status_fields() {
        for pointer in ["", "/deployment", "/bridge", "/upstreams/0"] {
            let mut view = one_upstream();
            let object = view.pointer_mut(pointer).unwrap().as_object_mut().unwrap();
            let key = object.keys().next().unwrap().clone();
            object.remove(&key);
            assert!(status(&serde_json::to_vec(&view).unwrap()).is_err());
            let mut extra = one_upstream();
            extra.pointer_mut(pointer).unwrap()["last_check"] = json!(null);
            assert!(status(&serde_json::to_vec(&extra).unwrap()).is_err());
        }
        let mut view = one_upstream();
        view["upstreams"][0]["port"] = json!("443");
        assert!(status(&serde_json::to_vec(&view).unwrap()).is_err());
        view = one_upstream();
        view.as_object_mut().unwrap().remove("selected");
        assert!(status(&serde_json::to_vec(&view).unwrap()).is_err());
        let duplicate = std::str::from_utf8(EMPTY)
            .unwrap()
            .replacen('{', r#"{"enabled":true,"#, 1);
        assert!(status(duplicate.as_bytes()).is_err());
    }

    #[test]
    fn compares_bridge_members_and_endpoint_order() {
        let mut view = one_upstream();
        view["deployment"]["endpoints"] = json!(["127.0.0.1:19999", "192.0.2.5:19999"]);
        view["bridge"] = json!({
            "name":"clients", "status":"present", "interface":"clients", "link":"Unknown",
            "subnet":"172.29.241.0/28", "gateway":"172.29.241.1",
            "members":[{"name":"app","ip":"172.29.241.3"}]
        });
        let old = serde_json::to_vec(&view).unwrap();
        let pretty = serde_json::to_vec_pretty(&view).unwrap();
        assert!(cli_matches((0, &old, b""), (0, &pretty, b"")));
        for (pointer, other) in [
            ("/deployment/endpoints/1", json!("192.0.2.10:19999")),
            ("/bridge/members/0/ip", json!("172.29.241.4")),
            ("/upstreams/0/host", json!("other.invalid")),
            ("/interval", json!(61)),
        ] {
            let mut changed = view.clone();
            *changed.pointer_mut(pointer).unwrap() = other;
            let new = serde_json::to_vec(&changed).unwrap();
            assert!(!cli_matches((0, &old, b""), (0, &new, b"")));
            assert!(!api_matches("/api/state", (200, &old), (200, &new)));
        }
        view["deployment"]["endpoints"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert!(!cli_matches(
            (0, &old, b""),
            (0, &serde_json::to_vec(&view).unwrap(), b"")
        ));
        view["bridge"]["members"][0]["password"] = json!("synthetic");
        assert!(status(&serde_json::to_vec(&view).unwrap()).is_err());
    }

    #[test]
    fn compares_exit_stdout_and_stderr_separately() {
        let message = b"Change the published port with the deployment script\n";
        assert!(cli_matches((1, b"", message), (1, b"", message)));
        assert!(!cli_matches((1, b"", message), (2, b"", message)));
        assert!(!cli_matches((1, b"", message), (1, b"", b"")));
        assert!(!cli_matches((1, b"", message), (1, b"unexpected", message)));
        assert!(cli_matches((0, EMPTY, b""), (0, EMPTY, b"")));
    }

    #[test]
    fn compares_api_error_codes_and_only_ignores_session_tokens() {
        let rejected = br#"{"error":"Request rejected."}"#;
        for code in [400, 403, 404, 409, 500, 503] {
            assert!(api_matches(
                "/api/action",
                (code, rejected),
                (code, rejected)
            ));
            assert!(!api_matches(
                "/api/action",
                (code, rejected),
                (code + 1, rejected)
            ));
            assert!(!api_matches(
                "/api/action",
                (code, rejected),
                (code, br#"{"error":"other"}"#)
            ));
        }
        let leak = br#"{"error":"Request rejected.","uri":"synthetic"}"#;
        assert!(!api_matches("/api/action", (403, leak), (403, leak)));
        let old = br#"{"csrf":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let new = br#"{"csrf":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
        assert!(api_matches("/api/session", (200, old), (200, new)));
        assert!(!api_matches(
            "/api/session",
            (200, old),
            (200, br#"{"csrf":""}"#)
        ));
        assert!(!api_matches(
            "/api/session",
            (200, old),
            (200, br#"{"csrf":"x","extra":0}"#)
        ));
        assert!(!api_matches("/api/state", (200, old), (200, new)));
    }

    #[test]
    fn distinguishes_image_store_ids_and_rejects_an_unrelated_id() {
        let baseline = status(EMPTY).unwrap();
        let manifest = baseline["deployment"]["image"].as_str().unwrap();
        let config = "sha256:f7a0a87f00597a4c59ac5e93248083e47380f24ca8bb54310ab5ef6f77341d1b";
        assert!(baseline_amd64(manifest, manifest, config));
        assert!(baseline_amd64(config, manifest, config));
        assert!(!baseline_amd64("latest", manifest, config));
        assert!(!baseline_amd64(manifest, config, manifest));
    }
    #[test]
    fn restricts_the_health_and_check_response_fields() {
        let response = json!({"rows":[{
            "name":"first", "host":"proxy.invalid", "port":443, "checking":false,
            "health":{"tcp":1.5, "connect":"failed","icmp":null}
        }]});
        let body = serde_json::to_vec(&response).unwrap();
        assert!(api_matches("/api/health", (200, &body), (200, &body)));
        for pointer in ["", "/rows/0", "/rows/0/health"] {
            let mut leak = response.clone();
            leak.pointer_mut(pointer).unwrap()["uri"] = json!("synthetic");
            let secret = serde_json::to_vec(&leak).unwrap();
            assert!(!api_matches("/api/health", (200, &secret), (200, &secret)));
        }
        let accepted = br#"{"checking":true}"#;
        let leaked = br#"{"checking":true,"uri":"synthetic"}"#;
        assert!(api_matches("/api/action", (202, accepted), (202, accepted)));
        assert!(!api_matches("/api/action", (202, leaked), (202, leaked)));
    }
}
