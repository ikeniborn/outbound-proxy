pub mod activation;
mod analytics;
pub mod bootstrap;
pub mod catalog;
pub mod control;
mod docker;
pub mod doh;
pub mod failover;
pub mod forward;
mod geoip;
pub mod health;
mod hostname;
mod internet;
pub mod network;
pub mod operations;
pub mod panel;
mod password;
mod quality;
pub mod runtime;
mod secure;
pub mod store;
pub mod transport;
mod upstream;
mod upstream_dns;
pub mod vpn;
mod wireguard;

pub use geoip::{check_geoip, check_geoip_for};
pub use password::password_record;
use serde::{de::DeserializeOwned, Serialize};

/// Fixed diagnostics only. Parser messages can include private keys and values.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidSettings,
    InvalidDns,
    GeoipUnavailable,
    Network,
    UnknownUpstream,
    SelectedUpstream,
    DeploymentPort,
    DockerUnavailable,
    CandidateFailed,
    NoAlternate,
    AlternatesFailed,
    InvalidInterval,
    ReservedPanelPort,
    InvalidPort,
    InvalidName,
    InvalidUri,
    Duplicate,
    UnknownSelection,
    MissingSelection,
    MissingProfile,
    VpnMustStop,
    GatewayUnavailable,
    InvalidGeneration,
    InvalidPending,
    ChangeFailed,
    RecoveryFailed,
    UnsafeStorage,
    Removal,
    Storage,
    Upstream,
    Refused,
    Timeout,
    TrustRoots,
}

impl std::fmt::Display for Error {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::InvalidSettings => "Invalid proxy settings",
            Self::InvalidDns => "Check the TLS name, public addresses and unique domains. Use ASCII or Punycode, without wildcards.",
            Self::Network => "Invalid or unavailable proxy network",
            Self::GeoipUnavailable => "Load a country database before enabling country rules.",
            Self::UnknownUpstream => "Unknown upstream name",
            Self::SelectedUpstream => "Select a replacement before removing the selected upstream",
            Self::DeploymentPort => "Change the published port with the deployment script",
            Self::DockerUnavailable => "Docker access is unavailable on this platform",
            Self::CandidateFailed => "Proxy candidate verification failed",
            Self::NoAlternate => "Active proxy failed twice and no alternate is configured",
            Self::AlternatesFailed => "Proxy candidate verification failed for all alternates",
            Self::InvalidInterval => "Invalid failover interval",
            Self::ReservedPanelPort => "Forwarding port 18890 is reserved for the browser panel",
            Self::InvalidPort => "Invalid or reserved forwarding port",
            Self::InvalidName => "Invalid upstream name",
            Self::InvalidUri => "Invalid HTTPS or VLESS URI",
            Self::Duplicate => "Duplicate upstream name or endpoint",
            Self::UnknownSelection => "Selected upstream must be in the catalog",
            Self::VpnMustStop => "Turn off WireGuard before removing the last usable profile",
            Self::GatewayUnavailable => {
                "Could not verify WireGuard status. No routing changes were saved."
            }
            Self::MissingProfile => "Choose an existing routing profile with --profile",
            Self::MissingSelection => "Select an upstream before enabling forwarding",
            Self::InvalidGeneration => "Invalid proxy generation",
            Self::InvalidPending => "Invalid pending service operation",
            Self::ChangeFailed => "Proxy change failed. Inspect the effective settings",
            Self::RecoveryFailed => {
                "Proxy recovery failed. Inspect service state and retry recovery"
            }
            Self::UnsafeStorage => "Proxy state requires private ownership and permissions",
            Self::Removal => "Standalone proxy removal prevents new operations",
            Self::Storage => "Proxy operation failed. Check state permissions and native services",
            Self::Refused => "Upstream refused the connection",
            Self::Upstream => "Upstream proxy verification or request failed",
            Self::Timeout => "Upstream proxy timed out",
            Self::TrustRoots => "Invalid or unavailable CA bundle",
        })
    }
}

impl std::error::Error for Error {}

// Typed serde rejects duplicate fields. Compare the JSON shape too because
// serde accepts positional structs and missing nullable fields by default.
fn strict_json<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Option<T> {
    let typed = serde_json::from_slice(bytes).ok()?;
    let input = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    (serde_json::to_value(&typed).ok()? == input).then_some(typed)
}
