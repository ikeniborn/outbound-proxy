//! Private contracts shared by the gateway and the proxy.

mod vless;
pub use vless::Vless;
mod dns;
pub use dns::{DnsMode, DnsRules, Protocol, Provider};
mod policy;

pub use policy::Policy;

mod message;
pub use message::*;

#[cfg(target_os = "linux")]
mod ipc;
#[cfg(target_os = "linux")]
pub use ipc::*;
