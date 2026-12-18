//! Userspace WireGuard gateway.

#[cfg(target_os = "linux")]
mod state;
#[cfg(target_os = "linux")]
mod store;
#[cfg(target_os = "linux")]
pub use store::Store;

#[cfg(target_os = "linux")]
mod control;
#[cfg(target_os = "linux")]
mod device;
#[cfg(target_os = "linux")]
mod dns;
#[cfg(target_os = "linux")]
mod flow;
#[cfg(target_os = "linux")]
mod pacing;
#[cfg(target_os = "linux")]
mod peers;
#[cfg(target_os = "linux")]
mod stack;

#[cfg(target_os = "linux")]
pub use control::{serve, Gateway};
#[cfg(target_os = "linux")]
pub use device::{PacketEvent, Packets};
#[cfg(target_os = "linux")]
pub use peers::Peers;
#[cfg(target_os = "linux")]
pub use stack::{classify, inspect, Packet, Service};
