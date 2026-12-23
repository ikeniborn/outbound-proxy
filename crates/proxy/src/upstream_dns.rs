//! Resolve the HTTPS proxy itself. Keep client DNS and TLS names separate.

use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
};

pub(crate) async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(vec![SocketAddr::from((ip, port))]);
    }
    let host = host.to_owned();
    tokio::task::spawn_blocking(move || {
        // musl can wait for AAAA even after receiving A. Check this network
        // namespace at lookup time so a later IPv6 attachment takes effect.
        if std::fs::read_to_string("/proc/net/if_inet6").is_ok_and(|s| only_loopback_v6(&s)) {
            return ipv4_addresses(&host, port);
        }
        (host.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect)
    })
    .await?
}

fn only_loopback_v6(interfaces: &str) -> bool {
    interfaces.lines().all(|line| {
        line.split_ascii_whitespace().next() == Some("00000000000000000000000000000001")
    })
}

fn ipv4_addresses(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = CString::new(host)?;
    let mut addresses = Vec::new();
    let mut list = std::ptr::null_mut();
    // SAFETY: Zero initializes unused addrinfo fields and pointers. The name
    // lives through getaddrinfo. Read only IPv4 socket addresses from the
    // returned list and copy their bytes before freeing the list once.
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_INET;
        hints.ai_socktype = libc::SOCK_STREAM;
        if libc::getaddrinfo(host.as_ptr(), std::ptr::null(), &hints, &mut list) != 0 {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut current = list;
        while let Some(item) = current.as_ref() {
            let addr = &*item.ai_addr.cast::<libc::sockaddr_in>();
            addresses.push(SocketAddr::from((addr.sin_addr.s_addr.to_ne_bytes(), port)));
            current = item.ai_next;
        }
        libc::freeaddrinfo(list);
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserve_dual_stack_when_an_external_address_exists() {
        let lo = "00000000000000000000000000000001 01 80 10 80 lo\n";
        let eth = "20010db8000000000000000000000001 02 40 00 80 eth0\n";
        assert!(only_loopback_v6(""));
        assert!(only_loopback_v6(lo));
        assert!(!only_loopback_v6(&format!("{lo}{eth}")));
        assert!(!only_loopback_v6("unknown"));
    }

    #[test]
    fn ipv4_lookup_keeps_the_port_and_address_byte_order() {
        let addresses = ipv4_addresses("192.0.2.17", 8443).unwrap();
        assert_eq!(
            addresses,
            ["192.0.2.17:8443".parse::<SocketAddr>().unwrap()]
        );
        assert!(ipv4_addresses("bad\0name", 443).is_err());
    }
}
