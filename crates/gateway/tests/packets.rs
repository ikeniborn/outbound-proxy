#![cfg(target_os = "linux")]

use gateway::{classify, inspect, Packet, Service};
use gateway_api::Policy;
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, TcpPacket, UdpPacket, UdpRepr};
use std::net::{Ipv4Addr, SocketAddrV4};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 83, 0, 2);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const DNS: Ipv4Addr = Ipv4Addr::new(10, 83, 0, 1);
const QUERY: &[u8] = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";

fn policy() -> Policy {
    Policy::deployment(
        "9.9.9.9:51821".parse().unwrap(),
        "9.9.9.9/32,8.8.8.0/24,10.83.0.0/24",
    )
    .unwrap()
}

fn ip(dst: Ipv4Addr, next_header: IpProtocol, payload_len: usize) -> Vec<u8> {
    let mut bytes = vec![0; 20 + payload_len];
    Ipv4Repr {
        src_addr: CLIENT,
        dst_addr: dst,
        next_header,
        payload_len,
        hop_limit: 64,
    }
    .emit(
        &mut Ipv4Packet::new_unchecked(&mut bytes),
        &Default::default(),
    );
    bytes
}

fn tcp(dst: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut bytes = ip(dst, IpProtocol::Tcp, 20);
    let mut packet = TcpPacket::new_unchecked(&mut bytes[20..]);
    packet.set_header_len(20);
    packet.set_src_port(4096);
    packet.set_dst_port(port);
    packet.set_syn(true);
    packet.set_window_len(8192);
    packet.fill_checksum(&CLIENT.into(), &dst.into());
    bytes
}

fn udp(dst: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut bytes = ip(dst, IpProtocol::Udp, 8 + payload.len());
    UdpRepr {
        src_port: 4096,
        dst_port: port,
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut bytes[20..]),
        &CLIENT.into(),
        &dst.into(),
        payload.len(),
        |buf| buf.copy_from_slice(payload),
        &Default::default(),
    );
    bytes
}

#[test]
fn only_virtual_dns_precedes_deployment_and_special_network_exclusions() {
    let policy = policy();
    for tcp in [false, true] {
        assert_eq!(
            classify(&policy, "10.83.0.1:53".parse().unwrap(), tcp),
            Some(Service::Dns)
        );
        for denied in [
            "10.83.0.1:443",
            "10.83.0.3:53",
            "1.1.1.1:53",
            "1.1.1.1:0",
            "9.9.9.9:80",
            "8.8.8.8:8080",
            "127.0.0.1:18890",
        ] {
            assert_eq!(classify(&policy, denied.parse().unwrap(), tcp), None);
        }
    }
    assert_eq!(
        classify(&policy, "1.1.1.1:443".parse().unwrap(), false),
        None
    );
    assert_eq!(
        classify(&policy, "1.1.1.1:443".parse().unwrap(), true),
        Some(Service::Tcp)
    );
}

#[test]
fn validate_ip_and_transport_before_tcp_or_dns_admission() {
    let policy = policy();
    let src = SocketAddrV4::new(CLIENT, 4096);
    let syn = tcp(PUBLIC, 443);
    assert_eq!(
        inspect(&policy, CLIENT, &syn),
        Some(Packet::Tcp {
            src,
            dst: SocketAddrV4::new(PUBLIC, 443),
            syn: true,
            service: Service::Tcp
        })
    );
    let query = udp(DNS, 53, QUERY);
    assert_eq!(
        inspect(&policy, CLIENT, &query),
        Some(Packet::Dns { src, wire: QUERY })
    );
    assert_eq!(inspect(&policy, DNS, &syn), None);
    for mut packet in [syn.clone(), query.clone()] {
        for end in 0..packet.len() {
            assert!(inspect(&policy, CLIENT, &packet[..end]).is_none());
        }
        for index in [8, 24] {
            packet[index] ^= 1;
            assert!(inspect(&policy, CLIENT, &packet).is_none());
            packet[index] ^= 1;
        }
        packet.push(0);
        assert!(inspect(&policy, CLIENT, &packet).is_none());
    }
    for (index, value) in [(0, 0x65), (6, 0x20), (7, 1), (6, 0x80), (8, 0)] {
        let mut bad = syn.clone();
        bad[index] = value;
        Ipv4Packet::new_unchecked(&mut bad).fill_checksum();
        assert!(inspect(&policy, CLIENT, &bad).is_none());
    }
    let mut short_udp = udp(DNS, 53, QUERY);
    short_udp[25] -= 1;
    short_udp[26..28].fill(0);
    for packet in [
        ip(PUBLIC, IpProtocol::Icmp, 8),
        tcp(PUBLIC, 53),
        tcp(DNS, 80),
        tcp(Ipv4Addr::LOCALHOST, 443),
        udp(PUBLIC, 443, QUERY),
        udp(DNS, 53, &[0; 12]),
        short_udp,
    ] {
        assert!(inspect(&policy, CLIENT, &packet).is_none());
    }
}
