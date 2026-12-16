use gateway_api::{dns_question, exchange_dns, matches_question, Instance};
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

pub(crate) async fn exchange(peer: Instance, wire: Vec<u8>) -> io::Result<Vec<u8>> {
    dns_question(&wire).ok_or(io::ErrorKind::InvalidData)?;
    let reply = exchange_dns(peer, wire.clone()).await?;
    if !matches_question(&wire, &reply) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(reply)
}

pub(crate) async fn udp(
    peer: Instance,
    dns: Ipv4Addr,
    client: SocketAddrV4,
    query: Vec<u8>,
) -> Option<Vec<u8>> {
    let answer = exchange(peer, query.clone()).await.ok()?;
    datagram(dns, client, &query, answer)
}

fn datagram(
    dns: Ipv4Addr,
    client: SocketAddrV4,
    query: &[u8],
    mut answer: Vec<u8>,
) -> Option<Vec<u8>> {
    // The classic UDP limit also fits clients without EDNS and avoids IP fragmentation.
    if answer.len() > 512 {
        answer.truncate(12);
        answer[2] |= 0x02;
        answer[6..12].fill(0);
        answer.extend_from_slice(dns_question(query)?);
    }
    let dst_addr = *client.ip();
    let udp = UdpRepr {
        src_port: 53,
        dst_port: client.port(),
    };
    let ip = Ipv4Repr {
        src_addr: dns,
        dst_addr,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + answer.len(),
        hop_limit: 64,
    };
    let mut bytes = vec![0; ip.buffer_len() + ip.payload_len];
    let checks = Default::default();
    ip.emit(&mut Ipv4Packet::new_unchecked(&mut bytes), &checks);
    udp.emit(
        &mut UdpPacket::new_unchecked(&mut bytes[ip.buffer_len()..]),
        &dns.into(),
        &dst_addr.into(),
        answer.len(),
        |buf| buf.copy_from_slice(&answer),
        &checks,
    );
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{Ipv4Packet, UdpPacket};

    #[test]
    fn oversized_udp_reply_sets_tc_and_carries_only_the_original_question() {
        let dns = Ipv4Addr::new(10, 83, 0, 1);
        let client = "10.83.0.2:5300".parse::<SocketAddrV4>().unwrap();
        let query = b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01";
        let mut reply = query.to_vec();
        reply[2] = 0x81;
        reply[7] = 32;
        for _ in 0..32 {
            reply.extend_from_slice(
                b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x01\x01\x01\x01",
            );
        }
        let bytes = datagram(dns, client, query, reply).unwrap();
        let ip = Ipv4Packet::new_checked(&bytes[..]).unwrap();
        assert_eq!((ip.src_addr(), ip.dst_addr()), (dns, *client.ip()));
        assert!(ip.verify_checksum());
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(udp.verify_checksum(&dns.into(), &(*client.ip()).into()));
        assert_eq!((udp.src_port(), udp.dst_port()), (53, 5300));
        assert_eq!(udp.payload()[2], 0x83);
        assert_eq!(&udp.payload()[6..12], &[0; 6]);
        assert_eq!(&udp.payload()[12..], &query[12..]);
        assert!(gateway_api::matches_question(query, udp.payload()));
    }
}
