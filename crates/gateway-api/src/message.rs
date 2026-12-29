use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub id: u64,
    pub nonce: [u8; 16],
}

impl std::fmt::Debug for Instance {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.debug_struct("Instance")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Control {
    Status { instance: Option<Instance> },
    Change(Change),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub revision: u64,
    pub action: Mutation,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum Mutation {
    Gateway { enabled: bool },
    Add { name: String, public: String },
    Enable { id: u64, enabled: bool },
    Limits { id: u64, limits: Limits },
    Rekey { id: u64, public: String },
    Delete { id: u64 },
}

/// Decimal megabits per second from the device's perspective. Zero removes a cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub download_mbps: u16,
    pub upload_mbps: u16,
}

impl Limits {
    pub fn valid(&self) -> bool {
        self.download_mbps <= 10_000 && self.upload_mbps <= 10_000
    }

    pub fn unlimited(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub revision: u64,
    pub enabled: bool,
    pub server_public: String,
    pub dns: Ipv4Addr,
    pub endpoint: SocketAddrV4,
    pub devices: Vec<Device>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub id: u64,
    pub name: String,
    // The installer also checks the previous release during an upgrade.
    #[serde(default)]
    pub key_fingerprint: String,
    #[serde(default)]
    pub limits: Limits,
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
    pub enabled: bool,
    pub handshake_age_secs: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rejection {
    Invalid,
    Conflict,
    Unavailable,
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Data {
    Tcp {
        peer: Instance,
        dst: SocketAddrV4,
    },
    Dns {
        peer: Instance,
        #[serde(with = "dns_wire")]
        wire: Vec<u8>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Ack {
    Status(Status),
    Changed {
        status: Status,
        id: Option<u64>,
    },
    Active,
    Rejected(Rejection),
    Tcp,
    Dns {
        #[serde(with = "dns_wire")]
        wire: Vec<u8>,
    },
}

// A decimal byte array can exceed the frame limit for a valid 65535-byte DNS response.
mod dns_wire {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(wire: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if !(12..=65535).contains(&wire.len()) {
            return Err(serde::ser::Error::custom("invalid DNS length"));
        }
        s.serialize_str(&STANDARD.encode(wire))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let wire = String::deserialize(d)?;
        STANDARD
            .decode(wire)
            .ok()
            .filter(|v| (12..=65535).contains(&v.len()))
            .ok_or_else(|| serde::de::Error::custom("invalid DNS message"))
    }
}

/// Validate a complete standard query and return its question without EDNS records.
pub fn dns_question(wire: &[u8]) -> Option<&[u8]> {
    question(wire, false, None)
}

pub fn matches_question(request: &[u8], reply: &[u8]) -> bool {
    let (Some(query), Some(response)) = (dns_question(request), question(reply, true, None)) else {
        return false;
    };
    let (name, fields) = query.split_at(query.len() - 4);
    let (other, other_fields) = response.split_at(response.len() - 4);
    request[..2] == reply[..2] && name.eq_ignore_ascii_case(other) && fields == other_fields
}

fn word(wire: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_be_bytes(wire.get(at..at + 2)?.try_into().ok()?) as usize)
}

/// Require a successful, complete IN A answer for the reply's own question.
/// The caller matches that question against its original request.
pub fn has_ipv4_answer(reply: &[u8], ip: Ipv4Addr) -> bool {
    question(reply, true, Some(Ipv4Check::Exact(ip))).is_some()
}

#[derive(Default)]
struct Addresses {
    alias: Option<Vec<u8>>,
    ips: Vec<Ipv4Addr>,
}

enum Ipv4Check<'a> {
    NxDomain,
    Exact(Ipv4Addr),
    Collect(&'a mut std::collections::HashMap<Vec<u8>, Addresses>),
}

/// Extract IN A answers for a matched question, following up to 16 CNAMEs
/// within this response. The caller must authorize each address before use.
pub fn ipv4_answers(reply: &[u8]) -> Vec<Ipv4Addr> {
    ipv4_response(reply).unwrap_or_default()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Ipv4AnswerError {
    NxDomain,
    InvalidResponse,
}

/// Preserve negative replies for diagnostics without accepting their addresses.
pub fn ipv4_response(reply: &[u8]) -> Result<Vec<Ipv4Addr>, Ipv4AnswerError> {
    use Ipv4AnswerError::{InvalidResponse, NxDomain};
    if reply.get(3).is_some_and(|byte| byte & 15 == 3) {
        question(reply, true, Some(Ipv4Check::NxDomain)).ok_or(InvalidResponse)?;
        return Err(NxDomain);
    }
    let mut records = std::collections::HashMap::new();
    let query =
        question(reply, true, Some(Ipv4Check::Collect(&mut records))).ok_or(InvalidResponse)?;
    let name = query[..query.len() - 4].to_ascii_lowercase();
    let mut owner = &name;
    for _ in 0..=16 {
        let Some(record) = records.get(owner) else {
            return Ok(Vec::new());
        };
        match &record.alias {
            Some(next) if record.ips.is_empty() => owner = next,
            Some(_) => return Err(InvalidResponse),
            None => return Ok(record.ips.clone()),
        }
    }
    Err(InvalidResponse)
}

fn question<'a>(wire: &'a [u8], reply: bool, mut check: Option<Ipv4Check<'_>>) -> Option<&'a [u8]> {
    if !(12..=65535).contains(&wire.len()) || word(wire, 4)? != 1 {
        return None;
    }
    let flags = word(wire, 2)?;
    let answer_count = word(wire, 6)?;
    let answers = answer_count + word(wire, 8)?;
    // Queries may set RD, AD and CD. Require a standard opcode and a clear reserved bit.
    if if reply {
        flags & 0xf840 != 0x8000
    } else {
        flags & !0x0130 != 0 || answers != 0
    } {
        return None;
    }
    let mut names = Names {
        wire,
        lengths: vec![0; wire.len().min(1 << 14)],
    };
    let fields = names.end(12)?;
    if word(wire, fields)? == 0 || word(wire, fields + 2)? == 0 {
        return None;
    }
    let mut at = fields + 4;
    let question = wire.get(12..at)?;
    let rcode = if matches!(check, Some(Ipv4Check::NxDomain)) {
        3
    } else {
        0
    };
    if check.is_some() && (flags & 0x020f != rcode || &wire[fields..at] != b"\0\x01\0\x01") {
        return None;
    }
    let mut found = !matches!(check, Some(Ipv4Check::Exact(_)));
    let mut opt = false;
    for index in 0..answers + word(wire, 10)? {
        let header = names.end(at)?;
        let kind = word(wire, header)?;
        let size = word(wire, header + 8)?;
        let start = header + 10;
        let end = start + size;
        let data = wire.get(start..end)?;
        // Validate common address and name-bearing records. Unknown RDATA is opaque.
        let expected = match kind {
            0 => return None,
            1 => start + 4,
            28 => start + 16,
            2 | 5 | 12 | 39 => names.end(start)?,
            6 => {
                let next = names.end(start)?;
                names.end(next)? + 20
            }
            15 => names.end(start + 2)?,
            33 => names.end(start + 6)?,
            41 => {
                if opt || index < answers || wire[at] != 0 {
                    return None;
                }
                // The high byte of an OPT TTL extends the response code.
                if check.is_some() && wire[header + 4] != 0 {
                    return None;
                }
                opt = true;
                let mut option = start;
                while option < end {
                    option += 4 + word(wire, option + 2)?;
                }
                option
            }
            _ => end,
        };
        if expected != end {
            return None;
        }
        if let Some(check) = check.as_mut().filter(|_| {
            index < answer_count && matches!(kind, 1 | 5) && word(wire, header + 2) == Some(1)
        }) {
            match check {
                Ipv4Check::NxDomain => {}
                Ipv4Check::Exact(ip) => {
                    found |=
                        kind == 1 && data == ip.octets() && names.matches(at, &wire[12..fields]);
                }
                Ipv4Check::Collect(records) => {
                    let record = records.entry(names.expanded(at)?).or_default();
                    if kind == 1 {
                        record
                            .ips
                            .push(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
                    } else {
                        let target = names.expanded(start)?;
                        if record.alias.as_ref().is_some_and(|old| old != &target) {
                            return None;
                        }
                        record.alias = Some(target);
                    }
                }
            }
        }
        at = end;
    }
    (at == wire.len() && found).then_some(question)
}

struct Names<'a> {
    wire: &'a [u8],
    lengths: Vec<u8>,
}

impl Names<'_> {
    // After end() validates the name, retain label lengths in the comparison
    // key. Bound pointer hops too, since pointers consume no expanded bytes.
    fn expanded(&self, mut at: usize) -> Option<Vec<u8>> {
        let mut name = Vec::new();
        for _ in 0..255 {
            match self.wire[at] {
                0 => {
                    name.push(0);
                    name.make_ascii_lowercase();
                    return Some(name);
                }
                n @ 1..=63 => {
                    let end = at + 1 + usize::from(n);
                    name.extend_from_slice(&self.wire[at..end]);
                    at = end;
                }
                _ => at = word(self.wire, at)? & 0x3fff,
            }
        }
        None
    }

    // Call after end() validates the owner. Every pointer leads to an earlier
    // complete name. The first question has no compression references.
    fn matches(&self, mut at: usize, mut name: &[u8]) -> bool {
        loop {
            match self.wire[at] {
                0 => return name == [0],
                n @ 1..=63 => {
                    let end = at + 1 + usize::from(n);
                    if !name
                        .get(..end - at)
                        .is_some_and(|label| label.eq_ignore_ascii_case(&self.wire[at..end]))
                    {
                        return false;
                    }
                    name = &name[end - at..];
                    at = end;
                }
                _ => at = word(self.wire, at).unwrap() & 0x3fff,
            }
        }
    }

    // Register suffix lengths only after a complete name. A pointer can reference
    // a known earlier label, never itself, a header, or the middle of a label.
    fn end(&mut self, start: usize) -> Option<usize> {
        let mut at = start;
        let (end, suffix) = loop {
            match *self.wire.get(at)? {
                0 => break (at + 1, 1),
                n @ 1..=63 => at += 1 + usize::from(n),
                0xc0.. => {
                    let target = word(self.wire, at)? & 0x3fff;
                    let len = *self.lengths.get(target)?;
                    if len == 0 {
                        return None;
                    }
                    break (at + 2, usize::from(len));
                }
                _ => return None,
            }
        };
        if at - start + suffix > 255 {
            return None;
        }
        let mut label = start;
        while label <= at && label < self.lengths.len() {
            self.lengths[label] = (at - label + suffix) as u8;
            label += 1 + usize::from(self.wire[label]);
        }
        Some(end)
    }
}

#[cfg(test)]
mod ipv4_answers_tests {
    use super::*;

    const QUERY: &[u8] = b"\0\0\x81\x80\0\x01\0\0\0\0\0\0\x01A\x04test\0\0\x01\0\x01";
    const A: &[u8] = b"\xc0\x0c";
    const B: &[u8] = b"\x01b\xc0\x0e";
    const C: &[u8] = b"\x01c\xc0\x0e";

    fn response(records: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let mut reply = QUERY.to_vec();
        reply[7] = records.len() as u8;
        for &(owner, kind, data) in records {
            reply.extend_from_slice(owner);
            reply.extend_from_slice(&[0, kind, 0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            reply.extend_from_slice(data);
        }
        reply
    }

    #[test]
    fn only_the_answer_section_and_matching_owner_supply_addresses() {
        let mut reply = response(&[
            (B, 1, &[2; 4]),
            (A, 1, &[1; 4]),
            (A, 1, &[3; 4]),
            (A, 1, &[4; 4]),
        ]);
        reply[7] = 2;
        reply[9] = 1;
        reply[11] = 1;
        assert_eq!(ipv4_answers(&reply), [Ipv4Addr::from([1; 4])]);
    }

    #[test]
    fn follow_case_insensitive_compressed_aliases_in_any_order() {
        let reply = response(&[
            (C, 1, &[1; 4]),
            (B, 5, C),
            (b"\x01a\xc0\x0e", 5, B),
            (C, 1, &[2; 4]),
        ]);
        let first = Ipv4Addr::from([1; 4]);
        assert_eq!(ipv4_answers(&reply), [first, Ipv4Addr::from([2; 4])]);
        assert!(!has_ipv4_answer(&reply, first));
    }

    #[test]
    fn reject_loops_conflicting_owners_and_invalid_pointers() {
        for reply in [
            response(&[(A, 5, B), (B, 5, A), (C, 1, &[1; 4])]),
            response(&[(A, 5, B), (A, 5, C), (B, 1, &[1; 4])]),
            response(&[(A, 5, B), (A, 1, &[1; 4])]),
            response(&[(A, 1, &[1; 4]), (B, 5, b"\xc0\x01")]),
        ] {
            assert_eq!(ipv4_response(&reply), Err(Ipv4AnswerError::InvalidResponse));
            assert!(ipv4_answers(&reply).is_empty());
        }
    }

    #[test]
    fn distinguish_empty_negative_and_unusable_replies() {
        use Ipv4AnswerError::{InvalidResponse, NxDomain};
        let mut reply = response(&[]);
        assert_eq!(ipv4_response(&reply), Ok(Vec::new()));
        reply[3] = 0x83;
        assert_eq!(ipv4_response(&reply), Err(NxDomain));
        reply[2] |= 2;
        assert_eq!(ipv4_response(&reply), Err(InvalidResponse));
        reply[2] &= !2;
        reply[11] = 1;
        reply.extend_from_slice(b"\0\0\x29\x04\xd0\x01\0\0\0\0\0");
        assert_eq!(ipv4_response(&reply), Err(InvalidResponse));
    }

    #[test]
    fn require_complete_successful_in_a_response() {
        let good = response(&[(A, 1, &[1; 4])]);
        for end in 0..good.len() {
            assert!(ipv4_answers(&good[..end]).is_empty());
        }
        for (offset, value) in [(2, 0x83), (3, 3), (21, 28), (23, 3)] {
            let mut bad = good.clone();
            bad[offset] = value;
            assert!(ipv4_answers(&bad).is_empty());
        }
        let mut extended = good;
        extended[11] = 1;
        extended.extend_from_slice(b"\0\0\x29\x04\xd0\x01\0\0\0\0\0");
        assert!(ipv4_answers(&extended).is_empty());
    }
}
