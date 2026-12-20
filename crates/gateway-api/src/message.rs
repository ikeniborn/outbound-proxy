use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Instance {
    pub id: u64,
    pub key_fingerprint: [u8; 32],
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
    question(reply, true, Some(ip)).is_some()
}

fn question(wire: &[u8], reply: bool, expected_ip: Option<Ipv4Addr>) -> Option<&[u8]> {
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
    if expected_ip.is_some() && (flags & 0x020f != 0 || &wire[fields..at] != b"\0\x01\0\x01") {
        return None;
    }
    let mut found = false;
    let mut opt = false;
    for index in 0..answers + word(wire, 10)? {
        let header = names.end(at)?;
        let kind = word(wire, header)?;
        let size = word(wire, header + 8)?;
        let start = header + 10;
        let end = start + size;
        let data = wire.get(start..end)?;
        if let Some(ip) = expected_ip {
            if index < answer_count
                && kind == 1
                && word(wire, header + 2)? == 1
                && data == ip.octets()
                && names.matches(at, &wire[12..fields])
            {
                found = true;
            }
        }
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
                if expected_ip.is_some() && wire[header + 4] != 0 {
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
        at = end;
    }
    (at == wire.len() && (expected_ip.is_none() || found)).then_some(question)
}

struct Names<'a> {
    wire: &'a [u8],
    lengths: Vec<u8>,
}

impl Names<'_> {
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
