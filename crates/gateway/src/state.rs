use base64::{engine::general_purpose::STANDARD, Engine};
use gateway_api::{Device, Limits, Mutation, Rejection, Status};
use gotatun::x25519::{PublicKey, StaticSecret};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddrV4},
};
use zeroize::Zeroize;

pub(crate) const DNS: Ipv4Addr = Ipv4Addr::new(10, 83, 0, 1);
const SLOTS: std::ops::RangeInclusive<u8> = 2..=254;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    version: u8,
    private: [u8; 32],
    pub(crate) revision: u64,
    pub(crate) enabled: bool,
    last_id: u64,
    pub(crate) devices: Vec<Record>,
    // Old GotaTun packets can remain queued until the process exits.
    #[serde(skip)]
    retired: HashSet<u8>,
}

impl Drop for State {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) id: u64,
    name: String,
    pub(crate) public: String,
    pub(crate) ipv4: Ipv4Addr,
    ipv6: Ipv6Addr,
    pub(crate) enabled: bool,
    // Preserve the canonical v1 bytes whenever no limit is set.
    #[serde(default, skip_serializing_if = "Limits::unlimited")]
    pub(crate) limits: Limits,
}

pub(crate) fn fingerprint(public: &str) -> [u8; 32] {
    Sha256::digest(decode_key(public).expect("validated peer").as_bytes()).into()
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.chars().count() <= 64
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

pub(crate) fn decode_key(public: &str) -> Option<PublicKey> {
    let mut bytes = [0; 32];
    if public.len() != 44 || STANDARD.decode_slice(public, &mut bytes).ok()? != 32 {
        return None;
    }
    // X25519 accepts aliases. Require a little-endian coordinate below 2^255 - 19.
    let mut modulus = [0xff; 32];
    modulus[0] = 0xed;
    modulus[31] = 0x7f;
    bytes
        .iter()
        .rev()
        .cmp(modulus.iter().rev())
        .is_lt()
        .then(|| PublicKey::from(bytes))
}

fn addresses(server: &PublicKey, slot: u8) -> (Ipv4Addr, Ipv6Addr) {
    let mut ula = [0; 16];
    ula[0] = 0xfd;
    ula[1..6].copy_from_slice(&server.as_bytes()[..5]);
    ula[15] = slot;
    (Ipv4Addr::new(10, 83, 0, slot), Ipv6Addr::from(ula))
}

impl State {
    pub(crate) fn new() -> io::Result<Self> {
        let mut state = Self {
            version: 1,
            private: [0; 32],
            revision: 0,
            enabled: false,
            last_id: 0,
            devices: Vec::new(),
            retired: HashSet::new(),
        };
        getrandom::fill(&mut state.private).map_err(|_| io::ErrorKind::Other)?;
        Ok(state)
    }

    pub(crate) fn secret(&self) -> StaticSecret {
        StaticSecret::from(self.private)
    }

    pub(crate) fn public(&self) -> String {
        STANDARD.encode(PublicKey::from(&self.secret()).to_bytes())
    }

    fn valid_key(&self, public: &str, server: &PublicKey) -> bool {
        decode_key(public).is_some_and(|key| {
            key != *server && self.secret().diffie_hellman(&key).was_contributory()
        })
    }

    pub(crate) fn valid(&self, expected: &str) -> bool {
        if self.version != 1
            || self.private == [0; 32]
            || self.public() != expected
            || self.last_id > self.revision
            || self.devices.len() > SLOTS.len()
        {
            return false;
        }
        let server = PublicKey::from(&self.secret());
        let mut previous = 0;
        let mut names = HashSet::new();
        let mut keys = HashSet::new();
        let mut slots = HashSet::new();
        for device in &self.devices {
            let slot = device.ipv4.octets()[3];
            if device.id <= previous
                || !device.limits.valid()
                || device.id > self.last_id
                || !valid_name(&device.name)
                || device.name.trim() != device.name
                || !names.insert(device.name.to_lowercase())
                || !keys.insert(&device.public)
                || !self.valid_key(&device.public, &server)
                || !SLOTS.contains(&slot)
                || !slots.insert(slot)
                || addresses(&server, slot) != (device.ipv4, device.ipv6)
            {
                return false;
            }
            previous = device.id;
        }
        true
    }

    pub(crate) fn status(&self, endpoint: SocketAddrV4) -> Status {
        Status {
            revision: self.revision,
            enabled: self.enabled,
            server_public: self.public(),
            endpoint,
            dns: DNS,
            devices: self
                .devices
                .iter()
                .map(|d| Device {
                    id: d.id,
                    name: d.name.clone(),
                    key_fingerprint: STANDARD.encode(fingerprint(&d.public)),
                    limits: d.limits,
                    ipv4: d.ipv4,
                    ipv6: d.ipv6,
                    enabled: d.enabled,
                    handshake_age_secs: None,
                    rx_bytes: 0,
                    tx_bytes: 0,
                })
                .collect(),
        }
    }

    fn allocate(&self, public: &str) -> Result<(Ipv4Addr, Ipv6Addr), Rejection> {
        let server = PublicKey::from(&self.secret());
        if !self.valid_key(public, &server) || self.devices.iter().any(|d| d.public == public) {
            return Err(Rejection::Invalid);
        }
        let mut used = self.retired.clone();
        used.extend(self.devices.iter().map(|d| d.ipv4.octets()[3]));
        let slot = SLOTS
            .into_iter()
            .find(|s| !used.contains(s))
            .ok_or(Rejection::Unavailable)?;
        Ok(addresses(&server, slot))
    }

    pub(crate) fn changed(&self, revision: u64, action: Mutation) -> Result<Self, Rejection> {
        if revision != self.revision {
            return Err(Rejection::Conflict);
        }
        let mut next = self.clone();
        next.revision = revision.checked_add(1).ok_or(Rejection::Unavailable)?;
        let index = |id| {
            self.devices
                .iter()
                .position(|d| d.id == id)
                .ok_or(Rejection::Invalid)
        };
        match action {
            Mutation::Gateway { enabled } => next.enabled = enabled,
            Mutation::Add { name, public } => {
                if !valid_name(&name) {
                    return Err(Rejection::Invalid);
                }
                let name = name.trim().to_owned();
                let normalized = name.to_lowercase();
                if self
                    .devices
                    .iter()
                    .any(|d| d.name.to_lowercase() == normalized)
                {
                    return Err(Rejection::Invalid);
                }
                let (ipv4, ipv6) = self.allocate(&public)?;
                next.last_id = self.last_id.checked_add(1).ok_or(Rejection::Unavailable)?;
                next.devices.push(Record {
                    id: next.last_id,
                    name,
                    public,
                    ipv4,
                    ipv6,
                    enabled: true,
                    limits: Limits::default(),
                });
            }
            Mutation::Enable { id, enabled } => next.devices[index(id)?].enabled = enabled,
            Mutation::Limits { id, limits } => {
                if !limits.valid() {
                    return Err(Rejection::Invalid);
                }
                next.devices[index(id)?].limits = limits;
            }
            Mutation::Rekey { id, public } => {
                let record = &mut next.devices[index(id)?];
                next.retired.insert(record.ipv4.octets()[3]);
                (record.ipv4, record.ipv6) = self.allocate(&public)?;
                record.public = public;
            }
            Mutation::Delete { id } => {
                let record = next.devices.remove(index(id)?);
                next.retired.insert(record.ipv4.octets()[3]);
            }
        }
        Ok(next)
    }
}
