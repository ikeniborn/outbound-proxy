//! Private password records for the independent TLS CONNECT entrance.
mod management;
use crate::{store::private_input, Error};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
pub(crate) use management::{Edit, View};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Record {
    login: String,
    salt: [u8; 16],
    hash: [u8; 32],
    limit: u16,
    expires: Option<u64>,
}

fn valid_login(login: &str) -> bool {
    (1..=64).contains(&login.len())
        && login
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn credentials(value: &[u8]) -> Option<(String, Zeroizing<Vec<u8>>)> {
    let (scheme, token) = std::str::from_utf8(value).ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let decoded = Zeroizing::new(STANDARD.decode(token.trim_start_matches(' ')).ok()?);
    let colon = decoded.iter().position(|&b| b == b':')?;
    let login = std::str::from_utf8(&decoded[..colon]).ok()?;
    let password = &decoded[colon + 1..];
    if !valid_login(login) || password.is_empty() || password.iter().any(u8::is_ascii_control) {
        return None;
    }
    Some((login.to_owned(), Zeroizing::new(password.to_vec())))
}

// The file cannot select a different algorithm or increase the verification cost.
fn derive(password: &[u8], salt: &[u8; 16]) -> Result<[u8; 32], Error> {
    let mut hash = [0; 32];
    let params = Params::new(19 * 1024, 2, 1, Some(32)).map_err(|_| Error::InvalidSettings)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut hash)
        .map_err(|_| Error::InvalidSettings)?;
    Ok(hash)
}

/// Return the private JSON line and a one-time password for the local operator.
pub fn password_record(login: String) -> Result<(String, Zeroizing<String>), Error> {
    let (record, password) = issue(login)?;
    Ok((
        serde_json::to_string(&record).map_err(|_| Error::Storage)?,
        password,
    ))
}

fn issue(login: String) -> Result<(Record, Zeroizing<String>), Error> {
    if !valid_login(&login) {
        return Err(Error::InvalidName);
    }
    let mut bytes = Zeroizing::new([0u8; 24]);
    let mut salt = [0u8; 16];
    getrandom::fill(bytes.as_mut()).map_err(|_| Error::Storage)?;
    getrandom::fill(&mut salt).map_err(|_| Error::Storage)?;
    let password = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice()));
    let record = Record {
        login,
        salt,
        hash: derive(password.as_bytes(), &salt)?,
        limit: 16,
        expires: None,
    };
    Ok((record, password))
}

impl Record {
    fn active(&self) -> bool {
        self.expires.is_none_or(|end| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|now| now.as_secs() < end)
        })
    }
}

struct Account {
    record: Record,
    slots: Arc<Semaphore>,
    analytics_id: u64,
}

type Accounts = HashMap<String, Arc<Account>>;
const MAX: u64 = 1024 * 1024;

fn admit(accounts: &mut Accounts, record: Record) -> Result<(), Error> {
    if !valid_login(&record.login) || record.limit == 0 || accounts.contains_key(&record.login) {
        return Err(Error::InvalidSettings);
    }
    let slots = Arc::new(Semaphore::new(record.limit.into()));
    // publish retains the same Arc for an unchanged grant. Recreated logins
    // must not inherit the previous grant's route history.
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let analytics_id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    accounts.insert(
        record.login.clone(),
        Arc::new(Account {
            record,
            slots,
            analytics_id,
        }),
    );
    Ok(())
}

fn load(path: &Path) -> Result<Accounts, Error> {
    let file = private_input(path)?;
    let mut data = String::new();
    file.take(MAX + 1).read_to_string(&mut data)?;
    if data.len() as u64 > MAX {
        return Err(Error::InvalidSettings);
    }
    let mut accounts = Accounts::new();
    for line in data.lines() {
        let record: Record = serde_json::from_str(line).map_err(|_| Error::InvalidSettings)?;
        admit(&mut accounts, record)?;
    }
    Ok(accounts)
}

#[derive(Clone)]
pub(crate) struct Passwords {
    path: PathBuf,
    managed: Option<Arc<management::Managed>>,
    accounts: watch::Sender<Accounts>,
    workers: Arc<Semaphore>,
    peers: Arc<Mutex<HashMap<IpAddr, Arc<Semaphore>>>>,
}

pub(crate) struct Session {
    account: Arc<Account>,
    updates: watch::Receiver<Accounts>,
    _permit: OwnedSemaphorePermit,
}

impl Session {
    pub(crate) fn analytics_id(&self) -> u64 {
        self.account.analytics_id
    }

    pub async fn revoked(&mut self) {
        let account = &self.account;
        let withdrawn = self.updates.wait_for(|accounts| {
            !accounts
                .get(&account.record.login)
                .is_some_and(|current| Arc::ptr_eq(current, account) && current.record.active())
        });
        // Enforce the issued deadline even if the next snapshot read stalls.
        if let Some(end) = account.record.expires {
            let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
                return;
            };
            let remaining = Duration::from_secs(end).saturating_sub(now);
            let _ = tokio::time::timeout(remaining, withdrawn).await;
        } else {
            let _ = withdrawn.await;
        }
    }
}

impl Passwords {
    pub fn new(dir: &Path) -> Result<Self, Error> {
        let path = dir.join("accounts.jsonl");
        load(&path)?;
        Ok(Self {
            path,
            managed: None,
            accounts: watch::channel(Accounts::new()).0,
            workers: Arc::new(Semaphore::new(2)),
            peers: Arc::default(),
        })
    }

    pub async fn refresh(&self) {
        if self.managed.is_some() {
            let users = self.clone();
            if tokio::task::spawn_blocking(move || users.refresh_managed())
                .await
                .is_err()
            {
                self.publish(Accounts::new(), None);
            }
            return;
        }
        let path = self.path.clone();
        let next = tokio::task::spawn_blocking(move || load(&path))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        self.publish(next, None);
    }

    fn publish(&self, mut next: Accounts, disconnect: Option<&str>) {
        // Preserve the live permits of unchanged users. Missing or invalid input
        // revokes all password grants until a valid snapshot is available.
        self.accounts.send_modify(|current| {
            for (name, account) in &mut next {
                if disconnect == Some(name.as_str()) {
                    continue;
                }
                if let Some(old) = current.get(name).filter(|old| old.record == account.record) {
                    *account = old.clone();
                }
            }
            *current = next;
        });
    }

    fn peer_slots(&self, peer: IpAddr) -> Arc<Semaphore> {
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|_, slots| Arc::strong_count(slots) > 1);
        peers
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(2)))
            .clone()
    }

    pub async fn authenticate(&self, peer: IpAddr, value: &[u8]) -> Result<Session, Error> {
        let (login, password) = credentials(value).ok_or(Error::Refused)?;
        let peer_slot = self
            .peer_slots(peer)
            .acquire_owned()
            .await
            .map_err(|_| Error::Refused)?;
        let updates = self.accounts.subscribe();
        let permit = self
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::Refused)?;
        let account = updates.borrow().get(&login).cloned();
        let candidate = account.clone();
        // A cancelled request must not release a running hash worker's budget.
        let valid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let salt = candidate.as_ref().map_or(&[0; 16], |a| &a.record.salt);
            let result = derive(&password, salt);
            candidate.is_some_and(|a| {
                result.is_ok_and(|hash| bool::from(hash.ct_eq(&a.record.hash))) && a.record.active()
            })
        })
        .await
        .map_err(|_| Error::Refused)?;
        if !valid {
            // Delay only this peer. Release the shared hash worker immediately.
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(peer_slot);
            return Err(Error::Refused);
        }
        let account = account.ok_or(Error::Refused)?;
        if !updates
            .borrow()
            .get(&login)
            .is_some_and(|current| Arc::ptr_eq(current, &account) && current.record.active())
        {
            return Err(Error::Refused);
        }
        let slot = account
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Timeout)?;
        Ok(Session {
            account,
            updates,
            _permit: slot,
        })
    }
}

#[cfg(test)]
mod tests;
