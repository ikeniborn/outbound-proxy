//! The panel owns one account snapshot. TLS identities and the catalog stay separate.
use super::{admit, issue, private_input, valid_login, Accounts, Error, Passwords, Record, MAX};
use crate::{
    analytics::{Analytics, Client, Row as ClientRow},
    store::Directory,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::time::Instant;
use zeroize::Zeroizing;

const FILE: &std::ffi::CStr = c"accounts.json";
// The panel edits whole UTC seconds with a four-digit year.
const LAST_SECOND: u64 = 253_402_300_799;

#[cfg(test)]
mod tests;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    label: String,
    suspended: bool,
    record: Record,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    revision: u64,
    accounts: Vec<Entry>,
}

pub(super) struct Managed {
    dir: PathBuf,
    current: Mutex<Current>,
}

// Compare the accepted bytes on each refresh. Parsing every verifier once
// per second would stall the listener for large account lists.
struct Current {
    snapshot: Snapshot,
    bytes: Zeroizing<Vec<u8>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Edit {
    login: String,
    revision: String,
    change: Change,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
enum Change {
    Create(Settings),
    Update(Settings),
    Suspend {},
    Enable {},
    Reset {},
    Disconnect {},
    Delete {},
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    label: String,
    limit: u16,
    expires: Option<u64>,
}

// Keep the wire types independent of the stored verifiers, even on first disclosure.
#[derive(Serialize)]
struct Row {
    login: String,
    label: String,
    suspended: bool,
    expired: bool,
    expires: Option<u64>,
    limit: u16,
    connections: usize,
}

#[derive(Serialize)]
pub(crate) struct View {
    mode: &'static str,
    revision: String,
    accounts: Vec<Row>,
}

type Result<T> = std::result::Result<T, Error>;
type Response = (View, Option<Zeroizing<String>>);

fn check_settings(label: &str, limit: u16, expires: Option<u64>) -> Result<()> {
    if label.trim() != label
        || label.chars().count() > 80
        || label.chars().any(char::is_control)
        || limit == 0
        || expires.is_some_and(|end| end > LAST_SECOND)
    {
        return Err(Error::InvalidSettings);
    }
    Ok(())
}

fn contents(root: &Directory) -> Result<Zeroizing<Vec<u8>>> {
    // Keep identities out of the writable bind. Ignore interrupted writes
    // without treating them as grants.
    for entry in root.entries()? {
        let name = entry?.file_name();
        if name != "accounts.json"
            && !name
                .to_str()
                .and_then(|n| n.strip_prefix(".write-"))
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Error::UnsafeStorage);
        }
    }
    let file = root.optional(FILE)?.ok_or(Error::UnsafeStorage)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX {
        return Err(Error::UnsafeStorage);
    }
    Ok(bytes)
}

impl Snapshot {
    fn grants(&self) -> Result<Accounts> {
        let mut accounts = Accounts::new();
        for entry in &self.accounts {
            let record = &entry.record;
            check_settings(&entry.label, record.limit, record.expires)?;
            admit(&mut accounts, record.clone())?;
        }
        // A suspended login still reserves its name.
        for entry in self.accounts.iter().filter(|e| e.suspended) {
            accounts.remove(&entry.record.login);
        }
        Ok(accounts)
    }

    fn change(&mut self, edit: Edit) -> Result<Option<Zeroizing<String>>> {
        let login = edit.login;
        let found = self.accounts.iter().position(|e| e.record.login == login);
        let mut password = None;
        match edit.change {
            Change::Create(Settings {
                label,
                limit,
                expires,
            }) => {
                if found.is_some() {
                    return Err(Error::Duplicate);
                }
                check_settings(&label, limit, expires)?;
                let (mut record, secret) = issue(login)?;
                record.limit = limit;
                record.expires = expires;
                self.accounts.push(Entry {
                    label,
                    suspended: false,
                    record,
                });
                password = Some(secret);
            }
            change => {
                let index = found.ok_or(Error::InvalidGeneration)?;
                let entry = &mut self.accounts[index];
                match change {
                    Change::Update(Settings {
                        label,
                        limit,
                        expires,
                    }) => {
                        entry.label = label;
                        entry.record.limit = limit;
                        entry.record.expires = expires;
                    }
                    Change::Suspend {} => entry.suspended = true,
                    Change::Enable {} => entry.suspended = false,
                    Change::Reset {} => {
                        let (record, secret) = issue(login)?;
                        entry.record.salt = record.salt;
                        entry.record.hash = record.hash;
                        password = Some(secret);
                    }
                    Change::Delete {} => {
                        self.accounts.remove(index);
                    }
                    _ => unreachable!("creation and disconnection are handled separately"),
                }
            }
        }
        self.revision = self.revision.checked_add(1).ok_or(Error::InvalidSettings)?;
        Ok(password)
    }
}

impl Passwords {
    pub(crate) fn managed(tls: &Path, dir: &Path) -> Result<Self> {
        if !dir.is_absolute() || dir.starts_with(tls) || tls.starts_with(dir) {
            return Err(Error::UnsafeStorage);
        }
        let mut users = Self::new(tls)?;
        if private_input(&users.path)?.metadata()?.len() != 0 {
            return Err(Error::InvalidSettings);
        }
        let bytes = contents(&Directory::existing(dir)?)?;
        let snapshot: Snapshot = crate::strict_json(&bytes).ok_or(Error::InvalidSettings)?;
        users.publish(snapshot.grants()?, None);
        users.managed = Some(Arc::new(Managed {
            dir: dir.into(),
            current: Mutex::new(Current { snapshot, bytes }),
        }));
        Ok(users)
    }

    pub(crate) fn writable(&self) -> bool {
        self.managed.is_some()
    }

    pub(crate) fn label_clients(&self, analytics: &Analytics, rows: &mut [ClientRow]) {
        let Some(managed) = &self.managed else { return };
        if !rows
            .iter()
            .any(|r| matches!(r.client, Some(Client::Account(_))))
        {
            return;
        }
        // An edit can hold this lock across file I/O. Prefer aliases to blocking the panel.
        let Ok(current) = managed.current.try_lock() else {
            return;
        };
        let grants = self.accounts.borrow();
        let mut labels = std::collections::HashMap::new();
        for entry in &current.snapshot.accounts {
            let login = &entry.record.login;
            // Older imports may use the login itself as the default label.
            if entry.label.is_empty() || entry.label.eq_ignore_ascii_case(login) {
                continue;
            }
            if let Some(grant) = grants.get(login).filter(|a| a.record.active()) {
                labels.insert(analytics.account(grant.analytics_id), &entry.label);
            }
        }
        for row in rows {
            if let Some(client @ Client::Account(_)) = row.client {
                row.label = labels.get(&client).copied().cloned();
            }
        }
    }

    // Keep the check and any resulting withdrawal under the same lock as
    // publication. Never merge an unreviewed external edit into panel state.
    fn checked_dir(
        &self,
        managed: &Managed,
        current: &Current,
        writing: bool,
    ) -> Result<Directory> {
        let close = |_: &Error| self.publish(Accounts::new(), None);
        let dir = Directory::existing(&managed.dir).inspect_err(close)?;
        if writing {
            dir.lock()?;
        }
        self.check_inputs(&dir, current)?;
        Ok(dir)
    }

    fn check_inputs(&self, dir: &Directory, current: &Current) -> Result<()> {
        let check = || {
            if private_input(&self.path)?.metadata()?.len() != 0 || contents(dir)? != current.bytes
            {
                return Err(Error::UnsafeStorage);
            }
            Ok(())
        };
        check().inspect_err(|_| self.publish(Accounts::new(), None))
    }

    pub(super) fn refresh_managed(&self) {
        let managed = self.managed.as_ref().unwrap();
        let Ok(current) = managed.current.lock() else {
            return self.publish(Accounts::new(), None);
        };
        if self.checked_dir(managed, &current, false).is_err() {
            return;
        }
        if self.accounts.borrow().is_empty()
            && current.snapshot.accounts.iter().any(|e| !e.suspended)
        {
            self.publish(current.snapshot.grants().unwrap_or_default(), None);
        } else {
            // Wake sessions to recheck UTC expiry after a clock adjustment or
            // host suspension, even when the approved file has not changed.
            self.accounts.send_modify(|_| {});
        }
    }

    pub(crate) async fn administer(&self, edit: Option<Edit>, expiry: Instant) -> Result<Response> {
        let users = self.clone();
        let permit = if matches!(
            edit.as_ref().map(|e| &e.change),
            Some(Change::Create(_) | Change::Reset {})
        ) {
            Some(
                self.workers
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Timeout)?,
            )
        } else {
            None
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            users.access(edit, expiry)
        })
        .await
        .map_err(|_| Error::Storage)?
    }

    fn access(&self, edit: Option<Edit>, expiry: Instant) -> Result<Response> {
        let managed = self.managed.as_ref().ok_or(Error::InvalidSettings)?;
        let mut saved = managed.current.lock().map_err(|_| Error::Storage)?;
        if Instant::now() >= expiry {
            return Err(Error::Refused);
        }
        let dir = self.checked_dir(managed, &saved, edit.is_some())?;
        let current = &saved.snapshot;
        let mut password = None;
        if let Some(edit) = edit {
            if Instant::now() >= expiry {
                return Err(Error::Refused);
            }
            if edit.revision != current.revision.to_string() {
                return Err(Error::InvalidGeneration);
            }
            if !valid_login(&edit.login) {
                return Err(Error::InvalidSettings);
            }
            if matches!(edit.change, Change::Disconnect {}) {
                if !current
                    .accounts
                    .iter()
                    .any(|e| e.record.login == edit.login)
                {
                    return Err(Error::InvalidGeneration);
                }
                self.publish(current.grants()?, Some(&edit.login));
            } else {
                let mut next = current.clone();
                password = next.change(edit)?;
                let grants = next.grants()?;
                let mut bytes =
                    Zeroizing::new(serde_json::to_vec(&next).map_err(|_| Error::Storage)?);
                bytes.push(b'\n');
                if bytes.len() as u64 > MAX {
                    return Err(Error::InvalidSettings);
                }
                // Password generation can take time. Recheck the approved input
                // under the writer lock immediately before replacing it.
                self.check_inputs(&dir, &saved)?;
                if Instant::now() >= expiry {
                    return Err(Error::Refused);
                }
                if let Err(error) =
                    dir.replace(FILE, |file| file.write_all(&bytes).map_err(Error::from))
                {
                    // A directory sync can fail after rename. Never serve a revoked
                    // grant from memory when disk and the old snapshot diverge.
                    let _ = self.check_inputs(&dir, &saved);
                    return Err(error);
                }
                *saved = Current {
                    snapshot: next,
                    bytes,
                };
                self.publish(grants, None);
            }
        } else if self.accounts.borrow().is_empty() {
            self.publish(current.grants()?, None);
        }
        let current = &saved.snapshot;
        let grants = self.accounts.borrow();
        let accounts = current
            .accounts
            .iter()
            .map(|e| {
                let record = &e.record;
                let connections = grants.get(&record.login).map_or(0, |a| {
                    usize::from(record.limit) - a.slots.available_permits()
                });
                Row {
                    login: record.login.clone(),
                    label: e.label.clone(),
                    suspended: e.suspended,
                    expired: !record.active(),
                    expires: record.expires,
                    limit: record.limit,
                    connections,
                }
            })
            .collect();
        Ok((
            View {
                mode: "managed",
                revision: current.revision.to_string(),
                accounts,
            },
            password,
        ))
    }
}
