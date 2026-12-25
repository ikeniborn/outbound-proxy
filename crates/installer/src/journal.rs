//! Keep one host lock across policy, Compose and the durable commit.
use crate::{backup::Evidence, preflight, uuid, valid_owner, DeployError, Deployment, Result};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const PRIVATE: DeployError =
    DeployError("Use a private deployment directory and unlinked regular files.");
const INVALID: DeployError = DeployError("Invalid deployment record.");
const STAGE: &str = ".outbound-proxy-stage-";
const RECORD: &str = "deployment.json";
pub const CLEANUP_FAILED: DeployError =
    DeployError("Settings applied. Recovery marker cleanup failed. Check status before retrying.");
#[cfg(unix)]
const RECORD_UNCERTAIN: DeployError = DeployError(
    "The deployment.json update is uncertain. Check status and preserve .outbound-proxy-recovery-* files before retrying.",
);
#[cfg(unix)]
const UNCERTAIN:DeployError=DeployError(
    "Publication is uncertain. Check the target and any .outbound-proxy-recovery-* files before retrying.",
);

#[cfg(unix)]
fn protected(path: &Path, directory: bool) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no preconditions.
    if m.uid() != unsafe { libc::geteuid() }
        || if directory {
            !m.is_dir() || m.mode() & 0o7777 != 0o700
        } else {
            !m.is_file() || m.nlink() != 1 || m.mode() & 0o7777 != 0o600
        }
    {
        return Err(PRIVATE);
    }
    Ok(())
}

#[cfg(windows)]
fn protected(path: &Path, directory: bool) -> Result<()> {
    use crate::{Runner, System};
    // The bootstrap creates private state. Never change an existing operator ACL.
    let script = r#"
$ErrorActionPreference='Stop'
$item=Get-Item -LiteralPath $env:OP_PRIVATE -Force
if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $item.PSIsContainer -ne ($env:OP_KIND -eq 'directory') -or
    (!$item.PSIsContainer -and $item.LinkType)) { throw 'Unexpected path' }
$acl=Get-Acl -LiteralPath $item.FullName
$allowed=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
    Where-Object AccessControlType -eq Allow | ForEach-Object { $_.IdentityReference.Value })
ConvertTo-Json -Compress -InputObject @{
    user=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    allowed=$allowed
}
"#;
    let response = System.run(
        &[
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        "",
        &[
            ("OP_PRIVATE", path.to_str().ok_or(PRIVATE)?),
            ("OP_KIND", if directory { "directory" } else { "file" }),
        ],
    )?;
    check_acl(&response)
}

pub(crate) fn private_directory(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(PRIVATE);
    }
    for parent in path.ancestors() {
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir() {
            return Err(PRIVATE);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if meta.file_attributes() & 0x400 != 0 {
                return Err(PRIVATE);
            }
        }
    }
    protected(path, true)
}

pub(crate) fn existing_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => {
            protected(path, false)?;
            Ok(true)
        }
        Ok(_) => Err(PRIVATE),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn stage(directory: &Path, managed: bool) -> Result<NamedTempFile> {
    let file = if managed {
        tempfile::Builder::new()
            .prefix(&format!("{STAGE}{}", uuid()?))
            .rand_bytes(0)
            .tempfile_in(directory)?
    } else {
        NamedTempFile::new_in(directory)?
    };
    protected(file.path(), false)?;
    Ok(file)
}

#[cfg(unix)]
fn exchange(old: &Path, new: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let old = CString::new(old.as_os_str().as_bytes()).map_err(|_| PRIVATE)?;
    let new = CString::new(new.as_os_str().as_bytes()).map_err(|_| PRIVATE)?;
    // SAFETY: Both NUL-terminated paths stay allocated during this call.
    #[cfg(target_os = "linux")]
    let status = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    #[cfg(target_os = "macos")]
    let status = unsafe { libc::renamex_np(old.as_ptr(), new.as_ptr(), libc::RENAME_SWAP) };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(unix)]
fn publish_existing(
    file: NamedTempFile,
    target: &Path,
    mut swap: impl FnMut(&Path, &Path) -> Result<()>,
    mut sync: impl FnMut() -> io::Result<()>,
) -> Result<()> {
    // The exchanged path may become the last copy of the previous data.
    // Move it outside the staging cleanup namespace before any exchange.
    let path = target.with_file_name(format!(".outbound-proxy-recovery-{}", uuid()?));
    file.persist_noclobber(&path).map_err(|e| e.error)?;
    let mut retained = tempfile::TempPath::try_from_path(path)?;
    File::open(target.parent().ok_or(PRIVATE)?)?.sync_all()?;
    swap(&retained, target)?;
    if let Err(error) = sync() {
        retained.disable_cleanup(true);
        let reversed = swap(&retained, target);
        let durable = sync();
        if reversed.is_err() || durable.is_err() {
            return Err(if target.ends_with(RECORD) {
                RECORD_UNCERTAIN
            } else {
                UNCERTAIN
            });
        }
        retained.disable_cleanup(false);
        return Err(error.into());
    }
    Ok(())
}

/// Keep the old inode until the parent directory confirms the rename.
pub(crate) fn publish(file: NamedTempFile, target: &Path) -> Result<()> {
    protected(file.path(), false)?;
    file.as_file().sync_all()?;
    let exists = existing_file(target)?;
    #[cfg(unix)]
    {
        let directory = File::open(target.parent().ok_or(PRIVATE)?)?;
        if exists {
            return publish_existing(file, target, exchange, || directory.sync_all());
        }
        fs::rename(file.path(), target)?;
        if let Err(e) = directory.sync_all() {
            let removed = fs::remove_file(target);
            let durable = directory.sync_all();
            if removed.is_err() || durable.is_err() {
                return Err(UNCERTAIN);
            }
            return Err(e.into());
        }
    }
    #[cfg(windows)]
    {
        let _ = exists;
        file.persist(target).map_err(|e| e.error)?;
    }
    Ok(())
}

pub struct Journal {
    path: PathBuf,
    _lock: File,
}

/// This private sidecar is valid only for the current client-removal transaction.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientRestore {
    deployment: [u8; 32],
    original: String,
    normalized: Option<String>,
    catalog: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    migrated_catalog: Option<[u8; 32]>,
}

impl ClientRestore {
    pub fn matches(&self, live: &Evidence) -> Result<bool> {
        Ok(!live.view.docker
            && self.normalized.as_ref() == Some(&live.generation)
            && self.catalog == live.without_docker()?)
    }
    pub fn repaired(&self, live: &Evidence) -> Result<bool> {
        Ok(live.view.docker
            && self.normalized.as_ref() != Some(&live.generation)
            && self.catalog == live.without_docker()?)
    }
}

impl Journal {
    fn preference(&self) -> PathBuf {
        self.path.with_file_name("restore-docker.json")
    }

    pub(crate) fn clear_preference(&self) -> Result<()> {
        let path = self.preference();
        if existing_file(&path)? {
            fs::remove_file(&path)?;
            #[cfg(unix)]
            File::open(path.parent().unwrap())?.sync_all()?;
        }
        Ok(())
    }

    fn save_preference(&self, marker: &ClientRestore) -> Result<()> {
        let mut file = stage(self.path.parent().unwrap(), true)?;
        serde_json::to_writer(&mut file, marker)?;
        publish(file, &self.preference())
    }

    pub(crate) fn remember_preference(
        &self,
        record: &Deployment,
        prior: &Evidence,
        gateway_enabled: bool,
    ) -> Result<()> {
        if prior.view.docker
            && record.active.as_ref().is_some_and(|c| c.clients)
            && record.pending.as_ref().is_some_and(|c| !c.clients)
        {
            self.save_preference(&ClientRestore {
                deployment: Sha256::digest(serde_json::to_vec(record)?).into(),
                original: prior.generation.clone(),
                normalized: None,
                catalog: prior.without_docker()?,
                migrated_catalog: prior
                    .default_profile
                    .filter(|_| gateway_enabled)
                    .map(|credentials| prior.preference_fingerprint(credentials))
                    .transpose()?,
            })?;
        }
        Ok(())
    }

    pub(crate) fn client_restore(
        &self,
        record: &Deployment,
        read_live: impl FnOnce() -> Result<Evidence>,
    ) -> Result<Option<ClientRestore>> {
        let path = self.preference();
        if !existing_file(&path)? {
            return Ok(None);
        }
        let mut marker: ClientRestore = serde_json::from_slice(&fs::read(path)?)?;
        let transaction: [u8; 32] = Sha256::digest(serde_json::to_vec(record)?).into();
        if marker.deployment != transaction
            || !record.active.as_ref().is_some_and(|c| c.clients)
            || record.pending.as_ref().is_none_or(|c| c.clients)
        {
            return Err(INVALID);
        }
        if marker.normalized.is_none() {
            let live = read_live()?;
            let catalog = live.without_docker()?;
            if live.view.docker
                || live.generation == marker.original
                || (catalog != marker.catalog && marker.migrated_catalog != Some(catalog))
            {
                self.clear_preference()?;
                return Ok(None);
            }
            // Pin before restarting the old service. A later manual off creates a different generation.
            marker.catalog = catalog;
            marker.migrated_catalog = None;
            marker.normalized = Some(live.generation);
            self.save_preference(&marker)?;
        }
        Ok(Some(marker))
    }

    pub fn open(directory: &Path) -> Result<Self> {
        if !directory.try_exists()? {
            let mut create = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                create.mode(0o700);
            }
            create.recursive(true).create(directory)?;
            #[cfg(unix)]
            File::open(directory.parent().ok_or(PRIVATE)?)?.sync_all()?;
        }
        private_directory(directory)?;
        let path = directory.join("lock");
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            existing_file(&path)?;
            options.share_mode(0);
        }
        let lock = options.open(&path)?;
        #[cfg(unix)]
        {
            use std::os::unix::{
                fs::{MetadataExt, PermissionsExt},
                io::AsRawFd,
            };
            let m = lock.metadata()?;
            // SAFETY: geteuid requires no arguments.
            if !m.is_file() || m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } {
                return Err(PRIVATE);
            }
            // SAFETY: The guard owns this open descriptor through the entire deployment.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(DeployError(
                    "The deployment is locked by another operation.",
                ));
            }
            // Older POSIX installers created the empty lock with the operator's umask.
            lock.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        // A killed writer can leave only its own staging file. The lock excludes live writers.
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix(STAGE))
                .is_some_and(valid_owner)
                && existing_file(&entry.path()) == Ok(true)
            {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Self {
            path: directory.join(RECORD),
            _lock: lock,
        })
    }

    // A previous exchange may have failed to make the rename durable.
    // The operator must reconcile both preserved files before another mutation.
    pub(crate) fn require_certain(&self) -> Result<()> {
        for entry in fs::read_dir(self.path.parent().unwrap())? {
            if entry?
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix(".outbound-proxy-recovery-"))
                .is_some_and(valid_owner)
            {
                return Err(DeployError("Unresolved deployment exchange. Preserve and check the recovery files before retrying."));
            }
        }
        Ok(())
    }

    pub fn exists(&self) -> Result<bool> {
        existing_file(&self.path)
    }

    pub fn read(&self) -> Result<Deployment> {
        if !self.exists()? {
            return Ok(Deployment {
                removing: false,
                gateway_volume: None,
                owner: uuid()?,
                active: None,
                previous: None,
                pending: None,
            });
        }
        let bytes = fs::read(&self.path)?;
        let raw: serde_json::Value = serde_json::from_slice(&bytes)?;
        if raw.get("active").is_none() || raw.get("previous").is_none() {
            return Err(INVALID);
        }
        let record: Deployment = serde_json::from_slice(&bytes)?;
        validate(&record)?;
        Ok(record)
    }

    pub fn write(&self, record: &Deployment) -> Result<()> {
        validate(record)?;
        let mut file = stage(self.path.parent().unwrap(), true)?;
        serde_json::to_writer(&mut file, record)?;
        publish(file, &self.path)
    }

    pub(crate) fn finish(
        &self,
        result: Result<()>,
        recover: impl FnOnce(DeployError) -> Result<()>,
    ) -> Result<()> {
        if let Err(error) = result {
            // Only a failed deployment record exchange can invalidate our in-memory pending state.
            // A failed backup or preference publication still requires ordinary recovery.
            #[cfg(unix)]
            if error == RECORD_UNCERTAIN {
                return Err(match self.read() {
                    Ok(record) if record.pending.is_some() => DeployError(
                        "The deployment.json update is uncertain. Recovery is pending. Preserve .outbound-proxy-recovery-* files and check status before retrying.",
                    ),
                    Ok(record) if record.active.is_some() => DeployError(
                        "The deployment.json update is uncertain. Active settings are visible without pending recovery. Preserve .outbound-proxy-recovery-* files and check status before retrying.",
                    ),
                    _ => RECORD_UNCERTAIN,
                });
            }
            recover(error)?;
            return Err(error);
        }
        self.clear_preference().map_err(|_| CLEANUP_FAILED)
    }
}

fn validate(record: &Deployment) -> Result<()> {
    if !valid_owner(&record.owner)
        || (record.active.is_none() && record.previous.is_some())
        || record.removing && record.pending.is_none()
    {
        return Err(INVALID);
    }
    let receipt = record.gateway_volume.as_ref();
    let pending = record.pending.as_ref().and_then(|c| c.gateway.as_ref());
    if let Some(volume) = receipt {
        if !valid_owner(&volume.id) || volume.creating && volume.public_key.is_some() {
            return Err(INVALID);
        }
        match &volume.public_key {
            Some(key) => crate::gateway::check_key(key)?,
            None if pending.is_some_and(|g| g.public_key.is_none()) => {}
            None => return Err(INVALID),
        }
    }
    for (pending_config, config) in [
        (false, &record.active),
        (true, &record.pending),
        (false, &record.previous),
    ] {
        let Some(config) = config else { continue };
        preflight::proxy_settings(config)?;
        if let Some(gateway) = &config.gateway {
            let volume = receipt.ok_or(INVALID)?;
            if gateway.public_key != volume.public_key {
                return Err(INVALID);
            }
            if pending_config {
                gateway.check_policy()?;
            } else {
                gateway.check()?;
            }
        }
        if cfg!(unix)
            && config.lan.is_some()
            && config.interface.as_ref().is_none_or(|s| {
                !(1..=15).contains(&s.len())
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
            })
        {
            return Err(INVALID);
        }
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn check_acl(text: &str) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Acl {
        user: String,
        owner: String,
        allowed: Vec<String>,
    }
    let acl: Acl = serde_json::from_str(text)?;
    let trusted = [&acl.user, "S-1-5-18", "S-1-5-32-544"];
    if acl.allowed.is_empty()
        || !trusted.contains(&acl.owner.as_str())
        || acl.allowed.iter().any(|id| !trusted.contains(&id.as_str()))
    {
        return Err(PRIVATE);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn uncertain_deployment_commit_cannot_start_an_unjournaled_recovery() {
        use std::os::unix::fs::PermissionsExt;
        for fail_reverse in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let journal = Journal::open(dir.path()).unwrap();
            let mut pending = journal.read().unwrap();
            let config = |port| crate::Config {
                port,
                image: format!("sha256:{}", "a".repeat(64)),
                clients: false,
                inventory: false,
                lan: None,
                subnet: None,
                interface: None,
                gateway: None,
                https: None,
            };
            pending.active = Some(config(18888));
            pending.pending = Some(config(19999));
            journal.write(&pending).unwrap();
            let mut committed = pending.clone();
            committed.previous = committed.active.take();
            committed.active = committed.pending.take();
            let mut file = stage(dir.path(), true).unwrap();
            serde_json::to_writer(&mut file, &committed).unwrap();
            file.as_file().sync_all().unwrap();
            let mut swaps = 0;
            let result = publish_existing(
                file,
                &journal.path,
                |a, b| {
                    swaps += 1;
                    if fail_reverse && swaps == 2 {
                        return Err(PRIVATE);
                    }
                    exchange(a, b)
                },
                || Err(io::Error::other("sync failed")),
            );
            assert_eq!(swaps, 2);
            let error = journal
                .finish(result, |_| {
                    panic!("interrupted after stopping the verified candidate")
                })
                .unwrap_err();
            assert!(error.0.contains("uncertain"));
            assert!(error.0.contains(if fail_reverse {
                "Active settings"
            } else {
                "Recovery is pending"
            }));
            drop(journal);
            let disk = Journal::open(dir.path()).unwrap().read().unwrap();
            let retained = fs::read_dir(dir.path())
                .unwrap()
                .flatten()
                .find(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(".outbound-proxy-recovery-")
                })
                .unwrap();
            let other: Deployment =
                serde_json::from_slice(&fs::read(retained.path()).unwrap()).unwrap();
            let (new, old) = if fail_reverse {
                (disk, other)
            } else {
                (other, disk)
            };
            assert_eq!(new.active, Some(config(19999)));
            assert!(new.pending.is_none());
            assert_eq!(old.active, Some(config(18888)));
            assert_eq!(old.pending, Some(config(19999)));
        }
    }
    #[cfg(unix)]
    #[test]
    fn uncertain_publication_preserves_both_files_after_reopening_the_journal() {
        use std::{io::Write, os::unix::fs::PermissionsExt};
        for fail_reverse in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let target = dir.path().join("catalog.tar.gz");
            let mut initial = stage(dir.path(), true).unwrap();
            initial.write_all(b"previous").unwrap();
            publish(initial, &target).unwrap();
            let mut next = stage(dir.path(), true).unwrap();
            next.write_all(b"candidate").unwrap();
            let mut swaps = 0;
            let mut syncs = 0;
            let error = publish_existing(
                next,
                &target,
                |a, b| {
                    swaps += 1;
                    if fail_reverse && swaps == 2 {
                        return Err(PRIVATE);
                    }
                    exchange(a, b)
                },
                || {
                    syncs += 1;
                    if syncs == 1 || !fail_reverse {
                        Err(io::Error::other("sync failed"))
                    } else {
                        Ok(())
                    }
                },
            )
            .unwrap_err();
            let guard = Journal::open(dir.path()).unwrap();
            let mut rollback = false;
            assert_eq!(
                guard.finish(Err(error), |_| {
                    rollback = true;
                    Ok(())
                }),
                Err(error)
            );
            assert!(rollback);
            let contents = fs::read_dir(dir.path())
                .unwrap()
                .map(|e| fs::read(e.unwrap().path()).unwrap())
                .collect::<Vec<_>>();
            assert!(contents.iter().any(|b| b == b"previous"));
            assert!(contents.iter().any(|b| b == b"candidate"));
            assert!(error.0.contains("uncertain"));
            assert_eq!(syncs, 2);
        }
    }
    #[test]
    fn windows_permissions_reject_unknown_grants_foreign_owners_and_null_acls() {
        let mut acl = serde_json::json!({"user":"S-1-5-21-99","owner":"S-1-5-21-99","allowed":["S-1-5-21-99","S-1-5-18","S-1-5-32-544"]});
        assert!(check_acl(&acl.to_string()).is_ok());
        acl["owner"] = "S-1-5-21-10".into();
        assert!(check_acl(&acl.to_string()).is_err());
        acl["owner"] = "S-1-5-32-544".into();
        acl["allowed"][1] = "S-1-1-0".into();
        assert!(check_acl(&acl.to_string()).is_err());
        acl["allowed"] = serde_json::json!([]);
        assert!(check_acl(&acl.to_string()).is_err());
    }
}
