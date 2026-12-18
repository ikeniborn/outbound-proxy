use crate::state::State;
use gateway_api::{Mutation, Rejection, Status};
use rustix::fs::{self, AtFlags, Dir, Mode, OFlags, RenameFlags, ResolveFlags};
use std::{
    fs::File,
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};
use zeroize::Zeroizing;

const DOCUMENT: &str = "state.json";
const TEMP: &str = ".state.tmp";
const MAX_SIZE: u64 = 256 * 1024;

fn check(file: &File, directory: bool) -> io::Result<()> {
    let meta = file.metadata()?;
    let private = if directory {
        meta.is_dir() && meta.mode() & 0o7777 == 0o700
    } else {
        meta.is_file() && meta.mode() & 0o7777 == 0o600 && meta.nlink() == 1
    };
    if !private || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn lock(root: &Path) -> io::Result<File> {
    if root.components().any(|part| part == Component::ParentDir) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let dir = File::from(fs::openat2(
        fs::CWD,
        root,
        OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?);
    check(&dir, true)?;
    dir.try_lock()?;
    Ok(dir)
}

fn open_file(dir: &File, name: &str, flags: OFlags) -> io::Result<File> {
    let file = File::from(fs::openat(
        dir,
        name,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::RUSR | Mode::WUSR,
    )?);
    check(&file, false)?;
    Ok(file)
}

fn read(dir: &File) -> io::Result<Zeroizing<Vec<u8>>> {
    check(dir, true)?;
    let file = open_file(dir, DOCUMENT, OFlags::RDONLY)?;
    let len = file.metadata()?.len();
    if len > MAX_SIZE {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(len as usize));
    file.take(len + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn encode(state: &State) -> io::Result<Zeroizing<Vec<u8>>> {
    serde_json::to_vec(state)
        .map(Zeroizing::new)
        .map_err(|_| ErrorKind::InvalidData.into())
}

fn write(dir: &File, bytes: &[u8], flags: RenameFlags) -> io::Result<()> {
    let mut file = open_file(dir, TEMP, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
    let result = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(test)]
        tests::check(tests::Fault::BeforeRename)?;
        fs::renameat_with(dir, TEMP, dir, DOCUMENT, flags)?;
        #[cfg(test)]
        tests::check(tests::Fault::AfterRename)?;
        dir.sync_all()
    })();
    if result.is_err() {
        let _ = fs::unlinkat(dir, TEMP, AtFlags::empty());
    }
    // Reopen under the same lock. Only a byte-exact, durably linked candidate
    // may advance the in-memory revision after an uncertain rename or sync.
    if read(dir)?.as_slice() != bytes {
        return Err(ErrorKind::InvalidData.into());
    }
    result.or_else(|_| dir.sync_all())
}

/// Holds the exclusive directory lock for the lifetime of the gateway.
pub struct Store {
    dir: File,
    pub(crate) state: State,
    endpoint: SocketAddrV4,
}

impl Store {
    /// Check compatibility without cleaning up or writing to the offline volume.
    pub fn verify(root: &Path) -> io::Result<String> {
        Ok(Self::load(&lock(root)?, None)?.public())
    }

    pub fn provision(root: &Path) -> io::Result<String> {
        let dir = lock(root)?;
        for entry in Dir::read_from(&dir)? {
            if !matches!(entry?.file_name().to_bytes(), b"." | b"..") {
                return Err(ErrorKind::AlreadyExists.into());
            }
        }
        let state = State::new()?;
        write(&dir, &encode(&state)?, RenameFlags::NOREPLACE)?;
        Ok(state.public())
    }

    fn load(dir: &File, expected: Option<&str>) -> io::Result<State> {
        let bytes = read(dir)?;
        let state: State = serde_json::from_slice(&bytes).map_err(|_| ErrorKind::InvalidData)?;
        let public = state.public();
        if !state.valid(expected.unwrap_or(&public)) || encode(&state)? != bytes {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(state)
    }

    pub fn open(root: &Path, expected: &str) -> io::Result<Self> {
        let dir = lock(root)?;
        let state = Self::load(&dir, Some(expected))?;
        // A crash before rename can leave the private temporary file behind.
        match open_file(&dir, TEMP, OFlags::RDONLY) {
            Ok(_) => fs::unlinkat(&dir, TEMP, AtFlags::empty())?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        dir.sync_all()?;
        Ok(Self {
            dir,
            state,
            endpoint: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
        })
    }

    pub fn set_endpoint(&mut self, endpoint: SocketAddrV4) {
        self.endpoint = endpoint;
    }

    pub fn status(&self) -> Status {
        self.state.status(self.endpoint)
    }

    pub fn change(&mut self, revision: u64, action: Mutation) -> Result<(), Rejection> {
        self.commit(self.state.changed(revision, action)?)
    }

    pub(crate) fn commit(&mut self, next: State) -> Result<(), Rejection> {
        if self.state.revision.checked_add(1) != Some(next.revision) {
            return Err(Rejection::Conflict);
        }
        self.persist(&next).map_err(|_| Rejection::Unavailable)?;
        self.state = next;
        Ok(())
    }

    fn persist(&self, next: &State) -> io::Result<()> {
        if read(&self.dir)? != encode(&self.state)? {
            return Err(ErrorKind::InvalidData.into());
        }
        let bytes = encode(next)?;
        write(&self.dir, &bytes, RenameFlags::empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, os::unix::fs::PermissionsExt};

    #[derive(Copy, Clone, Eq, PartialEq)]
    pub(super) enum Fault {
        BeforeRename,
        AfterRename,
    }
    thread_local! {
        static FAIL: Cell<Option<Fault>> = const { Cell::new(None) };
    }

    pub(super) fn check(stage: Fault) -> io::Result<()> {
        if FAIL.get() == Some(stage) {
            FAIL.set(None);
            return Err(ErrorKind::Other.into());
        }
        Ok(())
    }

    fn open() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let public = Store::provision(dir.path()).unwrap();
        let store = Store::open(dir.path(), &public).unwrap();
        (dir, store)
    }

    #[test]
    fn offline_verification_requires_a_stopped_canonical_store_and_does_not_repair_it() {
        let (dir, store) = open();
        let public = store.status().server_public;
        assert!(Store::verify(dir.path()).is_err());
        drop(store);
        let document = dir.path().join(DOCUMENT);
        let temp = dir.path().join(TEMP);
        std::fs::write(&temp, b"unfinished").unwrap();
        assert_eq!(Store::verify(dir.path()).unwrap(), public);
        assert_eq!(std::fs::read(&temp).unwrap(), b"unfinished");
        let mut bytes = Zeroizing::new(std::fs::read(&document).unwrap());
        bytes.push(b' ');
        std::fs::write(&document, bytes.as_slice()).unwrap();
        assert!(Store::verify(dir.path()).is_err());
        std::fs::remove_file(document).unwrap();
        assert!(Store::verify(dir.path()).is_err());
    }

    #[test]
    fn uncertain_write_recovers_only_the_renamed_side_under_lock() {
        for stage in [Fault::BeforeRename, Fault::AfterRename] {
            let (dir, mut store) = open();
            let public = store.status().server_public;
            FAIL.set(Some(stage));
            let result = store.change(0, Mutation::Gateway { enabled: true });
            assert!(FAIL.get().is_none());
            let committed = stage == Fault::AfterRename;
            assert_eq!(result.is_ok(), committed);
            assert_eq!(store.status().enabled, committed);
            assert_eq!(store.status().revision, u64::from(committed));
            assert!(Store::open(dir.path(), &public).is_err());
            drop(store);
            let restarted = Store::open(dir.path(), &public).unwrap();
            assert_eq!(restarted.status().enabled, committed);
        }
    }

    #[tokio::test]
    async fn failed_limits_write_closes_only_the_affected_peer_until_recovery() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use gateway_api::Limits;
        use gotatun::x25519::{PublicKey, StaticSecret};

        for stage in [Fault::BeforeRename, Fault::AfterRename] {
            let (dir, mut store) = open();
            let server = store.status().server_public;
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            store.set_endpoint(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), port));
            for revision in 0..2 {
                store
                    .change(
                        revision,
                        Mutation::Add {
                            name: revision.to_string(),
                            public: STANDARD
                                .encode(PublicKey::from(&StaticSecret::random()).as_bytes()),
                        },
                    )
                    .unwrap();
            }
            store
                .change(2, Mutation::Gateway { enabled: true })
                .unwrap();
            let devices = store.status().devices;
            drop(socket);
            let (mut owner, _queue) = crate::Gateway::new(store, Ipv4Addr::LOCALHOST)
                .await
                .unwrap();
            let peers = owner.peers();
            let phone = peers.owner(devices[0].ipv4).unwrap();
            let tablet = peers.owner(devices[1].ipv4).unwrap();
            let limits = Limits {
                download_mbps: 5,
                upload_mbps: 1,
            };
            FAIL.set(Some(stage));
            let result = owner.apply(3, Mutation::Limits { id: 1, limits }).await;
            assert!(FAIL.get().is_none());
            assert!(peers.active(&tablet));
            let expected = if stage == Fault::AfterRename {
                assert!(peers.active(&phone));
                assert_eq!(result.unwrap().devices[0].limits, limits);
                limits
            } else {
                assert_eq!(result, Err(Rejection::Unavailable));
                assert_eq!(owner.status().await, Err(Rejection::Unavailable));
                assert!(!peers.active(&phone));
                Limits::default()
            };
            drop(owner);
            let restarted = Store::open(dir.path(), &server).unwrap();
            assert_eq!(restarted.status().devices[0].limits, expected);
        }
    }

    #[tokio::test]
    async fn live_removal_stays_closed_on_either_side_of_rename() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use gotatun::x25519::{PublicKey, StaticSecret};

        for stage in [Fault::BeforeRename, Fault::AfterRename] {
            let (_dir, mut store) = open();
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = socket.local_addr().unwrap().port();
            store.set_endpoint(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), port));
            store
                .change(
                    0,
                    Mutation::Add {
                        name: "test".into(),
                        public: STANDARD
                            .encode(PublicKey::from(&StaticSecret::random()).as_bytes()),
                    },
                )
                .unwrap();
            store
                .change(1, Mutation::Gateway { enabled: true })
                .unwrap();
            drop(socket);
            let (mut owner, _queue) = crate::Gateway::new(store, Ipv4Addr::LOCALHOST)
                .await
                .unwrap();
            let peers = owner.peers();
            let peer = peers.owner(Ipv4Addr::new(10, 83, 0, 2)).unwrap();
            FAIL.set(Some(stage));
            let result = owner.apply(2, Mutation::Delete { id: 1 }).await;
            assert!(FAIL.get().is_none());
            assert!(!peers.active(&peer));
            if stage == Fault::AfterRename {
                let status = result.unwrap();
                assert!(status.devices.is_empty());
                assert_eq!(owner.status().await.unwrap().revision, 3);
            } else {
                assert_eq!(result, Err(Rejection::Unavailable));
                assert_eq!(owner.status().await, Err(Rejection::Unavailable));
            }
        }
    }

    #[test]
    fn stale_prepared_candidate_cannot_overwrite_a_commit() {
        let (_dir, mut store) = open();
        let stale = store
            .state
            .changed(0, Mutation::Gateway { enabled: false })
            .unwrap();
        store
            .change(0, Mutation::Gateway { enabled: true })
            .unwrap();
        assert_eq!(store.commit(stale), Err(Rejection::Conflict));
        assert!(store.status().enabled);
    }
}
