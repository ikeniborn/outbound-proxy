use crate::{activation::committed, catalog::State, Error};
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Component;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Forwarding,
    Schedule,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub previous: String,
    pub candidate: String,
    pub effect: Effect,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Storage
    }
}

fn checked(result: i32) -> io::Result<i32> {
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn private(file: &File, directory: bool) -> Result<(), Error> {
    let info = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let valid = if directory {
        info.is_dir() && info.mode() & 0o7777 == 0o700
    } else {
        info.is_file() && info.mode() & 0o7777 == 0o600 && info.nlink() == 1
    };
    if info.uid() != uid || !valid {
        return Err(Error::UnsafeStorage);
    }
    Ok(())
}

fn random_suffix() -> Result<String, Error> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error::Storage)?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

fn generation(id: &str) -> Result<CString, Error> {
    let suffix = id
        .strip_prefix("generation-")
        .ok_or(Error::InvalidGeneration)?;
    if suffix.len() != 32 || !suffix.bytes().all(|c| b"0123456789abcdef".contains(&c)) {
        return Err(Error::InvalidGeneration);
    }
    CString::new(id).map_err(|_| Error::InvalidGeneration)
}

/// Read an existing private input without creating a missing mount directory.
pub(crate) fn private_input(path: &Path) -> Result<File, Error> {
    let parent = path.parent().ok_or(Error::UnsafeStorage)?;
    let name = path.file_name().ok_or(Error::UnsafeStorage)?;
    let name = CString::new(name.as_bytes()).map_err(|_| Error::UnsafeStorage)?;
    Directory::root(parent, false)?
        .optional(&name)?
        .ok_or(Error::UnsafeStorage)
}

pub(crate) struct Directory(File);

impl Directory {
    pub(crate) fn existing(path: &Path) -> Result<Self, Error> {
        Self::root(path, false)
    }

    pub(crate) fn lock(&self) -> Result<(), Error> {
        // SAFETY: the directory owns this descriptor until the guard is dropped.
        checked(unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) })?;
        Ok(())
    }

    fn root(path: &Path, create: bool) -> Result<Self, Error> {
        let mut dir = Self(File::open(if path.is_absolute() { "/" } else { "." })?);
        let mut components = path.components().peekable();
        while let Some(component) = components.next() {
            let name = match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => {
                    CString::new(name.as_bytes()).map_err(|_| Error::UnsafeStorage)?
                }
                _ => return Err(Error::UnsafeStorage),
            };
            let flags = libc::O_RDONLY | libc::O_DIRECTORY;
            dir = match dir.open(&name, flags) {
                Err(e)
                    if create
                        && components.peek().is_none()
                        && e.kind() == io::ErrorKind::NotFound =>
                {
                    match dir.create(&name) {
                        Ok(()) => dir.0.sync_all()?,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(e.into()),
                    }
                    Self(dir.open(&name, flags)?)
                }
                file => Self(file?),
            };
        }
        private(&dir.0, true)?;
        Ok(dir)
    }

    fn open(&self, name: &CStr, flags: i32) -> io::Result<File> {
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY;
        // SAFETY: the directory and single-component name outlive openat.
        let fd = checked(unsafe {
            libc::openat(
                self.0.as_raw_fd(),
                name.as_ptr(),
                flags,
                0o600 as libc::mode_t,
            )
        })?;
        // SAFETY: openat returned a new descriptor with sole ownership.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn create(&self, name: &CStr) -> io::Result<()> {
        // SAFETY: both arguments remain live throughout mkdirat.
        checked(unsafe { libc::mkdirat(self.0.as_raw_fd(), name.as_ptr(), 0o700) })?;
        Ok(())
    }

    fn directory(&self, name: &CStr) -> Result<Self, Error> {
        let file = self.open(name, libc::O_RDONLY | libc::O_DIRECTORY)?;
        private(&file, true)?;
        Ok(Self(file))
    }

    pub(crate) fn optional(&self, name: &CStr) -> Result<Option<File>, Error> {
        match self.open(name, libc::O_RDONLY) {
            Ok(file) => {
                private(&file, false)?;
                Ok(Some(file))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn remove(&self, name: &CStr) -> io::Result<()> {
        // SAFETY: the directory and name remain live throughout unlinkat.
        checked(unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) })?;
        Ok(())
    }

    fn remove_empty_dir(&self, name: &CStr) -> io::Result<()> {
        // SAFETY: name is a validated component under the pinned root.
        checked(unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) })?;
        Ok(())
    }

    fn write(&self, name: &CStr, value: &impl Serialize) -> Result<(), Error> {
        self.replace(name, |file| {
            serde_json::to_writer(&mut *file, value).map_err(|_| Error::Storage)?;
            file.write_all(b"\n")?;
            Ok(())
        })
    }

    pub(crate) fn replace(
        &self,
        name: &CStr,
        write: impl FnOnce(&mut File) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let temporary =
            CString::new(format!(".write-{}", random_suffix()?)).map_err(|_| Error::Storage)?;
        let mut file = self.open(&temporary, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
        let result = (|| {
            private(&file, false)?;
            #[cfg(test)]
            activation_faults::check(name, activation_faults::Step::Write)?;
            write(&mut file)?;
            #[cfg(test)]
            activation_faults::check(name, activation_faults::Step::FileSync)?;
            file.sync_all()?;
            let dir = self.0.as_raw_fd();
            #[cfg(test)]
            activation_faults::check(name, activation_faults::Step::Rename)?;
            // SAFETY: both names are relative to the same live directory.
            checked(unsafe { libc::renameat(dir, temporary.as_ptr(), dir, name.as_ptr()) })?;
            Ok::<_, Error>(())
        })();
        if result.is_err() {
            let _ = self.remove(&temporary);
        }
        result?;
        #[cfg(test)]
        activation_faults::check(name, activation_faults::Step::DirectorySync)?;
        self.0.sync_all()?;
        Ok(())
    }

    pub(crate) fn entries(&self) -> io::Result<fs::ReadDir> {
        // Enumerate the pinned directory through the kernel's own descriptor.
        fs::read_dir(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    fn state(&self) -> Result<State, Error> {
        let mut file = self
            .optional(c"state.json")?
            .ok_or(Error::InvalidGeneration)?;
        let mut bytes = Zeroizing::new(Vec::new());
        file.read_to_end(&mut bytes)?;
        crate::catalog::decode_stored(&bytes)
    }

    fn fresh(&self) -> Result<bool, Error> {
        for entry in self.entries()? {
            if entry?.file_name() != "operation.lock" {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// One exclusive operation. Drop this guard before starting another operation.
pub struct Store {
    root: Directory,
    // flock serializes distinct opens. A guard itself must have a single owner.
    _lock: std::cell::Cell<File>,
}

impl Store {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let root = Directory::root(path.as_ref(), true)?;
        let lock = root.open(c"operation.lock", libc::O_RDWR | libc::O_CREAT)?;
        private(&lock, false)?;
        // SAFETY: lock owns this descriptor until the guard is dropped.
        checked(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) })?;
        private(&lock, false)?;
        if root.optional(c"removal")?.is_some() {
            return Err(Error::Removal);
        }
        let store = Store {
            root,
            _lock: lock.into(),
        };
        if store.root.optional(c"current")?.is_none() {
            if !store.root.fresh()? {
                return Err(Error::InvalidGeneration);
            }
            let id = store.stage_generation(&State::default())?;
            store.root.write(c"current", &id)?;
        }
        Ok(store)
    }

    pub fn current(&self) -> Result<String, Error> {
        let pointer = self
            .root
            .optional(c"current")?
            .ok_or(Error::InvalidGeneration)?;
        let id: String = serde_json::from_reader(pointer).map_err(|_| Error::InvalidGeneration)?;
        generation(&id)?;
        Ok(id)
    }

    pub fn load(&self) -> Result<State, Error> {
        self.load_versioned().map(|(state, _)| state)
    }

    pub(crate) fn load_versioned(&self) -> Result<(State, Option<String>), Error> {
        let id = self.current()?;
        let journal = self.pending()?;
        if let Some(pending) = &journal {
            committed(&pending.previous, &pending.candidate, &id)?;
        }
        Ok((self.read(&id)?, journal.is_none().then_some(id)))
    }

    pub fn read(&self, id: &str) -> Result<State, Error> {
        Ok(self.read_stored(id)?.with_inherited_dns())
    }

    pub(crate) fn read_stored(&self, id: &str) -> Result<State, Error> {
        self.root.directory(&generation(id)?)?.state()
    }

    pub(crate) fn sync_current(&self) -> Result<(), Error> {
        #[cfg(test)]
        activation_faults::check(c"current", activation_faults::Step::RecoverySync)?;
        Ok(self.root.0.sync_all()?)
    }

    // A catch-all needs every upstream. Keep inactive assignments privately
    // before replacing them and pruning their generation.
    pub(crate) fn preserve_routing(
        &self,
        id: &str,
        rules: &gateway_api::Routing,
    ) -> Result<(), Error> {
        generation(id)?;
        let name = CString::new(format!("routing-before-{id}.json"))
            .map_err(|_| Error::InvalidGeneration)?;
        self.root.write(&name, rules)
    }

    pub fn stage(&self, state: &State) -> Result<String, Error> {
        if self.pending()?.is_some() {
            return Err(Error::InvalidPending);
        }
        self.read(&self.current()?)?;
        self.stage_generation(state)
    }

    fn stage_generation(&self, state: &State) -> Result<String, Error> {
        state.validate()?;
        let id = format!("generation-{}", random_suffix()?);
        let name = generation(&id)?;
        self.root.create(&name)?;
        let dir = self.root.directory(&name)?;
        if let Err(error) = dir.write(c"state.json", state) {
            // A failed sync after rename leaves a complete generation. Only
            // remove an empty directory here. Pruning handles complete ones.
            let _ = self.root.remove_empty_dir(&name);
            return Err(error);
        }
        self.root.0.sync_all()?;
        Ok(id)
    }

    // The only operation allowed to supersede a pending journal. Derive every
    // other field from the validated committed generation under this lock.
    pub(crate) fn stage_stop(&self) -> Result<Pending, Error> {
        let mut state = self.load()?;
        state.enabled = false;
        let pending = Pending {
            previous: self.current()?,
            candidate: self.stage_generation(&state)?,
            effect: Effect::Forwarding,
        };
        self.root.write(c"pending", &pending)?;
        Ok(pending)
    }

    pub fn commit(&self, id: &str) -> Result<(), Error> {
        self.load()?;
        if self.pending()?.is_some_and(|p| p.candidate != id) {
            return Err(Error::InvalidPending);
        }
        self.read(id)?;
        self.root.write(c"current", &id)
    }

    pub fn pending(&self) -> Result<Option<Pending>, Error> {
        let Some(mut file) = self.root.optional(c"pending")? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let pending: Pending = crate::strict_json(&bytes).ok_or(Error::InvalidPending)?;
        generation(&pending.previous)?;
        generation(&pending.candidate)?;
        Ok(Some(pending))
    }

    pub fn write_pending(&self, pending: &Pending) -> Result<(), Error> {
        self.load()?;
        if self.pending()?.is_some() || self.current()? != pending.previous {
            return Err(Error::InvalidPending);
        }
        self.read(&pending.candidate)?;
        self.root.write(c"pending", pending)
    }

    pub fn clear_pending(&self) -> Result<(), Error> {
        self.load()?;
        let pending = self.pending()?.ok_or(Error::InvalidPending)?;
        #[cfg(test)]
        activation_faults::check(c"pending", activation_faults::Step::Cleanup)?;
        self.root.remove(c"pending")?;
        if let Err(error) = self.sync_cleanup() {
            self.root.write(c"pending", &pending)?;
            return Err(error);
        }
        Ok(())
    }

    fn sync_cleanup(&self) -> Result<(), Error> {
        #[cfg(test)]
        activation_faults::check(c"pending", activation_faults::Step::CleanupSync)?;
        Ok(self.root.0.sync_all()?)
    }

    pub(crate) fn prune(&self) -> Result<(), Error> {
        if self.pending()?.is_some() {
            return Err(Error::InvalidPending);
        }
        let current = self.current()?;
        self.read(&current)?;
        for entry in self.root.entries()? {
            let Ok(id) = entry?.file_name().into_string() else {
                continue;
            };
            if id == current {
                continue;
            }
            let Ok(name) = generation(&id) else {
                continue;
            };
            // Preserve unknown files and unsafe or damaged directories. Never
            // follow a link or recursively remove an unverified directory.
            let Ok(dir) = self.root.directory(&name) else {
                continue;
            };
            let mut entries = dir.entries()?;
            if !matches!(entries.next(), Some(Ok(file)) if file.file_name() == "state.json")
                || entries.next().is_some()
                || dir.state().is_err()
            {
                continue;
            }
            dir.remove(c"state.json")?;
            dir.0.sync_all()?;
            self.root.remove_empty_dir(&name)?;
        }
        Ok(self.root.0.sync_all()?)
    }
}

#[cfg(test)]
pub(crate) mod activation_faults {
    use super::*;
    use crate::activation::{disable, publish, recover, Runtime};
    use std::cell::Cell;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        Write,
        FileSync,
        Rename,
        DirectorySync,
        RecoverySync,
        Cleanup,
        CleanupSync,
    }

    thread_local! {
        static NEXT: Cell<Option<(&'static CStr, Step)>> = const { Cell::new(None) };
    }

    pub(crate) fn fail_next(name: &'static CStr, step: Step) {
        NEXT.set(Some((name, step)));
    }

    pub(super) fn check(name: &CStr, step: Step) -> Result<(), Error> {
        if NEXT.get() == Some((name, step)) {
            NEXT.set(None);
            return Err(Error::Storage);
        }
        Ok(())
    }

    #[derive(Default)]
    struct Schedule {
        prepared: Option<u64>,
        live: Option<u64>,
    }

    impl Runtime for Schedule {
        fn prepare(&mut self, _: Effect, state: &State) -> Result<(), Error> {
            self.prepared = Some(state.interval);
            Ok(())
        }

        fn reconcile(&mut self, _: Effect, state: &State) -> Result<(), Error> {
            self.live = Some(state.interval);
            self.prepared = None;
            Ok(())
        }
    }

    #[test]
    fn current_directory_sync_failure_reconciles_the_renamed_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("catalog");
        let store = Store::open(&root).unwrap();
        let previous = store.current().unwrap();
        let mut runtime = Schedule::default();
        let state = State {
            interval: 120,
            ..State::default()
        };
        NEXT.set(Some((c"current", Step::DirectorySync)));
        assert_eq!(
            publish(
                &store,
                &mut runtime,
                &previous,
                &state,
                Some(Effect::Schedule)
            ),
            Err(Error::ChangeFailed)
        );
        assert_eq!(runtime.live, Some(120));
        assert!(runtime.prepared.is_none());
        drop(store);
        let store = Store::open(&root).unwrap();
        assert_ne!(store.current().unwrap(), previous);
        assert!(store.pending().unwrap().is_none());
        assert_eq!(store.load().unwrap(), state);
    }

    #[test]
    fn recovery_sync_error_retains_both_generations_and_blocks_admission() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("catalog");
        let store = Store::open(&root).unwrap();
        let pending = Pending {
            previous: store.current().unwrap(),
            candidate: store
                .stage(&State {
                    interval: 120,
                    ..State::default()
                })
                .unwrap(),
            effect: Effect::Schedule,
        };
        store.write_pending(&pending).unwrap();
        store.commit(&pending.candidate).unwrap();
        let mut runtime = Schedule::default();
        NEXT.set(Some((c"current", Step::RecoverySync)));
        assert_eq!(recover(&store, &mut runtime), Err(Error::RecoveryFailed));
        assert_eq!(runtime.live, None);
        assert_eq!(store.pending().unwrap().as_ref(), Some(&pending));
        assert!(root.join(&pending.previous).exists());
        assert!(root.join(&pending.candidate).exists());
        recover(&store, &mut runtime).unwrap();
        assert_eq!(runtime.live, Some(120));
        assert!(store.pending().unwrap().is_none());
    }

    #[test]
    fn catalog_only_faults_leave_the_runtime_untouched() {
        for step in [Step::Rename, Step::DirectorySync] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path().join("catalog")).unwrap();
            let previous = store.current().unwrap();
            let mut runtime = Schedule::default();
            let state = State {
                interval: 120,
                ..State::default()
            };
            NEXT.set(Some((c"current", step)));
            assert_eq!(
                publish(&store, &mut runtime, &previous, &state, None),
                Err(Error::ChangeFailed)
            );
            let committed = step == Step::DirectorySync;
            assert_eq!(store.current().unwrap() != previous, committed);
            assert_eq!(
                store.load().unwrap().interval,
                if committed { 120 } else { 60 }
            );
            assert!(runtime.prepared.is_none() && runtime.live.is_none());
            assert!(store.pending().unwrap().is_none());
        }
    }

    #[test]
    fn disk_faults_keep_a_single_authoritative_side_and_recoverable_journal() {
        use Step::*;
        for name in [c"state.json", c"pending", c"current"] {
            for step in [Write, FileSync, Rename, DirectorySync, Cleanup, CleanupSync] {
                if (name != c"pending" && matches!(step, Cleanup | CleanupSync))
                    || (name == c"current" && step == DirectorySync)
                {
                    continue;
                }
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path().join("catalog");
                let store = Store::open(&root).unwrap();
                let previous = store.current().unwrap();
                let mut runtime = Schedule::default();
                let state = State {
                    interval: 120,
                    ..State::default()
                };
                NEXT.set(Some((name, step)));
                let result = publish(
                    &store,
                    &mut runtime,
                    &previous,
                    &state,
                    Some(Effect::Schedule),
                );
                assert!(result.is_err(), "{name:?} {step:?}");
                assert!(NEXT.get().is_none());
                assert!(runtime.prepared.is_none());
                let applied = matches!(step, Cleanup | CleanupSync);
                let expected = if applied { 120 } else { 60 };
                let touched = name == c"current" || applied;
                assert_eq!(
                    runtime.live,
                    touched.then_some(expected),
                    "{name:?} {step:?}"
                );
                drop(store);
                let store = Store::open(&root).unwrap();
                assert_eq!(store.current().unwrap() != previous, applied);
                assert_eq!(store.load().unwrap().interval, expected);
                if name == c"state.json" && step != DirectorySync {
                    assert_eq!(root.read_dir().unwrap().count(), 3);
                }
                if applied || (name == c"pending" && step == DirectorySync) {
                    let pending = store.pending().unwrap().unwrap();
                    assert_eq!(pending.previous, previous);
                    assert!(root.join(&pending.previous).exists());
                    assert!(root.join(&pending.candidate).exists());
                    recover(&store, &mut runtime).unwrap();
                    assert_eq!(runtime.live, Some(expected));
                }
                assert!(store.pending().unwrap().is_none());
                assert_eq!(store.load().unwrap().interval, expected);
                assert!(root.read_dir().unwrap().all(|e| !e
                    .unwrap()
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(b".write-")));
            }
        }
    }

    #[test]
    fn failed_explicit_stop_never_withdraws_before_commit() {
        for step in [Step::Rename, Step::DirectorySync] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(dir.path().join("catalog")).unwrap();
            let previous = store.current().unwrap();
            let mut runtime = Schedule::default();
            let pending = Pending {
                previous: previous.clone(),
                candidate: previous.clone(),
                effect: Effect::Forwarding,
            };
            store.write_pending(&pending).unwrap();
            NEXT.set(Some((c"current", step)));
            assert_eq!(disable(&store, &mut runtime), Err(Error::ChangeFailed));
            let committed = step == Step::DirectorySync;
            assert_eq!(store.current().unwrap() != previous, committed);
            assert_eq!(runtime.live, committed.then_some(60));
            assert_eq!(store.pending().unwrap().is_none(), committed);
        }
    }

    #[test]
    fn emergency_journal_replacement_interruption_keeps_the_committed_route() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("catalog");
        let store = Store::open(&root).unwrap();
        let active = State {
            enabled: true,
            selected: Some("selected".into()),
            upstreams: vec![crate::catalog::Entry {
                dns: Default::default(),
                name: "selected".into(),
                uri: "https://test:synthetic@127.0.0.1".into(),
            }],
            interval: 120,
            ..State::default()
        };
        let original = Pending {
            previous: store.current().unwrap(),
            candidate: store.stage(&active).unwrap(),
            effect: Effect::Forwarding,
        };
        assert_ne!(original.previous, original.candidate);
        store.write_pending(&original).unwrap();
        store.commit(&original.candidate).unwrap();
        let mut runtime = Schedule::default();
        fail_next(c"pending", Step::DirectorySync);
        assert_eq!(disable(&store, &mut runtime), Err(Error::Storage));
        assert!(NEXT.get().is_none());
        assert_eq!(runtime.live, None);
        drop(store);
        let store = Store::open(&root).unwrap();
        let stop = store.pending().unwrap().unwrap();
        assert_eq!(stop.previous, original.candidate);
        assert_ne!(stop.candidate, stop.previous);
        assert_ne!(stop.candidate, original.previous);
        assert_eq!(store.current().unwrap(), original.candidate);
        assert_eq!(store.load().unwrap(), active);
        assert!(!store.read(&stop.candidate).unwrap().enabled);
        recover(&store, &mut runtime).unwrap();
        assert_eq!(runtime.live, Some(120));
        assert_eq!(store.load().unwrap(), active);
        assert!(store.pending().unwrap().is_none());
    }
}
