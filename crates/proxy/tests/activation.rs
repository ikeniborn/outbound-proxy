use proxy::activation::{boot, committed, disable, publish, recover, Runtime};
use proxy::catalog::{Entry, State};
use proxy::store::{Effect, Pending, Store};
use proxy::Error;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::panic::{catch_unwind, panic_any, AssertUnwindSafe};
use std::path::PathBuf;
use tempfile::TempDir;

fn fixture() -> (TempDir, PathBuf, Store) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("catalog");
    let store = Store::open(&root).unwrap();
    (dir, root, store)
}

fn route(name: &str) -> State {
    State {
        upstreams: ["one", "two"]
            .into_iter()
            .map(|name| Entry {
                dns: Default::default(),
                name: name.into(),
                uri: format!("https://user:synthetic@{name}.example"),
            })
            .collect(),
        selected: Some(name.into()),
        enabled: true,
        failover: true,
        ..State::default()
    }
}

fn journal(store: &Store, state: &State, effect: Effect) -> Pending {
    let pending = Pending {
        previous: store.current().unwrap(),
        candidate: store.stage(state).unwrap(),
        effect,
    };
    store.write_pending(&pending).unwrap();
    pending
}

#[test]
fn matching_previous_cannot_replace_an_unrecovered_journal() {
    let (_dir, root, store) = fixture();
    let extra = store.stage(&route("two")).unwrap();
    let pending = journal(&store, &route("one"), Effect::Forwarding);
    let bytes = fs::read(root.join("pending")).unwrap();
    let replacement = Pending {
        candidate: extra,
        ..pending.clone()
    };
    assert_eq!(
        store.write_pending(&replacement),
        Err(Error::InvalidPending)
    );
    assert_eq!(fs::read(root.join("pending")).unwrap(), bytes);
    assert_eq!(store.stage(&route("two")), Err(Error::InvalidPending));
    assert_eq!(
        store.commit(&replacement.candidate),
        Err(Error::InvalidPending)
    );
    assert_eq!(store.current().unwrap(), pending.previous);
}

#[test]
fn pointer_selects_one_side_including_legacy_boot_records() {
    assert!(!committed("a", "b", "a").unwrap());
    assert!(committed("a", "b", "b").unwrap());
    assert!(committed("a", "a", "a").unwrap());
    assert_eq!(committed("a", "b", "c"), Err(Error::InvalidPending));
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Interrupt {
    Prepare,
    Reconcile,
}

#[derive(Default)]
struct Listener {
    root: PathBuf,
    prepared: Option<State>,
    live: Option<State>,
    schedule: Option<u64>,
    fail_prepare: bool,
    fail_reconcile: bool,
    interrupt: Option<Interrupt>,
}

impl Listener {
    fn new(root: &std::path::Path) -> Self {
        Self {
            root: root.into(),
            ..Self::default()
        }
    }

    fn assert_durable_intent(&self, effect: Effect, state: &State, preparing: bool) {
        let pending: Pending =
            serde_json::from_slice(&fs::read(self.root.join("pending")).unwrap()).unwrap();
        let pointer: String =
            serde_json::from_slice(&fs::read(self.root.join("current")).unwrap()).unwrap();
        assert_eq!(pending.effect, effect);
        let id = if preparing {
            assert_eq!(pointer, pending.previous);
            pending.candidate
        } else {
            assert!(pointer == pending.previous || pointer == pending.candidate);
            pointer
        };
        let persisted = fs::read(self.root.join(id).join("state.json")).unwrap();
        assert_eq!(serde_json::from_slice::<State>(&persisted).unwrap(), *state);
    }
}

impl Runtime for Listener {
    fn prepare(&mut self, effect: Effect, state: &State) -> Result<(), Error> {
        self.assert_durable_intent(effect, state, true);
        self.prepared = Some(state.clone());
        if self.interrupt == Some(Interrupt::Prepare) {
            panic_any(Interrupt::Prepare);
        }
        if self.fail_prepare {
            return Err(Error::Storage);
        }
        Ok(())
    }

    fn reconcile(&mut self, effect: Effect, state: &State) -> Result<(), Error> {
        self.assert_durable_intent(effect, state, false);
        if self.interrupt == Some(Interrupt::Reconcile) {
            panic_any(Interrupt::Reconcile);
        }
        if self.fail_reconcile {
            return Err(Error::Storage);
        }
        if effect == Effect::Forwarding {
            self.live = Some(state.clone());
        }
        self.schedule = (state.enabled && state.failover).then_some(state.interval);
        self.prepared = None;
        Ok(())
    }
}

#[test]
fn failed_prepare_restores_the_original_credentials_and_retains_failed_recovery() {
    let (_dir, root, store) = fixture();
    let mut runtime = Listener::new(&root);
    let initial = store.current().unwrap();
    let old = route("one");
    publish(
        &store,
        &mut runtime,
        &initial,
        &old,
        Some(Effect::Forwarding),
    )
    .unwrap();
    let previous = store.current().unwrap();
    let mut changed = old.clone();
    changed.upstreams[0].uri = "https://user:replacement@one.example".into();
    runtime.fail_prepare = true;
    let err = publish(
        &store,
        &mut runtime,
        &previous,
        &changed,
        Some(Effect::Forwarding),
    )
    .unwrap_err();
    assert_eq!(err, Error::ChangeFailed);
    assert!(!format!("{err:?} {err}").contains("replacement"));
    assert_eq!(runtime.live.as_ref(), Some(&old));
    assert!(runtime.prepared.is_none());
    assert_eq!(store.load().unwrap(), old);
    assert!(store.pending().unwrap().is_none());

    runtime.fail_reconcile = true;
    assert_eq!(
        publish(
            &store,
            &mut runtime,
            &previous,
            &changed,
            Some(Effect::Forwarding)
        ),
        Err(Error::RecoveryFailed)
    );
    let pending = store.pending().unwrap().unwrap();
    assert_eq!(pending.previous, previous);
    assert_eq!(store.read(&pending.candidate).unwrap(), changed);
    assert!(publish(&store, &mut runtime, &previous, &route("two"), None).is_err());
    assert_eq!(store.pending().unwrap(), Some(pending.clone()));
    drop(store);
    let store = Store::open(root).unwrap();
    runtime.fail_reconcile = false;
    boot(&store, &mut runtime).unwrap();
    assert_eq!(runtime.live, Some(old));
    assert!(runtime.prepared.is_none());
    assert!(store.pending().unwrap().is_none());
    assert!(store.read(&pending.candidate).is_err());
}

#[test]
fn interruption_before_commit_recovers_only_the_previous_generation() {
    let (_dir, root, store) = fixture();
    let mut runtime = Listener::new(&root);
    let previous = store.current().unwrap();
    runtime.interrupt = Some(Interrupt::Prepare);
    let result = catch_unwind(AssertUnwindSafe(|| {
        publish(
            &store,
            &mut runtime,
            &previous,
            &route("two"),
            Some(Effect::Forwarding),
        )
    }));
    assert_eq!(
        result.unwrap_err().downcast_ref(),
        Some(&Interrupt::Prepare)
    );
    assert_eq!(runtime.prepared, Some(route("two")));
    drop(store);
    let store = Store::open(&root).unwrap();
    assert_eq!(store.load().unwrap(), State::default());
    let pending = store.pending().unwrap().unwrap();
    assert_eq!(pending.previous, previous);
    runtime.interrupt = None;
    assert_eq!(
        recover(&store, &mut runtime).unwrap(),
        Some(Effect::Forwarding)
    );
    assert_eq!(runtime.live, Some(State::default()));
    assert_eq!(recover(&store, &mut runtime).unwrap(), None);
    assert!(!root.join(pending.candidate).exists());
}

#[test]
fn interruption_after_commit_recovers_the_candidate_without_a_second_probe() {
    let (_dir, root, store) = fixture();
    let previous = store.current().unwrap();
    let mut runtime = Listener::new(&root);
    runtime.interrupt = Some(Interrupt::Reconcile);
    let result = catch_unwind(AssertUnwindSafe(|| {
        publish(
            &store,
            &mut runtime,
            &previous,
            &route("two"),
            Some(Effect::Forwarding),
        )
    }));
    assert_eq!(
        result.unwrap_err().downcast_ref(),
        Some(&Interrupt::Reconcile)
    );
    let pending = store.pending().unwrap().unwrap();
    assert_eq!(store.current().unwrap(), pending.candidate);
    assert!(root.join(&previous).exists());
    drop(store);
    let store = Store::open(&root).unwrap();
    let mut runtime = Listener::new(&root);
    runtime.fail_prepare = true;
    boot(&store, &mut runtime).unwrap();
    assert_eq!(store.load().unwrap(), route("two"));
    assert_eq!(runtime.live, Some(route("two")));
    assert!(!root.join(previous).exists());
    assert!(!root.join("pending").exists());
}

#[test]
fn schedule_recovery_does_not_replace_a_live_listener_and_boot_restores_it() {
    let (_dir, root, store) = fixture();
    let active = route("one");
    let id = store.stage(&active).unwrap();
    store.commit(&id).unwrap();
    let mut runtime = Listener::new(&root);
    let mut changed = active.clone();
    changed.failover = false;
    let pending = journal(&store, &changed, Effect::Schedule);
    assert_eq!(
        recover(&store, &mut runtime).unwrap(),
        Some(Effect::Schedule)
    );
    assert_eq!(runtime.schedule, Some(60));
    assert!(runtime.live.is_none());
    assert!(!root.join(pending.candidate).exists());
    let pending = journal(&store, &changed, Effect::Schedule);
    store.commit(&pending.candidate).unwrap();
    boot(&store, &mut runtime).unwrap();
    assert_eq!(runtime.live, Some(changed));
    assert_eq!(runtime.schedule, None);
    assert!(!root.join(id).exists());
}

#[test]
fn interrupted_boot_preserves_the_legacy_equal_ids() {
    let (_dir, root, store) = fixture();
    let current = store.current().unwrap();
    let mut runtime = Listener::new(&root);
    runtime.interrupt = Some(Interrupt::Reconcile);
    let result = catch_unwind(AssertUnwindSafe(|| boot(&store, &mut runtime)));
    assert_eq!(
        result.unwrap_err().downcast_ref(),
        Some(&Interrupt::Reconcile)
    );
    assert_eq!(
        store.pending().unwrap(),
        Some(Pending {
            previous: current.clone(),
            candidate: current,
            effect: Effect::Forwarding,
        })
    );
    drop(store);
    let store = Store::open(&root).unwrap();
    runtime.interrupt = None;
    recover(&store, &mut runtime).unwrap();
    assert_eq!(runtime.live, Some(State::default()));
}

#[test]
fn ordinary_disable_uses_a_reversible_forwarding_change() {
    let (_dir, root, store) = fixture();
    let active = route("one");
    let id = store.stage(&active).unwrap();
    store.commit(&id).unwrap();
    let mut runtime = Listener::new(&root);
    runtime.fail_prepare = true;
    assert_eq!(disable(&store, &mut runtime), Err(Error::ChangeFailed));
    assert_eq!(store.current().unwrap(), id);
    assert_eq!(runtime.live, Some(active.clone()));
    assert!(store.pending().unwrap().is_none());
    runtime.fail_prepare = false;
    disable(&store, &mut runtime).unwrap();
    let stopped = State {
        enabled: false,
        ..active
    };
    assert_eq!(store.load().unwrap(), stopped);
    assert_eq!(runtime.live, Some(stopped));
}

#[test]
fn emergency_disable_commits_only_the_stop_before_trying_to_withdraw_a_broken_route() {
    for after_commit in [false, true] {
        let (_dir, root, store) = fixture();
        let initial = store.stage(&route("one")).unwrap();
        store.commit(&initial).unwrap();
        let pending = journal(&store, &route("two"), Effect::Forwarding);
        if after_commit {
            store.commit(&pending.candidate).unwrap();
        }
        let mut stopped = route(if after_commit { "two" } else { "one" });
        stopped.enabled = false;
        let mut runtime = Listener::new(&root);
        runtime.fail_prepare = true;
        runtime.fail_reconcile = true;
        assert_eq!(disable(&store, &mut runtime), Err(Error::RecoveryFailed));
        assert_eq!(store.load().unwrap(), stopped);
        assert!(runtime.prepared.is_none());
        assert_eq!(
            store.pending().unwrap().unwrap().candidate,
            store.current().unwrap()
        );
        runtime.fail_reconcile = false;
        recover(&store, &mut runtime).unwrap();
        assert_eq!(runtime.live, Some(stopped));
        assert_eq!(runtime.schedule, None);
        assert!(store.pending().unwrap().is_none());
    }
}

#[test]
fn ambiguous_journal_or_damaged_current_cannot_be_replaced_even_by_disable() {
    let (_dir, root, store) = fixture();
    let other = store.stage(&route("two")).unwrap();
    let pending = journal(&store, &route("one"), Effect::Forwarding);
    let mut runtime = Listener::new(&root);
    let original = fs::read(root.join("pending")).unwrap();
    for id in [&other, &pending.previous] {
        fs::write(root.join("current"), serde_json::to_vec(id).unwrap()).unwrap();
        if id == &pending.previous {
            fs::write(root.join(id).join("state.json"), b"{}").unwrap();
        }
        assert!(recover(&store, &mut runtime).is_err());
        assert!(disable(&store, &mut runtime).is_err());
        assert_eq!(fs::read(root.join("pending")).unwrap(), original);
        assert_eq!(store.current().unwrap(), *id);
        assert!(runtime.live.is_none());
    }
}

#[test]
fn legacy_boot_journal_restores_operational_settings_without_preparing_a_new_route() {
    let (_dir, root, store) = fixture();
    let active = route("one");
    let id = store.stage(&active).unwrap();
    store.commit(&id).unwrap();
    drop(store);
    fs::write(
        root.join("pending"),
        format!(r#"{{"previous":"{id}","candidate":"{id}","effect":"forwarding"}}"#),
    )
    .unwrap();
    fs::set_permissions(root.join("pending"), fs::Permissions::from_mode(0o600)).unwrap();
    let store = Store::open(root.clone()).unwrap();
    let mut runtime = Listener::new(&root);
    runtime.fail_prepare = true;
    boot(&store, &mut runtime).unwrap();
    assert_eq!(runtime.live, Some(active));
    assert_eq!(runtime.schedule, Some(60));
    assert_eq!(store.current().unwrap(), id);
    assert!(store.pending().unwrap().is_none());
}

#[test]
fn damaged_committed_state_blocks_new_staging_before_writing() {
    let (_dir, root, store) = fixture();
    let current = store.current().unwrap();
    let state = root.join(&current).join("state.json");
    fs::write(&state, b"{}").unwrap();
    let mut runtime = Listener::new(&root);
    assert!(publish(
        &store,
        &mut runtime,
        &current,
        &route("one"),
        Some(Effect::Forwarding)
    )
    .is_err());
    assert_eq!(root.read_dir().unwrap().count(), 3);
    assert_eq!(fs::read(state).unwrap(), b"{}");
    assert!(runtime.prepared.is_none());
}

#[test]
fn stale_source_and_invalid_state_do_not_change_the_catalog() {
    let (_dir, root, store) = fixture();
    let previous = store.current().unwrap();
    let mut runtime = Listener::new(&root);
    let invalid = State {
        enabled: true,
        ..State::default()
    };
    assert_eq!(
        publish(
            &store,
            &mut runtime,
            &previous,
            &invalid,
            Some(Effect::Forwarding)
        ),
        Err(Error::MissingSelection)
    );
    assert_eq!(store.current().unwrap(), previous);
    let state = State {
        interval: 90,
        ..State::default()
    };
    publish(&store, &mut runtime, &previous, &state, None).unwrap();
    assert!(publish(&store, &mut runtime, &previous, &State::default(), None).is_err());
    assert!(publish(
        &store,
        &mut runtime,
        &previous,
        &route("two"),
        Some(Effect::Forwarding)
    )
    .is_err());
    assert_eq!(store.load().unwrap(), state);
    assert!(runtime.live.is_none() && runtime.prepared.is_none());
    assert!(!root.join("pending").exists());
    assert!(!root.join("last-check").exists());
}

#[test]
fn prune_removes_only_unreferenced_generations_with_no_foreign_files() {
    let (_dir, root, store) = fixture();
    let old = store.current().unwrap();
    let mut runtime = Listener::new(&root);
    let obsolete = store.stage(&route("one")).unwrap();
    let archived = root.join(store.stage(&route("one")).unwrap());
    fs::write(archived.join("keep"), b"historical").unwrap();
    fs::write(root.join("last-check"), b"historical").unwrap();
    let link = root.join("generation-11111111111111111111111111111111");
    let unrelated = root.join("generation-legacy");
    fs::create_dir(&unrelated).unwrap();
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o700)).unwrap();
    let data = fs::read(archived.join("state.json")).unwrap();
    fs::write(unrelated.join("state.json"), &data).unwrap();
    fs::set_permissions(
        unrelated.join("state.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    symlink(&unrelated, &link).unwrap();
    let linked = root.join(store.stage(&route("two")).unwrap());
    fs::hard_link(linked.join("state.json"), root.join("keep")).unwrap();
    publish(
        &store,
        &mut runtime,
        &old,
        &route("one"),
        Some(Effect::Forwarding),
    )
    .unwrap();
    assert_eq!(store.load().unwrap(), route("one"));
    assert!(!root.join(old).exists());
    assert!(!root.join(obsolete).exists());
    assert_eq!(fs::read(archived.join("keep")).unwrap(), b"historical");
    assert_eq!(fs::read(archived.join("state.json")).unwrap(), data);
    assert_eq!(fs::read(root.join("last-check")).unwrap(), b"historical");
    assert!(link.is_symlink() && linked.join("state.json").exists());
    assert_eq!(fs::read(unrelated.join("state.json")).unwrap(), data);
}

#[test]
fn concurrent_writers_preserve_each_others_committed_edits() {
    let (_dir, root, store) = fixture();
    drop(store);
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                barrier.wait();
                let store = Store::open(&root).unwrap();
                let mut state = store.load().unwrap();
                state.interval += 1;
                let id = store.current().unwrap();
                publish(
                    &store,
                    &mut Listener::new(&root),
                    &id,
                    &state,
                    Some(Effect::Schedule),
                )
                .unwrap();
            });
        }
    });
    let store = Store::open(&root).unwrap();
    assert_eq!(store.load().unwrap().interval, 64);
    assert!(store.pending().unwrap().is_none());
    assert_eq!(root.read_dir().unwrap().count(), 3);
}
