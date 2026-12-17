//! Reconcile prepared runtime changes against the catalog's single commit point.

use crate::catalog::State;
use crate::store::{Effect, Pending, Store};
use crate::Error;

pub trait Runtime {
    /// Block conflicting admissions. Leave the old route available for rollback.
    /// A schedule change must preserve forwarding sessions.
    fn prepare(&mut self, effect: Effect, candidate: &State) -> Result<(), Error>;

    /// Apply only the durable state and resume admissions on success.
    /// Support retries and boot without a previous prepare or a fresh upstream probe.
    fn reconcile(&mut self, effect: Effect, committed: &State) -> Result<(), Error>;
}

pub fn committed(previous: &str, candidate: &str, current: &str) -> Result<bool, Error> {
    if current == candidate {
        Ok(true)
    } else if current == previous {
        Ok(false)
    } else {
        Err(Error::InvalidPending)
    }
}

/// Publish a verified candidate while holding the same operation lock throughout.
pub fn publish(
    store: &Store,
    runtime: &mut impl Runtime,
    previous: &str,
    state: &State,
    effect: Option<Effect>,
) -> Result<(), Error> {
    if store.current()? != previous {
        return Err(Error::InvalidGeneration);
    }
    let candidate = store.stage(state)?;
    let Some(effect) = effect else {
        if store.commit(&candidate).is_err() {
            committed(previous, &candidate, &store.current()?)?;
            store.sync_current()?;
            return Err(Error::ChangeFailed);
        }
        return store.prune();
    };
    let pending = Pending {
        previous: previous.into(),
        candidate,
        effect,
    };
    store.write_pending(&pending)?;
    let change = runtime
        .prepare(effect, state)
        .and_then(|()| store.commit(&pending.candidate));
    // A failed directory sync can follow a successful pointer replacement.
    finish(store, runtime, &pending)?;
    change.map_err(|_| Error::ChangeFailed)
}

fn finish(store: &Store, runtime: &mut impl Runtime, pending: &Pending) -> Result<(), Error> {
    let mut reconcile = || -> Result<(), Error> {
        if store.pending()?.as_ref() != Some(pending) {
            return Err(Error::InvalidPending);
        }
        let current = store.current()?;
        committed(&pending.previous, &pending.candidate, &current)?;
        let state = store.read(&current)?;
        store.sync_current()?;
        runtime.reconcile(pending.effect, &state)?;
        store.clear_pending()
    };
    reconcile().map_err(|_| Error::RecoveryFailed)?;
    store.prune()
}

pub fn recover(store: &Store, runtime: &mut impl Runtime) -> Result<Option<Effect>, Error> {
    let Some(pending) = store.pending()? else {
        return Ok(None);
    };
    finish(store, runtime, &pending)?;
    Ok(Some(pending.effect))
}

pub fn boot(store: &Store, runtime: &mut impl Runtime) -> Result<(), Error> {
    if recover(store, runtime)? != Some(Effect::Forwarding) {
        let current = store.current()?;
        let pending = Pending {
            previous: current.clone(),
            candidate: current,
            effect: Effect::Forwarding,
        };
        store.write_pending(&pending)?;
        finish(store, runtime, &pending)?;
    }
    Ok(())
}

/// An operator can stop a broken route even if restoring it would fail.
pub fn disable(store: &Store, runtime: &mut impl Runtime) -> Result<(), Error> {
    if store.pending()?.is_none() {
        let mut state = store.load()?;
        state.enabled = false;
        return publish(
            store,
            runtime,
            &store.current()?,
            &state,
            Some(Effect::Forwarding),
        );
    }
    let pending = store.stage_stop()?;
    let change = store.commit(&pending.candidate);
    if !committed(&pending.previous, &pending.candidate, &store.current()?)? {
        return Err(Error::ChangeFailed);
    }
    finish(store, runtime, &pending)?;
    change.map_err(|_| Error::ChangeFailed)
}
