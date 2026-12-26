//! Automatic checks use the active frontend before trying isolated candidates.

use crate::{
    catalog::State,
    operations::{Action, Owner},
    transport::Transport,
    Error,
};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    sync::watch,
    time::{sleep_until, Instant},
};

pub fn due(enabled: bool, opted_in: bool, elapsed: u64, interval: u64) -> bool {
    enabled && opted_in && elapsed >= interval
}

pub(crate) async fn select(
    state: &State,
    active: SocketAddr,
    transport: &Transport,
    owner: &Owner,
    source: &str,
) -> Result<Option<String>, Error> {
    let selected = state
        .upstreams
        .iter()
        .find(|e| Some(&e.name) == state.selected.as_ref())
        .ok_or(Error::MissingSelection)?;
    let current = owner.target(state, selected);
    if current.probe(transport, Some(active)).await.is_ok() {
        return Ok(None);
    }
    let retry_at = Instant::now() + Duration::from_secs(3);
    owner.ensure_current(source).await?;
    sleep_until(retry_at).await;
    owner.ensure_current(source).await?;
    if current.probe(transport, Some(active)).await.is_ok() {
        return Ok(None);
    }
    if state.upstreams.len() == 1 {
        return Err(Error::NoAlternate);
    }
    for entry in &state.upstreams {
        // An automatic switch must not silently change who receives protected names.
        if owner.vpn_installed() && entry.dns != selected.dns {
            continue;
        }
        if Some(&entry.name) != state.selected.as_ref() {
            owner.ensure_current(source).await?;
            if owner
                .target(state, entry)
                .probe(transport, None)
                .await
                .is_ok()
            {
                return Ok(Some(entry.name.clone()));
            }
        }
    }
    Err(Error::AlternatesFailed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Schedule {
    Off,
    Restart,
    Active(u64),
    Stopped,
}

impl Schedule {
    pub fn from_state(state: &State, running: bool) -> Self {
        if state.enabled && !running {
            Self::Restart
        } else if state.enabled && state.failover && !state.routing.enabled {
            Self::Active(state.interval)
        } else {
            Self::Off
        }
    }
}

pub(crate) async fn supervise(
    owner: &Owner,
    mut updates: watch::Receiver<Schedule>,
    warn: impl Fn(&'static str),
) {
    let mut last = Instant::now();
    loop {
        let schedule = {
            let update = updates.borrow_and_update();
            if update.has_changed() {
                last = Instant::now();
            }
            *update
        };
        let interval = match schedule {
            Schedule::Stopped => return,
            Schedule::Off => None,
            Schedule::Restart => Some(5),
            Schedule::Active(interval) => Some(interval),
        };
        let deadline = interval.and_then(|seconds| last.checked_add(Duration::from_secs(seconds)));
        tokio::select! {
            biased;
            changed = updates.changed() => {
                if changed.is_err() {return;}
                last = Instant::now();
            }
            _ = async {
                if let Some(deadline) = deadline {
                    sleep_until(deadline).await
                } else {
                    std::future::pending().await
                }
            } => {
                if schedule == Schedule::Restart {
                    last = Instant::now();
                    if owner.run(Action::Boot).await.is_err() {
                        warn("Could not restart forwarding.");
                    }
                } else if let Schedule::Active(interval) = schedule {
                    if due(true, true, last.elapsed().as_secs(), interval) {
                        last = Instant::now();
                        if owner.run(Action::Tick).await.is_err() {
                            warn("Automatic failover check failed.");
                        }
                    }
                }
            }
        }
    }
}
