//! One ordered inner-IP queue per limited peer and direction.
use crate::{device::MTU, PacketEvent};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore},
    time::{sleep_until, Instant},
};

// Bound each backlog independently. Waiting packets never hold shared stack permits.
const BACKLOG: usize = 64;

pub(crate) struct Pacer {
    queue: mpsc::Sender<(PacketEvent, OwnedSemaphorePermit)>,
    budget: Arc<Semaphore>,
    rate: watch::Sender<u16>,
}

impl Pacer {
    pub(crate) fn configure(
        slot: &mut Option<Self>,
        mbps: u16,
        mut revoked: watch::Receiver<bool>,
        forward: impl Fn(PacketEvent) + Send + 'static,
    ) {
        if let Some(pacer) = slot {
            // Keep the FIFO when lifting a limit so new packets cannot overtake the backlog.
            pacer.rate.send_if_modified(|current| {
                let changed = *current != mbps;
                *current = mbps;
                changed
            });
        } else if mbps != 0 {
            let (queue, rx) = mpsc::channel(BACKLOG);
            let (rate, changes) = watch::channel(mbps);
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = revoked.changed() => (),
                    _ = drain(rx, changes, forward) => (),
                }
            });
            *slot = Some(Self {
                queue,
                rate,
                budget: Arc::new(Semaphore::new(BACKLOG)),
            });
        }
    }

    pub(crate) fn active(slot: &Option<Self>) -> Option<&Self> {
        // A permit covers the queue and the packet currently waiting on its timer.
        // Only bypass the worker when no earlier packet can still be forwarded.
        slot.as_ref()
            .filter(|p| *p.rate.borrow() != 0 || p.budget.available_permits() != BACKLOG)
    }

    pub(crate) fn push(&self, packet: PacketEvent) -> bool {
        self.budget
            .clone()
            .try_acquire_owned()
            .is_ok_and(|ticket| self.queue.try_send((packet, ticket)).is_ok())
    }
}

// At one decimal Mbps, each byte consumes 8,000 ns of transmission time.
fn cost(bytes: usize, mbps: u16) -> Duration {
    Duration::from_nanos((bytes as u64 * 8_000).div_ceil(u64::from(mbps)))
}

async fn drain(
    mut rx: mpsc::Receiver<(PacketEvent, OwnedSemaphorePermit)>,
    mut changes: watch::Receiver<u16>,
    forward: impl Fn(PacketEvent),
) {
    let mut finish = Instant::now();
    let mut rate = *changes.borrow_and_update();
    while let Some((packet, _ticket)) = rx.recv().await {
        loop {
            let current = *changes.borrow_and_update();
            let now = Instant::now();
            if current != rate {
                rate = current;
                finish = now;
            }
            if rate == 0 {
                break;
            }
            // Allow two full packets at low rates so timer jitter does not lose
            // fractional credit on every MTU. Cap larger bursts at 10 ms.
            let burst = Duration::from_millis(10).max(cost(2 * usize::from(MTU), rate));
            let next = finish.max(now) + cost(packet.bytes.len(), rate);
            if next <= now + burst {
                finish = next;
                break;
            }
            tokio::select! {
                result = changes.changed() => if result.is_err() { return },
                _ = sleep_until(next - burst) => (),
            }
        }
        forward(packet);
    }
}
