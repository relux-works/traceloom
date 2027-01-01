use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::mpsc::{self, Receiver, Sender, error::TrySendError};

use crate::config::QUEUE_CAPACITY;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientStats {
    pub enqueued: u64,
    pub sent: u64,
    pub deduplicated: u64,
    pub dropped_queue_full: u64,
    pub dropped_permanent_4xx: u64,
    pub dropped_transport_failed: u64,
    pub dropped_reentrant: u64,
}

pub(crate) struct BoundedRing<T> {
    sender: Sender<T>,
    pub(crate) enqueued: AtomicU64,
    pub(crate) dropped_queue_full: AtomicU64,
}

impl<T> BoundedRing<T> {
    pub(crate) fn new(capacity: usize) -> (Self, Receiver<T>) {
        let (sender, receiver) = mpsc::channel(capacity);
        (
            Self {
                sender,
                enqueued: AtomicU64::new(0),
                dropped_queue_full: AtomicU64::new(0),
            },
            receiver,
        )
    }

    pub(crate) fn try_push(&self, item: T) -> bool {
        match self.sender.try_reserve() {
            Ok(permit) => {
                // Publish the outstanding count before the receiver can settle the item.
                self.enqueued.fetch_add(1, Ordering::Release);
                permit.send(item);
                true
            }
            Err(TrySendError::Full(())) => {
                self.dropped_queue_full.fetch_add(1, Ordering::Relaxed);
                false
            }
            Err(TrySendError::Closed(())) => false,
        }
    }

    pub(crate) fn wake(&self, signal: T) {
        // A full queue already has work that will wake the receiver.
        drop(self.sender.try_send(signal));
    }
}

/// Drives the production queue without a consumer and returns accepted and dropped counts.
/// An invalid capacity refuses every item.
#[must_use]
pub fn simulate_ring_enqueue(capacity: usize, enqueue_count: usize) -> (usize, usize) {
    if !QUEUE_CAPACITY.contains(&capacity) {
        return (0, enqueue_count);
    }
    let (ring, mut receiver) = BoundedRing::new(capacity);
    for _ in 0..enqueue_count {
        ring.try_push(());
    }
    let queued = std::iter::from_fn(|| receiver.try_recv().ok()).count();
    (
        queued,
        ring.dropped_queue_full.load(Ordering::Relaxed) as usize,
    )
}
