use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use super::{DISPOSABLE_COUNTER, MAX_DISPOSABLE};

/// A place among the on-demand (disposable) connections - of all the pools together, and of the
/// one it is for. Taken before the connection is dialled, and given back when this is dropped: a
/// client which leaves in the middle of the dial gives it back as well.
pub struct DisposableSlot {
    live_disposables: Arc<AtomicUsize>,
}

impl DisposableSlot {
    /// Takes a place whatever the limits say: the connection is there already.
    pub fn take(live_disposables: &Arc<AtomicUsize>) -> Self {
        DISPOSABLE_COUNTER.fetch_add(1, Ordering::Relaxed);
        live_disposables.fetch_add(1, Ordering::Relaxed);

        Self {
            live_disposables: live_disposables.clone(),
        }
    }

    /// `None`: all the places are taken - [`MAX_DISPOSABLE`] of all the pools, or
    /// `max_disposables` of this one, so one saturated upstream does not take them all.
    pub fn try_take(live_disposables: &Arc<AtomicUsize>, max_disposables: usize) -> Option<Self> {
        let of_all_pools = DISPOSABLE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let of_the_pool = live_disposables.fetch_add(1, Ordering::Relaxed);

        // Over a limit it is dropped here, and both counters are as they were.
        let slot = Self {
            live_disposables: live_disposables.clone(),
        };

        (of_all_pools < MAX_DISPOSABLE && of_the_pool < max_disposables).then_some(slot)
    }
}

impl Drop for DisposableSlot {
    fn drop(&mut self) {
        DISPOSABLE_COUNTER.fetch_sub(1, Ordering::Relaxed);
        self.live_disposables.fetch_sub(1, Ordering::Relaxed);
    }
}
