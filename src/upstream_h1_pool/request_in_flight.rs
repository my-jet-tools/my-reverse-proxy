use std::sync::atomic::{AtomicBool, Ordering};

/// A request on a pooled connection which is not answered yet.
///
/// Dropped before [`Self::answered`] - the request failed, or whoever waited for it left in the
/// middle - it takes the connection out of service: an http/1.1 connection answers one request
/// after another, and the next one would wait behind this one.
pub struct RequestInFlight<'s> {
    dead: &'s AtomicBool,
}

impl<'s> RequestInFlight<'s> {
    /// `dead`: the flag of the pool entry of the connection.
    pub fn new(dead: &'s AtomicBool) -> Self {
        Self { dead }
    }

    pub fn answered(self) {
        std::mem::forget(self);
    }
}

impl Drop for RequestInFlight<'_> {
    fn drop(&mut self) {
        self.dead.store(true, Ordering::Relaxed);
    }
}
