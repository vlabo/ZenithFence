use alloc::vec::Vec;
use wdk::rw_spin_lock::Mutex;

use crate::event::Event;

/// The event that did not fit in the last read, a copy of its payload, and how many of its
/// serialized bytes were already sent. The next read sends the rest first, so user space receives
/// every event whole and in order. The rest is serialized again from the event and the copy, so it
/// carries the same payload even if the packet has left the cache since (verdict, expiry).
///
/// That holds for one reader at a time. Concurrent reads are memory safe (each method is a single
/// critical section) but two threads reading one byte stream each get pieces of it, as with any
/// stream.
pub struct PendingEvent(Mutex<Option<(Event, Vec<u8>, usize)>>);

impl PendingEvent {
    pub const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// Takes the pending event, with its payload and the number of its bytes already sent.
    pub fn take(&self) -> Option<(Event, Vec<u8>, usize)> {
        self.0.write_lock().take()
    }

    /// Keeps `event` with its `payload`, of which the first `sent` bytes were already sent, for
    /// the next read.
    pub fn stash(&self, event: Event, payload: Vec<u8>, sent: usize) {
        *self.0.write_lock() = Some((event, payload, sent));
    }
}
