/// Lightweight session-timeout sweeping (integrated into the worker loop).
///
/// The actual sweep logic lives in `SessionTable::maybe_sweep()`.
/// This module provides the coarse-grained time source so we don't call
/// `Instant::now()` on every single packet.

use std::time::Instant;

/// A cheap monotonic clock that only advances when you call `tick()`.
///
/// This avoids syscall overhead from `clock_gettime` on every packet.
/// Workers call `tick()` once per main-loop iteration.
pub struct CoarseClock {
    epoch: Instant,
    cached_secs: u32,
}

impl CoarseClock {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            cached_secs: 0,
        }
    }

    /// Refresh the cached timestamp. Call once per main-loop iteration.
    #[inline]
    pub fn tick(&mut self) {
        self.cached_secs = self.epoch.elapsed().as_secs() as u32;
    }

    /// Current cached timestamp (seconds since server start).
    #[inline]
    pub fn now_secs(&self) -> u32 {
        self.cached_secs
    }
}
