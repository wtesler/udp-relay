//! Coarse-grained monotonic clock for worker loops.
//!
//! Workers refresh the cached timestamp once per main-loop iteration so
//! per-packet processing never invokes `clock_gettime` directly.

use std::time::{Duration, Instant};

/// A lightweight monotonic clock that advances only when [`tick`](Self::tick) is called.
pub struct CoarseClock {
    epoch: Instant,
    cached_elapsed: Duration,
}

impl CoarseClock {
    /// Create a new clock anchored at the current instant.
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            cached_elapsed: Duration::ZERO,
        }
    }

    /// Refresh the cached elapsed duration. Call once per worker loop iteration.
    #[inline]
    pub fn tick(&mut self) {
        self.cached_elapsed = self.epoch.elapsed();
    }

    /// Current cached elapsed seconds since start (wraps after ~136 years).
    #[inline]
    pub fn now_secs(&self) -> u32 {
        self.cached_elapsed.as_secs() as u32
    }

    /// Current cached elapsed milliseconds since start.
    #[inline]
    pub fn now_millis(&self) -> u64 {
        self.cached_elapsed.as_millis() as u64
    }

    /// Current cached elapsed microseconds since start.
    #[inline]
    pub fn now_micros(&self) -> u64 {
        self.cached_elapsed.as_micros() as u64
    }
}

impl Default for CoarseClock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_advances_on_tick() {
        let mut clock = CoarseClock::new();
        assert_eq!(clock.now_secs(), 0);
        assert_eq!(clock.now_micros(), 0);

        std::thread::sleep(Duration::from_millis(5));
        // Cached value stays unchanged until tick()
        assert_eq!(clock.now_micros(), 0);

        clock.tick();
        assert!(clock.now_micros() >= 4_000);
    }
}
