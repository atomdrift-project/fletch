//! A circuit breaker for the network as a whole. Several timeouts in a row,
//! whichever servers they were, say that this machine is likelier offline than
//! that all of them are gone, and waiting out every other reference would only
//! hold the caller up. Requests then fail unsent for a while.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Timeouts in a row, with no server answering between them, that open the
/// breaker.
const MAX_TIMEOUTS: u32 = 3;

/// How long an open breaker fails requests without sending them. The first
/// timeout after that opens it again.
const OPEN_FOR: Duration = Duration::from_mins(1);

/// The timeouts since a server last answered.
#[derive(Debug, Default)]
pub(super) struct Breaker(Mutex<Timeouts>);

#[derive(Debug, Default)]
struct Timeouts {
    count: u32,
    last: Option<Instant>,
}

impl Breaker {
    /// Whether requests are to fail unsent at `now`.
    pub(super) fn is_open(&self, now: Instant) -> bool {
        let timeouts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        timeouts.count >= MAX_TIMEOUTS
            && timeouts
                .last
                .is_some_and(|last| now.saturating_duration_since(last) < OPEN_FOR)
    }

    /// A server answered, so the network is there: the count starts again.
    pub(super) fn answered(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Timeouts::default();
    }

    /// A request timed out at `now`.
    pub(super) fn timed_out(&self, now: Instant) {
        let mut timeouts = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        timeouts.count = timeouts.count.saturating_add(1);
        timeouts.last = Some(now);
        let count = timeouts.count;
        drop(timeouts);
        if count == MAX_TIMEOUTS {
            tracing::warn!(
                target: "transport",
                timeouts = count,
                pause_secs = OPEN_FOR.as_secs(),
                "servers keep timing out; pausing fetches, as this machine may be offline"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_timeouts_in_a_row_open_it_for_a_minute() {
        let breaker = Breaker::default();
        let now = Instant::now();
        breaker.timed_out(now);
        breaker.timed_out(now);
        assert!(!breaker.is_open(now), "two timeouts are not enough");
        breaker.timed_out(now);
        assert!(breaker.is_open(now));
        assert!(breaker.is_open(now + Duration::from_secs(59)));
        assert!(!breaker.is_open(now + OPEN_FOR));

        // Still offline: one more timeout is enough.
        breaker.timed_out(now + OPEN_FOR);
        assert!(breaker.is_open(now + OPEN_FOR));
    }

    #[test]
    fn an_answer_starts_the_count_again() {
        let breaker = Breaker::default();
        let now = Instant::now();
        breaker.timed_out(now);
        breaker.timed_out(now);
        breaker.answered();
        breaker.timed_out(now);
        breaker.timed_out(now);
        assert!(!breaker.is_open(now));
    }
}
