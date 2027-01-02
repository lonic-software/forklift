//! When an invocation must have answered by, and how much of that time is left.
//!
//! Every "is there still time for this step" in the head asks a [`Deadline`]. What the head
//! writes into records, a date or the end of a lease, is not time left: it comes from the system
//! clock, or from when the deadline itself ends ([`Deadline::ends_at`]).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// The time an invocation must have answered by. Converts from the [`SystemTime`] the runtime gives.
#[derive(Clone)]
pub struct Deadline {
    ends_at: SystemTime,

    /// What the time left is judged by: the system clock, but in a test.
    now: Arc<dyn Fn() -> SystemTime + Send + Sync>,
}

impl Deadline {
    /// A deadline judged by `now` in place of the system clock, so a test decides how much time
    /// has passed however slowly the machine runs it.
    pub fn on_clock(
        ends_at: SystemTime,
        now: impl Fn() -> SystemTime + Send + Sync + 'static,
    ) -> Deadline {
        Deadline { ends_at, now: Arc::new(now) }
    }

    pub fn ends_at(&self) -> SystemTime {
        self.ends_at
    }

    /// The time left; zero once the deadline has passed.
    pub fn left(&self) -> Duration {
        self.ends_at.duration_since((self.now)()).unwrap_or_default()
    }

    /// The same deadline, `reserve` sooner.
    pub fn sooner_by(&self, reserve: Duration) -> Deadline {
        let ends_at = self.ends_at.checked_sub(reserve).unwrap_or(SystemTime::UNIX_EPOCH);

        Deadline { ends_at, now: self.now.clone() }
    }
}

impl From<SystemTime> for Deadline {
    fn from(ends_at: SystemTime) -> Deadline {
        Deadline::on_clock(ends_at, SystemTime::now)
    }
}
