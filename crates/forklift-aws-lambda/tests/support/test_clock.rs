//! A clock that only the test moves, for what the head does as its invocation deadline nears: how
//! slowly the machine runs the test changes nothing.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use forklift_aws_lambda::Deadline;

/// Starts at the system clock's time and stands still until the test moves it. Clones share it.
#[derive(Clone)]
pub struct TestClock(Arc<Mutex<SystemTime>>);

impl TestClock {
    pub fn new() -> TestClock {
        TestClock(Arc::new(Mutex::new(SystemTime::now())))
    }

    /// A deadline `left` from this clock's time, judged by this clock.
    pub fn deadline_in(&self, left: Duration) -> Deadline {
        let clock = self.clone();

        Deadline::on_clock(self.now() + left, move || clock.now())
    }

    /// Let `time` pass.
    pub fn pass(&self, time: Duration) {
        *self.0.lock().unwrap() += time;
    }

    /// Let time pass until `deadline` is `left` away. Panics if it is nearer than that already.
    pub fn pass_until(&self, deadline: &Deadline, left: Duration) {
        self.pass(deadline.left().checked_sub(left).expect("the time asked for has not passed"));
    }

    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}
