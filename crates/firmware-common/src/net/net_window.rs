//! State machine for time-limited network-link windows, without performing I/O.
//!
//! A board that cannot operate two radios simultaneously shares them between the network and phone
//! link.
//! The network link opens when work is queued and closes afterward, leaving the radio
//! available to the phone link.
//! A deadline bounds link establishment, so an unavailable access
//! point causes a bounded wait rather than indefinitely occupying the phone link.

/// Task a window is opened for
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    /// Fetch the time
    Clock,
    /// Check the resource server and fetch what is missing.
    /// Queued behind the clock, since the freshness check compares the server's timestamps with the node's clock.
    Updates,
}

/// Jobs one window runs: each kind queues once, so this is the kind count, not a fillable depth
const JOBS: usize = 4;

/// State of a network-link window
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum State {
    /// The link is down
    #[default]
    Down,
    /// The link is being opened, subject to the deadline
    Opening,
    /// The link holds an address and a job is running on it
    Up,
    /// The link is going away
    Closing,
}

/// Reason a network window closed
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
    /// Everything queued ran
    Done,
    /// The link did not open in time, so whatever was queued was dropped with it
    Deadline,
    /// The panel claimed the heap the link was using, and the queue is kept until the release
    Yielded,
}

/// Next step for the caller, one per input
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing to do
    None,
    /// Bring the link up
    Open,
    /// Run this, on the link that is now up
    Run(Job),
    /// Nothing queued, and the link is kept up for a screen that uses it until the next
    /// [`Window::request`].
    Idle,
    /// Take the link down, then call [`Window::closed`] once it is down
    Close(Closed),
}

/// The sequencer, which takes each link event and returns the next [`Action`]
pub struct Window {
    state: State,
    /// Queued and not yet running, oldest first
    jobs: heapless::Vec<Job, JOBS>,
    /// When the current open started, which the deadline is measured from
    opened_ms: u64,
    /// Time a link may take to open before the window is abandoned
    deadline_ms: u64,
    /// Whether a link with nothing left to run is kept up rather than closing (see
    /// [`Window::set_kept`]).
    kept: bool,
}

impl Window {
    /// Create a window with the link down and a `deadline_ms` limit for opening it
    #[must_use]
    pub const fn new(deadline_ms: u64) -> Window {
        Window {
            state: State::Down,
            jobs: heapless::Vec::new(),
            opened_ms: 0,
            deadline_ms,
            kept: false,
        }
    }

    /// Whether a link with an empty queue stays up instead of closing.
    /// Set while a screen whose work runs on the link is showing, so its next request joins the window already up
    /// and does not open a new association.
    /// The caller sets it, and a window with nothing to run closes when it is cleared.
    pub fn set_kept(&mut self, kept: bool) {
        self.kept = kept;
    }

    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// Request `job`, opening a window if none is up.
    /// A kind already waiting is not queued twice, so a held button is one fetch.
    /// A request while a window is up joins that window, and one while a window is closing opens the next.
    pub fn request(&mut self, job: Job, now_ms: u64) -> Action {
        if !self.jobs.contains(&job) {
            // Full means every kind is already waiting, which has the same result as a duplicate
            let _ = self.jobs.push(job);
        }
        match self.state {
            State::Down => self.open(now_ms),
            State::Opening | State::Up | State::Closing => Action::None,
        }
    }

    /// The link opened and holds an address
    pub fn leased(&mut self) -> Action {
        if self.state != State::Opening {
            return Action::None;
        }
        self.state = State::Up;
        self.next()
    }

    /// The next action on a link that is up.
    /// Called when the running job has finished, or when a job joins a window that was idle.
    pub fn job_done(&mut self) -> Action {
        if self.state != State::Up {
            return Action::None;
        }
        self.next()
    }

    /// Time passed, which only checks whether a link still opening has passed its deadline
    pub fn tick(&mut self, now_ms: u64) -> Action {
        if self.state != State::Opening || now_ms.saturating_sub(self.opened_ms) < self.deadline_ms {
            return Action::None;
        }
        // The queue is cleared, since a queue kept across a link that never opened would reopen into the same absent
        // network.
        self.jobs.clear();
        self.state = State::Closing;
        Action::Close(Closed::Deadline)
    }

    /// The link went down for the panel's hold, with the controller already stopped.
    /// This is a planned suspension and not a close.
    /// The queue is stored with the interrupted job at the front, and [`Window::resume`] reopens once the hold clears.
    pub fn yielded(&mut self, interrupted: Option<Job>) {
        if !matches!(self.state, State::Opening | State::Up) {
            return;
        }
        if let Some(job) = interrupted
            && !self.jobs.contains(&job)
        {
            // Full cannot drop it: every kind queues once and the queue holds them all
            let _ = self.jobs.insert(0, job);
        }
        self.state = State::Down;
    }

    /// Reopen for the queue stored by a yield, once the hold is released.
    /// An empty queue means nothing was stored, so nothing opens.
    pub fn resume(&mut self, now_ms: u64) -> Action {
        if self.state != State::Down || self.jobs.is_empty() {
            return Action::None;
        }
        self.open(now_ms)
    }

    /// The link is down and its memory is released.
    /// Only a close this window requested reopens for the queue.
    /// A link that dropped unrequested clears the queue, since reopening into whatever stopped it would loop and not
    /// retry.
    pub fn closed(&mut self, now_ms: u64) -> Action {
        let planned = self.state == State::Closing;
        self.state = State::Down;
        if planned && !self.jobs.is_empty() {
            return self.open(now_ms);
        }
        self.jobs.clear();
        Action::None
    }

    fn open(&mut self, now_ms: u64) -> Action {
        self.state = State::Opening;
        self.opened_ms = now_ms;
        Action::Open
    }

    /// The next queued job, or with an empty queue a close, or `Idle` while the window is kept
    fn next(&mut self) -> Action {
        if self.jobs.is_empty() {
            if self.kept {
                return Action::Idle;
            }
            self.state = State::Closing;
            return Action::Close(Closed::Done);
        }
        Action::Run(self.jobs.remove(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Time a link is given to open in these tests
    const DEADLINE: u64 = 20_000;

    /// A window with a clock job just requested, waiting for the link
    fn opening() -> Window {
        let mut window = Window::new(DEADLINE);
        assert_eq!(window.request(Job::Clock, 0), Action::Open);
        assert_eq!(window.state(), State::Opening);
        window
    }

    /// The ordinary run: requested, opened, leased, run, closed, and down, each state entered once
    #[test]
    fn runs_queue_then_closes() {
        let mut window = opening();
        assert_eq!(window.leased(), Action::Run(Job::Clock));
        assert_eq!(window.state(), State::Up);
        assert_eq!(window.job_done(), Action::Close(Closed::Done));
        assert_eq!(window.state(), State::Closing);
        assert_eq!(window.closed(2_100), Action::None);
        assert_eq!(window.state(), State::Down);
    }

    /// On a link timeout the queue is dropped rather than reopened for
    #[test]
    fn link_timeout_returns_down() {
        let mut window = opening();
        assert_eq!(window.tick(DEADLINE - 1), Action::None, "not yet");
        assert_eq!(window.tick(DEADLINE), Action::Close(Closed::Deadline));
        assert_eq!(window.state(), State::Closing);
        assert_eq!(window.closed(DEADLINE + 100), Action::None);
        assert_eq!(window.state(), State::Down, "nothing was kept to reopen for");
    }

    /// A second request joins an up window, and one made while a window closes reopens after it
    #[test]
    fn request_joins_or_reopens() {
        let mut window = opening();
        assert_eq!(window.leased(), Action::Run(Job::Clock));
        // While up: queued, and taken as soon as the running job finishes
        assert_eq!(window.request(Job::Clock, 1_500), Action::None);
        assert_eq!(window.state(), State::Up, "no second window");
        assert_eq!(window.job_done(), Action::Run(Job::Clock));

        // While closing, the closing window is not reused, and the next one opens after teardown
        assert_eq!(window.job_done(), Action::Close(Closed::Done));
        assert_eq!(window.request(Job::Clock, 3_100), Action::None);
        assert_eq!(window.state(), State::Closing);
        assert_eq!(window.closed(3_200), Action::Open);
        assert_eq!(window.state(), State::Opening);
        assert_eq!(window.leased(), Action::Run(Job::Clock));
    }

    #[test]
    fn duplicate_job_runs_once() {
        let mut window = opening();
        assert_eq!(window.request(Job::Clock, 10), Action::None);
        assert_eq!(window.leased(), Action::Run(Job::Clock));
        assert_eq!(window.job_done(), Action::Close(Closed::Done));
    }

    /// An unrequested drop also clears the queue
    #[test]
    fn link_down_clears_queue() {
        for open_to in [State::Down, State::Opening, State::Up, State::Closing] {
            let mut window = Window::new(DEADLINE);
            match open_to {
                State::Down => {}
                State::Opening => {
                    assert_eq!(window.request(Job::Clock, 0), Action::Open);
                }
                State::Up => {
                    assert_eq!(window.request(Job::Clock, 0), Action::Open);
                    assert_eq!(window.leased(), Action::Run(Job::Clock));
                }
                State::Closing => {
                    assert_eq!(window.request(Job::Clock, 0), Action::Open);
                    assert_eq!(window.leased(), Action::Run(Job::Clock));
                    assert_eq!(window.job_done(), Action::Close(Closed::Done));
                }
            }
            assert_eq!(window.state(), open_to);
            assert_eq!(window.closed(9_000), Action::None, "from {open_to:?}");
            assert_eq!(window.state(), State::Down, "from {open_to:?}");
        }
    }

    /// A hold mid-job requeues the running job to the front and the resume reopens with the queue
    #[test]
    fn yield_while_up_requeues() {
        let mut window = opening();
        assert_eq!(window.leased(), Action::Run(Job::Clock));
        assert_eq!(window.request(Job::Updates, 1_000), Action::None);
        window.yielded(Some(Job::Clock));
        assert_eq!(window.state(), State::Down);
        assert_eq!(window.resume(60_000), Action::Open);
        assert_eq!(window.leased(), Action::Run(Job::Clock), "the interrupted job leads");
        assert_eq!(window.job_done(), Action::Run(Job::Updates));
        assert_eq!(window.job_done(), Action::Close(Closed::Done));
    }

    /// A hold before the lease requeues nothing, and the resume opens into the same queue
    #[test]
    fn yield_while_opening() {
        let mut window = opening();
        window.yielded(None);
        assert_eq!(window.state(), State::Down);
        assert_eq!(window.resume(30_000), Action::Open);
        assert_eq!(window.leased(), Action::Run(Job::Clock));
    }

    /// The deadline is timed from the open performed by the resume
    #[test]
    fn deadline_after_yield() {
        let mut window = opening();
        window.yielded(None);
        assert_eq!(window.resume(10_000), Action::Open);
        assert_eq!(window.tick(10_000 + DEADLINE - 1), Action::None, "not yet");
        assert_eq!(window.tick(10_000 + DEADLINE), Action::Close(Closed::Deadline));
        assert_eq!(window.closed(10_000 + DEADLINE + 100), Action::None);
        assert_eq!(window.state(), State::Down, "nothing was kept to reopen for");
    }

    #[test]
    fn out_of_state_event_ignored() {
        let mut window = Window::new(DEADLINE);
        assert_eq!(window.leased(), Action::None);
        assert_eq!(window.job_done(), Action::None);
        assert_eq!(window.tick(DEADLINE * 2), Action::None);
        // Resume follows a yield.
        // Without one, an empty queue must not open the link with nothing to run.
        assert_eq!(window.resume(1_000), Action::None);
        assert_eq!(window.state(), State::Down);

        let mut window = opening();
        assert_eq!(window.job_done(), Action::None, "nothing is running yet");
        assert_eq!(window.state(), State::Opening);
        assert_eq!(window.leased(), Action::Run(Job::Clock));
        assert_eq!(window.leased(), Action::None, "already up");
        assert_eq!(
            window.tick(DEADLINE * 2),
            Action::None,
            "the deadline is the link's, not the job's"
        );
    }
}
