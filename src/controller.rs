//! Runs the engine on a thread of its own, so a front end never waits for it.
//!
//! `start` hands the config file to `start::run_until` on a new thread with
//! its own async runtime; `stop` only raises a flag the engine is racing
//! against, and the engine then unwinds exactly as it does for Ctrl+C (capture
//! first, forwarding restored, hotspot stopped). Progress is read from the
//! [`StatusHandle`], whose phase ends as `Stopped` once the engine has torn
//! everything down.
//!
//! A `Controller` is cheap to clone and every clone drives the same engine, so
//! the window, the tray menu and the logoff handler can each hold one.

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::{
    start,
    status::{Phase, StatusHandle},
};

/// How often a bounded wait looks at the engine thread.
const POLL: Duration = Duration::from_millis(20);

struct Run {
    stop: CancellationToken,
    thread: JoinHandle<()>,
}

#[derive(Clone)]
pub struct Controller {
    config_path: PathBuf,
    status: StatusHandle,
    run: Arc<Mutex<Option<Run>>>,
}

impl Controller {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            config_path,
            status: StatusHandle::default(),
            run: Arc::default(),
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// The handle to poll for what the engine is doing.
    pub fn status(&self) -> StatusHandle {
        self.status.clone()
    }

    fn lock(&self) -> MutexGuard<'_, Option<Run>> {
        self.run.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Forget a run that is over. The engine reports `Stopped` as its very
    /// last act, so a thread that says so is only moments from ending and is
    /// joined here, which lets a new run start right after the phase changes.
    fn reap(&self, run: &mut Option<Run>) {
        let over = run
            .as_ref()
            .is_some_and(|r| r.thread.is_finished() || !self.status.phase().is_active());
        if over {
            if let Some(run) = run.take() {
                let _ = run.thread.join();
            }
        }
    }

    /// True while the engine thread exists, which is slightly longer than the
    /// `Running` phase: it lasts until the teardown is complete.
    pub fn is_active(&self) -> bool {
        let mut run = self.lock();
        self.reap(&mut run);
        run.is_some()
    }

    /// Start the engine unless it is already active. Returns at once, with
    /// whether a run was started.
    pub fn start(&self) -> bool {
        let mut run = self.lock();
        self.reap(&mut run);
        if run.is_some() {
            return false;
        }
        self.status.set_phase(Phase::Starting);
        let stop = CancellationToken::new();
        let thread = {
            let stop = stop.clone();
            let status = self.status.clone();
            let config_path = self.config_path.clone();
            std::thread::Builder::new()
                .name("tetherlink-engine".into())
                .spawn(move || engine_thread(&config_path, &status, stop))
        };
        match thread {
            Ok(thread) => {
                *run = Some(Run { stop, thread });
                true
            }
            Err(e) => {
                let error = Some(format!("could not start the engine thread: {e}"));
                self.status.set_phase(Phase::Stopped { error });
                false
            }
        }
    }

    /// Ask the engine to stop. Returns at once; the phase reads `Stopped` when
    /// the teardown is done.
    pub fn stop(&self) {
        let mut run = self.lock();
        self.reap(&mut run);
        if let Some(run) = run.as_ref() {
            // Before the request, so the engine's own `Stopped` always wins.
            self.status.mark_stopping();
            run.stop.cancel();
        }
    }

    /// Stop the engine if it runs, start it if it does not.
    pub fn toggle(&self) {
        if self.is_active() {
            self.stop();
        } else {
            self.start();
        }
    }

    /// `stop`, then wait for the engine thread (the teardown takes a moment)
    /// for at most `timeout`. Returns false if the engine was still tearing
    /// down by then; it carries on in the background and the caller decides
    /// whether to exit anyway.
    pub fn stop_and_wait(&self, timeout: Duration) -> bool {
        self.stop();
        let Some(run) = self.lock().take() else {
            return true;
        };
        if wait_finished(&run.thread, timeout) {
            let _ = run.thread.join();
            true
        } else {
            warn!("the engine did not finish stopping within {timeout:?}");
            false
        }
    }
}

fn wait_finished(thread: &JoinHandle<()>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL);
    }
    true
}

fn engine_thread(config_path: &Path, status: &StatusHandle, stop: CancellationToken) {
    let shutdown = async move {
        stop.cancelled().await;
        "stop request"
    };
    let run = AssertUnwindSafe(|| start::run_until(config_path, status, shutdown));
    match catch_unwind(run) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => warn!("the hotspot stopped: {e:#}"),
        Err(_) => {
            let error = Some("the engine stopped unexpectedly".to_owned());
            status.set_phase(Phase::Stopped { error });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAIT: Duration = Duration::from_secs(10);

    #[test]
    fn stop_without_a_run_changes_nothing() {
        let controller = Controller::new(PathBuf::from("tetherlink.toml"));
        controller.stop();
        assert!(controller.stop_and_wait(WAIT));
        assert!(!controller.is_active());
        assert_eq!(controller.status().phase(), Phase::Stopped { error: None });
    }

    #[test]
    fn clones_drive_the_same_engine() {
        let controller = Controller::new(PathBuf::from("tetherlink.toml"));
        let clone = controller.clone();
        assert_eq!(clone.config_path(), controller.config_path());
        clone.status().set_phase(Phase::Running);
        assert_eq!(controller.status().phase(), Phase::Running);
    }

    #[test]
    fn a_wait_gives_up_on_a_thread_that_is_slow_to_end() {
        let slow = std::thread::spawn(|| std::thread::sleep(Duration::from_millis(300)));
        assert!(!wait_finished(&slow, Duration::from_millis(40)));
        assert!(wait_finished(&slow, WAIT));
        slow.join().unwrap();
    }

    /// The engine only runs on Windows; elsewhere it ends at once with an error.
    #[cfg(not(windows))]
    mod unsupported_platform {
        use super::*;

        fn wait_until_idle(controller: &Controller) {
            let deadline = Instant::now() + WAIT;
            while controller.is_active() {
                assert!(Instant::now() < deadline, "the engine thread did not end");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        /// Wait for the phase alone, as a front end does: the thread may be
        /// a moment from its end.
        fn wait_until_stopped(controller: &Controller) {
            let deadline = Instant::now() + WAIT;
            while controller.status().phase().is_active() {
                assert!(Instant::now() < deadline, "the engine did not stop");
                std::thread::yield_now();
            }
        }

        #[test]
        fn a_run_that_cannot_start_ends_stopped_with_the_reason() {
            let controller = Controller::new(PathBuf::from("does-not-exist.toml"));
            assert!(controller.start());
            wait_until_idle(&controller);
            let phase = controller.status().phase();
            assert!(!phase.is_active(), "{phase:?}");
            let reason = phase.detail().unwrap_or_default();
            assert!(reason.contains("Windows only"), "{phase:?}");
            // It can be started again once the thread has ended.
            assert!(controller.start());
            wait_until_idle(&controller);
            assert!(controller.status().phase().detail().is_some());
        }

        #[test]
        fn start_right_after_the_phase_reads_stopped_is_not_ignored() {
            let controller = Controller::new(PathBuf::from("does-not-exist.toml"));
            for round in 0..50 {
                assert!(controller.start(), "round {round}");
                wait_until_stopped(&controller);
            }
            wait_until_idle(&controller);
        }

        #[test]
        fn stop_and_wait_joins_the_engine_thread() {
            let controller = Controller::new(PathBuf::from("does-not-exist.toml"));
            controller.start();
            assert!(controller.stop_and_wait(WAIT));
            assert!(!controller.is_active());
            assert!(!controller.status().phase().is_active());
        }

        #[test]
        fn toggle_starts_an_idle_engine() {
            let controller = Controller::new(PathBuf::from("does-not-exist.toml"));
            controller.toggle();
            wait_until_idle(&controller);
            assert!(controller.status().phase().detail().is_some());
        }
    }
}
