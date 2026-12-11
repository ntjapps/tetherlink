//! Runs the engine on a thread of its own, so a front end never waits for it.
//!
//! `start` hands the config file to `start::run_until` on a new thread with
//! its own async runtime; `stop` only raises a flag the engine is racing
//! against, and the engine then unwinds exactly as it does for Ctrl+C (capture
//! first, forwarding restored, hotspot stopped). Progress is read from the
//! [`StatusHandle`], whose phase ends as `Stopped` once the thread is done.

use std::{
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    thread::JoinHandle,
};

use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::{
    start,
    status::{Phase, StatusHandle},
};

struct Run {
    stop: CancellationToken,
    thread: JoinHandle<()>,
}

pub struct Controller {
    config_path: PathBuf,
    status: StatusHandle,
    run: Option<Run>,
}

impl Controller {
    pub fn new(config_path: PathBuf) -> Self {
        Self {
            config_path,
            status: StatusHandle::default(),
            run: None,
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// The handle to poll for what the engine is doing.
    pub fn status(&self) -> StatusHandle {
        self.status.clone()
    }

    /// True while the engine thread exists, which is slightly longer than the
    /// `Running` phase: it lasts until the teardown is complete.
    pub fn is_active(&mut self) -> bool {
        if let Some(run) = self.run.take() {
            if run.thread.is_finished() {
                let _ = run.thread.join();
            } else {
                self.run = Some(run);
            }
        }
        self.run.is_some()
    }

    /// Start the engine unless it is already active. Returns at once.
    pub fn start(&mut self) {
        if self.is_active() {
            return;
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
            Ok(thread) => self.run = Some(Run { stop, thread }),
            Err(e) => {
                let error = Some(format!("could not start the engine thread: {e}"));
                self.status.set_phase(Phase::Stopped { error });
            }
        }
    }

    /// Ask the engine to stop. Returns at once; the phase reads `Stopped` when
    /// the teardown is done.
    pub fn stop(&mut self) {
        if !self.is_active() {
            return;
        }
        if let Some(run) = &self.run {
            // Before the request, so the engine's own `Stopped` always wins.
            self.status.mark_stopping();
            run.stop.cancel();
        }
    }

    /// `stop`, then wait for the engine thread (the teardown takes a moment).
    pub fn stop_and_wait(&mut self) {
        self.stop();
        if let Some(run) = self.run.take() {
            let _ = run.thread.join();
        }
    }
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

    #[test]
    fn stop_without_a_run_changes_nothing() {
        let mut controller = Controller::new(PathBuf::from("tetherlink.toml"));
        controller.stop();
        controller.stop_and_wait();
        assert!(!controller.is_active());
        assert_eq!(controller.status().phase(), Phase::Stopped { error: None });
    }

    /// The engine only runs on Windows; elsewhere it ends at once with an error.
    #[cfg(not(windows))]
    mod unsupported_platform {
        use std::time::{Duration, Instant};

        use super::*;

        fn wait_until_idle(controller: &mut Controller) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while controller.is_active() {
                assert!(Instant::now() < deadline, "the engine thread did not end");
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        #[test]
        fn a_run_that_cannot_start_ends_stopped_with_the_reason() {
            let mut controller = Controller::new(PathBuf::from("does-not-exist.toml"));
            controller.start();
            wait_until_idle(&mut controller);
            let phase = controller.status().phase();
            assert!(!phase.is_active(), "{phase:?}");
            let reason = phase.detail().unwrap_or_default();
            assert!(reason.contains("Windows only"), "{phase:?}");
            // It can be started again once the thread has ended.
            controller.start();
            wait_until_idle(&mut controller);
            assert!(controller.status().phase().detail().is_some());
        }

        #[test]
        fn stop_and_wait_joins_the_engine_thread() {
            let mut controller = Controller::new(PathBuf::from("does-not-exist.toml"));
            controller.start();
            controller.stop_and_wait();
            assert!(!controller.is_active());
            assert!(!controller.status().phase().is_active());
        }
    }
}
