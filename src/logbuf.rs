//! The last log lines, kept in memory for a log pane.
//!
//! [`LogBuffer::layer`] is an ordinary `tracing` formatting layer whose output
//! goes into a ring buffer instead of a terminal, so a window can show what
//! `tetherlink start` would print. Attach it next to other layers; the
//! filtering (INFO and above unless `RUST_LOG` says otherwise, see
//! [`install`]) is the subscriber's.

use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, MutexGuard},
};

use tracing::Subscriber;
use tracing_subscriber::{fmt::MakeWriter, layer::SubscriberExt, registry::LookupSpan};
use tracing_subscriber::{util::SubscriberInitExt, EnvFilter, Layer};

/// Lines the GUI keeps.
pub const DEFAULT_LINES: usize = 500;

struct Lines {
    lines: VecDeque<String>,
    capacity: usize,
    /// Lines pushed since the start, so a reader can tell that something new
    /// arrived even when the buffer is full.
    pushed: u64,
}

/// A thread-safe ring buffer of formatted log lines. Cloning shares it.
#[derive(Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<Lines>>,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            inner: Arc::new(Mutex::new(Lines {
                lines: VecDeque::with_capacity(capacity),
                capacity,
                pushed: 0,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Lines> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Add a line, dropping the oldest one when the buffer is full.
    pub fn push(&self, line: String) {
        let mut inner = self.lock();
        if inner.lines.len() == inner.capacity {
            inner.lines.pop_front();
        }
        inner.lines.push_back(line);
        inner.pushed += 1;
    }

    /// The kept lines, oldest first.
    pub fn lines(&self) -> Vec<String> {
        self.lock().lines.iter().cloned().collect()
    }

    /// All kept lines as one text, oldest first, one per line, for copying
    /// to the clipboard. `header` (e.g. the version) goes on the first line.
    pub fn text(&self, header: &str) -> String {
        let inner = self.lock();
        let mut text = String::with_capacity(
            header.len() + 1 + inner.lines.iter().map(|l| l.len() + 1).sum::<usize>(),
        );
        if !header.is_empty() {
            text.push_str(header);
            text.push('\n');
        }
        for line in &inner.lines {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    /// How many lines have been pushed in total; changes whenever `lines()`
    /// would return something new.
    pub fn pushed(&self) -> u64 {
        self.lock().pushed
    }

    /// A formatting layer (no colours, no module path) that writes into this
    /// buffer, one entry per event.
    pub fn layer<S>(&self) -> impl Layer<S> + Send + Sync + 'static
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_target(false)
            .with_writer(self.clone())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LineWriter;

    fn make_writer(&'a self) -> LineWriter {
        LineWriter {
            buffer: self.clone(),
            bytes: Vec::new(),
        }
    }
}

/// Collects what one event writes and stores it as one line when dropped.
pub struct LineWriter {
    buffer: LogBuffer,
    bytes: Vec<u8>,
}

impl io::Write for LineWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LineWriter {
    fn drop(&mut self) {
        let text = String::from_utf8_lossy(&self.bytes);
        let line = text.trim_end();
        if !line.is_empty() {
            self.buffer.push(line.to_owned());
        }
    }
}

/// Install the process-wide subscriber for a program without a console:
/// events at INFO and above (or what `RUST_LOG` selects) go to `buffer` only,
/// there being no console to print to. Does nothing if a subscriber is
/// already installed.
pub fn install(buffer: &LogBuffer) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(buffer.layer())
        .try_init();
}

#[cfg(test)]
mod tests {
    use tracing::{debug, info, warn};

    use super::*;

    fn capture(buffer: &LogBuffer, f: impl FnOnce()) {
        let subscriber = tracing_subscriber::registry().with(buffer.layer());
        tracing::subscriber::with_default(subscriber, f);
    }

    #[test]
    fn text_has_the_header_then_every_kept_line() {
        let buffer = LogBuffer::new(2);
        for line in ["one", "two", "three"] {
            buffer.push(line.to_string());
        }
        assert_eq!(
            buffer.text("tetherlink v0.4.3"),
            "tetherlink v0.4.3\ntwo\nthree\n"
        );
        assert_eq!(buffer.text(""), "two\nthree\n");
        assert_eq!(LogBuffer::new(4).text(""), "");
    }

    #[test]
    fn the_oldest_lines_are_dropped_when_full() {
        let buffer = LogBuffer::new(3);
        for n in 1..=5 {
            buffer.push(format!("line {n}"));
        }
        assert_eq!(buffer.lines(), ["line 3", "line 4", "line 5"]);
        assert_eq!(buffer.pushed(), 5);
    }

    #[test]
    fn a_zero_capacity_still_keeps_one_line() {
        let buffer = LogBuffer::new(0);
        buffer.push("a".into());
        buffer.push("b".into());
        assert_eq!(buffer.lines(), ["b"]);
    }

    #[test]
    fn events_become_one_formatted_line_each() {
        let buffer = LogBuffer::new(DEFAULT_LINES);
        capture(&buffer, || {
            info!(client = "192.168.137.20", "lease granted");
            warn!("adapter gone");
        });
        let lines = buffer.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("INFO"), "{}", lines[0]);
        assert!(lines[0].contains("lease granted"), "{}", lines[0]);
        assert!(
            lines[0].contains("client=\"192.168.137.20\""),
            "{}",
            lines[0]
        );
        assert!(lines[1].contains("WARN"), "{}", lines[1]);
        assert!(lines[1].contains("adapter gone"), "{}", lines[1]);
        assert!(!lines[0].contains('\n') && !lines[0].contains('\u{1b}'));
    }

    #[test]
    fn the_filter_of_the_subscriber_decides_what_is_kept() {
        let buffer = LogBuffer::new(DEFAULT_LINES);
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new("info"))
            .with(buffer.layer());
        tracing::subscriber::with_default(subscriber, || {
            debug!("too detailed");
            info!("kept");
        });
        let lines = buffer.lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("kept"));
    }

    #[test]
    fn clones_share_the_same_lines() {
        let buffer = LogBuffer::new(DEFAULT_LINES);
        let clone = buffer.clone();
        capture(&clone, || info!("from the clone"));
        assert_eq!(buffer.lines().len(), 1);
    }
}
