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
use tracing_subscriber::{reload, util::SubscriberInitExt, EnvFilter, Layer, Registry};

/// Lines the GUI keeps (enough for a few minutes at debug level).
pub const DEFAULT_LINES: usize = 5000;

/// How much the log shows, chosen in the GUI while it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// What happens and what goes wrong (the default).
    Info,
    /// Also every failed connection, DNS query and dropped packet reason.
    Debug,
    /// Everything tetherlink logs, plus the packet stack's own messages.
    Trace,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Info, Level::Debug, Level::Trace];

    pub fn label(self) -> &'static str {
        match self {
            Level::Info => "Info",
            Level::Debug => "Debug",
            Level::Trace => "Trace",
        }
    }

    /// The filter for this level. Other crates (the window toolkit, the
    /// packet stack) stay at INFO or above so they do not drown tetherlink's
    /// lines. The packet stack's errors while a session shuts down ("failed
    /// to send session removal ... channel closed") are expected and hidden
    /// at Info.
    pub fn directives(self) -> &'static str {
        match self {
            Level::Info => "info,ipstack=off",
            Level::Debug => "info,tetherlink=debug,tetherlink_gui=debug,ipstack=warn",
            Level::Trace => "info,tetherlink=trace,tetherlink_gui=trace,ipstack=info",
        }
    }
}

/// Changes the log level of the subscriber [`install`] set up. Cloning
/// shares it.
#[derive(Clone)]
pub struct LevelControl {
    handle: Option<reload::Handle<EnvFilter, Registry>>,
    /// None while `RUST_LOG`'s own filter is in force.
    current: Arc<Mutex<Option<Level>>>,
}

impl LevelControl {
    /// The level in force; None when `RUST_LOG` chose the filter.
    pub fn current(&self) -> Option<Level> {
        *self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Switch to `level` from now on.
    pub fn set(&self, level: Level) -> Result<(), String> {
        let handle = self
            .handle
            .as_ref()
            .ok_or_else(|| "the log level cannot be changed in this process".to_string())?;
        handle
            .reload(EnvFilter::new(level.directives()))
            .map_err(|e| e.to_string())?;
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = Some(level);
        Ok(())
    }
}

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
/// there being no console to print to. The returned control changes the
/// level while the program runs. Does nothing (and the control cannot change
/// anything) if a subscriber is already installed.
pub fn install(buffer: &LogBuffer) -> LevelControl {
    let (filter, current) = match EnvFilter::try_from_default_env() {
        Ok(filter) => (filter, None),
        Err(_) => (EnvFilter::new(Level::Info.directives()), Some(Level::Info)),
    };
    let (filter, handle) = reload::Layer::new(filter);
    let installed = tracing_subscriber::registry()
        .with(filter)
        .with(buffer.layer())
        .try_init()
        .is_ok();
    LevelControl {
        handle: installed.then_some(handle),
        current: Arc::new(Mutex::new(current)),
    }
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
    fn the_level_can_be_raised_and_lowered_while_running() {
        let buffer = LogBuffer::new(16);
        let (filter, handle) = reload::Layer::new(EnvFilter::new(Level::Info.directives()));
        let control = LevelControl {
            handle: Some(handle),
            current: Arc::new(Mutex::new(Some(Level::Info))),
        };
        let subscriber = tracing_subscriber::registry()
            .with(filter)
            .with(buffer.layer());
        tracing::subscriber::with_default(subscriber, || {
            debug!(target: "tetherlink::relay", "hidden at info");
            control.set(Level::Debug).unwrap();
            debug!(target: "tetherlink::relay", "shown at debug");
            debug!(target: "eframe", "toolkit stays quiet");
            tracing::error!(target: "ipstack", "shown: stack errors at debug");
            control.set(Level::Info).unwrap();
            debug!(target: "tetherlink::relay", "hidden again");
            tracing::error!(target: "ipstack", "hidden: stack errors at info");
        });
        let text = buffer.text("");
        assert!(!text.contains("hidden"), "{text}");
        assert!(text.contains("shown at debug"), "{text}");
        assert!(text.contains("shown: stack errors"), "{text}");
        assert!(!text.contains("toolkit"), "{text}");
        assert_eq!(control.current(), Some(Level::Info));
    }

    #[test]
    fn a_control_without_a_subscriber_refuses() {
        let control = LevelControl {
            handle: None,
            current: Arc::new(Mutex::new(None)),
        };
        assert!(control.set(Level::Debug).is_err());
        assert_eq!(control.current(), None);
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
