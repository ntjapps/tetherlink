//! The Wi-Fi access point: a Wi-Fi Direct advertisement publisher in "legacy"
//! mode, which makes Windows broadcast an ordinary WPA2 network that any
//! device can join with the SSID and passphrase.
//!
//! No `WiFiDirectConnectionListener` is used: legacy-mode clients are
//! authenticated by the Wi-Fi stack itself and never go through the Wi-Fi
//! Direct connection-request flow that the listener exists for.
//!
//! Windows runs no DHCP server for this network (that is Internet Connection
//! Sharing's job, which we avoid); tetherlink's own DHCP server does it.

use std::time::Duration;

/// Consecutive failed restarts before the watchdog gives up.
const MAX_RESTARTS: u32 = 5;
const BACKOFF_BASE: Duration = Duration::from_secs(2);
const BACKOFF_CAP: Duration = Duration::from_secs(30);

/// Restart backoff for the watchdog: 2s, 4s, 8s, 16s, 30s, then give up.
#[derive(Debug, Default)]
pub struct RestartPolicy {
    attempts: u32,
}

impl RestartPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// The publisher has been healthy for a while: forget earlier failures.
    pub fn reset(&mut self) {
        self.attempts = 0;
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// How long to wait before the next restart, or `None` to give up.
    pub fn next_delay(&mut self) -> Option<Duration> {
        if self.attempts >= MAX_RESTARTS {
            return None;
        }
        let delay = BACKOFF_BASE
            .saturating_mul(1 << self.attempts)
            .min(BACKOFF_CAP);
        self.attempts += 1;
        Some(delay)
    }
}

#[cfg(windows)]
pub use win::Hotspot;

#[cfg(not(windows))]
pub use other::Hotspot;

#[cfg(windows)]
mod win {
    use std::{
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use anyhow::{anyhow, bail, Context, Result};
    use tokio::{
        sync::{mpsc, oneshot},
        task::JoinHandle,
        time::{sleep, timeout},
    };
    use tracing::{info, warn};
    use windows::{
        core::HSTRING,
        Devices::WiFiDirect::{
            WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatus,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs, WiFiDirectError,
        },
        Foundation::TypedEventHandler,
        Security::Credentials::PasswordCredential,
        Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED},
    };

    use super::RestartPolicy;

    type StatusEvent = (WiFiDirectAdvertisementPublisherStatus, WiFiDirectError);

    const START_TIMEOUT: Duration = Duration::from_secs(15);
    /// A publisher that stays up this long counts as healthy again.
    const STABLE_AFTER: Duration = Duration::from_secs(60);

    pub struct Hotspot {
        publisher: WiFiDirectAdvertisementPublisher,
        token: i64,
        stopping: Arc<AtomicBool>,
        watchdog: JoinHandle<()>,
        gave_up: oneshot::Receiver<String>,
    }

    impl Hotspot {
        /// Start advertising and wait until Windows reports the AP is up.
        pub async fn start(ssid: &str, passphrase: &str) -> Result<Self> {
            // WinRT needs the thread to be in the multithreaded apartment. An
            // error just means COM was already initialised, which is fine.
            // SAFETY: plain COM/WinRT initialisation call with a valid flag.
            let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };

            let publisher = WiFiDirectAdvertisementPublisher::new()
                .context("Wi-Fi Direct is not available on this system")?;
            let advert = publisher.Advertisement()?;
            // Autonomous group owner: the PC acts as the AP without waiting
            // for a Wi-Fi Direct peer to negotiate with it.
            advert.SetIsAutonomousGroupOwnerEnabled(true)?;
            advert.SetListenStateDiscoverability(
                WiFiDirectAdvertisementListenStateDiscoverability::Normal,
            )?;
            let legacy = advert.LegacySettings()?;
            legacy.SetIsEnabled(true)?;
            legacy.SetSsid(&HSTRING::from(ssid))?;
            let credential = PasswordCredential::new()?;
            credential.SetPassword(&HSTRING::from(passphrase))?;
            legacy.SetPassphrase(&credential)?;

            let (tx, mut rx) = mpsc::unbounded_channel::<StatusEvent>();
            let handler = TypedEventHandler::<
                WiFiDirectAdvertisementPublisher,
                WiFiDirectAdvertisementPublisherStatusChangedEventArgs,
            >::new(move |_sender, args| {
                if let Some(args) = args.as_ref() {
                    // The receiver is gone once the hotspot is stopping.
                    let _ = tx.send((args.Status()?, args.Error()?));
                }
                Ok(())
            });
            let token = publisher.StatusChanged(&handler)?;

            publisher
                .Start()
                .context("starting the Wi-Fi Direct publisher")?;
            if let Err(e) = wait_until_started(&publisher, &mut rx).await {
                let _ = publisher.RemoveStatusChanged(token);
                let _ = publisher.Stop();
                return Err(e);
            }
            info!(ssid, "hotspot is up");

            let stopping = Arc::new(AtomicBool::new(false));
            let (gave_up_tx, gave_up) = oneshot::channel();
            let watchdog = tokio::spawn(watchdog(
                publisher.clone(),
                rx,
                Arc::clone(&stopping),
                gave_up_tx,
            ));
            Ok(Self {
                publisher,
                token,
                stopping,
                watchdog,
                gave_up,
            })
        }

        /// Completes only if the watchdog gives up restarting the access point.
        pub async fn failed(&mut self) -> anyhow::Error {
            match (&mut self.gave_up).await {
                Ok(reason) => anyhow!(reason),
                Err(_) => std::future::pending().await,
            }
        }
    }

    impl Drop for Hotspot {
        fn drop(&mut self) {
            self.stopping.store(true, Ordering::SeqCst);
            self.watchdog.abort();
            let _ = self.publisher.RemoveStatusChanged(self.token);
            match self.publisher.Stop() {
                Ok(()) => info!("hotspot stopped"),
                Err(e) => warn!("stopping the hotspot failed: {e}"),
            }
        }
    }

    fn status_name(status: WiFiDirectAdvertisementPublisherStatus) -> &'static str {
        match status {
            WiFiDirectAdvertisementPublisherStatus::Created => "created",
            WiFiDirectAdvertisementPublisherStatus::Started => "started",
            WiFiDirectAdvertisementPublisherStatus::Stopped => "stopped",
            WiFiDirectAdvertisementPublisherStatus::Aborted => "aborted",
            _ => "unknown",
        }
    }

    fn error_text(error: WiFiDirectError) -> &'static str {
        match error {
            WiFiDirectError::Success => "no error",
            WiFiDirectError::RadioNotAvailable => {
                "the Wi-Fi radio is off or unavailable (check airplane mode and the Wi-Fi switch)"
            }
            WiFiDirectError::ResourceInUse => {
                "the Wi-Fi hardware is busy (turn off Mobile Hotspot and other Wi-Fi Direct users)"
            }
            _ => "unknown error",
        }
    }

    async fn wait_until_started(
        publisher: &WiFiDirectAdvertisementPublisher,
        rx: &mut mpsc::UnboundedReceiver<StatusEvent>,
    ) -> Result<()> {
        let wait = async {
            while let Some((status, error)) = rx.recv().await {
                info!(status = status_name(status), "hotspot status");
                match status {
                    WiFiDirectAdvertisementPublisherStatus::Started => return Ok(()),
                    WiFiDirectAdvertisementPublisherStatus::Aborted
                    | WiFiDirectAdvertisementPublisherStatus::Stopped => {
                        bail!("the hotspot did not start: {}", error_text(error));
                    }
                    _ => {}
                }
            }
            bail!("the hotspot status channel closed unexpectedly")
        };
        match timeout(START_TIMEOUT, wait).await {
            Ok(result) => result,
            Err(_) => {
                let status = publisher.Status().map(status_name).unwrap_or("unknown");
                bail!("timed out waiting for the hotspot to start (status: {status})")
            }
        }
    }

    /// Restart the publisher whenever Windows stops or aborts it behind our back.
    async fn watchdog(
        publisher: WiFiDirectAdvertisementPublisher,
        mut rx: mpsc::UnboundedReceiver<StatusEvent>,
        stopping: Arc<AtomicBool>,
        gave_up: oneshot::Sender<String>,
    ) {
        let mut policy = RestartPolicy::new();
        let mut started_at = Some(Instant::now());
        while let Some((status, error)) = rx.recv().await {
            if stopping.load(Ordering::SeqCst) {
                return;
            }
            match status {
                WiFiDirectAdvertisementPublisherStatus::Started => {
                    info!("hotspot started");
                    started_at = Some(Instant::now());
                }
                WiFiDirectAdvertisementPublisherStatus::Aborted
                | WiFiDirectAdvertisementPublisherStatus::Stopped => {
                    warn!(
                        status = status_name(status),
                        "hotspot went down unexpectedly: {}",
                        error_text(error)
                    );
                    if started_at.is_some_and(|t| t.elapsed() >= STABLE_AFTER) {
                        policy.reset();
                    }
                    started_at = None;
                    if !restart(&publisher, &mut policy, &stopping).await {
                        let reason = format!(
                            "the hotspot could not be restarted after {} attempts; last error: {}",
                            policy.attempts(),
                            error_text(error)
                        );
                        let _ = gave_up.send(reason);
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    /// Returns false once the policy says to stop trying.
    async fn restart(
        publisher: &WiFiDirectAdvertisementPublisher,
        policy: &mut RestartPolicy,
        stopping: &AtomicBool,
    ) -> bool {
        loop {
            let Some(delay) = policy.next_delay() else {
                return false;
            };
            warn!(
                attempt = policy.attempts(),
                "restarting the hotspot in {delay:?}"
            );
            sleep(delay).await;
            if stopping.load(Ordering::SeqCst) {
                return true;
            }
            match publisher.Start() {
                Ok(()) => return true,
                Err(e) => warn!("restarting the hotspot failed: {e}"),
            }
        }
    }
}

#[cfg(not(windows))]
mod other {
    use anyhow::{bail, Result};

    /// Uninhabited: the hotspot only exists on Windows.
    pub enum Hotspot {}

    impl Hotspot {
        pub async fn start(_ssid: &str, _passphrase: &str) -> Result<Self> {
            bail!("tetherlink runs on Windows only")
        }

        pub async fn failed(&mut self) -> anyhow::Error {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_then_caps_then_gives_up() {
        let mut p = RestartPolicy::new();
        let secs: Vec<u64> = std::iter::from_fn(|| p.next_delay())
            .map(|d| d.as_secs())
            .collect();
        assert_eq!(secs, vec![2, 4, 8, 16, 30]);
        assert_eq!(p.attempts(), MAX_RESTARTS);
        assert_eq!(p.next_delay(), None);
    }

    #[test]
    fn reset_restores_the_full_budget() {
        let mut p = RestartPolicy::new();
        while p.next_delay().is_some() {}
        p.reset();
        assert_eq!(p.attempts(), 0);
        assert_eq!(p.next_delay(), Some(BACKOFF_BASE));
    }
}
