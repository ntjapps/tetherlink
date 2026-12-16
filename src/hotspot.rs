//! The Wi-Fi access point, created in one of two ways (`hotspot.method`):
//! Windows' Mobile Hotspot (see `mobile_hotspot`) or a Wi-Fi Direct
//! advertisement publisher in "legacy" mode, which makes Windows broadcast an
//! ordinary WPA2 network that any device can join with the SSID and
//! passphrase. `Hotspot` hides which one runs: `start` it, wait for `down`,
//! drop it to stop the access point.
//!
//! The rest of this description is about the Wi-Fi Direct one.
//!
//! Legacy-mode clients are authenticated by the Wi-Fi stack itself and need
//! nothing more. Only with `hotspot.wifi_direct_connections = true` is a
//! `WiFiDirectConnectionListener` created once the publisher has started, as
//! in Microsoft's legacy access point sample: each connection request is
//! answered with `WiFiDirectDevice::FromIdAsync` and the devices are kept open
//! for as long as the access point runs. It is off by default because a
//! request that never completes, cancelled after `CONNECT_TIMEOUT`, was seen
//! to disconnect the legacy clients at that moment.
//!
//! A `Hotspot` is one publisher. When Windows aborts or stops it the whole
//! object is dropped and a fresh one is created (the sample never starts the
//! same publisher twice); the caller owns that restart policy, see
//! `RestartPolicy`.
//!
//! Addressing is tetherlink's own DHCP server's job (it captures the clients'
//! requests, see `relay`), unless `dhcp.mode` hands it to Windows.

use std::{sync::Once, time::Duration};

use anyhow::Result;
use tracing::warn;

use crate::{
    config::{self, HotspotBand, HotspotMethod},
    mobile_hotspot,
};

/// Consecutive failed restarts before the watchdog gives up.
const MAX_RESTARTS: u32 = 5;
const BACKOFF_BASE: Duration = Duration::from_secs(2);
const BACKOFF_CAP: Duration = Duration::from_secs(30);
/// A session that stays up this long counts as healthy again.
const STABLE_AFTER: Duration = Duration::from_secs(60);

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

    /// A session just ended after running for `ran_for`: a long enough run
    /// wipes the failure count.
    pub fn session_ended(&mut self, ran_for: Duration) {
        if ran_for >= STABLE_AFTER {
            self.reset();
        }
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

#[cfg(not(windows))]
use other::Hotspot as WifiDirect;
#[cfg(windows)]
use win::Hotspot as WifiDirect;

/// A running access point, whichever way it was made. Dropping it stops it.
pub enum Hotspot {
    WifiDirect(WifiDirect),
    Mobile(mobile_hotspot::Hotspot),
}

impl Hotspot {
    /// Start the access point the config asks for and wait until it is up.
    pub async fn start(cfg: &config::Hotspot) -> Result<Self> {
        let (ssid, passphrase) = (&cfg.ssid, &cfg.passphrase);
        match cfg.method {
            HotspotMethod::WifiDirect => {
                if cfg.band != HotspotBand::Auto {
                    static WARNED: Once = Once::new();
                    WARNED.call_once(|| {
                        warn!(
                            band = cfg.band.as_str(),
                            "hotspot.band only applies to hotspot.method = \"mobile-hotspot\": \
                             Windows has no band setting for Wi-Fi Direct, so the band is chosen \
                             by the adapter"
                        );
                    });
                }
                let direct = cfg.wifi_direct_connections;
                let hotspot = WifiDirect::start(ssid, passphrase, direct).await?;
                Ok(Self::WifiDirect(hotspot))
            }
            HotspotMethod::MobileHotspot => {
                let share_from = cfg.share_from.as_deref();
                let hotspot =
                    mobile_hotspot::Hotspot::start(ssid, passphrase, share_from, cfg.band).await?;
                Ok(Self::Mobile(hotspot))
            }
        }
    }

    /// Completes when Windows stops or aborts the access point (or it is
    /// turned off), with the reason. The caller drops this hotspot and builds
    /// a new one.
    pub async fn down(&mut self) -> anyhow::Error {
        match self {
            Self::WifiDirect(hotspot) => hotspot.down().await,
            Self::Mobile(hotspot) => hotspot.down().await,
        }
    }
}

#[cfg(windows)]
mod win {
    use std::{
        sync::{Arc, Mutex, PoisonError},
        time::Duration,
    };

    use anyhow::{bail, Context, Result};
    use tokio::{sync::mpsc, task::JoinHandle, time::timeout};
    use tracing::{debug, info, warn};
    use windows::{
        core::HSTRING,
        Devices::WiFiDirect::{
            WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatus,
            WiFiDirectAdvertisementPublisherStatusChangedEventArgs, WiFiDirectConnectionListener,
            WiFiDirectConnectionRequest, WiFiDirectConnectionRequestedEventArgs, WiFiDirectDevice,
            WiFiDirectError,
        },
        Foundation::TypedEventHandler,
        Security::Credentials::PasswordCredential,
        Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED},
    };

    type StatusEvent = (WiFiDirectAdvertisementPublisherStatus, WiFiDirectError);

    const START_TIMEOUT: Duration = Duration::from_secs(15);
    /// How long a connection request may take to turn into a device.
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

    /// One started publisher plus its connection listener. Dropping it stops
    /// the access point.
    pub struct Hotspot {
        publisher: WiFiDirectAdvertisementPublisher,
        status_token: i64,
        status: mpsc::UnboundedReceiver<StatusEvent>,
        connections: Option<ConnectionWatch>,
    }

    impl Hotspot {
        /// Create a new publisher, start advertising and wait until Windows
        /// reports the access point is up.
        pub async fn start(
            ssid: &str,
            passphrase: &str,
            wifi_direct_connections: bool,
        ) -> Result<Self> {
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

            if let Err(e) = publisher.Start() {
                let _ = publisher.RemoveStatusChanged(token);
                return Err(e).context("starting the Wi-Fi Direct publisher");
            }
            if let Err(e) = wait_until_started(&publisher, &mut rx).await {
                let _ = publisher.RemoveStatusChanged(token);
                let _ = publisher.Stop();
                return Err(e);
            }
            info!(ssid, "hotspot is up");

            let connections = if wifi_direct_connections {
                match ConnectionWatch::start() {
                    Ok(watch) => Some(watch),
                    Err(e) => {
                        warn!("not listening for Wi-Fi Direct connection requests: {e:#}");
                        None
                    }
                }
            } else {
                None
            };
            Ok(Self {
                publisher,
                status_token: token,
                status: rx,
                connections,
            })
        }

        /// Completes when Windows stops or aborts the access point, with the
        /// reason. The caller drops this hotspot and builds a new one.
        pub async fn down(&mut self) -> anyhow::Error {
            while let Some((status, error)) = self.status.recv().await {
                match status {
                    WiFiDirectAdvertisementPublisherStatus::Aborted
                    | WiFiDirectAdvertisementPublisherStatus::Stopped => {
                        return anyhow::anyhow!(
                            "the hotspot went down ({}): {}",
                            status_name(status),
                            error_text(error)
                        );
                    }
                    other => info!(status = status_name(other), "hotspot status"),
                }
            }
            anyhow::anyhow!("the hotspot status channel closed unexpectedly")
        }
    }

    impl Drop for Hotspot {
        fn drop(&mut self) {
            // Close the connection side first, then stop advertising.
            self.connections.take();
            let _ = self.publisher.RemoveStatusChanged(self.status_token);
            match self.publisher.Status() {
                Ok(WiFiDirectAdvertisementPublisherStatus::Started) => {
                    match self.publisher.Stop() {
                        Ok(()) => info!("hotspot stopped"),
                        Err(e) => warn!("stopping the hotspot failed: {e}"),
                    }
                }
                _ => debug!("hotspot was already down"),
            }
        }
    }

    /// Answers Wi-Fi Direct connection requests and keeps the resulting
    /// devices open until it is dropped.
    struct ConnectionWatch {
        listener: WiFiDirectConnectionListener,
        token: i64,
        task: JoinHandle<()>,
        devices: Arc<Mutex<Vec<WiFiDirectDevice>>>,
    }

    impl ConnectionWatch {
        fn start() -> Result<Self> {
            let listener = WiFiDirectConnectionListener::new()?;
            let (tx, rx) = mpsc::unbounded_channel::<WiFiDirectConnectionRequest>();
            // The callback only hands the request over; the work happens on
            // the task below, never inside the WinRT callback.
            let handler = TypedEventHandler::<
                WiFiDirectConnectionListener,
                WiFiDirectConnectionRequestedEventArgs,
            >::new(move |_sender, args| {
                if let Some(args) = args.as_ref() {
                    let _ = tx.send(args.GetConnectionRequest()?);
                }
                Ok(())
            });
            let token = listener.ConnectionRequested(&handler)?;
            let devices = Arc::new(Mutex::new(Vec::new()));
            let task = tokio::spawn(accept_connections(rx, Arc::clone(&devices)));
            info!("listening for Wi-Fi Direct connection requests");
            Ok(Self {
                listener,
                token,
                task,
                devices,
            })
        }
    }

    impl Drop for ConnectionWatch {
        fn drop(&mut self) {
            self.task.abort();
            let _ = self.listener.RemoveConnectionRequested(self.token);
            let devices =
                std::mem::take(&mut *self.devices.lock().unwrap_or_else(PoisonError::into_inner));
            for device in devices {
                let _ = device.Close();
            }
        }
    }

    async fn accept_connections(
        mut requests: mpsc::UnboundedReceiver<WiFiDirectConnectionRequest>,
        devices: Arc<Mutex<Vec<WiFiDirectDevice>>>,
    ) {
        while let Some(request) = requests.recv().await {
            match connect(&request).await {
                Ok(device) => {
                    info!("Wi-Fi Direct device connected");
                    devices
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(device);
                }
                Err(e) => warn!("Wi-Fi Direct connection request failed: {e:#}"),
            }
        }
    }

    async fn connect(request: &WiFiDirectConnectionRequest) -> Result<WiFiDirectDevice> {
        let id = request.DeviceInformation()?.Id()?;
        let device = timeout(CONNECT_TIMEOUT, WiFiDirectDevice::FromIdAsync(&id)?)
            .await
            .context("timed out waiting for the device")??;
        Ok(device)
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
}

#[cfg(not(windows))]
mod other {
    use anyhow::{bail, Result};

    /// Uninhabited: the hotspot only exists on Windows.
    pub enum Hotspot {}

    impl Hotspot {
        pub async fn start(
            _ssid: &str,
            _passphrase: &str,
            _wifi_direct_connections: bool,
        ) -> Result<Self> {
            bail!("tetherlink runs on Windows only")
        }

        pub async fn down(&mut self) -> anyhow::Error {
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
    fn only_a_stable_session_resets_the_budget() {
        let mut p = RestartPolicy::new();
        p.next_delay();
        p.next_delay();
        p.session_ended(STABLE_AFTER - Duration::from_secs(1));
        assert_eq!(p.attempts(), 2);
        p.session_ended(STABLE_AFTER);
        assert_eq!(p.attempts(), 0);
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
