//! The few settings the GUI edits: the hotspot name, its passphrase, how the
//! access point is created and on which band, the capture mode and the network connection to
//! share.
//!
//! They are written into the config file with `toml_edit`, so every other key
//! and every comment in the file stays as it is. What is saved always passes
//! the same validation as `tetherlink start`; a refused change leaves the file
//! untouched. The passphrase appears neither in `Debug` output nor in any error
//! message.

use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

use anyhow::{anyhow, Context, Result};
use toml_edit::{value, DocumentMut};

use crate::config::{describe_error_at, CaptureMode, Config, HotspotBand, HotspotMethod};

/// A new config file starts from the documented example.
const TEMPLATE: &str = include_str!("../config.example.toml");

/// Length of the passphrase generated for a new config file.
const GENERATED_PASSPHRASE_LEN: usize = 16;

/// Without the look-alikes (`0 O 1 l I`), for a passphrase typed on a phone.
const PASSPHRASE_ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Clone, PartialEq, Eq)]
pub struct Settings {
    pub ssid: String,
    pub passphrase: String,
    pub method: HotspotMethod,
    /// `hotspot.band`; only Mobile Hotspot honours it.
    pub band: HotspotBand,
    pub capture: CaptureMode,
    /// `hotspot.share_from`: the connection to share, None for automatic.
    pub share_from: Option<String>,
}

// Hand-written so the passphrase never reaches a log.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("ssid", &self.ssid)
            .field("passphrase", &"<hidden>")
            .field("method", &self.method)
            .field("band", &self.band)
            .field("capture", &self.capture)
            .field("share_from", &self.share_from)
            .finish()
    }
}

impl Default for Settings {
    /// What the example config says, except for the passphrase: the example's
    /// is refused, so there is none.
    fn default() -> Self {
        let template = parse_document(TEMPLATE).expect("the example config is valid TOML");
        Self {
            passphrase: String::new(),
            ..Self::from_document(&template)
        }
    }
}

impl Settings {
    /// Read the settings from the config file. Keys that are absent fall back
    /// to the defaults (an empty passphrase), so a file that does not validate
    /// yet can still be opened and fixed. A missing file gives the defaults
    /// with a freshly generated passphrase, which is only kept once saved.
    pub fn load(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    passphrase: random_passphrase()?,
                    ..Self::default()
                });
            }
            Err(e) => return Err(e).with_context(|| format!("reading config {}", path.display())),
        };
        let doc = parse_document(&text)?;
        let defaults = Self::default();
        Ok(Self {
            ssid: string_at(&doc, "hotspot", "ssid").unwrap_or(defaults.ssid),
            passphrase: string_at(&doc, "hotspot", "passphrase").unwrap_or(defaults.passphrase),
            method: method_of(&doc),
            band: band_of(&doc),
            capture: capture_of(&doc),
            share_from: share_from_of(&doc),
        })
    }

    fn from_document(doc: &DocumentMut) -> Self {
        Self {
            ssid: string_at(doc, "hotspot", "ssid").unwrap_or_default(),
            passphrase: string_at(doc, "hotspot", "passphrase").unwrap_or_default(),
            method: method_of(doc),
            band: band_of(doc),
            capture: capture_of(doc),
            share_from: share_from_of(doc),
        }
    }

    /// Check the values against the config validation without touching any file.
    pub fn validate(&self) -> Result<()> {
        self.render(TEMPLATE).map(|_| ())
    }

    /// Write the settings into the config file, creating it from the example
    /// config if it does not exist. Nothing is written if the result would not
    /// be a valid config.
    pub fn save(&self, path: &Path) -> Result<()> {
        let existing = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => TEMPLATE.to_owned(),
            Err(e) => return Err(e).with_context(|| format!("reading config {}", path.display())),
        };
        let text = self.render(&existing)?;
        write_atomic(path, &text)
    }

    /// `existing` with these settings applied, validated as a whole config.
    fn render(&self, existing: &str) -> Result<String> {
        let mut doc = parse_document(existing)?;
        set_string(&mut doc, "hotspot", "ssid", &self.ssid)?;
        set_string(&mut doc, "hotspot", "passphrase", &self.passphrase)?;
        set_string(&mut doc, "hotspot", "method", self.method.as_str())?;
        // The automatic band is the default: a file without the key is left so.
        if self.band != HotspotBand::Auto || string_at(&doc, "hotspot", "band").is_some() {
            set_string(&mut doc, "hotspot", "band", self.band.as_str())?;
        }
        set_string(&mut doc, "capture", "mode", self.capture.as_str())?;
        match self.share_from.as_deref() {
            Some(name) => set_string(&mut doc, "hotspot", "share_from", name)?,
            None => remove_key(&mut doc, "hotspot", "share_from"),
        }
        let text = doc.to_string();
        Config::parse(&text)?;
        Ok(text)
    }
}

fn string_at(doc: &DocumentMut, section: &str, key: &str) -> Option<String> {
    doc.get(section)?
        .as_table_like()?
        .get(key)?
        .as_str()
        .map(str::to_owned)
}

/// `wifi-direct` and `mobile-hotspot` select that method; anything else, or
/// nothing, the default.
fn method_of(doc: &DocumentMut) -> HotspotMethod {
    match string_at(doc, "hotspot", "method").as_deref() {
        Some("wifi-direct") => HotspotMethod::WifiDirect,
        Some("mobile-hotspot") => HotspotMethod::MobileHotspot,
        _ => HotspotMethod::default(),
    }
}

/// The configured band; an absent or unknown value counts as automatic.
fn band_of(doc: &DocumentMut) -> HotspotBand {
    let name = string_at(doc, "hotspot", "band");
    HotspotBand::ALL
        .into_iter()
        .find(|band| Some(band.as_str()) == name.as_deref())
        .unwrap_or_default()
}

/// The connection to share; an empty name counts as none.
fn share_from_of(doc: &DocumentMut) -> Option<String> {
    string_at(doc, "hotspot", "share_from").filter(|name| !name.is_empty())
}

/// Remove `[section] key` if it is there.
fn remove_key(doc: &mut DocumentMut, section: &str, key: &str) {
    if let Some(table) = doc.get_mut(section).and_then(|t| t.as_table_like_mut()) {
        table.remove(key);
    }
}

/// `local` selects the local mode; anything else, or nothing, the default.
fn capture_of(doc: &DocumentMut) -> CaptureMode {
    match string_at(doc, "capture", "mode").as_deref() {
        Some("local") => CaptureMode::Local,
        _ => CaptureMode::default(),
    }
}

/// A parse error names the line and column but never quotes the file.
fn parse_document(text: &str) -> Result<DocumentMut> {
    text.parse::<DocumentMut>().map_err(|e| {
        anyhow!(
            "parsing config: {}",
            describe_error_at(text, e.span(), e.message())
        )
    })
}

/// Set `[section] key = "new"`, adding the table or the key when missing and
/// keeping the comments around an existing key.
fn set_string(doc: &mut DocumentMut, section: &str, key: &str, new: &str) -> Result<()> {
    let table = doc
        .entry(section)
        .or_insert_with(toml_edit::table)
        .as_table_like_mut()
        .ok_or_else(|| anyhow!("[{section}] in the config file is not a table"))?;
    let mut item = value(new);
    match table.get_mut(key) {
        Some(old) => {
            if let (Some(old_value), Some(new_value)) = (old.as_value(), item.as_value_mut()) {
                *new_value.decor_mut() = old_value.decor().clone();
            }
            *old = item;
        }
        None => {
            table.insert(key, item);
        }
    }
    Ok(())
}

/// A passphrase of `GENERATED_PASSPHRASE_LEN` characters from the operating
/// system's random source.
fn random_passphrase() -> Result<String> {
    let mut bytes = [0u8; 64];
    loop {
        getrandom::fill(&mut bytes).map_err(|e| anyhow!("no random numbers available: {e}"))?;
        if let Some(passphrase) = passphrase_from(&bytes) {
            return Ok(passphrase);
        }
    }
}

/// Pick characters from the alphabet using `random` bytes. Bytes that would
/// favour some characters (the ones past the last full multiple of the
/// alphabet size) are skipped; `None` if too few bytes are left.
fn passphrase_from(random: &[u8]) -> Option<String> {
    let alphabet = PASSPHRASE_ALPHABET;
    let usable = 256 - 256 % alphabet.len();
    let picked: String = random
        .iter()
        .filter(|&&b| usize::from(b) < usable)
        .map(|&b| char::from(alphabet[usize::from(b) % alphabet.len()]))
        .take(GENERATED_PASSPHRASE_LEN)
        .collect();
    (picked.len() == GENERATED_PASSPHRASE_LEN).then_some(picked)
}

/// Write via a temporary file so a crash never leaves a truncated config. The
/// temporary file is new (never an existing file or link that happens to have
/// its name) and is removed again if anything goes wrong.
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let writing = || format!("writing {}", path.display());
    let (tmp, mut file) = create_temp(path).with_context(writing)?;
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(writing)
        .and_then(|()| {
            // Closed before it is renamed.
            drop(file);
            fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
        });
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// A new file next to `path`, named after it with a random suffix.
fn create_temp(path: &Path) -> std::io::Result<(PathBuf, fs::File)> {
    for _ in 0..8 {
        let suffix = getrandom::u32().map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".{suffix:08x}.tmp"));
        let tmp = PathBuf::from(name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(ErrorKind::AlreadyExists.into())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::config::EXAMPLE_PASSPHRASE;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("tetherlink-settings-{name}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn file(&self) -> PathBuf {
            self.0.join("tetherlink.toml")
        }
    }

    /// The names of the files in the directory, sorted.
    fn leftovers(dir: &TempDir) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&dir.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn settings(ssid: &str, passphrase: &str, capture: CaptureMode) -> Settings {
        Settings {
            ssid: ssid.into(),
            passphrase: passphrase.into(),
            capture,
            method: HotspotMethod::WifiDirect,
            band: HotspotBand::Auto,
            share_from: None,
        }
    }

    const CONFIG: &str = r#"# my notes
[hotspot]
# the name devices see
ssid = "old-name"   # keep this comment
passphrase = "old-passphrase"
method = "wifi-direct"
wifi_direct_connections = true

[network]
subnet = "10.20.30.0/24"
dhcp_range_start = "10.20.30.10"
dhcp_range_end = "10.20.30.50"
lease_hours = 3

[clients]
block = ["aa:bb:cc:dd:ee:ff"]
"#;

    #[test]
    fn defaults_come_from_the_example_config_but_have_no_passphrase() {
        let defaults = Settings::default();
        assert_eq!(defaults.ssid, "tetherlink");
        assert_eq!(defaults.passphrase, "");
        assert_eq!(defaults.capture, CaptureMode::Forward);
        assert_eq!(defaults.method, HotspotMethod::MobileHotspot);
        assert!(defaults.validate().is_err());
        let own = Settings {
            passphrase: "my-own-passphrase".into(),
            ..defaults
        };
        own.validate().unwrap();
    }

    #[test]
    fn a_missing_file_loads_the_defaults_with_a_new_passphrase() {
        let dir = TempDir::new("missing");
        let loaded = Settings::load(&dir.file()).unwrap();
        assert_eq!(loaded.ssid, Settings::default().ssid);
        assert_eq!(loaded.capture, Settings::default().capture);
        assert_eq!(loaded.passphrase.len(), GENERATED_PASSPHRASE_LEN);
        loaded.validate().unwrap();
        let again = Settings::load(&dir.file()).unwrap();
        assert_ne!(again.passphrase, loaded.passphrase);
        // Nothing is written until it is saved, and then it sticks.
        assert!(!dir.file().exists());
        loaded.save(&dir.file()).unwrap();
        assert_eq!(Settings::load(&dir.file()).unwrap(), loaded);
        Config::load(&dir.file()).unwrap();
    }

    #[test]
    fn a_file_without_a_passphrase_loads_with_none() {
        let dir = TempDir::new("no-passphrase");
        fs::write(dir.file(), "[hotspot]\nssid = \"mine\"\n").unwrap();
        let loaded = Settings::load(&dir.file()).unwrap();
        assert_eq!(loaded.ssid, "mine");
        assert_eq!(loaded.passphrase, "");
        assert!(loaded.validate().is_err());
    }

    #[test]
    fn the_example_passphrase_is_refused_on_save() {
        let dir = TempDir::new("example-pass");
        fs::write(dir.file(), CONFIG).unwrap();
        let example = settings("ok", EXAMPLE_PASSPHRASE, CaptureMode::Forward);
        let message = format!("{:#}", example.save(&dir.file()).unwrap_err());
        assert!(message.contains("example"), "{message}");
        assert!(example.validate().is_err());
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), CONFIG);
    }

    #[test]
    fn generated_passphrases_use_the_alphabet_and_are_valid() {
        for _ in 0..20 {
            let passphrase = random_passphrase().unwrap();
            assert_eq!(passphrase.len(), 16);
            assert!(passphrase.bytes().all(|b| PASSPHRASE_ALPHABET.contains(&b)));
            settings("x", &passphrase, CaptureMode::Forward)
                .validate()
                .unwrap();
        }
    }

    #[test]
    fn passphrase_from_skips_biased_bytes_and_needs_enough_input() {
        let usable = 256 - 256 % PASSPHRASE_ALPHABET.len();
        assert_eq!(usable, 224);
        // 224..=255 would favour the first characters and are skipped.
        let mut bytes = vec![255u8, 224, 225];
        bytes.extend(0..16);
        let picked = passphrase_from(&bytes).unwrap();
        assert_eq!(picked, "abcdefghijkmnpqr");
        assert_eq!(passphrase_from(&bytes[..10]), None);
        // The index wraps around the alphabet.
        let wrapped = [PASSPHRASE_ALPHABET.len() as u8; 16];
        assert_eq!(passphrase_from(&wrapped).unwrap(), "a".repeat(16));
    }

    #[test]
    fn load_reads_the_three_values() {
        let dir = TempDir::new("load");
        fs::write(dir.file(), CONFIG).unwrap();
        let loaded = Settings::load(&dir.file()).unwrap();
        assert_eq!(loaded.ssid, "old-name");
        assert_eq!(loaded.passphrase, "old-passphrase");
        assert_eq!(loaded.capture, CaptureMode::Forward);
        assert_eq!(loaded.method, HotspotMethod::WifiDirect);
        fs::write(dir.file(), "[capture]\nmode = \"local\"\n").unwrap();
        let loaded = Settings::load(&dir.file()).unwrap();
        assert_eq!(loaded.capture, CaptureMode::Local);
        assert_eq!(loaded.ssid, "tetherlink");
        assert_eq!(loaded.method, HotspotMethod::MobileHotspot);
        fs::write(dir.file(), "[hotspot]\nmethod = \"wifi-direct\"\n").unwrap();
        let loaded = Settings::load(&dir.file()).unwrap();
        assert_eq!(loaded.method, HotspotMethod::WifiDirect);
    }

    #[test]
    fn the_method_is_saved_and_read_back() {
        let dir = TempDir::new("method");
        fs::write(dir.file(), CONFIG).unwrap();
        // The file's own subnet is not the Mobile Hotspot one, so it is refused.
        let mobile = Settings {
            method: HotspotMethod::MobileHotspot,
            ..settings("net", "long-enough-pass", CaptureMode::Forward)
        };
        let message = format!("{:#}", mobile.save(&dir.file()).unwrap_err());
        assert!(message.contains("192.168.137.0/24"), "{message}");
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), CONFIG);
        // A file on the default subnet takes either method.
        let text = CONFIG
            .replace("10.20.30.0/24", "192.168.137.0/24")
            .replace("10.20.30.", "192.168.137.");
        fs::write(dir.file(), &text).unwrap();
        mobile.save(&dir.file()).unwrap();
        let saved = fs::read_to_string(dir.file()).unwrap();
        assert!(saved.contains("method = \"mobile-hotspot\""), "{saved}");
        assert_eq!(Settings::load(&dir.file()).unwrap(), mobile);
        let direct = settings("net", "long-enough-pass", CaptureMode::Forward);
        direct.save(&dir.file()).unwrap();
        assert_eq!(Settings::load(&dir.file()).unwrap(), direct);
        let cfg = Config::load(&dir.file()).unwrap();
        assert_eq!(cfg.hotspot.method, HotspotMethod::WifiDirect);
    }

    #[test]
    fn save_changes_only_the_three_values() {
        let dir = TempDir::new("preserve");
        fs::write(dir.file(), CONFIG).unwrap();
        settings("new name", "new-passphrase-1", CaptureMode::Local)
            .save(&dir.file())
            .unwrap();
        let text = fs::read_to_string(dir.file()).unwrap();
        // The new [capture] table is appended at the end; everything else,
        // comments included, is as it was.
        let expected = format!(
            "{}\n[capture]\nmode = \"local\"\n",
            CONFIG
                .replace("ssid = \"old-name\"", "ssid = \"new name\"")
                .replace("old-passphrase", "new-passphrase-1")
        );
        assert_eq!(text, expected);
        let cfg = Config::parse(&text).unwrap();
        assert_eq!(cfg.hotspot.ssid, "new name");
        assert_eq!(cfg.hotspot.passphrase, "new-passphrase-1");
        assert!(cfg.hotspot.wifi_direct_connections);
        assert_eq!(cfg.capture.mode, CaptureMode::Local);
        assert_eq!(cfg.network.lease_hours, 3);
        assert_eq!(cfg.clients.block.len(), 1);
        assert_eq!(leftovers(&dir), ["tetherlink.toml"]);
    }

    #[test]
    fn the_band_is_saved_read_back_and_left_out_while_automatic() {
        let dir = TempDir::new("band");
        fs::write(dir.file(), CONFIG).unwrap();
        assert_eq!(Settings::load(&dir.file()).unwrap().band, HotspotBand::Auto);
        // Automatic on a file without the key adds nothing.
        settings("net", "long-enough-pass", CaptureMode::Forward)
            .save(&dir.file())
            .unwrap();
        assert!(!fs::read_to_string(dir.file()).unwrap().contains("band"));
        for band in HotspotBand::ALL {
            let chosen = Settings {
                band,
                ..settings("net", "long-enough-pass", CaptureMode::Forward)
            };
            chosen.save(&dir.file()).unwrap();
            assert_eq!(Settings::load(&dir.file()).unwrap(), chosen);
            assert_eq!(Config::load(&dir.file()).unwrap().hotspot.band, band);
        }
        // Back to automatic once a band was written: the key is kept, as "auto".
        settings("net", "long-enough-pass", CaptureMode::Forward)
            .save(&dir.file())
            .unwrap();
        let saved = fs::read_to_string(dir.file()).unwrap();
        assert!(saved.contains("band = \"auto\""), "{saved}");
        // An unknown value in the file loads as automatic (and is refused on save by Config).
        fs::write(dir.file(), "[hotspot]\nband = \"7ghz\"\n").unwrap();
        assert_eq!(Settings::load(&dir.file()).unwrap().band, HotspotBand::Auto);
    }

    #[test]
    fn the_shared_connection_is_saved_read_back_and_removed() {
        let dir = TempDir::new("share-from");
        fs::write(dir.file(), CONFIG).unwrap();
        assert_eq!(Settings::load(&dir.file()).unwrap().share_from, None);
        let phone = Settings {
            share_from: Some("Phone \"USB\"".into()),
            ..settings("net", "long-enough-pass", CaptureMode::Forward)
        };
        phone.save(&dir.file()).unwrap();
        assert_eq!(Settings::load(&dir.file()).unwrap(), phone);
        let cfg = Config::load(&dir.file()).unwrap();
        assert_eq!(cfg.hotspot.share_from.as_deref(), Some("Phone \"USB\""));
        // Automatic again: the key goes, the rest of the file stays.
        let automatic = Settings {
            share_from: None,
            ..phone
        };
        automatic.save(&dir.file()).unwrap();
        let text = fs::read_to_string(dir.file()).unwrap();
        assert!(!text.contains("share_from"), "{text}");
        assert!(text.contains("# the name devices see"), "{text}");
        assert_eq!(Settings::load(&dir.file()).unwrap(), automatic);
        // An empty name in the file means automatic, and is refused on save.
        let empty = Settings {
            share_from: Some(String::new()),
            ..automatic
        };
        assert!(empty.save(&dir.file()).is_err());
    }

    #[test]
    fn saving_twice_is_stable() {
        let dir = TempDir::new("twice");
        fs::write(dir.file(), CONFIG).unwrap();
        let wanted = settings("same", "same-passphrase", CaptureMode::Forward);
        wanted.save(&dir.file()).unwrap();
        let once = fs::read_to_string(dir.file()).unwrap();
        wanted.save(&dir.file()).unwrap();
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), once);
        assert_eq!(Settings::load(&dir.file()).unwrap(), wanted);
    }

    #[test]
    fn a_missing_file_is_created_from_the_example() {
        let dir = TempDir::new("create");
        settings("fresh", "fresh-passphrase", CaptureMode::Local)
            .save(&dir.file())
            .unwrap();
        let text = fs::read_to_string(dir.file()).unwrap();
        assert!(text.contains("# Copy to tetherlink.toml"), "{text}");
        let cfg = Config::load(&dir.file()).unwrap();
        assert_eq!(cfg.hotspot.ssid, "fresh");
        assert_eq!(cfg.capture.mode, CaptureMode::Local);
        assert_eq!(cfg.network.subnet, "192.168.137.0/24");
    }

    #[test]
    fn invalid_values_are_refused_and_the_file_is_untouched() {
        let dir = TempDir::new("invalid");
        fs::write(dir.file(), CONFIG).unwrap();
        for (ssid, pass) in [
            ("", "long-enough-pass"),
            (&"x".repeat(33), "long-enough-pass"),
            ("ok", "short"),
            ("ok", &"p".repeat(64)),
            ("ok", "non-ascii-pässword"),
            ("ok", "change-me-please"),
        ] {
            let err = settings(ssid, pass, CaptureMode::Forward)
                .save(&dir.file())
                .unwrap_err();
            let message = format!("{err:#}");
            assert!(message.contains("hotspot."), "{message}");
            assert!(!message.contains(pass) || pass.is_empty(), "{message}");
            assert_eq!(fs::read_to_string(dir.file()).unwrap(), CONFIG);
        }
        let short = settings("ok", "short", CaptureMode::Forward);
        assert!(short.validate().is_err());
    }

    #[test]
    fn a_failed_write_leaves_no_temporary_file_behind() {
        let dir = TempDir::new("cleanup");
        // A directory cannot be replaced by a file: the final rename fails.
        let target = dir.0.join("blocked");
        fs::create_dir(&target).unwrap();
        let message = format!("{:#}", write_atomic(&target, "text").unwrap_err());
        assert!(message.contains("replacing"), "{message}");
        assert_eq!(leftovers(&dir), ["blocked"]);
        // Nor is a missing folder a reason to leave anything.
        let missing = dir.0.join("none").join("x.toml");
        assert!(write_atomic(&missing, "text").is_err());
        assert_eq!(leftovers(&dir), ["blocked"]);
    }

    #[test]
    fn temporary_files_are_new_and_distinct() {
        let dir = TempDir::new("temp-names");
        let path = dir.file();
        let (first, _a) = create_temp(&path).unwrap();
        let (second, _b) = create_temp(&path).unwrap();
        assert_ne!(first, second);
        for tmp in [&first, &second] {
            let name = tmp.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with("tetherlink.toml."), "{name}");
            assert!(name.ends_with(".tmp"), "{name}");
        }
        assert_eq!(leftovers(&dir).len(), 2);
    }

    #[test]
    fn a_broken_file_is_not_overwritten_and_its_error_hides_the_passphrase() {
        let dir = TempDir::new("broken");
        let broken = "[hotspot]\nssid = \"net\"\npassphrase = \"secret-value\" oops\n";
        fs::write(dir.file(), broken).unwrap();
        let err = settings("net", "another-pass-1", CaptureMode::Forward)
            .save(&dir.file())
            .unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("line 3"), "{message}");
        assert!(!message.contains("secret-value"), "{message}");
        assert!(!message.contains("another-pass-1"), "{message}");
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), broken);
        assert!(Settings::load(&dir.file()).is_err());
    }

    #[test]
    fn a_file_whose_other_keys_are_invalid_is_not_rewritten() {
        let dir = TempDir::new("other-keys");
        let text = CONFIG.replace("lease_hours = 3", "lease_hours = 0");
        fs::write(dir.file(), &text).unwrap();
        let err = settings("ok", "long-enough-pass", CaptureMode::Forward)
            .save(&dir.file())
            .unwrap_err();
        assert!(format!("{err:#}").contains("lease_hours"));
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), text);
    }

    #[test]
    fn debug_output_hides_the_passphrase() {
        let text = format!(
            "{:?}",
            settings("net", "very-secret-1", CaptureMode::Forward)
        );
        assert!(!text.contains("very-secret-1"), "{text}");
        assert!(text.contains("<hidden>"));
    }

    #[test]
    fn special_characters_are_escaped_in_the_file() {
        let dir = TempDir::new("escape");
        let pass = "pa\"ss\\word#1 'x'";
        settings("my \"net\"", pass, CaptureMode::Forward)
            .save(&dir.file())
            .unwrap();
        let cfg = Config::load(&dir.file()).unwrap();
        assert_eq!(cfg.hotspot.ssid, "my \"net\"");
        assert_eq!(cfg.hotspot.passphrase, pass);
    }
}
