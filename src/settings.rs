//! The few settings the GUI edits: the hotspot name, its passphrase and the
//! capture mode.
//!
//! They are written into the config file with `toml_edit`, so every other key
//! and every comment in the file stays as it is. What is saved always passes
//! the same validation as `tetherlink start`; a refused change leaves the file
//! untouched. The passphrase appears neither in `Debug` output nor in any error
//! message.

use std::{
    fs,
    io::{ErrorKind, Write},
    path::Path,
};

use anyhow::{anyhow, Context, Result};
use toml_edit::{value, DocumentMut};

use crate::config::{describe_error_at, CaptureMode, Config};

/// A new config file starts from the documented example.
const TEMPLATE: &str = include_str!("../config.example.toml");

#[derive(Clone, PartialEq, Eq)]
pub struct Settings {
    pub ssid: String,
    pub passphrase: String,
    pub capture: CaptureMode,
}

// Hand-written so the passphrase never reaches a log.
impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("ssid", &self.ssid)
            .field("passphrase", &"<hidden>")
            .field("capture", &self.capture)
            .finish()
    }
}

impl Default for Settings {
    /// What the example config says.
    fn default() -> Self {
        let template = parse_document(TEMPLATE).expect("the example config is valid TOML");
        Self::from_document(&template)
    }
}

impl Settings {
    /// Read the settings from the config file. A missing file gives the
    /// defaults; keys that are absent fall back to them too, so a file that
    /// does not validate yet can still be opened and fixed.
    pub fn load(path: &Path) -> Result<Self> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(e).with_context(|| format!("reading config {}", path.display())),
        };
        let doc = parse_document(&text)?;
        let defaults = Self::default();
        Ok(Self {
            ssid: string_at(&doc, "hotspot", "ssid").unwrap_or(defaults.ssid),
            passphrase: string_at(&doc, "hotspot", "passphrase").unwrap_or(defaults.passphrase),
            capture: capture_of(&doc),
        })
    }

    fn from_document(doc: &DocumentMut) -> Self {
        Self {
            ssid: string_at(doc, "hotspot", "ssid").unwrap_or_default(),
            passphrase: string_at(doc, "hotspot", "passphrase").unwrap_or_default(),
            capture: capture_of(doc),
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
        set_string(&mut doc, "capture", "mode", self.capture.as_str())?;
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

/// Write via a temporary file so a crash never leaves a truncated config.
fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let write = || -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()
    };
    write().with_context(|| format!("writing {}", path.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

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
        }
    }

    const CONFIG: &str = r#"# my notes
[hotspot]
# the name devices see
ssid = "old-name"   # keep this comment
passphrase = "old-passphrase"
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
    fn defaults_come_from_the_example_config() {
        let defaults = Settings::default();
        assert_eq!(defaults.ssid, "tetherlink");
        assert_eq!(defaults.passphrase, "change-me-please");
        assert_eq!(defaults.capture, CaptureMode::Forward);
        defaults.validate().unwrap();
    }

    #[test]
    fn a_missing_file_loads_the_defaults() {
        let dir = TempDir::new("missing");
        assert_eq!(Settings::load(&dir.file()).unwrap(), Settings::default());
    }

    #[test]
    fn load_reads_the_three_values() {
        let dir = TempDir::new("load");
        fs::write(dir.file(), CONFIG).unwrap();
        let loaded = Settings::load(&dir.file()).unwrap();
        assert_eq!(loaded.ssid, "old-name");
        assert_eq!(loaded.passphrase, "old-passphrase");
        assert_eq!(loaded.capture, CaptureMode::Forward);
        fs::write(dir.file(), "[capture]\nmode = \"local\"\n").unwrap();
        let loaded = Settings::load(&dir.file()).unwrap();
        assert_eq!(loaded.capture, CaptureMode::Local);
        assert_eq!(loaded.ssid, "tetherlink");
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
        assert!(!dir.0.join("tetherlink.toml.tmp").exists());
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
