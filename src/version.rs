//! Which build this is: the crate version and the commit it was built from
//! (embedded by `build.rs`; "unknown" for a build outside a git checkout).

/// The crate version, e.g. `0.4.1`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// The short commit hash, with `-dirty` for uncommitted changes, or `unknown`.
pub const GIT_HASH: &str = env!("TETHERLINK_GIT_HASH");

/// `v0.4.1 (abc1234)`, or `v0.4.1` when the commit is not known.
pub fn display() -> String {
    format_version(VERSION, GIT_HASH)
}

fn format_version(version: &str, hash: &str) -> String {
    if hash == "unknown" || hash.is_empty() {
        format!("v{version}")
    } else {
        format!("v{version} ({hash})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_follows_the_version_when_known() {
        assert_eq!(format_version("0.4.1", "abc1234"), "v0.4.1 (abc1234)");
        assert_eq!(
            format_version("0.4.1", "abc1234-dirty"),
            "v0.4.1 (abc1234-dirty)"
        );
        assert_eq!(format_version("0.4.1", "unknown"), "v0.4.1");
    }

    #[test]
    fn the_embedded_values_are_set() {
        assert!(!GIT_HASH.is_empty());
        assert!(display().starts_with(&format!("v{VERSION}")));
    }
}
