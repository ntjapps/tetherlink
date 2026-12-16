//! Gives `tetherlink-gui.exe` (and only it) its icon and a manifest that asks
//! for administrator rights, so Windows shows the UAC prompt when the window
//! opens, and makes it load DLLs from the system folder only. `tetherlink.exe`
//! keeps running with the rights of whoever starts it.
//!
//! This runs for every binary of the package and cannot tell which one is
//! being built, so a missing resource compiler (`rc.exe`) is only a warning:
//! it must not stop a build of the CLI. Without it the GUI is built without
//! the manifest and will not ask for elevation (its engine then reports that
//! it needs administrator rights); the release workflow runs on a machine that
//! has the compiler. A resource compiler that is present but fails is an error.
//! Nothing here is done for other targets.

use std::{path::Path, process::Command};

use embed_resource::CompilationResult;

/// Output of `git <args>`, trimmed; None when git is missing or fails (a
/// source tarball has no repository).
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// The commit this build is made from, for `version::display`: the short hash,
/// with "-dirty" when tracked files have uncommitted changes. Without git,
/// `GITHUB_SHA` (set by GitHub Actions), else "unknown".
fn git_hash() -> String {
    if let Some(hash) = git(&["rev-parse", "--short=7", "HEAD"]) {
        let dirty = git(&[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=no",
        ])
        .is_some();
        return if dirty { format!("{hash}-dirty") } else { hash };
    }
    match std::env::var("GITHUB_SHA") {
        Ok(sha) if sha.len() >= 7 => sha[..7].to_owned(),
        _ => "unknown".to_owned(),
    }
}

/// Ask `rerun-if-changed` for `git`'s own path of `name` (`HEAD`, a ref, the
/// reflog ...), which is right in worktrees too, but only if it exists: cargo
/// re-runs the script on every build for a path that is missing.
fn watch_git_path(name: &str) {
    let Some(path) = git(&["rev-parse", "--git-path", name]) else {
        return;
    };
    if Path::new(&path).exists() {
        println!("cargo:rerun-if-changed={path}");
    }
}

/// Rebuild when the checked-out commit changes (not on every build). Besides
/// `HEAD` and the branch's ref, the reflog is watched: a commit on a branch
/// that exists only in `packed-refs` creates a loose ref file that was not
/// there to watch, but always adds a reflog line.
fn watch_git_head() {
    watch_git_path("HEAD");
    watch_git_path("index");
    watch_git_path("packed-refs");
    watch_git_path("logs/HEAD");
    if let Some(reference) = git(&["symbolic-ref", "-q", "HEAD"]) {
        watch_git_path(&reference);
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");
    watch_git_head();
    println!("cargo:rustc-env=TETHERLINK_GIT_HASH={}", git_hash());
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tetherlink-gui.rc");
    println!("cargo:rerun-if-changed=assets");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        // LOAD_LIBRARY_SEARCH_SYSTEM32 for every DLL the loader pulls in
        // before main runs (the application folder is not searched).
        println!("cargo:rustc-link-arg-bin=tetherlink-gui=/DEPENDENTLOADFLAG:0x800");
    }
    let bins = ["tetherlink-gui"];
    match embed_resource::compile_for("tetherlink-gui.rc", bins, embed_resource::NONE) {
        CompilationResult::NotAttempted(reason) => {
            println!("cargo:warning=tetherlink-gui has no elevation manifest: {reason}");
        }
        result => result.manifest_required().unwrap(),
    }
}
