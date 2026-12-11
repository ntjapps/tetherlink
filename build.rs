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

use embed_resource::CompilationResult;

fn main() {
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
