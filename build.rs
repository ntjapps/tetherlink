//! Gives `tetherlink-gui.exe` (and only it) its icon and a manifest that asks
//! for administrator rights, so Windows shows the UAC prompt when the window
//! opens. `tetherlink.exe` keeps running with the rights of whoever starts it.
//! The resource compiler is only needed, and only run, when building on
//! Windows.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=tetherlink-gui.rc");
    println!("cargo:rerun-if-changed=assets");
    #[cfg(windows)]
    {
        let bins = ["tetherlink-gui"];
        embed_resource::compile_for("tetherlink-gui.rc", bins, embed_resource::NONE)
            .manifest_required()
            .unwrap();
    }
}
