//! Puts the Windows manifest into the executable. It is what keeps Windows
//! from opening a terminal when the agent is started by double-click; see
//! `windows_manifest.xml`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=windows_manifest.xml");
    let target = |name: &str| std::env::var(name).unwrap_or_default();
    if target("CARGO_CFG_TARGET_OS") == "windows" && target("CARGO_CFG_TARGET_ENV") == "msvc" {
        let manifest =
            std::path::Path::new(&target("CARGO_MANIFEST_DIR")).join("windows_manifest.xml");
        println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
            manifest.display()
        );
    }
}
