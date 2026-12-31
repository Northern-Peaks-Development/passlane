//! The passlane program's main thread gets an 8 MiB stack on Windows, as
//! it has on macOS and Linux. Windows gives a program 1 MiB unless the
//! linker says otherwise, and building the command line (clap's
//! `Command` tree for every subcommand) in a debug build takes more than
//! that: the program then ends with "thread 'main' has overflowed its
//! stack" before it parses anything.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" {
        let arg = if env == "msvc" {
            "/STACK:8388608"
        } else {
            "-Wl,--stack,8388608"
        };
        println!("cargo:rustc-link-arg-bins={arg}");
    }
}
