// PyO3 extension-module: Python provides its own C symbols when it
// loads the produced .so/.dylib at import time, so we tell the
// linker to leave those symbols undefined at build time. Maturin
// sets this automatically; we do the same for plain `cargo build`.

fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    match target_os.as_str() {
        "macos" => {
            println!("cargo:rustc-link-arg=-undefined");
            println!("cargo:rustc-link-arg=dynamic_lookup");
        }
        "linux" => {
            println!("cargo:rustc-link-arg=-Wl,--allow-shlib-undefined");
        }
        _ => {}
    }
}
