//! Records the resolved spiffe / spiffe-rustls versions from Cargo.lock, so
//! that /v1/info reports the SDK versions the harness was actually built with
//! (build.sh can override the pins in Cargo.toml).

use std::{env, fs, path::Path};

fn main() {
    let lock = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("Cargo.lock");
    println!("cargo:rerun-if-changed={}", lock.display());
    let text = fs::read_to_string(&lock).unwrap_or_default();
    let version = |name: &str| {
        let mut current = "";
        for line in text.lines() {
            if let Some(n) = line.strip_prefix("name = ") {
                current = n.trim_matches('"');
            } else if let Some(v) = line.strip_prefix("version = ") {
                if current == name {
                    return v.trim_matches('"').to_string();
                }
            }
        }
        "unknown".to_string()
    };
    println!(
        "cargo:rustc-env=HARNESS_SDK_VERSION=spiffe {}, spiffe-rustls {}",
        version("spiffe"),
        version("spiffe-rustls")
    );
}
