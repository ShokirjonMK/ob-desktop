//! Release guard (1.0.11, review H1; CRYPTO-v2 3.5 item 7): a production build must not pin development / test trust anchors.
//!
//! `OB_PROD_FINAL=1` = the real production package: every problem of `src/prodguard.rs` STOPS the build (also a `lan` or
//! `debug-log` feature build). Without it (the demo package of today) the build goes on and cargo prints one warning. The
//! LAN / dev build embeds `packaging/config-lan.json` (development keys by design) and is not checked.
#[path = "src/prodguard.rs"]
mod prodguard;

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=OB_PROD_FINAL");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/prodguard.rs");
    println!("cargo:rerun-if-changed=../../packaging/config.json");
    println!("cargo:rerun-if-changed=../../spec-vectors/test-vectors");
    let prod_final = std::env::var("OB_PROD_FINAL").is_ok_and(|v| v == "1");
    let feature = |f: &str| std::env::var_os(format!("CARGO_FEATURE_{f}")).is_some();
    if prod_final && (feature("LAN") || feature("DEBUG_LOG")) {
        eprintln!(
            "OB_PROD_FINAL=1: a production build has neither the `lan` nor the `debug-log` feature"
        );
        std::process::exit(1);
    }
    if feature("LAN") {
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let config = std::fs::read_to_string(root.join("packaging/config.json")).unwrap_or_default();
    let vectors = read_vectors(&root.join("spec-vectors/test-vectors"));
    let problems = prodguard::problems(&config, vectors.as_deref());
    if prod_final {
        if !problems.is_empty() {
            for p in &problems {
                eprintln!("OB_PROD_FINAL refused: {p}");
            }
            eprintln!("OB_PROD_FINAL=1: packaging/config.json is not a production bootstrap (CRYPTO-v2 3.5.7)");
            std::process::exit(1);
        }
    } else if !problems.is_empty() {
        println!(
            "cargo:warning=DEMO build, not for production: packaging/config.json has {} development / test trust anchor problem(s); OB_PROD_FINAL=1 refuses it",
            problems.len()
        );
    }
}

/// Text of every `*.json` in the vector directory, sorted; None = unreadable or empty (fail-closed in prodguard).
fn read_vectors(dir: &Path) -> Option<Vec<String>> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    let texts: Option<Vec<String>> = files
        .iter()
        .map(|p| std::fs::read_to_string(p).ok())
        .collect();
    texts.filter(|t| !t.is_empty())
}
