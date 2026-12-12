//! ob-core: the platform-independent core of the Open Budget desktop companion, protocol v1.
//!
//! Normative spec: `desktop-app/spec` (CRYPTO.md, schemas/, test-vectors/). Everything here is pure Rust without OS calls:
//! OB-CJ1 canonical JSON, signed documents, TPM structure parsing, inventory wire form + fingerprint + drift, server document
//! verification, the connection state machine, reconnect backoff, the loopback server for the website and the server client.
#![forbid(unsafe_code)]

pub mod backoff;
pub mod base;
pub mod cj;
pub mod config;
pub mod crypto;
pub mod docs;
pub mod ekchain;
pub mod error;
pub mod inv;
pub mod local;
pub mod net;
pub mod norm;
pub mod proto;
pub mod redact;
pub mod regno;
pub mod replay;
pub mod tamper;
pub mod tcglog;
pub mod tpms;
pub mod update;
pub mod version;

pub use error::{Error, Result};

/// Application version (from Cargo).
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
