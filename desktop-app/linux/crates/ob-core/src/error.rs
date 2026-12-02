use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("config: {0}")]
    Config(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("signature invalid")]
    Signature,
    #[error("replay detected")]
    Replay,
    #[error("clock skew too large")]
    Clock,
    #[error("network: {0}")]
    Net(String),
    #[error("server error {status} {code}")]
    Server {
        status: u16,
        code: String,
        message: String,
        retry_after_ms: Option<u64>,
        /// `error.details` (e.g. `tamper_blocked`: `{signals, until}`), small and secret-free by spec
        details: Option<serde_json::Value>,
    },
    #[error("tpm: {0}")]
    Tpm(String),
    #[error("platform: {0}")]
    Platform(String),
    #[error("io: {0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e.to_string())
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Protocol(e.to_string())
    }
}
