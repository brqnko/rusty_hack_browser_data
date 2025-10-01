use thiserror::Error;

/// Convenient result alias for the crate.
pub type Result<T, E = HackBrowserDataError> = std::result::Result<T, E>;

/// Unified error type for the HackBrowserData rewrite.
#[derive(Debug, Error)]
pub enum HackBrowserDataError {
    /// Generic catch-all error with contextual string message.
    #[error("{0}")]
    Message(String),

    /// Wrapper around I/O failures.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Wrapper around SQLite interaction issues.
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Wrapper around CSV writer issues.
    #[error("CSV error: {0}")]
    Csv(#[from] csv::Error),

    /// Wrapper around JSON serialisation issues.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Wrapper around ZIP compressor failures.
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),

    /// Wrapper around directory walk errors.
    #[error("walkdir error: {0}")]
    Walkdir(#[from] walkdir::Error),

    /// Raised when the requested browser profile cannot be located.
    #[error("profile not found: {profile}")]
    ProfileNotFound { profile: String },

    /// Raised when a browser is unsupported on the current platform.
    #[error("unsupported browser on this platform: {browser}")]
    UnsupportedBrowser { browser: String },

    /// Raised when no browsers can be detected for the given query.
    #[error("no matching browsers detected")]
    NoBrowsersDetected,
}
