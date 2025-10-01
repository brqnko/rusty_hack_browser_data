use std::path::PathBuf;

use crate::data::BrowserData;
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
use crate::error::HackBrowserDataError;
use crate::error::Result;
use crate::types::DataScope;

pub mod chromium;
pub mod firefox;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "windows")]
mod windows;

/// Represents a browser capable of exporting user data.
pub trait Browser: Send {
    /// Immutable metadata describing the browser instance.
    fn metadata(&self) -> &BrowserMetadata;

    /// Collects browser data honouring the provided scope.
    fn collect(&mut self, scope: &DataScope) -> Result<BrowserData>;
}

/// Wrapper around boxed browser trait objects with convenience helpers.
pub struct BrowserHandle {
    inner: Box<dyn Browser>,
}

impl BrowserHandle {
    /// Constructs a new [`BrowserHandle`].
    pub fn new(inner: Box<dyn Browser>) -> Self {
        Self { inner }
    }

    /// Returns metadata about the wrapped browser.
    pub fn metadata(&self) -> &BrowserMetadata {
        self.inner.metadata()
    }

    /// Triggers data collection using the given scope.
    pub fn export(&mut self, scope: &DataScope) -> Result<BrowserData> {
        self.inner.collect(scope)
    }
}

/// Information about a detected browser instance.
#[derive(Debug, Clone)]
pub struct BrowserMetadata {
    pub name: String,
    pub profile_dir: PathBuf,
    pub vendor: Vendor,
}

/// Known browser vendors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    Chromium,
    Firefox,
}

/// Options controlling browser auto-detection.
#[derive(Debug, Clone)]
pub struct PickOptions {
    pub target: BrowserTarget,
    pub profile_hint: Option<PathBuf>,
    pub scope: DataScope,
}

impl PickOptions {
    /// Returns options for full export and automatic browser detection.
    pub fn full_export() -> Self {
        Self {
            target: BrowserTarget::All,
            profile_hint: None,
            scope: DataScope::full(),
        }
    }
}

/// Selection strategy for the requested browsers.
#[derive(Debug, Clone)]
pub enum BrowserTarget {
    All,
    Named(String),
}

/// Auto-detects browsers available on the current machine.
pub fn autodetect(options: PickOptions) -> Result<Vec<BrowserHandle>> {
    #[cfg(target_os = "linux")]
    {
        linux::autodetect(options)
    }

    #[cfg(target_os = "windows")]
    {
        windows::autodetect(options)
    }

    #[cfg(all(not(target_os = "linux"), not(target_os = "windows")))]
    {
        let _ = options;
        Err(HackBrowserDataError::UnsupportedBrowser {
            browser: "current-platform".to_string(),
        })
    }
}
