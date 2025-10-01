use std::{env, path::PathBuf};

use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumIter, EnumString};

/// Data categories that can be extracted from supported browsers.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    EnumIter,
    EnumString,
    AsRefStr,
    Display,
)]
#[strum(serialize_all = "kebab-case")]
pub enum DataKind {
    ChromiumKey,
    ChromiumPassword,
    ChromiumCookie,
    ChromiumBookmark,
    ChromiumHistory,
    ChromiumDownload,
    ChromiumCreditCard,
    ChromiumLocalStorage,
    ChromiumSessionStorage,
    ChromiumExtension,
    YandexPassword,
    YandexCreditCard,
    FirefoxKey,
    FirefoxPassword,
    FirefoxCookie,
    FirefoxBookmark,
    FirefoxHistory,
    FirefoxDownload,
    FirefoxCreditCard,
    FirefoxLocalStorage,
    FirefoxSessionStorage,
    FirefoxExtension,
}

impl DataKind {
    /// Returns true when the data is considered sensitive and should only be exported in
    /// `--full-export` mode.
    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            DataKind::ChromiumKey
                | DataKind::ChromiumPassword
                | DataKind::ChromiumCookie
                | DataKind::ChromiumCreditCard
                | DataKind::FirefoxKey
                | DataKind::FirefoxPassword
                | DataKind::FirefoxCookie
                | DataKind::FirefoxCreditCard
                | DataKind::YandexPassword
                | DataKind::YandexCreditCard
        )
    }

    /// File or directory names used by browsers on disk.
    pub fn canonical_filename(self) -> &'static str {
        match self {
            DataKind::ChromiumKey => "Local State",
            DataKind::ChromiumPassword => "Login Data",
            DataKind::ChromiumCookie => "Cookies",
            DataKind::ChromiumBookmark => "Bookmarks",
            DataKind::ChromiumHistory => "History",
            DataKind::ChromiumDownload => "History",
            DataKind::ChromiumCreditCard => "Web Data",
            DataKind::ChromiumLocalStorage => "Local Storage/leveldb",
            DataKind::ChromiumSessionStorage => "Session Storage",
            DataKind::ChromiumExtension => "Secure Preferences",
            DataKind::YandexPassword => "Ya Passman Data",
            DataKind::YandexCreditCard => "Ya Credit Cards",
            DataKind::FirefoxKey => "key4.db",
            DataKind::FirefoxPassword => "logins.json",
            DataKind::FirefoxCookie => "cookies.sqlite",
            DataKind::FirefoxBookmark => "places.sqlite",
            DataKind::FirefoxHistory => "places.sqlite",
            DataKind::FirefoxDownload => "places.sqlite",
            DataKind::FirefoxCreditCard => "unsupported item",
            DataKind::FirefoxLocalStorage => "webappsstore.sqlite",
            DataKind::FirefoxSessionStorage => "unsupported item",
            DataKind::FirefoxExtension => "extensions.json",
        }
    }

    /// Returns true if this dataset maps to a directory rather than a regular file.
    pub fn is_directory(self) -> bool {
        matches!(
            self,
            DataKind::ChromiumLocalStorage | DataKind::ChromiumSessionStorage
        )
    }

    /// Location where the staged artifact for this dataset should be stored.
    pub fn temp_path(self) -> PathBuf {
        let mut base = env::temp_dir();
        let identifier = self.as_ref().replace('-', "_");
        let suffix = format!("rusty_hbd_{identifier}");
        if self.is_directory() {
            base.push(suffix);
        } else {
            base.push(format!("{suffix}.tmp"));
        }
        base
    }
}

/// Controls which datasets get exported.
#[derive(Debug, Clone)]
pub struct DataScope {
    include: Vec<DataKind>,
    sensitive_only: bool,
}

/// Default Chromium datasets to export.
pub const DEFAULT_CHROMIUM_DATA: &[DataKind] = &[
    DataKind::ChromiumKey,
    DataKind::ChromiumPassword,
    DataKind::ChromiumCookie,
    DataKind::ChromiumBookmark,
    DataKind::ChromiumHistory,
    DataKind::ChromiumDownload,
    DataKind::ChromiumCreditCard,
    DataKind::ChromiumLocalStorage,
    DataKind::ChromiumSessionStorage,
    DataKind::ChromiumExtension,
];

/// Default Firefox datasets to export.
pub const DEFAULT_FIREFOX_DATA: &[DataKind] = &[
    DataKind::FirefoxKey,
    DataKind::FirefoxPassword,
    DataKind::FirefoxCookie,
    DataKind::FirefoxBookmark,
    DataKind::FirefoxHistory,
    DataKind::FirefoxDownload,
    DataKind::FirefoxCreditCard,
    DataKind::FirefoxLocalStorage,
    DataKind::FirefoxSessionStorage,
    DataKind::FirefoxExtension,
];

impl DataScope {
    /// Returns a scope including every registered data kind.
    pub fn full() -> Self {
        Self {
            include: Vec::new(),
            sensitive_only: false,
        }
    }

    /// Returns a scope including only sensitive datasets.
    pub fn sensitive() -> Self {
        Self {
            include: Vec::new(),
            sensitive_only: true,
        }
    }

    /// Returns a scope including an explicit set of data types.
    pub fn selective(include: Vec<DataKind>) -> Self {
        Self {
            include,
            sensitive_only: false,
        }
    }

    /// Determines whether a sample should be included.
    pub fn allows(&self, kind: DataKind) -> bool {
        if self.sensitive_only {
            return kind.is_sensitive();
        }
        if self.include.is_empty() {
            return true;
        }
        self.include.contains(&kind)
    }
}
