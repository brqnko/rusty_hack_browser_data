//! Firefox browser support.

use std::path::{Path, PathBuf};

use crate::crypto::{MasterKey, derive_firefox_master_key};
use crate::data::BrowserData;
use crate::error::{HackBrowserDataError, Result};
use crate::extractor::Registry;
use crate::types::{DEFAULT_FIREFOX_DATA, DataKind, DataScope};
use crate::util::fs as fs_util;

use super::{Browser, BrowserMetadata, Vendor};

/// Representation of a Firefox profile paired with the extractor registry.
pub struct FirefoxBrowser {
    metadata: BrowserMetadata,
    registry: Registry,
    profile_root: PathBuf,
}

impl FirefoxBrowser {
    /// Creates a new [`FirefoxBrowser`].
    pub fn new(metadata: BrowserMetadata, registry: Registry, profile_root: PathBuf) -> Self {
        Self {
            metadata,
            registry,
            profile_root,
        }
    }

    /// Firefox stores the global salt and master key inside key4.db.
    pub fn master_key(&self) -> Result<MasterKey> {
        let staged_key = DataKind::FirefoxKey.temp_path();
        if !staged_key.exists() {
            return Err(HackBrowserDataError::Message(
                "staged firefox key4.db is missing".into(),
            ));
        }

        derive_firefox_master_key(&staged_key)
    }

    /// Copies Firefox profile artifacts into a staging directory prior to reading them.
    pub fn stage_artifacts(&self, scope: &DataScope) -> Result<()> {
        self.stage_key()?;

        let mut kinds: Vec<DataKind> = self.registry.kinds().collect();
        for kind in DEFAULT_FIREFOX_DATA {
            if !kinds.contains(kind) {
                kinds.push(*kind);
            }
        }
        kinds.sort();
        kinds.dedup();

        for kind in kinds {
            if kind == DataKind::FirefoxKey {
                continue;
            }

            if !scope.allows(kind) {
                continue;
            }

            let canonical = kind.canonical_filename();
            if canonical.eq_ignore_ascii_case("unsupported item") {
                continue;
            }

            let source_path = self.profile_root.join(canonical);
            if !source_path.exists() {
                continue;
            }

            let target = kind.temp_path();
            if kind.is_directory() {
                fs_util::copy_dir(&source_path, &target)?;
            } else {
                fs_util::copy_file(&source_path, &target)?;
            }
        }

        Ok(())
    }

    /// Returns the temporary path used for the staged artifact matching `kind`.
    pub fn staged_path(&self, kind: DataKind) -> PathBuf {
        kind.temp_path()
    }
}

impl Browser for FirefoxBrowser {
    fn metadata(&self) -> &BrowserMetadata {
        &self.metadata
    }

    fn collect(&mut self, scope: &DataScope) -> Result<BrowserData> {
        self.stage_artifacts(scope)?;
        let mut data = BrowserData::with_registry(&self.registry, scope)?;
        let master_key = self.master_key()?;
        data.hydrate(Some(&master_key), scope)?;
        Ok(data)
    }
}

impl FirefoxBrowser {
    fn stage_key(&self) -> Result<()> {
        let key_source = self
            .profile_root
            .join(DataKind::FirefoxKey.canonical_filename());
        if !key_source.exists() {
            return Err(HackBrowserDataError::Message(format!(
                "firefox key4.db missing at {}",
                key_source.display()
            )));
        }

        let staged = DataKind::FirefoxKey.temp_path();
        fs_util::copy_file(key_source, staged)
    }
}

/// Descriptor for known Firefox profile roots.
pub struct FirefoxDescriptor {
    pub name: &'static str,
    pub profile_base: PathBuf,
}

impl FirefoxDescriptor {
    pub fn base_dir(&self) -> &Path {
        &self.profile_base
    }

    pub fn metadata_for_profile(&self, profile_dir: &Path, label: &str) -> BrowserMetadata {
        let fallback = profile_dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(self.name);

        let mut slug = normalise_label(label);
        if slug.is_empty() {
            slug = normalise_label(fallback);
        }
        if slug.is_empty() {
            slug = "default".to_string();
        }

        let display_name = format!("{}-{}", self.name, slug);

        BrowserMetadata {
            name: display_name,
            profile_dir: profile_dir.to_path_buf(),
            vendor: Vendor::Firefox,
        }
    }
}

fn normalise_label(label: &str) -> String {
    let mut slug = String::new();
    let mut pending_dash = false;

    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !slug.is_empty() {
                if !slug.ends_with('-') {
                    slug.push('-');
                }
                pending_dash = false;
            }
            slug.push(ch.to_ascii_lowercase());
        } else if ch.is_ascii_whitespace() || matches!(ch, '-' | '_') {
            pending_dash = true;
        } else {
            pending_dash = true;
        }
    }

    if pending_dash && !slug.ends_with('-') && !slug.is_empty() {
        slug.push('-');
    }

    slug.trim_matches('-').to_string()
}
