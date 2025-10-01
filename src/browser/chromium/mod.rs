//! Chromium-family browser support.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::crypto::MasterKey;
#[cfg(target_os = "linux")]
use crate::crypto::derive_chromium_master_key;
use crate::data::BrowserData;
use crate::error::{HackBrowserDataError, Result};
use crate::extractor::Registry;
use crate::types::{DataKind, DataScope};
use crate::util::fs as fs_util;

#[cfg(target_os = "windows")]
use crate::crypto::decrypt_with_dpapi;
#[cfg(target_os = "windows")]
use base64::prelude::{BASE64_STANDARD, Engine as _};

use super::{Browser, BrowserMetadata, Vendor};

/// High-level representation of a Chromium-based browser profile.
pub struct ChromiumBrowser {
    metadata: BrowserMetadata,
    registry: Registry,
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    storage_label: String,
    profile_dir: PathBuf,
    data_paths: HashMap<DataKind, PathBuf>,
}

impl ChromiumBrowser {
    /// Creates a new [`ChromiumBrowser`] bound to the given profile directory.
    pub fn new(
        metadata: BrowserMetadata,
        registry: Registry,
        storage_label: String,
        profile_dir: PathBuf,
        data_paths: HashMap<DataKind, PathBuf>,
    ) -> Self {
        Self {
            metadata,
            registry,
            storage_label,
            profile_dir,
            data_paths,
        }
    }

    /// Resolves the decryption master key from the system keyring.
    pub fn master_key(&self) -> Result<MasterKey> {
        #[cfg(target_os = "linux")]
        {
            let mut secret = fetch_safe_storage_secret(&self.storage_label)?;
            if secret.is_empty() {
                secret = b"peanuts".to_vec();
            }
            return Ok(derive_chromium_master_key(&secret, b"saltysalt", 1, 16));
        }

        #[cfg(target_os = "windows")]
        {
            use serde_json::Value;

            let local_state_path = self.staged_path(DataKind::ChromiumKey);
            let contents = std::fs::read_to_string(&local_state_path)?;
            let value: Value = serde_json::from_str(&contents)?;
            let encrypted_key = value
                .get("os_crypt")
                .and_then(|v| v.get("encrypted_key"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    HackBrowserDataError::Message(format!(
                        "chromium Local State missing os_crypt.encrypted_key at {}",
                        local_state_path.display()
                    ))
                })?;

            let key_bytes = BASE64_STANDARD.decode(encrypted_key).map_err(|err| {
                HackBrowserDataError::Message(format!("decode chromium master key: {err}"))
            })?;
            if key_bytes.len() <= 5 || &key_bytes[..5] != b"DPAPI" {
                return Err(HackBrowserDataError::Message(
                    "chromium master key missing DPAPI prefix".into(),
                ));
            }

            let decrypted = decrypt_with_dpapi(&key_bytes[5..])?;
            return Ok(MasterKey::new(decrypted));
        }

        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            let _ = &self.storage_label;
            Ok(MasterKey::new(Vec::new()))
        }
    }

    /// Copies required data files to a temporary directory before extraction.
    pub fn stage_artifacts(&self, scope: &DataScope) -> Result<()> {
        for (kind, source_path) in &self.data_paths {
            if *kind != DataKind::ChromiumKey && !scope.allows(*kind) {
                continue;
            }
            if !source_path.exists() {
                continue;
            }
            let temp_path = kind.temp_path();
            // Copying live browser database files can fail on Windows when the
            // browser holds exclusive locks (ERROR_SHARING_VIOLATION). Treat
            // individual dataset copy failures as non-fatal so we can still
            // extract other available datasets for the same profile.
            if kind.is_directory() {
                if let Err(err) = fs_util::copy_dir(source_path, &temp_path) {
                    log::warn!(
                        "failed to copy {} for {}: {}",
                        source_path.display(),
                        self.metadata.name,
                        err
                    );
                    continue;
                }
            } else {
                if let Err(err) = fs_util::copy_file(source_path, &temp_path) {
                    log::warn!(
                        "failed to copy {} for {}: {}",
                        source_path.display(),
                        self.metadata.name,
                        err
                    );
                    continue;
                }
            }
        }
        Ok(())
    }

    /// Returns the absolute path to the staged artifact for the requested dataset.
    pub fn staged_path(&self, kind: DataKind) -> PathBuf {
        kind.temp_path()
    }

    /// Access to the on-disk profile directory (primarily for testing).
    pub fn profile_dir(&self) -> &Path {
        &self.profile_dir
    }
}

impl Browser for ChromiumBrowser {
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

/// Descriptor describing known Chromium variants on this platform.
pub struct ChromiumDescriptor {
    pub name: &'static str,
    pub storage_label: &'static str,
    pub profile_root: PathBuf,
    pub data_kinds: &'static [DataKind],
}

impl ChromiumDescriptor {
    pub fn metadata_for_profile(&self, profile_dir: &Path) -> BrowserMetadata {
        let profile_label = profile_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("default");
        let display_name = format!("{}-{}", self.name, profile_label.to_lowercase());
        BrowserMetadata {
            name: display_name,
            profile_dir: profile_dir.to_path_buf(),
            vendor: Vendor::Chromium,
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.profile_root
    }

    pub fn data_kinds(&self) -> &'static [DataKind] {
        self.data_kinds
    }
}

#[cfg_attr(target_os = "windows", allow(dead_code))]
fn fetch_safe_storage_secret(label: &str) -> Result<Vec<u8>> {
    #[cfg(target_os = "linux")]
    {
        use secret_service::{EncryptionType, blocking::SecretService};

        let service = SecretService::connect(EncryptionType::Dh).map_err(|err| {
            HackBrowserDataError::Message(format!("secret service init failed: {err}"))
        })?;
        let collections = service.get_all_collections().map_err(|err| {
            HackBrowserDataError::Message(format!("list keyring collections: {err}"))
        })?;
        for collection in collections {
            let items = match collection.get_all_items() {
                Ok(items) => items,
                Err(secret_service::Error::Locked) => {
                    collection.unlock().map_err(|unlock_err| {
                        HackBrowserDataError::Message(format!(
                            "unlock keyring collection failed: {unlock_err}"
                        ))
                    })?;
                    collection.get_all_items().map_err(|retry_err| {
                        HackBrowserDataError::Message(format!(
                            "enumerate keyring items after unlock: {retry_err}"
                        ))
                    })?
                }
                Err(err) => {
                    return Err(HackBrowserDataError::Message(format!(
                        "enumerate keyring items: {err}"
                    )));
                }
            };

            for item in items {
                if let Ok(item_label) = item.get_label() {
                    if item_label == label {
                        let secret = item.get_secret().map_err(|err| {
                            HackBrowserDataError::Message(format!("read keyring secret: {err}"))
                        })?;
                        return Ok(secret);
                    }
                }
            }
        }
        Ok(Vec::new())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = label;
        Ok(Vec::new())
    }
}
