use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use configparser::ini::Ini;
use directories::BaseDirs;

use super::chromium::{ChromiumBrowser, ChromiumDescriptor};
use super::firefox::{FirefoxBrowser, FirefoxDescriptor};
use super::{BrowserHandle, BrowserTarget, PickOptions};
use crate::error::{HackBrowserDataError, Result};
use crate::extractor::{
    ChromiumBookmarkExtractorFactory, ChromiumCookieExtractorFactory,
    ChromiumDownloadExtractorFactory, ChromiumExtensionExtractorFactory,
    ChromiumHistoryExtractorFactory, ChromiumPasswordExtractorFactory,
    FirefoxBookmarkExtractorFactory, FirefoxCookieExtractorFactory,
    FirefoxDownloadExtractorFactory, FirefoxExtensionExtractorFactory,
    FirefoxHistoryExtractorFactory, FirefoxLocalStorageExtractorFactory,
    FirefoxPasswordExtractorFactory, Registry,
};
use crate::types::{DEFAULT_CHROMIUM_DATA, DataKind, DataScope};

/// Performs Linux-specific browser auto detection.
pub fn autodetect(options: PickOptions) -> Result<Vec<BrowserHandle>> {
    let PickOptions {
        target,
        profile_hint,
        scope,
    } = options;

    let base_dirs = BaseDirs::new().ok_or_else(|| {
        HackBrowserDataError::Message("unable to determine home directory".into())
    })?;
    let home_dir = base_dirs.home_dir();
    let chromium_registry = default_chromium_registry();
    let firefox_registry = default_firefox_registry();

    let mut handles = Vec::new();

    match target {
        BrowserTarget::All => {
            handles.extend(collect_chromium(
                &chromium_registry,
                home_dir,
                &scope,
                None,
            )?);
            handles.extend(collect_firefox(&firefox_registry, home_dir, &scope, None)?);
        }
        BrowserTarget::Named(name) => {
            let lowered = name.to_lowercase();
            handles.extend(collect_named_browser(
                &lowered,
                &chromium_registry,
                &firefox_registry,
                home_dir,
                &scope,
                profile_hint.as_deref(),
            )?);
        }
    }

    if handles.is_empty() {
        return Err(HackBrowserDataError::NoBrowsersDetected);
    }

    Ok(handles)
}

fn collect_chromium(
    registry: &Registry,
    home: &Path,
    _scope: &DataScope,
    profile_hint: Option<&Path>,
) -> Result<Vec<BrowserHandle>> {
    let descriptors = chromium_descriptors(home);
    collect_chromium_with_descriptors(descriptors, registry, profile_hint)
}

fn collect_firefox(
    registry: &Registry,
    home: &Path,
    _scope: &DataScope,
    profile_hint: Option<&Path>,
) -> Result<Vec<BrowserHandle>> {
    let mut handles = Vec::new();

    for descriptor in firefox_descriptors(home) {
        let base_dir = descriptor.base_dir().to_path_buf();
        if !base_dir.exists() {
            continue;
        }

        let mut profiles = discover_firefox_profiles(&base_dir)?;

        if let Some(hint) = profile_hint {
            let hint_dirs = resolve_profile_hint(hint, &base_dir);
            if hint_dirs.is_empty() {
                profiles.clear();
            } else {
                profiles.retain(|profile| {
                    hint_dirs
                        .iter()
                        .any(|hint_dir| profile.path.starts_with(hint_dir))
                });
            }
        }

        for profile in profiles {
            let key_path = profile.path.join(DataKind::FirefoxKey.canonical_filename());
            if !key_path.exists() {
                continue;
            }

            let metadata = descriptor.metadata_for_profile(&profile.path, &profile.label);
            let browser = FirefoxBrowser::new(metadata, registry.clone(), profile.path.clone());
            handles.push(BrowserHandle::new(Box::new(browser)));
        }
    }

    Ok(handles)
}

fn collect_named_browser(
    name: &str,
    chromium_registry: &Registry,
    firefox_registry: &Registry,
    home: &Path,
    scope: &DataScope,
    profile_hint: Option<&Path>,
) -> Result<Vec<BrowserHandle>> {
    if let Some(descriptor) = chromium_descriptors(home)
        .into_iter()
        .find(|desc| desc.name.eq_ignore_ascii_case(name))
    {
        return collect_chromium_with_descriptors(
            vec![descriptor],
            chromium_registry,
            profile_hint,
        );
    }

    if let Some(_descriptor) = firefox_descriptors(home)
        .into_iter()
        .find(|desc| desc.name.eq_ignore_ascii_case(name))
    {
        // Firefox implementation pending.
        return collect_firefox(firefox_registry, home, scope, profile_hint);
    }

    Err(HackBrowserDataError::UnsupportedBrowser {
        browser: name.to_string(),
    })
}

fn default_chromium_registry() -> Registry {
    let mut registry = Registry::new();
    registry.register(Arc::new(ChromiumBookmarkExtractorFactory));
    registry.register(Arc::new(ChromiumCookieExtractorFactory));
    registry.register(Arc::new(ChromiumDownloadExtractorFactory));
    registry.register(Arc::new(ChromiumExtensionExtractorFactory));
    registry.register(Arc::new(ChromiumHistoryExtractorFactory));
    registry.register(Arc::new(ChromiumPasswordExtractorFactory));
    registry
}

fn default_firefox_registry() -> Registry {
    let mut registry = Registry::new();
    registry.register(Arc::new(FirefoxPasswordExtractorFactory));
    registry.register(Arc::new(FirefoxCookieExtractorFactory));
    registry.register(Arc::new(FirefoxBookmarkExtractorFactory));
    registry.register(Arc::new(FirefoxHistoryExtractorFactory));
    registry.register(Arc::new(FirefoxDownloadExtractorFactory));
    registry.register(Arc::new(FirefoxLocalStorageExtractorFactory));
    registry.register(Arc::new(FirefoxExtensionExtractorFactory));
    registry
}

fn chromium_descriptors(home: &std::path::Path) -> Vec<ChromiumDescriptor> {
    vec![
        ChromiumDescriptor {
            name: "chrome",
            storage_label: "Chrome Safe Storage",
            profile_root: home.join(".config/google-chrome"),
            data_kinds: DEFAULT_CHROMIUM_DATA,
        },
        ChromiumDescriptor {
            name: "edge",
            storage_label: "Chromium Safe Storage",
            profile_root: home.join(".config/microsoft-edge"),
            data_kinds: DEFAULT_CHROMIUM_DATA,
        },
        ChromiumDescriptor {
            name: "chromium",
            storage_label: "Chromium Safe Storage",
            profile_root: home.join(".config/chromium"),
            data_kinds: DEFAULT_CHROMIUM_DATA,
        },
        ChromiumDescriptor {
            name: "chrome-beta",
            storage_label: "Chrome Safe Storage",
            profile_root: home.join(".config/google-chrome-beta"),
            data_kinds: DEFAULT_CHROMIUM_DATA,
        },
        ChromiumDescriptor {
            name: "brave",
            storage_label: "Brave Safe Storage",
            profile_root: home.join(".config/BraveSoftware/Brave-Browser"),
            data_kinds: DEFAULT_CHROMIUM_DATA,
        },
        ChromiumDescriptor {
            name: "opera",
            storage_label: "Chromium Safe Storage",
            profile_root: home.join(".config/opera"),
            data_kinds: DEFAULT_CHROMIUM_DATA,
        },
        ChromiumDescriptor {
            name: "vivaldi",
            storage_label: "Chrome Safe Storage",
            profile_root: home.join(".config/vivaldi"),
            data_kinds: DEFAULT_CHROMIUM_DATA,
        },
    ]
}

fn firefox_descriptors(home: &std::path::Path) -> Vec<FirefoxDescriptor> {
    vec![FirefoxDescriptor {
        name: "firefox",
        profile_base: home.join(".mozilla/firefox"),
    }]
}

struct FirefoxProfile {
    label: String,
    path: PathBuf,
}

fn discover_firefox_profiles(base_dir: &Path) -> Result<Vec<FirefoxProfile>> {
    let mut profiles = Vec::new();
    let mut seen = HashSet::new();

    let ini_path = base_dir.join("profiles.ini");
    if ini_path.exists() {
        let mut config = Ini::new();
        if config.load(&ini_path).is_ok() {
            for (section, props) in config.get_map_ref() {
                if !section.starts_with("Profile") {
                    continue;
                }

                let Some(path_value) = props.get("Path").and_then(|value| value.clone()) else {
                    continue;
                };

                let is_relative = props
                    .get("IsRelative")
                    .and_then(|value| value.clone())
                    .map(|val| val != "0")
                    .unwrap_or(true);

                let mut candidate = if is_relative {
                    base_dir.join(&path_value)
                } else {
                    PathBuf::from(&path_value)
                };

                if !candidate.is_absolute() {
                    candidate = base_dir.join(candidate);
                }

                let candidate = canonicalize_path(&candidate);
                if !candidate.is_dir() {
                    continue;
                }
                if !seen.insert(candidate.clone()) {
                    continue;
                }

                let label = props
                    .get("Name")
                    .and_then(|value| value.clone())
                    .map(|name| name.trim().to_string())
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| profile_label_from_path(&candidate));

                profiles.push(FirefoxProfile {
                    label,
                    path: candidate,
                });
            }
        }
    }

    if profiles.is_empty() {
        if let Ok(entries) = fs::read_dir(base_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let key_path = path.join(DataKind::FirefoxKey.canonical_filename());
                if !key_path.exists() {
                    continue;
                }
                let canonical = canonicalize_path(&path);
                if !seen.insert(canonical.clone()) {
                    continue;
                }
                let label = profile_label_from_path(&canonical);
                profiles.push(FirefoxProfile {
                    label,
                    path: canonical,
                });
            }
        }
    }

    profiles.sort_by(|a, b| a.label.cmp(&b.label));
    Ok(profiles)
}

fn canonicalize_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn profile_label_from_path(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(|name| name.to_string())
        .unwrap_or_else(|| "default".to_string())
}

fn collect_chromium_with_descriptors(
    descriptors: Vec<ChromiumDescriptor>,
    registry: &Registry,
    profile_hint: Option<&Path>,
) -> Result<Vec<BrowserHandle>> {
    let mut handles = Vec::new();
    for descriptor in descriptors {
        let base_dir = descriptor.base_dir().to_path_buf();
        if !base_dir.exists() {
            continue;
        }

        let profiles = if let Some(hint) = profile_hint {
            resolve_profile_hint(hint, &base_dir)
        } else {
            discover_chromium_profiles(&base_dir)
        };

        for profile_dir in profiles {
            let data_paths = build_chromium_data_map(&descriptor, &profile_dir);
            if data_paths.is_empty() {
                continue;
            }

            let metadata = descriptor.metadata_for_profile(&profile_dir);
            let browser = ChromiumBrowser::new(
                metadata,
                registry.clone(),
                descriptor.storage_label.to_string(),
                profile_dir.clone(),
                data_paths,
            );
            handles.push(BrowserHandle::new(Box::new(browser)));
        }
    }
    Ok(handles)
}

fn resolve_profile_hint(hint: &Path, base_dir: &Path) -> Vec<PathBuf> {
    if !hint.starts_with(base_dir) {
        return Vec::new();
    }

    if hint.is_dir() {
        return vec![hint.to_path_buf()];
    }

    hint.parent()
        .filter(|parent| parent.starts_with(base_dir))
        .map(|parent| vec![parent.to_path_buf()])
        .unwrap_or_default()
}

fn discover_chromium_profiles(base_dir: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let default_dir = base_dir.join("Default");
    if default_dir.is_dir() {
        profiles.push(default_dir);
    }

    if let Ok(entries) = fs::read_dir(base_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.contains("System Profile") || name.contains("Snapshot") {
                continue;
            }
            if name.eq_ignore_ascii_case("Default") {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("profile ") || lower == "guest profile" {
                profiles.push(path);
            }
        }
    }

    if profiles.is_empty()
        && base_dir
            .join(DataKind::ChromiumKey.canonical_filename())
            .exists()
    {
        profiles.push(base_dir.to_path_buf());
    }

    profiles
}

fn build_chromium_data_map(
    descriptor: &ChromiumDescriptor,
    profile_dir: &Path,
) -> HashMap<DataKind, PathBuf> {
    let mut paths = HashMap::new();

    for kind in descriptor.data_kinds() {
        let mut path = chromium_dataset_path(*kind, profile_dir, descriptor.base_dir());
        if !path.exists() && *kind == DataKind::ChromiumCookie {
            let network_path = profile_dir.join("Network").join(kind.canonical_filename());
            if network_path.exists() {
                path = network_path;
            }
        }
        if *kind == DataKind::ChromiumKey {
            if path.exists() {
                paths.insert(*kind, path);
            }
            continue;
        }

        if path.exists() {
            paths.insert(*kind, path);
        }
    }

    paths
}

fn chromium_dataset_path(kind: DataKind, profile_dir: &Path, base_dir: &Path) -> PathBuf {
    if kind == DataKind::ChromiumKey {
        return base_dir.join(kind.canonical_filename());
    }

    let relative = Path::new(kind.canonical_filename());
    profile_dir.join(relative)
}
