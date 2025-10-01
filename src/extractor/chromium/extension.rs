use log::debug;
use serde::Serialize;
use serde_json::Value;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

pub struct ChromiumExtensionExtractorFactory;

impl ExtractorFactory for ChromiumExtensionExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumExtension
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(ChromiumExtensionExtractor::default())
    }
}

#[derive(Default)]
pub struct ChromiumExtensionExtractor {
    records: Vec<ChromiumExtensionRecord>,
}

impl Extractor for ChromiumExtensionExtractor {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumExtension
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::ChromiumExtension.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let contents = match std::fs::read_to_string(&staged_path) {
            Ok(contents) => contents,
            Err(err) => {
                debug!(
                    "chromium extension: unable to read Secure Preferences file {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let json: Value = match serde_json::from_str(&contents) {
            Ok(json) => json,
            Err(err) => {
                debug!(
                    "chromium extension: unable to parse Secure Preferences JSON {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut records = Vec::new();

        // Try different possible paths where extensions might be stored
        let settings_keys = [
            "extensions.settings",
            "settings.extensions",
            "settings.settings",
        ];

        let mut settings: Option<&Value> = None;
        for key in &settings_keys {
            let parts: Vec<&str> = key.split('.').collect();
            let mut current = &json;
            let mut found = true;
            for part in parts {
                if let Some(next) = current.get(part) {
                    current = next;
                } else {
                    found = false;
                    break;
                }
            }
            if found {
                settings = Some(current);
                break;
            }
        }

        if let Some(settings) = settings {
            if let Some(extensions_map) = settings.as_object() {
                for (id, ext) in extensions_map {
                    // Check location - skip system extensions (location 5 or 10)
                    if let Some(location) = ext.get("location").and_then(|v| v.as_i64()) {
                        if location == 5 || location == 10 {
                            continue;
                        }
                    }

                    // Extension is enabled if there are no disable_reasons
                    let enabled = !ext.get("disable_reasons").is_some();

                    let manifest = ext.get("manifest");

                    if let Some(manifest) = manifest {
                        let name = manifest
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let description = manifest
                            .get("description")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let version = manifest
                            .get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let homepage_url = manifest
                            .get("homepage_url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let update_url = manifest
                            .get("update_url")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();

                        let url = get_extension_url(id, &update_url);

                        records.push(ChromiumExtensionRecord {
                            id: id.clone(),
                            url,
                            enabled,
                            name,
                            description,
                            version,
                            homepage_url,
                        });
                    } else {
                        // Extension without manifest, use path as name
                        let name = ext
                            .get("path")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();

                        records.push(ChromiumExtensionRecord {
                            id: id.clone(),
                            url: String::new(),
                            enabled,
                            name,
                            description: String::new(),
                            version: String::new(),
                            homepage_url: String::new(),
                        });
                    }
                }
            }
        }

        self.records = records;
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for ChromiumExtensionExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

fn get_extension_url(id: &str, update_url: &str) -> String {
    if update_url.contains("clients2.google.com/service/update2/crx") {
        format!("https://chrome.google.com/webstore/detail/{}", id)
    } else if update_url.contains("edge.microsoft.com/extensionwebstorebase/v1/crx") {
        format!("https://microsoftedge.microsoft.com/addons/detail/{}", id)
    } else {
        String::new()
    }
}

#[derive(Debug, Serialize)]
pub struct ChromiumExtensionRecord {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "Enabled")]
    pub enabled: bool,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Description")]
    pub description: String,
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "HomepageURL")]
    pub homepage_url: String,
}
