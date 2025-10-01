use std::fs;

use serde::Serialize;
use serde_json::Value;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

pub struct FirefoxExtensionExtractorFactory;

impl ExtractorFactory for FirefoxExtensionExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxExtension
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(FirefoxExtensionExtractor::default())
    }
}

#[derive(Default)]
pub struct FirefoxExtensionExtractor {
    records: Vec<FirefoxExtensionRecord>,
}

impl Extractor for FirefoxExtensionExtractor {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxExtension
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::FirefoxExtension.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let content = fs::read_to_string(&staged_path)?;
        let json: Value = serde_json::from_str(&content)?;

        let mut records = Vec::new();

        if let Some(addons) = json.get("addons").and_then(|v| v.as_array()) {
            for addon in addons {
                let id = addon
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let enabled = addon
                    .get("active")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let version = addon
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();

                // Try to get name and description from defaultLocale first
                let (name, description, homepage_url) =
                    if let Some(default_locale) = addon.get("defaultLocale") {
                        let name = default_locale
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let description = default_locale
                            .get("description")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let homepage_url = default_locale
                            .get("homepageURL")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        (name, description, homepage_url)
                    } else {
                        // If no defaultLocale, try to get from first available locale
                        if let Some(locales) = addon.get("locales").and_then(|v| v.as_array()) {
                            if let Some(first_locale) = locales.first() {
                                let name = first_locale
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                let description = first_locale
                                    .get("description")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                let homepage_url = first_locale
                                    .get("homepageURL")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                (name, description, homepage_url)
                            } else {
                                (String::new(), String::new(), String::new())
                            }
                        } else {
                            (String::new(), String::new(), String::new())
                        }
                    };

                records.push(FirefoxExtensionRecord {
                    id,
                    enabled,
                    name,
                    description,
                    version,
                    homepage_url,
                });
            }
        }

        self.records = records;
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for FirefoxExtensionExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FirefoxExtensionRecord {
    id: String,
    enabled: bool,
    name: String,
    description: String,
    version: String,
    homepage_url: String,
}
