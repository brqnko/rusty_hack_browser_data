use log::debug;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

use super::epoch_to_rfc3339;

pub struct ChromiumBookmarkExtractorFactory;

impl ExtractorFactory for ChromiumBookmarkExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumBookmark
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(ChromiumBookmarkExtractor::default())
    }
}

#[derive(Default)]
pub struct ChromiumBookmarkExtractor {
    records: Vec<ChromiumBookmarkRecord>,
}

impl Extractor for ChromiumBookmarkExtractor {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumBookmark
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::ChromiumBookmark.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let contents = match std::fs::read_to_string(&staged_path) {
            Ok(contents) => contents,
            Err(err) => {
                debug!(
                    "chromium bookmark: unable to read bookmarks file {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let json: Value = match serde_json::from_str(&contents) {
            Ok(json) => json,
            Err(err) => {
                debug!(
                    "chromium bookmark: unable to parse bookmarks JSON {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut records = Vec::new();

        if let Some(roots) = json.get("roots").and_then(|v| v.as_object()) {
            for (_key, value) in roots {
                extract_bookmark_children(value, &mut records);
            }
        }

        // Sort by date added (newest first)
        records.sort_by(|a, b| b.date_added.cmp(&a.date_added));

        self.records = records;
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for ChromiumBookmarkExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

fn extract_bookmark_children(node: &Value, records: &mut Vec<ChromiumBookmarkRecord>) {
    if let Some(node_type) = node.get("type").and_then(|v| v.as_str()) {
        let id = node
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let name = node
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let url = node
            .get("url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let date_added_raw = node
            .get("date_added")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);

        records.push(ChromiumBookmarkRecord {
            id,
            name,
            bookmark_type: node_type.to_string(),
            url,
            date_added: epoch_to_rfc3339(date_added_raw).unwrap_or_default(),
        });

        if let Some(children) = node.get("children").and_then(|v| v.as_array()) {
            for child in children {
                extract_bookmark_children(child, records);
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ChromiumBookmarkRecord {
    #[serde(rename = "ID")]
    pub id: String,
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "Type")]
    pub bookmark_type: String,
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "DateAdded")]
    pub date_added: String,
}
