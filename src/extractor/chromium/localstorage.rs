use log::debug;
use rusty_leveldb::{DB, LdbIterator, Options};
use serde::Serialize;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

const MAX_LOCAL_STORAGE_VALUE_LENGTH: usize = 1024 * 2;

pub struct ChromiumLocalStorageExtractorFactory;

impl ExtractorFactory for ChromiumLocalStorageExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumLocalStorage
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(ChromiumLocalStorageExtractor::default())
    }
}

#[derive(Default)]
pub struct ChromiumLocalStorageExtractor {
    records: Vec<ChromiumLocalStorageRecord>,
}

impl Extractor for ChromiumLocalStorageExtractor {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumLocalStorage
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::ChromiumLocalStorage.temp_path();
        if !staged_path.exists() {
            debug!(
                "chromium local storage: staged path does not exist: {}",
                staged_path.display()
            );
            return Ok(());
        }

        let options = Options::default();

        let mut db = match DB::open(&staged_path, options) {
            Ok(db) => db,
            Err(err) => {
                debug!(
                    "chromium local storage: unable to open leveldb at {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut records = Vec::new();
        let mut iter = db.new_iter().unwrap();

        while let Some((key, value)) = iter.next() {
            let mut record = ChromiumLocalStorageRecord {
                is_meta: false,
                url: String::new(),
                key: String::new(),
                value: String::new(),
            };

            parse_key(&key, &mut record);

            // Don't include values larger than 2KB
            if value.len() < MAX_LOCAL_STORAGE_VALUE_LENGTH {
                parse_value(&value, &mut record);
            } else {
                record.value = format!(
                    "value is too long, length is {}, supported max length is {}",
                    value.len(),
                    MAX_LOCAL_STORAGE_VALUE_LENGTH
                );
            }

            if record.is_meta {
                record.value = format!("meta data, value bytes is {:?}", value);
            }

            records.push(record);
        }

        self.records = records;
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for ChromiumLocalStorageExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Clone, Serialize)]
struct ChromiumLocalStorageRecord {
    #[serde(skip)]
    is_meta: bool,
    #[serde(rename = "URL")]
    url: String,
    #[serde(rename = "Key")]
    key: String,
    #[serde(rename = "Value")]
    value: String,
}

fn parse_key(key: &[u8], record: &mut ChromiumLocalStorageRecord) {
    // Split by null byte separator
    let parts: Vec<&[u8]> = key.split(|&b| b == 0x00).collect();

    if parts.len() == 1 && starts_with(parts[0], b"META:") {
        record.is_meta = true;
        // Remove "META:" prefix
        if let Ok(url) = String::from_utf8(parts[0][5..].to_vec()) {
            record.url = url;
        }
    } else if parts.len() == 2 && starts_with(parts[0], b"_") {
        // Format: _<url>\x00\x01<key>
        if let Ok(url) = String::from_utf8(parts[0][1..].to_vec()) {
            record.url = url;
        }
        // Remove leading \x01 if present
        let key_bytes = if parts[1].len() > 0 && parts[1][0] == 0x01 {
            &parts[1][1..]
        } else {
            parts[1]
        };
        if let Ok(key_str) = String::from_utf8(key_bytes.to_vec()) {
            record.key = key_str;
        }
    }
}

fn parse_value(value: &[u8], record: &mut ChromiumLocalStorageRecord) {
    // Filter out non-UTF8 bytes to create a valid UTF8 string
    let filtered: Vec<u8> = value
        .iter()
        .copied()
        .filter(|&b| b >= 0x20 && b < 0x7F || b >= 0x80)
        .collect();

    if let Ok(s) = String::from_utf8(filtered) {
        record.value = s;
    }
}

fn starts_with(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && &haystack[..needle.len()] == needle
}
