use std::fs;

use rusqlite::Connection;
use serde::Serialize;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

const QUERY_FIREFOX_LOCAL_STORAGE: &str = "SELECT originKey, key, value FROM webappsstore2";

pub struct FirefoxLocalStorageExtractorFactory;

impl ExtractorFactory for FirefoxLocalStorageExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxLocalStorage
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(FirefoxLocalStorageExtractor::default())
    }
}

#[derive(Default)]
pub struct FirefoxLocalStorageExtractor {
    records: Vec<FirefoxLocalStorageRecord>,
}

impl Extractor for FirefoxLocalStorageExtractor {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxLocalStorage
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::FirefoxLocalStorage.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let _ = fs::metadata(&staged_path)?;
        let connection = Connection::open(&staged_path)?;
        let mut stmt = connection.prepare(QUERY_FIREFOX_LOCAL_STORAGE)?;
        let mut rows = stmt.query([])?;

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let origin_key: String = row.get(0)?;
            let key: String = row.get(1)?;
            let value: String = row.get(2)?;

            let url = parse_firefox_origin_key(&origin_key);

            records.push(FirefoxLocalStorageRecord { url, key, value });
        }

        self.records = records;
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for FirefoxLocalStorageExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FirefoxLocalStorageRecord {
    url: String,
    key: String,
    value: String,
}

/// Parse Firefox origin key which is in format: "moc.buhtig.:https:443"
/// This is reversed domain with protocol and port
fn parse_firefox_origin_key(origin_key: &str) -> String {
    let parts: Vec<&str> = origin_key.split(':').collect();
    if parts.len() == 3 {
        // Reverse the domain part
        let domain = parts[0];
        let reversed_domain: String = domain.chars().rev().collect();

        // Remove leading dot if present
        let clean_domain = if reversed_domain.starts_with('.') {
            &reversed_domain[1..]
        } else {
            &reversed_domain
        };

        let protocol = parts[1];
        let port = parts[2];

        format!("{}://{}:{}", protocol, clean_domain, port)
    } else {
        origin_key.to_string()
    }
}
