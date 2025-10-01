use std::fs;

use rusqlite::Connection;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

const QUERY_FIREFOX_BOOKMARK: &str = "SELECT id, url, type, dateAdded, title FROM (SELECT * FROM moz_bookmarks INNER JOIN moz_places ON moz_bookmarks.fk=moz_places.id)";

pub struct FirefoxBookmarkExtractorFactory;

impl ExtractorFactory for FirefoxBookmarkExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxBookmark
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(FirefoxBookmarkExtractor::default())
    }
}

#[derive(Default)]
pub struct FirefoxBookmarkExtractor {
    records: Vec<FirefoxBookmarkRecord>,
}

impl Extractor for FirefoxBookmarkExtractor {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxBookmark
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::FirefoxBookmark.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let _ = fs::metadata(&staged_path)?;
        let connection = Connection::open(&staged_path)?;
        let mut stmt = connection.prepare(QUERY_FIREFOX_BOOKMARK)?;
        let mut rows = stmt.query([])?;

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let url: String = row.get(1)?;
            let bookmark_type: i64 = row.get(2)?;
            let date_added: i64 = row.get(3)?;
            let title: String = row.get(4)?;

            let date_added_at = format_timestamp_microseconds(date_added).ok();
            let sort_key = date_added.checked_div(1_000_000);

            records.push((
                sort_key,
                FirefoxBookmarkRecord {
                    id,
                    title,
                    bookmark_type: link_type(bookmark_type),
                    url,
                    date_added: date_added_at,
                },
            ));
        }

        records.sort_by(|a, b| b.0.cmp(&a.0));
        self.records = records.into_iter().map(|(_, record)| record).collect();
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for FirefoxBookmarkExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FirefoxBookmarkRecord {
    id: i64,
    title: String,
    #[serde(rename = "type")]
    bookmark_type: String,
    url: String,
    date_added: Option<String>,
}

fn link_type(bookmark_type: i64) -> String {
    match bookmark_type {
        1 => "url".to_string(),
        _ => "folder".to_string(),
    }
}

fn format_timestamp_microseconds(timestamp_micros: i64) -> Result<String> {
    let timestamp_secs = timestamp_micros.checked_div(1_000_000).ok_or_else(|| {
        crate::error::HackBrowserDataError::Message(
            "timestamp overflow in microseconds".to_string(),
        )
    })?;

    let dt = OffsetDateTime::from_unix_timestamp(timestamp_secs).map_err(|e| {
        crate::error::HackBrowserDataError::Message(format!(
            "invalid timestamp: {} - {}",
            timestamp_secs, e
        ))
    })?;

    dt.format(&Rfc3339).map_err(|e| {
        crate::error::HackBrowserDataError::Message(format!("failed to format timestamp: {}", e))
    })
}
