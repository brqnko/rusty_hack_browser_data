use std::fs;

use rusqlite::Connection;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

const QUERY_FIREFOX_HISTORY: &str = "SELECT id, url, COALESCE(last_visit_date, 0), COALESCE(title, ''), visit_count FROM moz_places";

pub struct FirefoxHistoryExtractorFactory;

impl ExtractorFactory for FirefoxHistoryExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxHistory
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(FirefoxHistoryExtractor::default())
    }
}

#[derive(Default)]
pub struct FirefoxHistoryExtractor {
    records: Vec<FirefoxHistoryRecord>,
}

impl Extractor for FirefoxHistoryExtractor {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxHistory
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::FirefoxHistory.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let _ = fs::metadata(&staged_path)?;
        let connection = Connection::open(&staged_path)?;
        let mut stmt = connection.prepare(QUERY_FIREFOX_HISTORY)?;
        let mut rows = stmt.query([])?;

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let _id: i64 = row.get(0)?;
            let url: String = row.get(1)?;
            let visit_date: i64 = row.get(2)?;
            let title: String = row.get(3)?;
            let visit_count: i32 = row.get(4)?;

            let last_visit_time = format_timestamp_microseconds(visit_date).ok();
            let sort_key = visit_count;

            records.push((
                sort_key,
                FirefoxHistoryRecord {
                    title,
                    url,
                    visit_count,
                    last_visit_time,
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

impl Serialize for FirefoxHistoryExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FirefoxHistoryRecord {
    title: String,
    url: String,
    visit_count: i32,
    last_visit_time: Option<String>,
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
