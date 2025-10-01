use std::fs;

use rusqlite::Connection;
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

const QUERY_FIREFOX_DOWNLOAD: &str = "SELECT place_id, GROUP_CONCAT(content), url, dateAdded FROM (SELECT * FROM moz_annos INNER JOIN moz_places ON moz_annos.place_id=moz_places.id) t GROUP BY place_id";

pub struct FirefoxDownloadExtractorFactory;

impl ExtractorFactory for FirefoxDownloadExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxDownload
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(FirefoxDownloadExtractor::default())
    }
}

#[derive(Default)]
pub struct FirefoxDownloadExtractor {
    records: Vec<FirefoxDownloadRecord>,
}

impl Extractor for FirefoxDownloadExtractor {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxDownload
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::FirefoxDownload.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let _ = fs::metadata(&staged_path)?;
        let connection = Connection::open(&staged_path)?;
        let mut stmt = connection.prepare(QUERY_FIREFOX_DOWNLOAD)?;
        let mut rows = stmt.query([])?;

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let _place_id: i64 = row.get(0)?;
            let content: String = row.get(1)?;
            let url: String = row.get(2)?;
            let date_added: i64 = row.get(3)?;

            // Parse the content which is in format: "path,{json}"
            let content_list: Vec<&str> = content.splitn(2, ",{").collect();
            if content_list.len() > 1 {
                let target_path = content_list[0].to_string();
                let json_str = format!("{{{}", content_list[1]);

                // Parse JSON to extract endTime and fileSize
                if let Ok(json_value) = serde_json::from_str::<Value>(&json_str) {
                    let end_time = json_value
                        .get("endTime")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    let file_size = json_value
                        .get("fileSize")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);

                    let start_time = format_timestamp_microseconds(date_added).ok();
                    let end_time_formatted = format_timestamp_milliseconds(end_time).ok();
                    let sort_key = file_size;

                    records.push((
                        sort_key,
                        FirefoxDownloadRecord {
                            target_path,
                            url,
                            total_bytes: file_size,
                            start_time,
                            end_time: end_time_formatted,
                        },
                    ));
                }
            }
        }

        records.sort_by(|a, b| b.0.cmp(&a.0));
        self.records = records.into_iter().map(|(_, record)| record).collect();
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for FirefoxDownloadExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FirefoxDownloadRecord {
    target_path: String,
    url: String,
    total_bytes: i64,
    start_time: Option<String>,
    end_time: Option<String>,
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

fn format_timestamp_milliseconds(timestamp_millis: i64) -> Result<String> {
    let timestamp_secs = timestamp_millis.checked_div(1_000).ok_or_else(|| {
        crate::error::HackBrowserDataError::Message(
            "timestamp overflow in milliseconds".to_string(),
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
