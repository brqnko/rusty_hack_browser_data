use log::debug;
use rusqlite::Connection;
use serde::Serialize;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

use super::epoch_to_rfc3339;

const QUERY_CHROMIUM_DOWNLOAD: &str =
    "SELECT target_path, tab_url, total_bytes, start_time, end_time, mime_type FROM downloads";

pub struct ChromiumDownloadExtractorFactory;

impl ExtractorFactory for ChromiumDownloadExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumDownload
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(ChromiumDownloadExtractor::default())
    }
}

#[derive(Default)]
pub struct ChromiumDownloadExtractor {
    records: Vec<ChromiumDownloadRecord>,
}

impl Extractor for ChromiumDownloadExtractor {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumDownload
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::ChromiumDownload.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let connection = match Connection::open(&staged_path) {
            Ok(connection) => connection,
            Err(err) => {
                debug!(
                    "chromium download: unable to open staged database {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut statement = match connection.prepare(QUERY_CHROMIUM_DOWNLOAD) {
            Ok(statement) => statement,
            Err(err) => {
                debug!(
                    "chromium download: missing downloads table in {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut rows = match statement.query([]) {
            Ok(rows) => rows,
            Err(err) => {
                debug!(
                    "chromium download: unable to query {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let target_path: String = row.get(0).unwrap_or_default();
            let tab_url: String = row.get(1).unwrap_or_default();
            let total_bytes: i64 = row.get(2).unwrap_or(0);
            let start_time: i64 = row.get(3).unwrap_or(0);
            let end_time: i64 = row.get(4).unwrap_or(0);
            let mime_type: String = row.get(5).unwrap_or_default();

            records.push(ChromiumDownloadRecord {
                target_path,
                url: tab_url,
                total_bytes,
                start_time: epoch_to_rfc3339(start_time).unwrap_or_default(),
                end_time: epoch_to_rfc3339(end_time).unwrap_or_default(),
                mime_type,
            });
        }

        // Sort by total bytes (largest first)
        records.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes));

        self.records = records;
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for ChromiumDownloadExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
pub struct ChromiumDownloadRecord {
    #[serde(rename = "TargetPath")]
    pub target_path: String,
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "TotalBytes")]
    pub total_bytes: i64,
    #[serde(rename = "StartTime")]
    pub start_time: String,
    #[serde(rename = "EndTime")]
    pub end_time: String,
    #[serde(rename = "MimeType")]
    pub mime_type: String,
}
