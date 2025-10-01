use log::debug;
use rusqlite::Connection;
use serde::Serialize;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

use super::epoch_to_rfc3339;

const QUERY_CHROMIUM_HISTORY: &str = "SELECT url, title, visit_count, last_visit_time FROM urls";

pub struct ChromiumHistoryExtractorFactory;

impl ExtractorFactory for ChromiumHistoryExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumHistory
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(ChromiumHistoryExtractor::default())
    }
}

#[derive(Default)]
pub struct ChromiumHistoryExtractor {
    records: Vec<ChromiumHistoryRecord>,
}

impl Extractor for ChromiumHistoryExtractor {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumHistory
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::ChromiumHistory.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let connection = match Connection::open(&staged_path) {
            Ok(connection) => connection,
            Err(err) => {
                debug!(
                    "chromium history: unable to open staged database {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut statement = match connection.prepare(QUERY_CHROMIUM_HISTORY) {
            Ok(statement) => statement,
            Err(err) => {
                debug!(
                    "chromium history: missing urls table in {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut rows = match statement.query([]) {
            Ok(rows) => rows,
            Err(err) => {
                debug!(
                    "chromium history: unable to query {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let url: String = row.get(0)?;
            let title: String = row.get(1).unwrap_or_default();
            let visit_count: i64 = row.get(2)?;
            let last_visit_time: i64 = row.get(3)?;

            records.push(ChromiumHistoryRecord {
                url,
                title,
                visit_count,
                last_visit_time: epoch_to_rfc3339(last_visit_time).unwrap_or_default(),
            });
        }

        // Sort by visit count (most visited first)
        records.sort_by(|a, b| b.visit_count.cmp(&a.visit_count));

        self.records = records;
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for ChromiumHistoryExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
pub struct ChromiumHistoryRecord {
    #[serde(rename = "URL")]
    pub url: String,
    #[serde(rename = "Title")]
    pub title: String,
    #[serde(rename = "VisitCount")]
    pub visit_count: i64,
    #[serde(rename = "LastVisitTime")]
    pub last_visit_time: String,
}
