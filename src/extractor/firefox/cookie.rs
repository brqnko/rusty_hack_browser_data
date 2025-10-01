use std::fs;

use rusqlite::Connection;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::{HackBrowserDataError, Result};
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

const QUERY_FIREFOX_COOKIE: &str =
    "SELECT name, value, host, path, creationTime, expiry, isSecure, isHttpOnly FROM moz_cookies";

pub struct FirefoxCookieExtractorFactory;

impl ExtractorFactory for FirefoxCookieExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxCookie
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(FirefoxCookieExtractor::default())
    }
}

#[derive(Default)]
pub struct FirefoxCookieExtractor {
    records: Vec<FirefoxCookieRecord>,
}

impl Extractor for FirefoxCookieExtractor {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxCookie
    }

    fn hydrate(&mut self, _ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::FirefoxCookie.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let _ = fs::metadata(&staged_path)?;
        let connection = Connection::open(&staged_path)?;
        let mut stmt = connection.prepare(QUERY_FIREFOX_COOKIE)?;
        let mut rows = stmt.query([])?;

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let value: String = row.get(1)?;
            let host: String = row.get(2)?;
            let path: String = row.get(3)?;
            let creation_time: i64 = row.get(4)?;
            let expiry: i64 = row.get(5)?;
            let is_secure: i64 = row.get(6)?;
            let is_http_only: i64 = row.get(7)?;

            let created_at = format_timestamp_microseconds(creation_time).ok();
            let expires_at = format_timestamp_seconds(expiry).ok();
            let sort_key = creation_time.checked_div(1_000_000);

            records.push((
                sort_key,
                FirefoxCookieRecord {
                    host,
                    name,
                    value,
                    path,
                    is_secure: is_secure != 0,
                    is_http_only: is_http_only != 0,
                    created_at,
                    expires_at,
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

impl Serialize for FirefoxCookieExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FirefoxCookieRecord {
    host: String,
    name: String,
    value: String,
    path: String,
    #[serde(rename = "is_secure")]
    is_secure: bool,
    #[serde(rename = "is_http_only")]
    is_http_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

fn format_timestamp_microseconds(micros: i64) -> Result<String> {
    if micros <= 0 {
        return Err(HackBrowserDataError::Message(
            "firefox cookie creation timestamp must be positive".into(),
        ));
    }
    let seconds = micros / 1_000_000;
    format_timestamp(seconds)
}

fn format_timestamp_seconds(seconds: i64) -> Result<String> {
    if seconds <= 0 {
        return Err(HackBrowserDataError::Message(
            "firefox cookie expiry timestamp must be positive".into(),
        ));
    }
    format_timestamp(seconds)
}

fn format_timestamp(seconds: i64) -> Result<String> {
    let datetime = OffsetDateTime::from_unix_timestamp(seconds).map_err(|err| {
        HackBrowserDataError::Message(format!("firefox cookie invalid timestamp {seconds}: {err}"))
    })?;
    datetime
        .format(&Rfc3339)
        .map_err(|err| HackBrowserDataError::Message(format!("format timestamp error: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;
    use serde_json::Value;

    use crate::extractor::ExtractionContext;
    use crate::types::DataScope;

    #[test]
    fn hydrates_firefox_cookie_records() {
        let staged_path = DataKind::FirefoxCookie.temp_path();
        if staged_path.exists() {
            let _ = std::fs::remove_file(&staged_path);
        }

        let connection = Connection::open(&staged_path).unwrap();
        connection
            .execute(
                "CREATE TABLE moz_cookies (
                    name TEXT,
                    value TEXT,
                    host TEXT,
                    path TEXT,
                    creationTime INTEGER,
                    expiry INTEGER,
                    isSecure INTEGER,
                    isHttpOnly INTEGER
                )",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO moz_cookies (name, value, host, path, creationTime, expiry, isSecure, isHttpOnly)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    "session",
                    "token",
                    ".example.com",
                    "/",
                    1_609_459_200_000_000i64,
                    1_609_545_600i64,
                    1i64,
                    0i64
                ],
            )
            .unwrap();
        drop(connection);

        let scope = DataScope::full();
        let ctx = ExtractionContext {
            master_key: None,
            scope: &scope,
        };

        let mut extractor = FirefoxCookieExtractor::default();
        extractor.hydrate(&ctx).unwrap();
        assert_eq!(extractor.len(), 1);

        let serialized = serde_json::to_value(&extractor).unwrap();
        let entries = serialized.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        let entry = entries[0].as_object().unwrap();
        assert_eq!(entry.get("name").unwrap(), "session");
        assert_eq!(entry.get("value").unwrap(), "token");
        assert_eq!(entry.get("host").unwrap(), ".example.com");
        assert_eq!(entry.get("path").unwrap(), "/");
        assert_eq!(entry.get("is_secure").unwrap(), &Value::Bool(true));
        assert_eq!(entry.get("is_http_only").unwrap(), &Value::Bool(false));
        assert!(entry.get("created_at").is_some());
        assert!(entry.get("expires_at").is_some());

        std::fs::remove_file(&staged_path).unwrap();
    }
}
