use log::debug;
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde::Serialize;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

use super::{decrypt_blob, epoch_to_rfc3339, flag_from_int, sort_key};

const QUERY_CHROMIUM_COOKIE: &str = r#"
    SELECT
        name,
        value,
        encrypted_value,
        host_key,
        path,
        creation_utc,
        expires_utc,
        is_secure,
        is_httponly,
        has_expires,
        is_persistent
    FROM cookies
"#;

pub struct ChromiumCookieExtractorFactory;

impl ExtractorFactory for ChromiumCookieExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumCookie
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(ChromiumCookieExtractor::default())
    }
}

#[derive(Default)]
pub struct ChromiumCookieExtractor {
    records: Vec<ChromiumCookieRecord>,
}

impl Extractor for ChromiumCookieExtractor {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumCookie
    }

    fn hydrate(&mut self, ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::ChromiumCookie.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let master_key = match ctx.master_key {
            Some(key) => key,
            None => return Ok(()),
        };

        let connection = match Connection::open(&staged_path) {
            Ok(connection) => connection,
            Err(err) => {
                debug!(
                    "chromium cookie: unable to open staged database {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut statement = match connection.prepare(QUERY_CHROMIUM_COOKIE) {
            Ok(statement) => statement,
            Err(err) => {
                debug!(
                    "chromium cookie: missing cookies table in {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut rows = match statement.query([]) {
            Ok(rows) => rows,
            Err(err) => {
                debug!(
                    "chromium cookie: unable to query {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            let plain_value: Option<String> = match row.get_ref(1)? {
                ValueRef::Null => None,
                ValueRef::Text(text) => Some(String::from_utf8_lossy(text).into_owned()),
                ValueRef::Blob(blob) => Some(String::from_utf8_lossy(blob).into_owned()),
                ValueRef::Integer(num) => Some(num.to_string()),
                ValueRef::Real(num) => Some(num.to_string()),
            };
            let encrypted_value: Option<Vec<u8>> = match row.get_ref(2)? {
                ValueRef::Null => None,
                ValueRef::Text(text) => Some(text.to_vec()),
                ValueRef::Blob(blob) => Some(blob.to_vec()),
                _ => None,
            };
            let host: String = row.get(3)?;
            let path: String = row.get(4)?;
            let creation_utc: i64 = row.get(5)?;
            let expires_utc: i64 = row.get(6)?;
            let is_secure: i64 = row.get(7)?;
            let is_http_only: i64 = row.get(8)?;
            let has_expires: i64 = row.get(9)?;
            let is_persistent: i64 = row.get(10)?;

            let mut value = plain_value.unwrap_or_default();
            if value.is_empty() {
                if let Some(blob) = encrypted_value.as_deref() {
                    if !blob.is_empty() {
                        if let Ok(decrypted) = decrypt_blob(master_key, blob) {
                            value = String::from_utf8_lossy(&decrypted).into_owned();
                        }
                    }
                }
            }

            let created_at = epoch_to_rfc3339(creation_utc);
            let expires_at = epoch_to_rfc3339(expires_utc);
            let sort_order = sort_key(creation_utc);

            records.push((
                sort_order,
                ChromiumCookieRecord {
                    host,
                    name,
                    value,
                    path,
                    is_secure: flag_from_int(is_secure),
                    is_http_only: flag_from_int(is_http_only),
                    has_expires: flag_from_int(has_expires),
                    is_persistent: flag_from_int(is_persistent),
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

impl Serialize for ChromiumCookieExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct ChromiumCookieRecord {
    host: String,
    name: String,
    value: String,
    path: String,
    #[serde(rename = "is_secure")]
    is_secure: bool,
    #[serde(rename = "is_http_only")]
    is_http_only: bool,
    #[serde(rename = "has_expires")]
    has_expires: bool,
    #[serde(rename = "is_persistent")]
    is_persistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}
