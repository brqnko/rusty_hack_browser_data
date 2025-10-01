use log::debug;
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde::Serialize;

use crate::error::Result;
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

use super::{decrypt_blob, epoch_to_rfc3339, sort_key};

const QUERY_CHROMIUM_PASSWORD: &str =
    "SELECT origin_url, username_value, password_value, date_created FROM logins";

pub struct ChromiumPasswordExtractorFactory;

impl ExtractorFactory for ChromiumPasswordExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumPassword
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(ChromiumPasswordExtractor::default())
    }
}

#[derive(Default)]
pub struct ChromiumPasswordExtractor {
    records: Vec<ChromiumPasswordRecord>,
}

impl Extractor for ChromiumPasswordExtractor {
    fn kind(&self) -> DataKind {
        DataKind::ChromiumPassword
    }

    fn hydrate(&mut self, ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let staged_path = DataKind::ChromiumPassword.temp_path();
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
                    "chromium password: unable to open staged database {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut statement = match connection.prepare(QUERY_CHROMIUM_PASSWORD) {
            Ok(statement) => statement,
            Err(err) => {
                debug!(
                    "chromium password: missing logins table in {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut rows = match statement.query([]) {
            Ok(rows) => rows,
            Err(err) => {
                debug!(
                    "chromium password: unable to query {}: {err}",
                    staged_path.display()
                );
                return Ok(());
            }
        };

        let mut records = Vec::new();
        while let Some(row) = rows.next()? {
            let login_url: String = row.get(0)?;
            let username = match row.get_ref(1)? {
                ValueRef::Null => String::new(),
                ValueRef::Text(text) => String::from_utf8_lossy(text).into_owned(),
                ValueRef::Blob(blob) => String::from_utf8_lossy(blob).into_owned(),
                ValueRef::Integer(num) => num.to_string(),
                ValueRef::Real(num) => num.to_string(),
            };
            let encrypted_password: Option<Vec<u8>> = match row.get_ref(2)? {
                ValueRef::Null => None,
                ValueRef::Text(text) => Some(text.to_vec()),
                ValueRef::Blob(blob) => Some(blob.to_vec()),
                _ => None,
            };
            let created_raw: i64 = row.get(3)?;

            let password = if let Some(blob) = encrypted_password.as_deref() {
                if !blob.is_empty() {
                    if let Ok(decrypted) = decrypt_blob(master_key, blob) {
                        String::from_utf8_lossy(&decrypted).into_owned()
                    } else {
                        String::new()
                    }
                } else {
                    String::new()
                }
            } else {
                String::new()
            };

            let created_at = epoch_to_rfc3339(created_raw);
            let sort_order = sort_key(created_raw);

            records.push((
                sort_order,
                ChromiumPasswordRecord {
                    login_url,
                    username,
                    password,
                    created_at,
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

impl Serialize for ChromiumPasswordExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct ChromiumPasswordRecord {
    #[serde(rename = "login_url")]
    login_url: String,
    username: String,
    password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
}
