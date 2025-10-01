use std::fs;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::crypto::decrypt_firefox_login_blob;
use crate::error::{HackBrowserDataError, Result};
use crate::extractor::{ExtractionContext, Extractor, ExtractorFactory};
use crate::types::DataKind;

pub struct FirefoxPasswordExtractorFactory;

impl ExtractorFactory for FirefoxPasswordExtractorFactory {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxPassword
    }

    fn build(&self) -> Box<dyn Extractor> {
        Box::new(FirefoxPasswordExtractor::default())
    }
}

#[derive(Default)]
pub struct FirefoxPasswordExtractor {
    records: Vec<FirefoxPasswordRecord>,
}

impl Extractor for FirefoxPasswordExtractor {
    fn kind(&self) -> DataKind {
        DataKind::FirefoxPassword
    }

    fn hydrate(&mut self, ctx: &ExtractionContext<'_>) -> Result<()> {
        self.records.clear();

        let master_key = ctx.master_key.ok_or_else(|| {
            HackBrowserDataError::Message("firefox passwords require a decrypted master key".into())
        })?;

        let staged_path = DataKind::FirefoxPassword.temp_path();
        if !staged_path.exists() {
            return Ok(());
        }

        let payload = fs::read(&staged_path)?;
        let logins: FirefoxLoginFile = serde_json::from_slice(&payload)?;

        let mut records = Vec::with_capacity(logins.logins.len());
        for entry in logins.logins {
            let username_blob = BASE64_STANDARD
                .decode(entry.encrypted_username.as_bytes())
                .map_err(|err| {
                    HackBrowserDataError::Message(format!(
                        "firefox password base64 username decode error: {err}"
                    ))
                })?;
            let password_blob = BASE64_STANDARD
                .decode(entry.encrypted_password.as_bytes())
                .map_err(|err| {
                    HackBrowserDataError::Message(format!(
                        "firefox password base64 password decode error: {err}"
                    ))
                })?;

            let username = decrypt_firefox_login_blob(master_key, &username_blob)?;
            let password = decrypt_firefox_login_blob(master_key, &password_blob)?;

            let username = decode_utf8(username);
            let password = decode_utf8(password);

            let (sort_key, created_at) = entry
                .time_created
                .and_then(|ms| format_timestamp(ms).ok())
                .map(|(ts, stamp)| (Some(ts), Some(stamp)))
                .unwrap_or((None, None));

            let login_url = resolve_login_url(&entry);

            let record = FirefoxPasswordRecord {
                login_url,
                username,
                password,
                created_at,
            };
            records.push((sort_key, record));
        }

        records.sort_by(|a, b| b.0.cmp(&a.0));
        self.records = records.into_iter().map(|(_, record)| record).collect();
        Ok(())
    }

    fn len(&self) -> usize {
        self.records.len()
    }
}

impl Serialize for FirefoxPasswordExtractor {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.records.serialize(serializer)
    }
}

#[derive(Debug, Serialize)]
struct FirefoxPasswordRecord {
    #[serde(rename = "login_url")]
    login_url: String,
    username: String,
    password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct FirefoxLoginFile {
    #[serde(default)]
    logins: Vec<FirefoxLoginEntry>,
}

#[derive(Debug, Deserialize)]
struct FirefoxLoginEntry {
    #[serde(rename = "formSubmitURL")]
    #[serde(default)]
    form_submit_url: Option<String>,
    #[serde(rename = "hostname")]
    #[serde(default)]
    hostname: Option<String>,
    #[serde(rename = "encryptedUsername")]
    encrypted_username: String,
    #[serde(rename = "encryptedPassword")]
    encrypted_password: String,
    #[serde(rename = "timeCreated")]
    #[serde(default)]
    time_created: Option<i64>,
}

fn decode_utf8(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(&err.into_bytes()).into_owned(),
    }
}

fn resolve_login_url(entry: &FirefoxLoginEntry) -> String {
    entry
        .form_submit_url
        .as_ref()
        .and_then(|url| match url.trim() {
            "" => None,
            other => Some(other.to_string()),
        })
        .or_else(|| {
            entry.hostname.as_ref().and_then(|host| match host.trim() {
                "" => None,
                other => Some(other.to_string()),
            })
        })
        .unwrap_or_default()
}

fn format_timestamp(ms: i64) -> Result<(i64, String)> {
    let seconds = ms / 1000;
    let datetime = OffsetDateTime::from_unix_timestamp(seconds).map_err(|err| {
        HackBrowserDataError::Message(format!("firefox password invalid timestamp {ms}: {err}"))
    })?;
    let stamp = datetime
        .format(&Rfc3339)
        .map_err(|err| HackBrowserDataError::Message(format!("format timestamp error: {err}")))?;
    Ok((seconds, stamp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    use base64::Engine;
    use cbc::Encryptor;
    use des::TdesEde3;
    use serde_json::json;
    use yasna::models::ObjectIdentifier;

    use crate::crypto::MasterKey;
    use crate::extractor::ExtractionContext;
    use crate::types::DataScope;

    #[test]
    fn hydrates_firefox_login_records() {
        let master_key = MasterKey::new((1u8..=24).collect());
        let staged_path = DataKind::FirefoxPassword.temp_path();
        if staged_path.exists() {
            let _ = std::fs::remove_file(&staged_path);
        }

        let username_blob = encode_login_blob(&master_key, b"alice");
        let password_blob = encode_login_blob(&master_key, b"s3cr3t");

        let data = json!({
            "logins": [
                {
                    "formSubmitURL": "https://example.com/login",
                    "hostname": "https://example.com",
                    "encryptedUsername": username_blob,
                    "encryptedPassword": password_blob,
                    "timeCreated": 1_609_459_200_000i64,
                }
            ]
        });

        std::fs::write(&staged_path, serde_json::to_vec(&data).unwrap()).unwrap();

        let scope = DataScope::full();
        let ctx = ExtractionContext {
            master_key: Some(&master_key),
            scope: &scope,
        };

        let mut extractor = FirefoxPasswordExtractor::default();
        extractor.hydrate(&ctx).unwrap();
        assert_eq!(extractor.len(), 1);

        let serialized = serde_json::to_value(&extractor).unwrap();
        let entries = serialized.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        let entry = entries[0].as_object().unwrap();
        assert_eq!(entry.get("username").unwrap(), "alice");
        assert_eq!(entry.get("password").unwrap(), "s3cr3t");
        assert_eq!(entry.get("login_url").unwrap(), "https://example.com/login");
        assert!(entry.get("created_at").is_some());

        std::fs::remove_file(&staged_path).unwrap();
    }

    fn encode_login_blob(master_key: &MasterKey, plaintext: &[u8]) -> String {
        let iv = [0x22u8; 8];
        let ciphertext = Encryptor::<TdesEde3>::new_from_slices(&master_key.as_bytes()[..24], &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let der = yasna::construct_der(|writer| {
            writer.write_sequence(|writer| {
                writer.next().write_bytes(&[]);
                writer.next().write_sequence(|writer| {
                    writer
                        .next()
                        .write_oid(&ObjectIdentifier::from_slice(&[1, 2, 840, 113_549, 3, 7]));
                    writer.next().write_bytes(&iv);
                });
                writer.next().write_bytes(&ciphertext);
            });
        });

        BASE64_STANDARD.encode(der)
    }
}
