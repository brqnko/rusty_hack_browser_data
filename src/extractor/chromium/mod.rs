mod bookmark;
mod cookie;
mod download;
mod extension;
mod history;
mod localstorage;
mod password;
mod sessionstorage;

pub use bookmark::ChromiumBookmarkExtractorFactory;
pub use cookie::ChromiumCookieExtractorFactory;
pub use download::ChromiumDownloadExtractorFactory;
pub use extension::ChromiumExtensionExtractorFactory;
pub use history::ChromiumHistoryExtractorFactory;
pub use localstorage::ChromiumLocalStorageExtractorFactory;
pub use password::ChromiumPasswordExtractorFactory;
pub use sessionstorage::ChromiumSessionStorageExtractorFactory;

use crate::crypto::{MasterKey, decrypt_chromium_cbc, decrypt_chromium_gcm};
use crate::error::Result;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

const CHROME_EPOCH_OFFSET_SECS: i64 = 11_644_473_600;

pub(crate) fn epoch_to_rfc3339(micros: i64) -> Option<String> {
    if micros <= 0 {
        return None;
    }

    let seconds = micros / 1_000_000;
    let remainder = micros % 1_000_000;
    let unix_seconds = seconds - CHROME_EPOCH_OFFSET_SECS;
    if unix_seconds <= 0 {
        return None;
    }

    let mut timestamp = OffsetDateTime::from_unix_timestamp(unix_seconds).ok()?;
    if remainder != 0 {
        timestamp += Duration::microseconds(remainder as i64);
    }

    timestamp.format(&Rfc3339).ok()
}

pub(crate) fn sort_key(micros: i64) -> Option<i64> {
    (micros > 0).then_some(micros)
}

pub(crate) fn flag_from_int(value: i64) -> bool {
    !matches!(value, 0 | -1)
}

pub(crate) fn decrypt_blob(master_key: &MasterKey, blob: &[u8]) -> Result<Vec<u8>> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }

    if blob.len() > 15 {
        let prefix = &blob[..3];
        if matches!(prefix, b"v10" | b"v11") {
            if master_key.as_bytes().len() >= 32 {
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&blob[3..15]);
                let ciphertext = &blob[15..];
                if let Ok(plaintext) = decrypt_chromium_gcm(master_key, &nonce, ciphertext) {
                    return Ok(plaintext);
                }
            }
        }
    }

    if blob.len() <= 3 {
        return Ok(Vec::new());
    }

    let iv = [0x20u8; 16];
    decrypt_chromium_cbc(master_key, &iv, &blob[3..])
}
