//! Cryptographic helpers used across browser implementations.

use aes::Aes128;
use aes::cipher::block_padding::Pkcs7;
use aes::cipher::{BlockDecryptMut, KeyIvInit};
use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::Sha256;

use crate::error::{HackBrowserDataError, Result};

/// Wrapper around symmetric keys retrieved from browser profiles.
#[derive(Debug, Clone)]
pub struct MasterKey {
    material: Vec<u8>,
}

impl MasterKey {
    /// Creates a new master key from raw bytes.
    pub fn new(material: Vec<u8>) -> Self {
        Self { material }
    }

    /// Returns the key material as raw bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.material
    }
}

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Des3CbcDec = cbc::Decryptor<des::TdesEde3>;

/// Decrypts Chromium DPAPI blobs using AES-256-GCM (Chrome >= 80).
pub fn decrypt_chromium_gcm(
    key: &MasterKey,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|err| HackBrowserDataError::Message(format!("invalid AES key: {err}")))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|err| HackBrowserDataError::Message(format!("gcm decrypt error: {err}")))
}

/// Decrypts Chromium legacy blobs using AES-128-CBC.
pub fn decrypt_chromium_cbc(key: &MasterKey, iv: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut buf = ciphertext.to_vec();
    let decryptor = Aes128CbcDec::new_from_slices(key.as_bytes(), iv)
        .map_err(|err| HackBrowserDataError::Message(format!("cbc initialise error: {err}")))?;
    let decrypted = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|err| HackBrowserDataError::Message(format!("cbc decrypt error: {err}")))?;
    Ok(decrypted.to_vec())
}

/// Derives the Chromium master key using PBKDF2 with a SHA-1 backend.
pub fn derive_chromium_master_key(
    secret: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
) -> MasterKey {
    let mut output = vec![0u8; length];
    pbkdf2_hmac::<Sha1>(secret, salt, iterations, &mut output);
    MasterKey::new(output)
}

/// Generates a random Chromium-style master key (mostly used in tests).
pub fn random_master_key() -> MasterKey {
    let mut material = vec![0u8; 32];
    OsRng.fill_bytes(&mut material);
    MasterKey::new(material)
}

/// Decrypts legacy Firefox/NSS blobs encrypted with TripleDES in CBC mode.
pub(crate) fn decrypt_triple_des_cbc(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let decryptor = Des3CbcDec::new_from_slices(key, iv)
        .map_err(|err| HackBrowserDataError::Message(format!("3DES initialise error: {err}")))?;
    let mut buffer = ciphertext.to_vec();
    let decrypted = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buffer)
        .map_err(|err| HackBrowserDataError::Message(format!("3DES decrypt error: {err}")))?;
    Ok(decrypted.to_vec())
}

pub(crate) fn pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Vec<u8> {
    let mut out = vec![0u8; key_len];
    pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut out);
    out
}

mod firefox;
pub use firefox::{decrypt_firefox_login_blob, derive_firefox_master_key};

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::decrypt_with_dpapi;
