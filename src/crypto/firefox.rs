use std::path::Path;

use aes::Aes128;
use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use cbc::Decryptor;
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha1::{Digest, Sha1};

use crate::crypto::{MasterKey, decrypt_triple_des_cbc, pbkdf2_sha256};
use crate::error::{HackBrowserDataError, Result};

const PASSWORD_CHECK_FLAG: &[u8] = b"password-check";
const NSS_KEY_CHECK: &[u8] = &[248, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

pub fn derive_firefox_master_key(db_path: &Path) -> Result<MasterKey> {
    let connection = Connection::open(db_path)?;

    let (meta_item1, meta_item2): (Vec<u8>, Vec<u8>) = connection.query_row(
        "SELECT item1, item2 FROM metadata WHERE id = 'password'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;

    let (nss_a11, nss_a102): (Vec<u8>, Vec<u8>) =
        connection.query_row("SELECT a11, a102 FROM nssPrivate", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;

    let meta_pbe = MetaPbe::parse(&meta_item2)?;
    let password_check = meta_pbe.decrypt(&meta_item1)?;
    if !password_check
        .windows(PASSWORD_CHECK_FLAG.len())
        .any(|chunk| chunk == PASSWORD_CHECK_FLAG)
    {
        return Err(HackBrowserDataError::Message(
            "firefox key4.db did not contain password-check flag".into(),
        ));
    }

    if nss_a102 != NSS_KEY_CHECK {
        return Err(HackBrowserDataError::Message(
            "firefox key4.db integrity check failed".into(),
        ));
    }

    // nss_a11 has the same structure as meta_item2 (PBES2 with PBKDF2 + AES)
    let nss_pbe_data = MetaPbe::parse(&nss_a11)?;
    let master_key = nss_pbe_data.decrypt(&meta_item1)?;
    if master_key.len() < 24 {
        return Err(HackBrowserDataError::Message(
            "firefox master key shorter than expected".into(),
        ));
    }

    Ok(MasterKey::new(master_key[..24].to_vec()))
}

struct MetaPbe {
    entry_salt: Vec<u8>,
    iteration_count: u32,
    key_length: usize,
    iv: Vec<u8>,
    encrypted: Vec<u8>,
}

impl MetaPbe {
    fn parse(data: &[u8]) -> Result<Self> {
        yasna::parse_der(data, |reader| {
            reader.read_sequence(|reader| {
                // First element: AlgoAttr sequence (OID + params)
                let (entry_salt, iteration_count, key_length, iv) =
                    reader.next().read_sequence(|reader| {
                        // OID for PBES2
                        reader.next().read_oid()?;

                        // Parameters sequence
                        reader.next().read_sequence(|reader| {
                            // PBKDF2 parameters
                            let (salt, iter, key_len) = reader.next().read_sequence(|reader| {
                                // PBKDF2 OID
                                reader.next().read_oid()?;
                                // PBKDF2 params
                                reader.next().read_sequence(|reader| {
                                    let salt = reader.next().read_bytes()?;
                                    let iter = reader.next().read_u64()? as u32;
                                    let key_len = reader.next().read_u64()? as usize;
                                    // PRF algorithm
                                    reader.next().read_sequence(|reader| {
                                        reader.next().read_oid()?;
                                        Ok(())
                                    })?;
                                    Ok((salt, iter, key_len))
                                })
                            })?;

                            // Encryption algorithm (AES-CBC) parameters
                            let iv = reader.next().read_sequence(|reader| {
                                // AES-CBC OID
                                reader.next().read_oid()?;
                                // IV
                                reader.next().read_bytes()
                            })?;

                            Ok((salt, iter, key_len, iv))
                        })
                    })?;

                // Second element: encrypted data
                let encrypted = reader.next().read_bytes()?;

                Ok(MetaPbe {
                    entry_salt,
                    iteration_count,
                    key_length,
                    iv,
                    encrypted,
                })
            })
        })
        .map_err(|err| {
            HackBrowserDataError::Message(format!("parse firefox meta pbe error: {err}"))
        })
    }

    fn decrypt(&self, global_salt: &[u8]) -> Result<Vec<u8>> {
        let password = Sha1::digest(global_salt);
        let key = pbkdf2_sha256(
            &password,
            &self.entry_salt,
            self.iteration_count,
            self.key_length,
        );

        // Build IV: prepend 0x04, 0x0E to the IV from ASN.1
        let mut iv = vec![0x04, 0x0E];
        iv.extend_from_slice(&self.iv);

        if iv.len() != 16 {
            return Err(HackBrowserDataError::Message(format!(
                "firefox meta IV must be 16 bytes (after prepending 0x04 0x0E), got {}",
                iv.len()
            )));
        }

        // Choose AES variant based on key length
        let mut buffer = self.encrypted.clone();
        let decrypted = match key.len() {
            16 => {
                let decryptor = Decryptor::<Aes128>::new_from_slices(&key, &iv).map_err(|err| {
                    HackBrowserDataError::Message(format!("firefox meta decrypt init error: {err}"))
                })?;
                decryptor
                    .decrypt_padded_mut::<Pkcs7>(&mut buffer)
                    .map_err(|err| {
                        HackBrowserDataError::Message(format!("firefox meta decrypt error: {err}"))
                    })?
            }
            32 => {
                let decryptor = Decryptor::<Aes256>::new_from_slices(&key, &iv).map_err(|err| {
                    HackBrowserDataError::Message(format!("firefox meta decrypt init error: {err}"))
                })?;
                decryptor
                    .decrypt_padded_mut::<Pkcs7>(&mut buffer)
                    .map_err(|err| {
                        HackBrowserDataError::Message(format!("firefox meta decrypt error: {err}"))
                    })?
            }
            _ => {
                return Err(HackBrowserDataError::Message(format!(
                    "firefox meta key must be 16 or 32 bytes, got {}",
                    key.len()
                )));
            }
        };

        Ok(decrypted.to_vec())
    }
}

struct NssPbe {
    entry_salt: Vec<u8>,
    encrypted: Vec<u8>,
}

impl NssPbe {
    fn parse(data: &[u8]) -> Result<Self> {
        yasna::parse_der(data, |reader| {
            reader.read_sequence(|reader| {
                // AlgoAttr sequence containing OID and params
                let entry_salt = reader.next().read_sequence(|reader| {
                    reader.next().read_oid()?; // Algorithm OID
                    // SaltAttr sequence
                    reader.next().read_sequence(|reader| {
                        let salt = reader.next().read_bytes()?;
                        reader.next().read_i64()?; // length, ignored
                        Ok(salt)
                    })
                })?;

                let encrypted = reader.next().read_bytes()?;

                Ok(NssPbe {
                    entry_salt,
                    encrypted,
                })
            })
        })
        .map_err(|err| HackBrowserDataError::Message(format!("parse firefox nss pbe error: {err}")))
    }

    fn decrypt(&self, global_salt: &[u8]) -> Result<Vec<u8>> {
        let (key, iv) = self.derive_key_and_iv(global_salt)?;
        decrypt_triple_des_cbc(&key, &iv, &self.encrypted)
    }

    fn derive_key_and_iv(&self, global_salt: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let hash_prefix = Sha1::digest(global_salt);
        let composite_hash = {
            let mut hasher = Sha1::new();
            hasher.update(&hash_prefix);
            hasher.update(&self.entry_salt);
            hasher.finalize()
        };

        let mut padded_entry_salt = padding_zero(&self.entry_salt, 20);

        let digest = hmac_sha1(&composite_hash, &padded_entry_salt)?;

        padded_entry_salt.extend_from_slice(&self.entry_salt);
        let component1 = hmac_sha1(&composite_hash, &padded_entry_salt)?;

        let mut hmac_input = digest.clone();
        hmac_input.extend_from_slice(&self.entry_salt);
        let component2 = hmac_sha1(&composite_hash, &hmac_input)?;

        let mut key = Vec::with_capacity(component1.len() + component2.len());
        key.extend_from_slice(&component1);
        key.extend_from_slice(&component2);

        let key_material = key[..24].to_vec();
        let iv = key[key.len() - 8..].to_vec();
        Ok((key_material, iv))
    }
}

pub fn decrypt_firefox_login_blob(master_key: &MasterKey, blob: &[u8]) -> Result<Vec<u8>> {
    if master_key.as_bytes().len() < 24 {
        return Err(HackBrowserDataError::Message(
            "firefox master key shorter than required 3DES size".into(),
        ));
    }

    let (iv, encrypted) = yasna::parse_der(blob, |reader| {
        reader.read_sequence(|reader| {
            let _ciphertext = reader.next().read_bytes()?;
            let iv = reader.next().read_sequence(|reader| {
                reader.next().read_der()?; // algorithm identifier
                reader.next().read_bytes()
            })?;
            let encrypted = reader.next().read_bytes()?;
            Ok((iv, encrypted))
        })
    })
    .map_err(|err| {
        HackBrowserDataError::Message(format!("parse firefox login blob error: {err}"))
    })?;

    if iv.len() != 8 {
        return Err(HackBrowserDataError::Message(format!(
            "firefox login IV must be 8 bytes, got {}",
            iv.len()
        )));
    }

    decrypt_triple_des_cbc(&master_key.as_bytes()[..24], &iv, &encrypted)
}

fn padding_zero(bytes: &[u8], length: usize) -> Vec<u8> {
    if bytes.len() >= length {
        return bytes[..length].to_vec();
    }
    let mut padded = bytes.to_vec();
    padded.extend(std::iter::repeat(0).take(length - bytes.len()));
    padded
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).map_err(|err| {
        HackBrowserDataError::Message(format!("firefox hmac initialisation error: {err}"))
    })?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    use cbc::Encryptor;
    use des::TdesEde3;
    use yasna::models::ObjectIdentifier;

    #[test]
    fn decrypt_firefox_login_blob_roundtrip() {
        let key_material: Vec<u8> = (1..=24).collect();
        let master_key = MasterKey::new(key_material);
        let iv = [0x11u8; 8];
        let plaintext = b"firefox-secret";

        let ciphertext = Encryptor::<TdesEde3>::new_from_slices(&master_key.as_bytes()[..24], &iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext);

        let blob = yasna::construct_der(|writer| {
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

        let decrypted =
            decrypt_firefox_login_blob(&master_key, &blob).expect("decryption succeeds");
        assert_eq!(decrypted, plaintext);
    }
}
