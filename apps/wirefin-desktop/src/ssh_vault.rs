//! Encrypted local credential vault for SSH host passwords (`ssh_password`, `sudo_password`,
//! `jump_password`).
//!
//! Uses AES-256-GCM with per-entry random 96-bit nonces, label-bound AAD, and a HKDF-SHA256
//! derived key combining a random 256-bit local master key (`ssh_vault.key`) with host/user
//! environment context. Both `ssh_vault.key` and `ssh_vault.enc` are written atomically with
//! `0o600` permissions on Unix.
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload, rand_core::RngCore};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const VAULT_FILE_NAME: &str = "ssh_vault.enc";
const KEY_FILE_NAME: &str = "ssh_vault.key";
const VAULT_VERSION: u32 = 1;
const MASTER_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HKDF_SALT: &[u8] = b"wirefin-ssh-vault-salt-v1";
const HKDF_INFO: &[u8] = b"wirefin-ssh-vault-aes256gcm-v1";

/// Stored SSH credentials for a single saved host profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSshCreds {
    #[serde(default)]
    pub ssh_password: String,
    #[serde(default)]
    pub sudo_password: String,
    #[serde(default)]
    pub jump_password: String,
}

impl StoredSshCreds {
    /// Returns `true` when all credential fields are empty.
    pub fn is_empty(&self) -> bool {
        self.ssh_password.is_empty()
            && self.sudo_password.is_empty()
            && self.jump_password.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEntry {
    nonce_hex: String,
    ciphertext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u32,
    #[serde(default)]
    entries: HashMap<String, VaultEntry>,
}

impl Default for VaultEnvelope {
    fn default() -> Self {
        Self {
            version: VAULT_VERSION,
            entries: HashMap::new(),
        }
    }
}

/// Resolves the Wirefin configuration directory (`dirs::config_dir()/wirefin` or home fallback).
fn vault_dir() -> Option<PathBuf> {
    if let Some(dir) = dirs::config_dir() {
        return Some(dir.join("wirefin"));
    }
    dirs::home_dir().map(|home| home.join(".config").join("wirefin"))
}

fn fill_random_bytes(out: &mut [u8]) -> Result<(), String> {
    OsRng
        .try_fill_bytes(out)
        .map_err(|_| "System randomness unavailable".to_owned())
}

fn decode_master_key(raw: &str) -> Result<[u8; MASTER_KEY_LEN], String> {
    let mut key = [0; MASTER_KEY_LEN];
    hex::decode_to_slice(raw.trim(), &mut key).map_err(|_| "Invalid SSH vault key".to_owned())?;
    Ok(key)
}

// Hold a lock across the key file read/write and envelope update. Never
// regenerate a key if the envelope still has data.
fn lock_vault(dir: &Path) -> Result<fs::File, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("ssh_vault.lock"))
        .map_err(|e| e.to_string())?;
    file.try_lock()
        .map_err(|_| "SSH vault is busy".to_owned())?;
    Ok(file)
}

struct UnlockedVault {
    cipher: Aes256Gcm,
    credentials: HashMap<String, StoredSshCreds>,
}

fn unlock(dir: &Path, env: &VaultEnvelope) -> Result<UnlockedVault, String> {
    let path = dir.join(KEY_FILE_NAME);
    let key = if path.try_exists().map_err(|e| e.to_string())? {
        decode_master_key(&fs::read_to_string(&path).map_err(|e| e.to_string())?)?
    } else if env.entries.is_empty() {
        let mut key = [0; MASTER_KEY_LEN];
        fill_random_bytes(&mut key)?;
        wirefin_ai::persist::write_private_file(&path, hex::encode(key).as_bytes(), false)?;
        key
    } else {
        return Err("Missing SSH vault key".into());
    };
    let cipher = derive_cipher(&key)?;
    let mut credentials = HashMap::new();
    for (label, entry) in &env.entries {
        let creds = decrypt_entry(&cipher, label, entry)?;
        if !creds.is_empty() {
            credentials.insert(label.clone(), creds);
        }
    }

    Ok(UnlockedVault {
        cipher,
        credentials,
    })
}

fn host_user_context() -> Vec<u8> {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default();
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    format!("{user}@{host}").into_bytes()
}

fn derive_cipher(master_key: &[u8; MASTER_KEY_LEN]) -> Result<Aes256Gcm, String> {
    let mut ikm = Vec::with_capacity(MASTER_KEY_LEN + 64);
    ikm.extend_from_slice(master_key);
    ikm.extend_from_slice(&host_user_context());

    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(HKDF_INFO, &mut okm)
        .map_err(|e| format!("hkdf expand failed: {e}"))?;
    Aes256Gcm::new_from_slice(&okm).map_err(|e| format!("init aes-256-gcm failed: {e}"))
}

fn entry_aad(label: &str) -> Vec<u8> {
    format!("wirefin-ssh-vault-v1:{label}").into_bytes()
}

fn load_envelope(dir: &Path) -> Result<VaultEnvelope, String> {
    let path = dir.join(VAULT_FILE_NAME);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(VaultEnvelope::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read vault file failed: {e}"))?;
    let env: VaultEnvelope =
        serde_json::from_str(&raw).map_err(|e| format!("parse vault envelope failed: {e}"))?;
    if env.version != VAULT_VERSION {
        return Err(format!("unsupported vault version: {}", env.version));
    }
    Ok(env)
}

fn save_envelope(dir: &Path, env: &VaultEnvelope) -> Result<(), String> {
    let path = dir.join(VAULT_FILE_NAME);
    let body = serde_json::to_vec_pretty(env)
        .map_err(|e| format!("serialize vault envelope failed: {e}"))?;
    wirefin_ai::persist::write_private_file(&path, &body, true)
}

fn encrypt_entry(
    cipher: &Aes256Gcm,
    label: &str,
    creds: &StoredSshCreds,
) -> Result<VaultEntry, String> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random_bytes(&mut nonce_bytes)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext =
        serde_json::to_vec(creds).map_err(|e| format!("serialize ssh creds failed: {e}"))?;
    let aad = entry_aad(label);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| format!("encrypt ssh creds failed: {e}"))?;

    Ok(VaultEntry {
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

fn decrypt_entry(
    cipher: &Aes256Gcm,
    label: &str,
    entry: &VaultEntry,
) -> Result<StoredSshCreds, String> {
    let nonce_bytes =
        hex::decode(entry.nonce_hex.trim()).map_err(|e| format!("decode nonce failed: {e}"))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(format!(
            "invalid nonce length: expected {NONCE_LEN}, got {}",
            nonce_bytes.len()
        ));
    }
    let ciphertext = hex::decode(entry.ciphertext_hex.trim())
        .map_err(|e| format!("decode ciphertext failed: {e}"))?;
    let aad = entry_aad(label);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "decrypt ssh creds failed (authentication error)".to_string())?;
    serde_json::from_slice(&plaintext).map_err(|e| format!("parse ssh creds failed: {e}"))
}

#[cfg(test)]
fn load_ssh_creds_in(dir: &Path, label: &str) -> StoredSshCreds {
    load_all_ssh_creds_in(dir)
        .unwrap_or_default()
        .remove(label)
        .unwrap_or_default()
}

fn load_all_ssh_creds_in(dir: &Path) -> Result<HashMap<String, StoredSshCreds>, String> {
    if !dir
        .join(VAULT_FILE_NAME)
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Ok(HashMap::new());
    }
    let _lock = lock_vault(dir)?;
    let env = load_envelope(dir)?;
    if env.entries.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(unlock(dir, &env)?.credentials)
}

/// Saves SSH credentials for `label` in an explicit vault directory.
/// If `creds.is_empty()`, removes any existing entry instead.
pub fn save_ssh_creds_in(dir: &Path, label: &str, creds: &StoredSshCreds) -> Result<(), String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err("ssh vault label must not be empty".to_string());
    }
    if creds.is_empty() {
        return delete_ssh_creds_in(dir, trimmed);
    }
    let _lock = lock_vault(dir)?;
    let mut env = load_envelope(dir)?;
    let cipher = unlock(dir, &env)?.cipher;
    let entry = encrypt_entry(&cipher, trimmed, creds)?;
    env.entries.insert(trimmed.to_string(), entry);
    save_envelope(dir, &env)
}

/// Deletes stored SSH credentials for `label` from an explicit vault directory.
pub fn delete_ssh_creds_in(dir: &Path, label: &str) -> Result<(), String> {
    let path = dir.join(VAULT_FILE_NAME);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let _lock = lock_vault(dir)?;
    let mut env = load_envelope(dir)?;
    if env.entries.contains_key(label) {
        unlock(dir, &env)?;
        env.entries.remove(label);
        save_envelope(dir, &env)?;
    }
    Ok(())
}

/// Loads all decryptable SSH credentials from the default Wirefin config directory.
pub fn load_all_ssh_creds() -> Result<HashMap<String, StoredSshCreds>, String> {
    let dir = vault_dir().ok_or_else(|| "unable to resolve config dir".to_string())?;
    load_all_ssh_creds_in(&dir)
}

/// Saves SSH credentials for `label` in the default Wirefin config directory.
/// If `creds.is_empty()`, removes any existing entry instead.
pub fn save_ssh_creds(label: &str, creds: &StoredSshCreds) -> Result<(), String> {
    let dir = vault_dir().ok_or_else(|| "unable to resolve config dir".to_string())?;
    save_ssh_creds_in(&dir, label, creds)
}

/// Deletes stored SSH credentials for `label` from the default Wirefin config directory.
pub fn delete_ssh_creds(label: &str) -> Result<(), String> {
    let dir = vault_dir().ok_or_else(|| "unable to resolve config dir".to_string())?;
    delete_ssh_creds_in(&dir, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_dir(tag: &str) -> PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "wirefin-ssh-vault-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn roundtrip_save_load_all_and_delete() {
        let dir = temp_vault_dir("roundtrip");
        let creds1 = StoredSshCreds {
            ssh_password: "ssh-super-secret-password".to_string(),
            sudo_password: "sudo-root-password".to_string(),
            jump_password: "bastion-jump-password".to_string(),
        };
        let creds2 = StoredSshCreds {
            ssh_password: "second-host-password".to_string(),
            sudo_password: String::new(),
            jump_password: String::new(),
        };

        save_ssh_creds_in(&dir, "ops@prod-01", &creds1).unwrap();
        save_ssh_creds_in(&dir, "admin@edge-02", &creds2).unwrap();

        assert_eq!(load_ssh_creds_in(&dir, "ops@prod-01"), creds1);
        assert_eq!(load_ssh_creds_in(&dir, "admin@edge-02"), creds2);
        assert!(load_ssh_creds_in(&dir, "missing").is_empty());

        let all = load_all_ssh_creds_in(&dir).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all.get("ops@prod-01"), Some(&creds1));
        assert_eq!(all.get("admin@edge-02"), Some(&creds2));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(dir.join(KEY_FILE_NAME).exists());
            let enc_mode = fs::metadata(dir.join(VAULT_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(enc_mode, 0o600);
        }

        delete_ssh_creds_in(&dir, "ops@prod-01").unwrap();
        assert!(load_ssh_creds_in(&dir, "ops@prod-01").is_empty());
        assert_eq!(load_all_ssh_creds_in(&dir).unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saving_empty_creds_deletes_existing_entry() {
        let dir = temp_vault_dir("empty-delete");
        let creds = StoredSshCreds {
            ssh_password: "secret".to_string(),
            sudo_password: String::new(),
            jump_password: String::new(),
        };
        save_ssh_creds_in(&dir, "root@box", &creds).unwrap();
        assert_eq!(load_ssh_creds_in(&dir, "root@box"), creds);

        save_ssh_creds_in(&dir, "root@box", &StoredSshCreds::default()).unwrap();
        assert!(load_ssh_creds_in(&dir, "root@box").is_empty());
        assert!(load_all_ssh_creds_in(&dir).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ciphertext_contains_no_plaintext_password_bytes() {
        let dir = temp_vault_dir("no-plaintext");
        let creds = StoredSshCreds {
            ssh_password: "ULTRA_SECRET_SSH_PW_987654".to_string(),
            sudo_password: "ULTRA_SECRET_SUDO_PW_123456".to_string(),
            jump_password: "ULTRA_SECRET_JUMP_PW_555555".to_string(),
        };
        save_ssh_creds_in(&dir, "ops@secret-host", &creds).unwrap();

        let raw_enc = fs::read_to_string(dir.join(VAULT_FILE_NAME)).unwrap();
        assert!(!raw_enc.contains("ULTRA_SECRET_SSH_PW_987654"));
        assert!(!raw_enc.contains("ULTRA_SECRET_SUDO_PW_123456"));
        assert!(!raw_enc.contains("ULTRA_SECRET_JUMP_PW_555555"));
        assert!(!raw_enc.contains(&hex::encode("ULTRA_SECRET_SSH_PW_987654")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampering_ciphertext_fails_cleanly() {
        let dir = temp_vault_dir("tamper");
        let creds = StoredSshCreds {
            ssh_password: "tamper-test-password".to_string(),
            ..StoredSshCreds::default()
        };
        save_ssh_creds_in(&dir, "ops@tamper", &creds).unwrap();

        let mut env = load_envelope(&dir).unwrap();
        let entry = env.entries.get_mut("ops@tamper").unwrap();
        let mut ct = hex::decode(&entry.ciphertext_hex).unwrap();
        ct[0] ^= 0xff;
        entry.ciphertext_hex = hex::encode(ct);
        save_envelope(&dir, &env).unwrap();

        assert!(load_ssh_creds_in(&dir, "ops@tamper").is_empty());
        assert!(load_all_ssh_creds_in(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_label_aad_fails_cleanly() {
        let dir = temp_vault_dir("aad");
        let creds = StoredSshCreds {
            ssh_password: "aad-bound-password".to_string(),
            ..StoredSshCreds::default()
        };
        save_ssh_creds_in(&dir, "ops@host-a", &creds).unwrap();

        // Copy encrypted entry from host-a to host-b without re-encrypting under host-b's AAD.
        let mut env = load_envelope(&dir).unwrap();
        let cloned = env.entries.get("ops@host-a").unwrap().clone();
        env.entries.insert("ops@host-b".to_string(), cloned);
        save_envelope(&dir, &env).unwrap();

        let key = fs::read_to_string(dir.join(KEY_FILE_NAME)).unwrap();
        let cipher = derive_cipher(&decode_master_key(&key).unwrap()).unwrap();
        assert_eq!(
            decrypt_entry(&cipher, "ops@host-a", &env.entries["ops@host-a"]).unwrap(),
            creds
        );
        assert!(decrypt_entry(&cipher, "ops@host-b", &env.entries["ops@host-b"]).is_err());
        assert!(load_all_ssh_creds_in(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn missing_key_and_busy_vault_never_replace_credentials() {
        let dir = temp_vault_dir("busy");
        let p = dir.as_path();
        let creds = StoredSshCreds {
            ssh_password: "fixture".into(),
            ..Default::default()
        };
        save_ssh_creds_in(p, "fixture", &creds).unwrap();
        let before = fs::read(p.join(VAULT_FILE_NAME)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in [KEY_FILE_NAME, VAULT_FILE_NAME] {
                assert_eq!(
                    fs::metadata(p.join(name)).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
        let guard = lock_vault(p).unwrap();
        assert!(delete_ssh_creds_in(p, "fixture").is_err());
        drop(guard);
        fs::remove_file(p.join(KEY_FILE_NAME)).unwrap();
        assert!(save_ssh_creds_in(p, "other", &creds).is_err());
        assert!(!p.join(KEY_FILE_NAME).exists());
        assert_eq!(fs::read(p.join(VAULT_FILE_NAME)).unwrap(), before);
        let _ = fs::remove_dir_all(dir);
    }
}
