//! Encrypted profile file: salt(16) || duress tag(32) || nonce(24) || XChaCha20-Poly1305(JSON).
//! No magic bytes: the file is indistinguishable from random data.
//! Key = Argon2id(passphrase, salt), derived once per run.
//!
//! Duress (panic) passphrase: the tag is SHA-256 of the key a second
//! passphrase derives. Without one set, the tag is random bytes, so nobody
//! can tell from the file whether a panic passphrase exists. Entering it
//! makes the program destroy the profile and quietly open an empty one.

use crate::crypto::{Key32, derive_storage_key, fill_random, open, random_bytes, seal, sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const AD: &[u8] = b"kuytu/v1/profile";
const SALT: usize = 16;
const TAG: usize = 32;
const MIN_SEALED: usize = 24 + 16;

pub struct Vault {
    path: PathBuf,
    salt: [u8; SALT],
    key: Key32,
    duress_tag: [u8; TAG],
}

pub enum OpenResult {
    Opened(Vault, Zeroizing<Vec<u8>>),
    /// The panic passphrase was entered.
    Duress,
    WrongPass,
}

fn duress_tag(key: &Key32) -> [u8; TAG] {
    sha256(&[b"kuytu/v1/duress", &key.0])
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    pub fn create(path: &Path, pass: &[u8]) -> Vault {
        let salt = random_bytes();
        Vault { path: path.to_path_buf(), salt, key: derive_storage_key(pass, &salt), duress_tag: random_bytes() }
    }

    pub fn open(path: &Path, pass: &[u8]) -> std::io::Result<OpenResult> {
        let data = fs::read(path)?;
        if data.len() < SALT + MIN_SEALED {
            return Ok(OpenResult::WrongPass);
        }
        let salt: [u8; SALT] = data[..SALT].try_into().unwrap();
        let key = derive_storage_key(pass, &salt);
        let vault = |key, duress_tag| Vault { path: path.to_path_buf(), salt, key, duress_tag };
        if data.len() >= SALT + TAG + MIN_SEALED {
            let tag: [u8; TAG] = data[SALT..SALT + TAG].try_into().unwrap();
            if let Some(pt) = open(&key, AD, &data[SALT + TAG..]) {
                return Ok(OpenResult::Opened(vault(key, tag), Zeroizing::new(pt)));
            }
            if duress_tag(&key) == tag {
                return Ok(OpenResult::Duress);
            }
        }
        // Profiles from before the duress tag: salt || sealed. Rewritten on next save.
        Ok(match open(&key, AD, &data[SALT..]) {
            Some(pt) => OpenResult::Opened(vault(key, random_bytes()), Zeroizing::new(pt)),
            None => OpenResult::WrongPass,
        })
    }

    /// Set (Some) or remove (None) the panic passphrase. Refuses the main passphrase.
    pub fn set_duress(&mut self, pass: Option<&[u8]>) -> Result<(), &'static str> {
        self.duress_tag = match pass {
            Some(p) => {
                let k = derive_storage_key(p, &self.salt);
                if k.0 == self.key.0 {
                    return Err("panik parolası ana paroladan farklı olmalı");
                }
                duress_tag(&k)
            }
            None => random_bytes(),
        };
        Ok(())
    }

    /// Atomic write: temp file, flush to disk, rename over the old one.
    pub fn save(&self, plaintext: &[u8]) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut out = self.salt.to_vec();
        out.extend_from_slice(&self.duress_tag);
        out.extend_from_slice(&seal(&self.key, AD, plaintext));
        let tmp = self.path.with_extension("tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&out)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &self.path)
    }

    /// Overwrite with random bytes, then delete. On SSDs and journaling file
    /// systems old blocks may survive; they stay encrypted under the passphrase.
    pub fn destroy(self) -> std::io::Result<()> {
        wipe_file(&self.path)
    }
}

pub fn wipe_file(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        let mut junk = vec![0u8; meta.len() as usize];
        fill_random(&mut junk);
        if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
            let _ = f.write_all(&junk);
            let _ = f.sync_all();
        }
    }
    fs::remove_file(path)
}
