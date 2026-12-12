//! Thin wrappers over vetted primitives. No custom cryptography lives here:
//! X25519 (x25519-dalek), HKDF/HMAC-SHA256, XChaCha20-Poly1305, Argon2id.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// 32 secret bytes, wiped from memory when dropped.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Key32(pub [u8; 32]);

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn fill_random(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

/// New X25519 key pair: (secret, public).
pub fn gen_keypair() -> (Key32, [u8; 32]) {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    (Key32(secret.to_bytes()), public.to_bytes())
}

/// X25519. Rejects low-order peer keys (all-zero shared secret).
pub fn dh(secret: &Key32, public: &[u8; 32]) -> Option<Key32> {
    let s = StaticSecret::from(secret.0);
    let out = s.diffie_hellman(&PublicKey::from(*public));
    if !out.was_contributory() {
        return None;
    }
    Some(Key32(*out.as_bytes()))
}

/// HKDF-SHA256 producing three 32-byte keys.
pub fn hkdf3(salt: &[u8], ikm: &[u8], info: &[u8]) -> (Key32, Key32, Key32) {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 96];
    hk.expand(info, &mut okm).expect("96 bytes is a valid HKDF length");
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut c = [0u8; 32];
    a.copy_from_slice(&okm[..32]);
    b.copy_from_slice(&okm[32..64]);
    c.copy_from_slice(&okm[64..]);
    okm.zeroize();
    (Key32(a), Key32(b), Key32(c))
}

fn hmac32(key: &Key32, data: &[u8]) -> Key32 {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key.0).expect("any key length");
    m.update(data);
    Key32(m.finalize().into_bytes().into())
}

/// Symmetric-key ratchet step: (next chain key, message key).
pub fn kdf_ck(ck: &Key32) -> (Key32, Key32) {
    (hmac32(ck, &[0x02]), hmac32(ck, &[0x01]))
}

/// AEAD seal: output = nonce(24) || ciphertext || tag(16).
pub fn seal(key: &Key32, ad: &[u8], pt: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let nonce: [u8; NONCE_LEN] = random_bytes();
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: pt, aad: ad })
        .expect("XChaCha20-Poly1305 encryption cannot fail");
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open(key: &Key32, ad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < NONCE_LEN + TAG_LEN {
        return None;
    }
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let (nonce, ct) = data.split_at(NONCE_LEN);
    cipher
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad: ad })
        .ok()
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Argon2id passphrase stretch: 64 MiB, 3 passes.
pub fn derive_storage_key(pass: &[u8], salt: &[u8; 16]) -> Key32 {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("valid Argon2 params");
    let mut out = [0u8; 32];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, salt, &mut out)
        .expect("Argon2 hashing");
    Key32(out)
}

// ---------- ML-KEM-768 (post-quantum), mixed into pairing ----------

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{B32, EncodedSizeUser, KemCore, MlKem768};

pub const KEM_EK_LEN: usize = 1184;
pub const KEM_CT_LEN: usize = 1088;

/// New ML-KEM key pair, kept as its 64-byte seed (d, z); `kem_public` gives the encapsulation key.
pub fn kem_keypair() -> (Key32, Key32) {
    (Key32(random_bytes()), Key32(random_bytes()))
}

pub fn kem_public(d: &Key32, z: &Key32) -> Vec<u8> {
    MlKem768::generate_deterministic(&B32::from(d.0), &B32::from(z.0)).1.as_bytes().to_vec()
}

/// Encapsulate to a peer's key: (ciphertext, shared secret).
pub fn kem_encap(ek: &[u8]) -> Option<(Vec<u8>, Key32)> {
    let enc = ml_kem::Encoded::<<MlKem768 as KemCore>::EncapsulationKey>::try_from(ek).ok()?;
    let ek = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(&enc);
    let (ct, ss) = ek.encapsulate(&mut OsRng).ok()?;
    Some((ct.to_vec(), Key32(ss.into())))
}

pub fn kem_decap(d: &Key32, z: &Key32, ct: &[u8]) -> Option<Key32> {
    let (dk, _) = MlKem768::generate_deterministic(&B32::from(d.0), &B32::from(z.0));
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ct).ok()?;
    Some(Key32(dk.decapsulate(&ct).ok()?.into()))
}
