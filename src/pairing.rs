//! Pairing. Every contact gets its own fresh identity key, so no two
//! contacts ever see the same key and nothing links your conversations.
//!
//! Flow (codes hold public keys only, so they may travel over any channel;
//! authenticity comes from comparing the safety number in person / by voice):
//!   inviter  /invite          -> code A  (I_id, I_eph, ML-KEM key)
//!   acceptor /accept A name   -> code B  (R_id, R_eph, hint of A, ML-KEM ciphertext)
//!   inviter  /confirm B name
//! Shared secret: X3DH-style, four X25519 results plus one ML-KEM-768 secret
//! (hybrid: breaking it needs both X25519 and ML-KEM broken). No signatures (deniable).

use crate::crypto::{KEM_CT_LEN, KEM_EK_LEN, Key32, dh, gen_keypair, hkdf3, kem_decap, kem_encap, kem_keypair, open, seal, sha256};
use crate::ratchet::Ratchet;
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};

const KIND_A: u8 = b'A';
const KIND_B: u8 = b'B';

#[derive(Clone, Serialize, Deserialize)]
pub struct PendingInvite {
    pub id_sec: Key32,
    pub id_pub: [u8; 32],
    pub eph_sec: Key32,
    pub eph_pub: [u8; 32],
    /// ML-KEM decapsulation key seed (d, z). Empty in invites from before ML-KEM.
    #[serde(default)]
    pub kem_seed: Option<(Key32, Key32)>,
    pub created: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub my_id_pub: [u8; 32],
    pub peer_id_pub: [u8; 32],
    pub ad: Vec<u8>,
    pub ratchet: Ratchet,
}

pub(crate) fn encode_code(body: &[u8]) -> String {
    let mut data = body.to_vec();
    data.extend_from_slice(&sha256(&[b"kuytu/v1/code", body])[..4]);
    let s = BASE32_NOPAD.encode(&data);
    // Long (post-quantum) codes are pasted, never read aloud: no separators.
    if body.len() > 200 {
        return s;
    }
    s.as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-")
}

pub(crate) fn decode_code(code: &str, kind: u8, body_lens: &[usize]) -> Result<Vec<u8>, &'static str> {
    let clean: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let data = BASE32_NOPAD.decode(clean.as_bytes()).map_err(|_| "kod okunamadı")?;
    if data.len() < 4 || !body_lens.contains(&(data.len() - 4)) {
        return Err("kod uzunluğu yanlış");
    }
    let (body, check) = data.split_at(data.len() - 4);
    if sha256(&[b"kuytu/v1/code", body])[..4] != *check {
        return Err("kodda yazım hatası var (sağlama tutmadı)");
    }
    check_body(body, kind, body_lens)?;
    Ok(body.to_vec())
}

fn check_body(body: &[u8], kind: u8, body_lens: &[usize]) -> Result<(), &'static str> {
    if !body_lens.contains(&body.len()) {
        return Err("kod uzunluğu yanlış");
    }
    if body[0] != kind {
        return Err(match kind {
            KIND_A => "bu bir davet kodu değil (A kodu bekleniyordu)",
            KIND_B => "bu bir yanıt kodu değil (B kodu bekleniyordu)",
            _ => "bu kod beklenen türde değil",
        });
    }
    Ok(())
}

fn key_at(b: &[u8], at: usize) -> [u8; 32] {
    b[at..at + 32].try_into().unwrap()
}

/// `kem_transcript` (ek, ct) is bound in as salt, as hybrid combiners recommend.
fn x3dh(parts: [Key32; 5], kem_transcript: [&[u8]; 2]) -> (Key32, Key32, Key32) {
    let mut ikm = vec![0xFFu8; 32];
    for p in &parts {
        ikm.extend_from_slice(&p.0);
    }
    let salt = sha256(&[b"kuytu/v1/kem", kem_transcript[0], kem_transcript[1]]);
    let out = hkdf3(&salt, &ikm, b"kuytu/v1/x3dh-mlkem768");
    zeroize::Zeroize::zeroize(&mut ikm);
    out
}

fn ad_for(i_id: &[u8; 32], r_id: &[u8; 32]) -> Vec<u8> {
    let mut ad = b"kuytu/v1".to_vec();
    ad.extend_from_slice(i_id);
    ad.extend_from_slice(r_id);
    ad
}

pub const CODE_A_LEN: usize = 1 + 32 + 32 + KEM_EK_LEN;

/// New invite: the pending secrets and the code A body (`encode_code` makes it typeable).
pub fn create_invite(now: i64) -> (PendingInvite, Vec<u8>) {
    let (id_sec, id_pub) = gen_keypair();
    let (eph_sec, eph_pub) = gen_keypair();
    let (d, z) = kem_keypair();
    let inv = PendingInvite { id_sec, id_pub, eph_sec, eph_pub, kem_seed: Some((d, z)), created: now };
    let body = invite_body(&inv);
    (inv, body)
}

/// The code A body of a pending invite (rebuilt, e.g. to send it again).
pub fn invite_body(inv: &PendingInvite) -> Vec<u8> {
    let mut body = vec![KIND_A];
    body.extend_from_slice(&inv.id_pub);
    body.extend_from_slice(&inv.eph_pub);
    if let Some((d, z)) = &inv.kem_seed {
        body.extend_from_slice(&crate::crypto::kem_public(d, z));
    }
    body
}

fn hint_of(eph_pub: &[u8; 32]) -> [u8; 4] {
    sha256(&[b"kuytu/v1/hint", eph_pub])[..4].try_into().unwrap()
}

/// Mixnet route sealed into code B: provider (64) + mailbox id (32).
pub const ROUTE_LEN: usize = 96;
const SEALED_ROUTE_LEN: usize = 24 + ROUTE_LEN + 16;
const B_CT: usize = 69;
const B_ROUTE: usize = B_CT + KEM_CT_LEN;
pub const CODE_B_LENS: [usize; 2] = [B_ROUTE, B_ROUTE + SEALED_ROUTE_LEN];

fn route_key(sk: &Key32) -> Key32 {
    hkdf3(&sk.0, b"", b"kuytu/v1/route").0
}

/// Acceptor side. Returns the session (receives first) and code B.
/// `route`, if given, is sealed under the new shared secret: only the
/// inviter can read it, even if code B travels over a watched channel.
pub fn accept(code_a: &str, route: Option<[u8; ROUTE_LEN]>) -> Result<(Session, String), &'static str> {
    let body = decode_code(code_a, KIND_A, &[CODE_A_LEN])?;
    let (session, body_b) = accept_body(&body, route)?;
    Ok((session, encode_code(&body_b)))
}

/// `accept` on a raw code A body; returns the raw code B body.
pub fn accept_body(body: &[u8], route: Option<[u8; ROUTE_LEN]>) -> Result<(Session, Vec<u8>), &'static str> {
    check_body(body, KIND_A, &[CODE_A_LEN])?;
    let i_id = key_at(body, 1);
    let i_eph = key_at(body, 33);
    let (r_id_sec, r_id) = gen_keypair();
    let (r_eph_sec, r_eph) = gen_keypair();
    let bad = "geçersiz anahtar";
    let (ct, kem_ss) = kem_encap(&body[65..]).ok_or(bad)?;
    let (sk, hka, nhkb) = x3dh([
        dh(&r_id_sec, &i_id).ok_or(bad)?,
        dh(&r_eph_sec, &i_id).ok_or(bad)?,
        dh(&r_id_sec, &i_eph).ok_or(bad)?,
        dh(&r_eph_sec, &i_eph).ok_or(bad)?,
        kem_ss,
    ], [&body[65..], &ct]);
    let sealed_route = route.map(|r| seal(&route_key(&sk), &ad_for(&i_id, &r_id), &r));
    let ratchet = Ratchet::init_bob(sk, r_eph_sec, r_eph, hka, nhkb);
    let mut out = vec![KIND_B];
    out.extend_from_slice(&r_id);
    out.extend_from_slice(&r_eph);
    out.extend_from_slice(&hint_of(&i_eph));
    out.extend_from_slice(&ct);
    if let Some(sr) = sealed_route {
        out.extend_from_slice(&sr);
    }
    let session = Session { my_id_pub: r_id, peer_id_pub: i_id, ad: ad_for(&i_id, &r_id), ratchet };
    // r_id_sec is dropped (and wiped) here: after pairing, only ratchet keys matter.
    Ok((session, out))
}

pub fn decode_code_b(code_b: &str) -> Result<Vec<u8>, &'static str> {
    decode_code(code_b, KIND_B, &CODE_B_LENS)
}

/// Which pending invite a raw code B body answers.
pub fn b_matches(body: &[u8], invite: &PendingInvite) -> bool {
    check_body(body, KIND_B, &CODE_B_LENS).is_ok() && body[65..69] == hint_of(&invite.eph_pub)
}

/// Inviter side. Returns the session (sends first) and the acceptor's
/// mixnet route, if code B carried one.
/// Takes a raw code B body (from `decode_code_b` or a group introduction).
pub fn confirm(invite: &PendingInvite, body: &[u8]) -> Result<(Session, Option<[u8; ROUTE_LEN]>), &'static str> {
    check_body(body, KIND_B, &CODE_B_LENS)?;
    let r_id = key_at(body, 1);
    let r_eph = key_at(body, 33);
    let bad = "geçersiz anahtar";
    let (d, z) = invite.kem_seed.as_ref().ok_or("bu davet eski sürümden; yeni bir /davet üret")?;
    let ek = &crate::crypto::kem_public(d, z);
    let ek = ek.as_slice();
    let kem_ss = kem_decap(d, z, &body[B_CT..B_ROUTE]).ok_or(bad)?;
    let (sk, hka, nhkb) = x3dh([
        dh(&invite.id_sec, &r_id).ok_or(bad)?,
        dh(&invite.id_sec, &r_eph).ok_or(bad)?,
        dh(&invite.eph_sec, &r_id).ok_or(bad)?,
        dh(&invite.eph_sec, &r_eph).ok_or(bad)?,
        kem_ss,
    ], [ek, &body[B_CT..B_ROUTE]]);
    let ad = ad_for(&invite.id_pub, &r_id);
    let route = match body.get(B_ROUTE..) {
        Some(sr) if !sr.is_empty() => {
            let r = open(&route_key(&sk), &ad, sr).ok_or("yanıt kodundaki rota açılamadı")?;
            Some(r.try_into().map_err(|_| bad)?)
        }
        _ => None,
    };
    let ratchet = Ratchet::init_alice(&sk, r_eph, hka, nhkb).ok_or(bad)?;
    Ok((Session { my_id_pub: invite.id_pub, peer_id_pub: r_id, ad, ratchet }, route))
}

/// 60-digit number both sides must see identically.
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let h = sha256(&[b"kuytu/v1/safety", lo, hi]);
    h[..30]
        .chunks(5)
        .flat_map(|c| {
            let mut v = [0u8; 8];
            v[..5].copy_from_slice(c);
            let n = u64::from_le_bytes(v);
            [n % 100_000, (n / 100_000) % 100_000]
        })
        .map(|n| format!("{n:05}"))
        .collect::<Vec<_>>()
        .join(" ")
}
