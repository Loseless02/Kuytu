//! Double Ratchet with header encryption, following the Signal specification
//! (https://signal.org/docs/specifications/doubleratchet/, section 4).
//! Headers are encrypted, so an envelope carries no visible key, counter or
//! sender. The receiver finds the right session by trial decryption.

use crate::crypto::{Key32, dh, gen_keypair, hkdf3, kdf_ck, open, seal};
use serde::{Deserialize, Serialize};

pub const HEADER_LEN: usize = 32 + 4 + 4;
pub const ENC_HEADER_LEN: usize = crate::crypto::NONCE_LEN + HEADER_LEN + crate::crypto::TAG_LEN;
/// Ratchet output length for a plaintext of `n` bytes.
pub const fn sealed_len(n: usize) -> usize {
    ENC_HEADER_LEN + crate::crypto::NONCE_LEN + n + crate::crypto::TAG_LEN
}

const MAX_SKIP: u32 = 1000;
const MAX_STORED_SKIPPED: usize = 2000;

#[derive(Clone, Serialize, Deserialize)]
struct Skipped {
    hk: Key32,
    n: u32,
    mk: Key32,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Ratchet {
    dhs_sec: Key32,
    dhs_pub: [u8; 32],
    dhr: Option<[u8; 32]>,
    rk: Key32,
    cks: Option<Key32>,
    ckr: Option<Key32>,
    ns: u32,
    nr: u32,
    pn: u32,
    hks: Option<Key32>,
    hkr: Option<Key32>,
    nhks: Key32,
    nhkr: Key32,
    skipped: Vec<Skipped>,
}

fn kdf_rk(rk: &Key32, dh_out: &Key32) -> (Key32, Key32, Key32) {
    hkdf3(&rk.0, &dh_out.0, b"kuytu/v1/ratchet")
}

fn parse_header(h: &[u8]) -> Option<([u8; 32], u32, u32)> {
    if h.len() != HEADER_LEN {
        return None;
    }
    let mut dh = [0u8; 32];
    dh.copy_from_slice(&h[..32]);
    let pn = u32::from_le_bytes(h[32..36].try_into().ok()?);
    let n = u32::from_le_bytes(h[36..40].try_into().ok()?);
    Some((dh, pn, n))
}

fn with_ad(ad: &[u8], enc_header: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ad.len() + enc_header.len());
    v.extend_from_slice(ad);
    v.extend_from_slice(enc_header);
    v
}

impl Ratchet {
    /// The side that sends first. `bob_pub` is the peer's initial ratchet key.
    pub fn init_alice(sk: &Key32, bob_pub: [u8; 32], hka: Key32, nhkb: Key32) -> Option<Self> {
        let (dhs_sec, dhs_pub) = gen_keypair();
        let (rk, cks, nhks) = kdf_rk(sk, &dh(&dhs_sec, &bob_pub)?);
        Some(Self {
            dhs_sec,
            dhs_pub,
            dhr: Some(bob_pub),
            rk,
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            hks: Some(hka),
            hkr: None,
            nhks,
            nhkr: nhkb,
            skipped: Vec::new(),
        })
    }

    /// The side that receives first; it can send once a message has arrived.
    pub fn init_bob(sk: Key32, bob_sec: Key32, bob_pub: [u8; 32], hka: Key32, nhkb: Key32) -> Self {
        Self {
            dhs_sec: bob_sec,
            dhs_pub: bob_pub,
            dhr: None,
            rk: sk,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            hks: None,
            hkr: None,
            nhks: nhkb,
            nhkr: hka,
            skipped: Vec::new(),
        }
    }

    pub fn can_send(&self) -> bool {
        self.cks.is_some() && self.hks.is_some()
    }

    pub fn encrypt(&mut self, pt: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
        let hks = self.hks.clone()?;
        let (ck, mk) = kdf_ck(self.cks.as_ref()?);
        self.cks = Some(ck);
        let mut header = [0u8; HEADER_LEN];
        header[..32].copy_from_slice(&self.dhs_pub);
        header[32..36].copy_from_slice(&self.pn.to_le_bytes());
        header[36..40].copy_from_slice(&self.ns.to_le_bytes());
        let enc_header = seal(&hks, &[], &header);
        self.ns += 1;
        let body = seal(&mk, &with_ad(ad, &enc_header), pt);
        let mut out = enc_header;
        out.extend_from_slice(&body);
        Some(out)
    }

    /// Pure: returns the advanced state with the plaintext, or None.
    /// The caller commits the new state only on success, so a forged or
    /// garbled message can never corrupt the session.
    pub fn decrypt(&self, msg: &[u8], ad: &[u8]) -> Option<(Ratchet, Vec<u8>)> {
        if msg.len() < ENC_HEADER_LEN {
            return None;
        }
        let (eh, body) = msg.split_at(ENC_HEADER_LEN);
        let ad2 = with_ad(ad, eh);
        let mut st = self.clone();

        // 1. A message that arrived late, whose key we kept.
        for i in 0..st.skipped.len() {
            if let Some(h) = open(&st.skipped[i].hk, &[], eh)
                && let Some((_, _, n)) = parse_header(&h)
                && n == st.skipped[i].n
            {
                let sk = st.skipped.remove(i);
                let pt = open(&sk.mk, &ad2, body)?;
                return Some((st, pt));
            }
        }

        // 2. Current receiving header key, else the next one (new ratchet step).
        let current = st.hkr.as_ref().and_then(|k| open(k, &[], eh));
        let (header, step) = match current {
            Some(h) => (h, false),
            None => (open(&st.nhkr, &[], eh)?, true),
        };
        let (their_dh, pn, n) = parse_header(&header)?;
        if step {
            st.skip(pn)?;
            st.dh_ratchet(their_dh)?;
        }
        st.skip(n)?;
        let (ck, mk) = kdf_ck(st.ckr.as_ref()?);
        st.ckr = Some(ck);
        st.nr += 1;
        let pt = open(&mk, &ad2, body)?;
        Some((st, pt))
    }

    fn skip(&mut self, until: u32) -> Option<()> {
        if self.nr.checked_add(MAX_SKIP)? < until {
            return None;
        }
        if let (Some(ckr), Some(hkr)) = (self.ckr.clone(), self.hkr.clone()) {
            let mut ck = ckr;
            while self.nr < until {
                let (next, mk) = kdf_ck(&ck);
                ck = next;
                self.skipped.push(Skipped { hk: hkr.clone(), n: self.nr, mk });
                self.nr += 1;
            }
            self.ckr = Some(ck);
            if self.skipped.len() > MAX_STORED_SKIPPED {
                let extra = self.skipped.len() - MAX_STORED_SKIPPED;
                self.skipped.drain(..extra);
            }
        }
        Some(())
    }

    fn dh_ratchet(&mut self, their_dh: [u8; 32]) -> Option<()> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.hks = Some(self.nhks.clone());
        self.hkr = Some(self.nhkr.clone());
        self.dhr = Some(their_dh);
        let (rk, ckr, nhkr) = kdf_rk(&self.rk, &dh(&self.dhs_sec, &their_dh)?);
        self.rk = rk;
        self.ckr = Some(ckr);
        self.nhkr = nhkr;
        let (sec, public) = gen_keypair();
        self.dhs_sec = sec;
        self.dhs_pub = public;
        let (rk, cks, nhks) = kdf_rk(&self.rk, &dh(&self.dhs_sec, &their_dh)?);
        self.rk = rk;
        self.cks = Some(cks);
        self.nhks = nhks;
        Some(())
    }
}
