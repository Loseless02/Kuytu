//! Fixed-size envelopes. Every envelope is exactly ENVELOPE_LEN bytes of
//! what looks like random data: no version byte, no recipient, no length.
//! Message kind, id, time and text live only inside the encryption.

use crate::crypto::fill_random;
use crate::ratchet::sealed_len;

pub const ENVELOPE_LEN: usize = 1024;
pub const PLAINTEXT_LEN: usize = 904;
const _: () = assert!(sealed_len(PLAINTEXT_LEN) == ENVELOPE_LEN);
const HEAD: usize = 1 + 16 + 8 + 2;
pub const MAX_DATA: usize = PLAINTEXT_LEN - HEAD;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Text = 1,
    Ack = 2,
    WipeRequest = 3,
    Hello = 4,
    /// Where to reach me through the mixnet: provider (64) + mailbox id (32).
    Route = 5,
    /// Group member list, from the group's admin.
    GroupState = 6,
    GroupText = 7,
    /// A pairing code relayed by the admin between two members.
    GroupIntro = 8,
    GroupLeave = 9,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
        Some(match b {
            1 => Kind::Text,
            2 => Kind::Ack,
            3 => Kind::WipeRequest,
            4 => Kind::Hello,
            5 => Kind::Route,
            6 => Kind::GroupState,
            7 => Kind::GroupText,
            8 => Kind::GroupIntro,
            9 => Kind::GroupLeave,
            _ => return None,
        })
    }
}

#[derive(Debug)]
pub struct Payload {
    pub kind: Kind,
    pub msgid: [u8; 16],
    pub ts: i64,
    pub data: Vec<u8>,
}

impl Payload {
    pub fn encode(&self) -> Vec<u8> {
        assert!(self.data.len() <= MAX_DATA);
        let mut out = vec![0u8; PLAINTEXT_LEN];
        out[0] = self.kind as u8;
        out[1..17].copy_from_slice(&self.msgid);
        out[17..25].copy_from_slice(&self.ts.to_le_bytes());
        out[25..27].copy_from_slice(&(self.data.len() as u16).to_le_bytes());
        out[HEAD..HEAD + self.data.len()].copy_from_slice(&self.data);
        fill_random(&mut out[HEAD + self.data.len()..]);
        out
    }

    pub fn decode(b: &[u8]) -> Option<Payload> {
        if b.len() != PLAINTEXT_LEN {
            return None;
        }
        let kind = Kind::from_u8(b[0])?;
        let len = u16::from_le_bytes([b[25], b[26]]) as usize;
        if len > MAX_DATA {
            return None;
        }
        Some(Payload {
            kind,
            msgid: b[1..17].try_into().ok()?,
            ts: i64::from_le_bytes(b[17..25].try_into().ok()?),
            data: b[HEAD..HEAD + len].to_vec(),
        })
    }
}

/// Random bytes indistinguishable from a real envelope (cover traffic, decoys).
pub fn decoy() -> Vec<u8> {
    let mut v = vec![0u8; ENVELOPE_LEN];
    fill_random(&mut v);
    v
}

/// Split text into pieces that each fit one envelope, on char boundaries.
pub fn split_text(text: &str) -> Vec<String> {
    split_text_max(text, MAX_DATA)
}

pub fn split_text_max(text: &str, max: usize) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if cur.len() + ch.len_utf8() > max {
            parts.push(std::mem::take(&mut cur));
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}
