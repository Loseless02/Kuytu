//! Chat rooms: many people talking at once, joined with a room code.
//!
//! Unlike groups, nobody needs to be paired with anybody: whoever has the
//! code is in the room. The code holds a random room secret. Every message is
//! a 1024-byte envelope sealed under that secret, indistinguishable from all
//! other envelopes, carried by every transport:
//!   - LAN, files, shared folders, text: members re-broadcast what they
//!     receive for a while, so messages hop across devices (a small mesh);
//!   - mixnet: posted anonymously through three mixes to a "board" on one
//!     relay; members read it with encrypted fixed-size requests. The relay
//!     sees a random board id and envelopes, never names or text.
//!
//! Trade-offs (also in the README): everyone with the code can read and
//! write, nicknames are not authenticated, and there is no forward secrecy
//! inside a room: whoever gets the code later can read what is still stored.

use crate::crypto::{self, Key32, hkdf3, open, seal};
use crate::envelope::ENVELOPE_LEN;
use crate::mix::NodeDesc;
use crate::pairing::{decode_code, encode_code};
use crate::{App, Chat, Seen, fmt_time, now, sanitize};
use serde::{Deserialize, Serialize};

const KIND_ROOM: u8 = b'R';
const AD: &[u8] = b"kuytu/v1/room";
const PT_LEN: usize = ENVELOPE_LEN - 24 - 16;
const HEAD: usize = 1 + 16 + 8 + 4 + 1 + NICK_BYTES + 2;
pub const MAX_TEXT: usize = PT_LEN - HEAD;
const NICK_BYTES: usize = 24;
/// Members pass on received room envelopes for this long (LAN, files, folders).
const GOSSIP_TTL: i64 = 3600;
/// Bounds what room traffic can add to the profile (~1 KiB each).
const GOSSIP_MAX: usize = 256;
pub const ROOM_CONTACT: [u8; 8] = [0xff; 8];
const ACTIVE_WINDOW: i64 = 15 * 60;

const M_TEXT: u8 = 1;
const M_JOIN: u8 = 2;
const M_LEAVE: u8 = 3;

#[derive(Serialize, Deserialize)]
pub struct Room {
    pub name: String,
    secret: Key32,
    /// Relay holding the room board, if the room uses the mixnet.
    pub board: Option<NodeDesc>,
    pub history: Vec<RMsg>,
    pub timer: Option<i64>,
    /// Shown after my nickname so same-named members can be told apart.
    my_tag: [u8; 4],
    /// How far I have read the board.
    pub cursor: u64,
}

#[derive(Serialize, Deserialize)]
pub struct RMsg {
    pub nick: String,
    pub tag: [u8; 4],
    pub text: String,
    pub ts: i64,
    pub out: bool,
    /// 1 text, 2 joined, 3 left.
    pub kind: u8,
}

/// A room envelope waiting to be carried (mine, or one I pass on).
#[derive(Serialize, Deserialize)]
pub struct RoomOut {
    pub env: Vec<u8>,
    pub expires: i64,
    /// Board to post to through the mixnet; None once posted (or for passed-on ones).
    pub post: Option<(NodeDesc, [u8; 32])>,
}

impl Room {
    fn keys(&self) -> (Key32, [u8; 32]) {
        let (enc, board, _) = hkdf3(b"", &self.secret.0, b"kuytu/v1/room-keys");
        (enc, board.0)
    }

    /// Stable id: the board id (random-looking, derived from the secret).
    pub fn id(&self) -> [u8; 32] {
        self.keys().1
    }

    pub fn code(&self) -> String {
        let mut body = vec![KIND_ROOM];
        body.extend_from_slice(&self.secret.0);
        if let Some(b) = &self.board {
            body.extend_from_slice(&b.to_bytes());
        }
        encode_code(&body)
    }
}

fn tag_hex(t: &[u8; 4]) -> String {
    data_encoding::HEXLOWER.encode(&t[..2])
}

fn clean_nick(raw: &str) -> String {
    let s: String = sanitize(raw).chars().filter(|c| !c.is_whitespace() && *c != '\u{fffd}').collect();
    let mut end = s.len().min(NICK_BYTES);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 { "anon".into() } else { s[..end].to_string() }
}

struct Decoded {
    kind: u8,
    tag: [u8; 4],
    nick: String,
    text: String,
}

fn encode(kind: u8, tag: [u8; 4], nick: &str, text: &str) -> Vec<u8> {
    let mut pt = vec![0u8; PT_LEN];
    crypto::fill_random(&mut pt);
    pt[0] = kind;
    pt[1..17].copy_from_slice(&crypto::random_bytes::<16>());
    pt[17..25].copy_from_slice(&now().to_le_bytes());
    pt[25..29].copy_from_slice(&tag);
    let nick = nick.as_bytes();
    pt[29] = nick.len() as u8;
    pt[30..30 + NICK_BYTES].fill(0);
    pt[30..30 + nick.len()].copy_from_slice(nick);
    let t = text.as_bytes();
    pt[HEAD - 2..HEAD].copy_from_slice(&(t.len() as u16).to_le_bytes());
    pt[HEAD..HEAD + t.len()].copy_from_slice(t);
    pt
}

fn decode(pt: &[u8]) -> Option<Decoded> {
    if pt.len() != PT_LEN || !(1..=3).contains(&pt[0]) {
        return None;
    }
    let nlen = (pt[29] as usize).min(NICK_BYTES);
    let tlen = u16::from_le_bytes([pt[HEAD - 2], pt[HEAD - 1]]) as usize;
    if tlen > MAX_TEXT {
        return None;
    }
    Some(Decoded {
        kind: pt[0],
        tag: pt[25..29].try_into().ok()?,
        nick: clean_nick(&String::from_utf8_lossy(&pt[30..30 + nlen])),
        text: String::from_utf8_lossy(&pt[HEAD..HEAD + tlen]).into_owned(),
    })
}

impl App {
    pub(crate) fn room_by_name(&self, name: &str) -> Option<usize> {
        let name = name.trim_start_matches('~');
        self.state.rooms.iter().position(|r| r.name.eq_ignore_ascii_case(name))
    }

    fn nick(&self) -> String {
        clean_nick(self.state.nick.as_deref().unwrap_or("anon"))
    }

    fn room_send(&mut self, ri: usize, kind: u8, text: &str) {
        let r = &self.state.rooms[ri];
        let (key, board_id) = r.keys();
        let env = seal(&key, AD, &encode(kind, r.my_tag, &self.nick(), text));
        debug_assert_eq!(env.len(), ENVELOPE_LEN);
        // My own copy will come back from the board or a peer: mark it seen.
        let hash = crypto::sha256(&[&env]);
        self.state.seen.push(Seen { hash, contact: ROOM_CONTACT, msgid: [0; 16], kind: 0, at: now() });
        let post = r.board.clone().map(|b| (b, board_id));
        self.state.room_out.push(RoomOut { env, expires: now() + GOSSIP_TTL, post });
    }

    pub(crate) fn send_room_text(&mut self, ri: usize, text: &str) {
        for part in crate::envelope::split_text_max(text, MAX_TEXT) {
            self.room_send(ri, M_TEXT, &part);
            let tag = self.state.rooms[ri].my_tag;
            let nick = self.nick();
            self.state.rooms[ri].history.push(RMsg { nick, tag, text: part, ts: now(), out: true, kind: M_TEXT });
        }
        self.save();
        self.sync();
    }

    /// Try every room key on an envelope. True if it belonged to a room.
    pub(crate) fn receive_room(&mut self, env: &[u8], hash: [u8; 32]) -> bool {
        for ri in 0..self.state.rooms.len() {
            let (key, _) = self.state.rooms[ri].keys();
            let Some(pt) = open(&key, AD, env) else { continue };
            let Some(m) = decode(&pt) else { continue };
            self.state.seen.push(Seen { hash, contact: ROOM_CONTACT, msgid: [0; 16], kind: 0, at: now() });
            if self.state.room_out.len() < GOSSIP_MAX {
                self.state.room_out.push(RoomOut { env: env.to_vec(), expires: now() + GOSSIP_TTL, post: None });
            }
            let ts = now();
            let id = self.state.rooms[ri].id();
            let bell = if m.kind == M_TEXT { self.mark_unread(Chat::Room(id)) } else { "" };
            let rname = sanitize(&self.state.rooms[ri].name);
            let who = format!("{}#{}", m.nick, tag_hex(&m.tag));
            match m.kind {
                M_TEXT => println!("\r{}{}", crate::style::chat_line(&fmt_time(ts), Some(crate::style::room_tag(&rname)), &who, false, &sanitize(&m.text)), bell),
                M_JOIN => crate::style::note(&format!("~{rname}: {who} odaya katıldı")),
                _ => crate::style::note(&format!("~{rname}: {who} odadan ayrıldı")),
            }
            self.state.rooms[ri].history.push(RMsg { nick: m.nick, tag: m.tag, text: m.text, ts, out: false, kind: m.kind });
            return true;
        }
        false
    }

    // ---------- commands ----------

    pub(crate) fn cmd_room_new(&mut self, args: &[&str]) {
        let Some(name) = args.first() else { return println!("Kullanım: /oda-yap <isim>") };
        let name = name.trim_start_matches('~');
        if name.is_empty() || name.chars().count() > 32 {
            return crate::style::err(&format!("oda adı 1-32 karakter olmalı"));
        }
        if self.room_by_name(name).is_some() {
            return crate::style::err(&format!("'{name}' adında bir oda zaten var"));
        }
        let room = Room {
            name: name.to_string(),
            secret: Key32(crypto::random_bytes()),
            board: self.state.provider.clone(),
            history: Vec::new(),
            timer: None,
            my_tag: crypto::random_bytes(),
            cursor: 0,
        };
        let code = room.code();
        let mixnet = room.board.is_some();
        self.select(Chat::Room(room.id()));
        self.state.rooms.push(room);
        self.save();
        println!("~{name} kuruldu ve seçildi. {} (katılacaklara ver, /oda-katil ile girecekler):\n{}", crate::style::bold("Oda kodu"), crate::style::code(&code));
        println!("Kodu alan herkes odayı okuyup yazabilir: kodu yalnızca güvendiğin kanaldan ver.");
        if mixnet {
            println!("Oda panosu posta kutunun relay'inde; mesajlar mixnet üzerinden de taşınır.");
        } else {
            println!("Posta kutun yok: oda yerel ağ, ortak klasör, dosya ve metinle çalışır. Mixnet için önce /kutu.");
        }
        println!("Takma adın: {}  (değiştirmek için /takma <ad>)", self.nick());
    }

    pub(crate) fn cmd_room_join(&mut self, args: &[&str]) {
        let [code @ .., name] = args else { return println!("Kullanım: /oda-katil <kod> <isim>") };
        if code.is_empty() {
            return println!("Kullanım: /oda-katil <kod> <isim>");
        }
        let name = name.trim_start_matches('~');
        if name.is_empty() || name.chars().count() > 32 {
            return crate::style::err(&format!("oda adı 1-32 karakter olmalı"));
        }
        if self.room_by_name(name).is_some() {
            return crate::style::err(&format!("'{name}' adında bir oda zaten var"));
        }
        let body = match decode_code(&code.join(""), KIND_ROOM, &[33, 33 + 64]) {
            Ok(b) => b,
            Err(e) => return crate::style::err(&format!("{e}")),
        };
        let room = Room {
            name: name.to_string(),
            secret: Key32(body[1..33].try_into().unwrap()),
            board: body.get(33..).filter(|b| !b.is_empty()).and_then(NodeDesc::from_bytes),
            history: Vec::new(),
            timer: None,
            my_tag: crypto::random_bytes(),
            cursor: 0,
        };
        if self.state.rooms.iter().any(|r| r.id() == room.id()) {
            return println!("Bu odaya zaten katılmışsın.");
        }
        if let Some(b) = &room.board
            && !self.state.nodes.contains(b)
        {
            self.state.nodes.push(b.clone());
        }
        let mixnet = room.board.is_some();
        self.select(Chat::Room(room.id()));
        self.state.rooms.push(room);
        let ri = self.state.rooms.len() - 1;
        self.room_send(ri, M_JOIN, "");
        self.save();
        self.sync();
        println!("~{name} odasına katıldın ve seçildi. Takma adın: {} (/takma ile değiştir).", self.nick());
        if mixnet {
            println!("Oda panosu mixnet'te; önceki mesajlar da gelecek.");
            if self.state.nodes.len() < 3 {
                println!("Not: mixnet için en az 3 düğüm iyi olur (/dugum).");
            }
        }
    }

    pub(crate) fn cmd_room_select(&mut self, args: &[&str]) {
        let Some(name) = args.first() else { return println!("Kullanım: /oda <isim>") };
        let Some(ri) = self.room_by_name(name) else { return crate::style::err(&format!("'{name}' odası yok")) };
        self.select(Chat::Room(self.state.rooms[ri].id()));
        self.cmd_history(&["15"]);
    }

    pub(crate) fn cmd_rooms(&self) {
        if self.state.rooms.is_empty() {
            return println!("Oda yok. /oda-yap <isim> ile kur ya da /oda-katil <kod> <isim> ile katıl.");
        }
        for r in &self.state.rooms {
            println!(
                "  ~{:<19} {}{}",
                sanitize(&r.name),
                if r.board.is_some() { "mixnet panosu + yerel yollar" } else { "yerel yollar (LAN/klasör/dosya/metin)" },
                self.unread_of(Chat::Room(r.id()))
            );
        }
    }

    pub(crate) fn cmd_room_code(&self, args: &[&str]) {
        let ri = match args.first() {
            Some(n) => self.room_by_name(n),
            None => self.cur_room(),
        };
        let Some(ri) = ri else { return println!("Kullanım: /oda-kod <oda>") };
        println!("~{} oda kodu:\n{}", self.state.rooms[ri].name, crate::style::code(&self.state.rooms[ri].code()));
    }

    pub(crate) fn cmd_room_leave(&mut self, args: &[&str]) {
        let Some(name) = args.first() else { return println!("Kullanım: /oda-ayril <oda>") };
        let Some(ri) = self.room_by_name(name) else { return crate::style::err(&format!("'{name}' odası yok")) };
        self.room_send(ri, M_LEAVE, "");
        let r = self.state.rooms.remove(ri);
        if self.current == Some(Chat::Room(r.id())) {
            self.current = None;
        }
        self.save();
        self.sync();
        println!("~{} odasından ayrıldın; anahtarı bu cihazdan silindi.", r.name);
    }

    pub(crate) fn cmd_nick(&mut self, args: &[&str]) {
        let Some(n) = args.first() else { return println!("Takma adın: {}  (değiştir: /takma <ad>)", self.nick()) };
        self.state.nick = Some(clean_nick(n));
        self.save();
        println!("Takma adın artık {} (odalarda görünür; kişiler ve gruplar kendi verdikleri adı kullanır).", self.nick());
    }

    pub(crate) fn cmd_who(&self, args: &[&str]) {
        let ri = match args.first() {
            Some(n) => self.room_by_name(n),
            None => self.cur_room(),
        };
        let Some(ri) = ri else { return println!("Kullanım: /kimler <oda>") };
        let r = &self.state.rooms[ri];
        let t = now();
        let mut active: Vec<(String, i64)> = Vec::new();
        let mut left: Vec<String> = Vec::new();
        for m in r.history.iter().rev().filter(|m| !m.out) {
            let who = format!("{}#{}", m.nick, tag_hex(&m.tag));
            if active.iter().any(|a| a.0 == who) || left.contains(&who) {
                continue;
            }
            if m.kind == M_LEAVE {
                left.push(who);
            } else if t - m.ts <= ACTIVE_WINDOW {
                active.push((who, m.ts));
            }
        }
        println!("  {}#{} (sen)", self.nick(), tag_hex(&r.my_tag));
        for (who, ts) in &active {
            println!("  {who}  son: {}", fmt_time(*ts));
        }
        if active.is_empty() {
            println!("  (son 15 dakikada başka kimse yazmadı)");
        }
    }

    pub(crate) fn room_history(&self, ri: usize, n: usize) {
        let r = &self.state.rooms[ri];
        if r.history.is_empty() {
            return println!("(geçmiş boş)");
        }
        for m in r.history.iter().rev().take(n).rev() {
            let who = if m.out { "ben".to_string() } else { format!("{}#{}", m.nick, tag_hex(&m.tag)) };
            match m.kind {
                M_TEXT => println!("{}", crate::style::chat_line(&fmt_time(m.ts), None, &who, m.out, &sanitize(&m.text))),
                M_JOIN => println!("{}", crate::style::dim(&format!("[{}] • {who} katıldı", fmt_time(m.ts)))),
                _ => println!("{}", crate::style::dim(&format!("[{}] • {who} ayrıldı", fmt_time(m.ts)))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room() -> Room {
        Room { name: "x".into(), secret: Key32(crypto::random_bytes()), board: None, history: Vec::new(), timer: None, my_tag: [1, 2, 3, 4], cursor: 0 }
    }

    #[test]
    fn room_envelopes_roundtrip_and_stay_private() {
        let (a, b) = (room(), room());
        let (ka, _) = a.keys();
        let env = seal(&ka, AD, &encode(M_TEXT, a.my_tag, "ayşe\u{202e}", "merhaba oda"));
        assert_eq!(env.len(), ENVELOPE_LEN);
        let m = decode(&open(&ka, AD, &env).unwrap()).unwrap();
        assert_eq!((m.kind, m.text.as_str(), m.tag), (M_TEXT, "merhaba oda", [1, 2, 3, 4]));
        assert_eq!(m.nick, "ayşe", "bidi override stripped from nickname");
        assert!(open(&b.keys().0, AD, &env).is_none(), "another room's key must not open it");
        // Code round trip keeps the secret; board id differs per room.
        let body = decode_code(&a.code(), KIND_ROOM, &[33, 97]).unwrap();
        assert_eq!(&body[1..33], &a.secret.0);
        assert_ne!(a.id(), b.id());
        let long = "ğ".repeat(MAX_TEXT); // longer than fits in bytes: split_text_max handles it
        assert!(crate::envelope::split_text_max(&long, MAX_TEXT).iter().all(|p| p.len() <= MAX_TEXT));
    }

    #[test]
    fn board_read_is_encrypted_and_fixed_size() {
        let node_sec = Key32(crypto::random_bytes());
        let node_pub = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(node_sec.0)).to_bytes();
        let node = NodeDesc { addr: "127.0.0.1:1".parse().unwrap(), key: node_pub };
        let (frame, resp) = crate::mix::board_request(&node, &[7; 32], 42).unwrap();
        assert_eq!(frame.len(), 1 + crate::mix::BOARD_REQ_LEN);
        assert!(!frame.windows(32).any(|w| w == [7; 32]), "board id must not be visible");
        let (board, since, rkey) = crate::mix::board_open(&node_sec, &node_pub, &frame[1..]).unwrap();
        assert_eq!((board, since), ([7; 32], 42));
        let envs = vec![crate::envelope::decoy(); 2];
        let r = crate::mix::board_seal(&rkey, &envs, 50, 3);
        assert_eq!(r.len(), crate::mix::BOARD_RESP_LEN);
        assert_eq!(crate::mix::board_unseal(&resp, &r).unwrap(), (envs, 50, 3));
    }
}
