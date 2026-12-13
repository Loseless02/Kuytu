mod carry;
mod crypto;
mod envelope;
mod groups;
mod mix;
mod net;
mod pairing;
mod ratchet;
mod relay;
mod rooms;
mod store;
mod style;
mod update;
mod ui;
#[cfg(test)]
mod tests;

use chrono::{Local, TimeZone, Utc};
use envelope::{ENVELOPE_LEN, Kind, Payload};
use mix::NodeDesc;
use rand::Rng;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use pairing::{PendingInvite, Session};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{IsTerminal, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};
use store::{OpenResult, Vault};
use zeroize::Zeroizing;

pub enum Event {
    Line(String),
    Eof,
    Incoming { envs: Vec<Vec<u8>>, from: Option<SocketAddr> },
    Peer(SocketAddr),
    Tick,
    MixTick,
    /// Envelopes read from a room board, and the new read position.
    Board { board: [u8; 32], envs: Vec<Vec<u8>>, cursor: u64 },
}

const ACK_TTL: i64 = 3600;
const INVITE_TTL: i64 = 7 * 24 * 3600;
const SEEN_MAX: usize = 20_000;
const PEER_TTL: Duration = Duration::from_secs(30);
const FAILED_TTL: Duration = Duration::from_secs(60);
const FAILED_MAX: usize = 50_000;
pub(crate) const TICK: Duration = Duration::from_secs(3);
/// Resend an unacknowledged message through the mixnet after this long.
const MIX_RETRY: i64 = 30;
const MIX_QUEUE_MAX: usize = 64;
const LOOP_COVER_SHARE: f64 = 0.2;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Chat {
    Contact([u8; 8]),
    Group([u8; 16]),
    Room([u8; 32]),
}

#[derive(Serialize, Deserialize)]
struct State {
    contacts: Vec<Contact>,
    invites: Vec<PendingInvite>,
    outbox: Vec<OutItem>,
    seen: Vec<Seen>,
    /// Mix nodes this client routes through.
    #[serde(default)]
    nodes: Vec<NodeDesc>,
    /// The relay that holds my mailboxes.
    #[serde(default)]
    provider: Option<NodeDesc>,
    #[serde(default)]
    groups: Vec<groups::Group>,
    #[serde(default)]
    rooms: Vec<rooms::Room>,
    /// Room envelopes being carried (mine and passed-on ones).
    #[serde(default)]
    room_out: Vec<rooms::RoomOut>,
    /// Nickname shown in rooms.
    #[serde(default)]
    nick: Option<String>,
    /// Shared folder used as a dead drop.
    #[serde(default)]
    folder: Option<PathBuf>,
    /// Random name of my file in the shared folder.
    #[serde(default = "random8")]
    drop_id: [u8; 8],
    #[serde(default = "yes")]
    bell: bool,
}

fn random8() -> [u8; 8] {
    crypto::random_bytes()
}

fn yes() -> bool {
    true
}

impl Default for State {
    fn default() -> State {
        State {
            contacts: Vec::new(),
            invites: Vec::new(),
            outbox: Vec::new(),
            seen: Vec::new(),
            nodes: Vec::new(),
            provider: None,
            groups: Vec::new(),
            rooms: Vec::new(),
            room_out: Vec::new(),
            nick: None,
            folder: None,
            drop_id: random8(),
            bell: true,
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct PeerRoute {
    provider: NodeDesc,
    mailbox: [u8; 32],
}

fn random32() -> [u8; 32] {
    crypto::random_bytes()
}

#[derive(Serialize, Deserialize)]
struct Contact {
    id: [u8; 8],
    name: String,
    session: Session,
    history: Vec<Msg>,
    timer: Option<i64>,
    verified: bool,
    /// My mailbox id for this contact only: two contacts never share one.
    #[serde(default = "random32")]
    my_mailbox: [u8; 32],
    /// Where this contact receives mixnet mail.
    #[serde(default)]
    peer_route: Option<PeerRoute>,
    /// Which provider of mine this contact already knows.
    #[serde(default)]
    route_shared: Option<NodeDesc>,
    /// Set when this contact was paired automatically for a group.
    #[serde(default)]
    via_group: Option<[u8; 16]>,
}

#[derive(Serialize, Deserialize)]
struct Msg {
    out: bool,
    text: String,
    ts: i64,
    msgid: [u8; 16],
    delivered: bool,
}

#[derive(Serialize, Deserialize)]
struct OutItem {
    contact: [u8; 8],
    msgid: [u8; 16],
    /// For acks: the message being acknowledged.
    ack_of: Option<[u8; 16]>,
    env: Vec<u8>,
    expires: Option<i64>,
    /// Last time this went out through the mixnet.
    #[serde(default)]
    last_mix: Option<i64>,
}

#[derive(Serialize, Deserialize)]
struct Seen {
    hash: [u8; 32],
    contact: [u8; 8],
    msgid: [u8; 16],
    kind: u8,
    at: i64,
}

struct Args {
    profile: PathBuf,
    port: u16,
    lan: bool,
    peers: Vec<String>,
    mix_rate: Duration,
    hop_delay: Duration,
    socks: Option<SocketAddr>,
}

enum Pending {
    DestroyProfile,
    /// Pasted text-armor lines decoded so far.
    TextImport(Vec<Vec<u8>>),
}

struct App {
    state: State,
    vault: Option<Vault>,
    current: Option<Chat>,
    lan_peers: HashMap<SocketAddr, Instant>,
    manual_peers: HashSet<SocketAddr>,
    my_port: u16,
    failed: HashMap<[u8; 32], Instant>,
    pending: Option<Pending>,
    quit: bool,
    /// Set by /guncelle kur: start the new exe after saving.
    restart: bool,
    mix_queue: VecDeque<(SocketAddr, Vec<u8>)>,
    hop_delay: Duration,
    tx: Sender<Event>,
    profile: PathBuf,
    unread: HashMap<Chat, usize>,
    folder_seen: HashMap<PathBuf, std::time::SystemTime>,
    last_drop: Option<[u8; 32]>,
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn fmt_time(ts: i64) -> String {
    match Local.timestamp_opt(ts, 0).single() {
        Some(t) => t.format("%d.%m %H:%M").to_string(),
        None => "?".into(),
    }
}

/// Text from a peer is never trusted with the terminal: control characters,
/// ANSI escapes and bidi overrides could rewrite the screen or fake messages.
pub(crate) fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            let bad = (cp < 0x20 && c != '\t')
                || (0x7f..=0x9f).contains(&cp)
                || (0x202a..=0x202e).contains(&cp)
                || (0x2066..=0x2069).contains(&cp)
                || cp == 0x200e
                || cp == 0x200f
                || cp == 0x061c;
            if bad { '\u{fffd}' } else { c }
        })
        .collect()
}

fn parse_duration(s: &str) -> Option<i64> {
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: i64 = num.parse().ok()?;
    let mul = match unit {
        "s" | "sn" => 1,
        "m" | "dk" => 60,
        "h" | "sa" => 3600,
        "d" | "g" => 86400,
        _ => return None,
    };
    (n > 0).then_some(n * mul)
}

fn fmt_duration(s: i64) -> String {
    if s % 86400 == 0 {
        format!("{} gün", s / 86400)
    } else if s % 3600 == 0 {
        format!("{} saat", s / 3600)
    } else if s % 60 == 0 {
        format!("{} dakika", s / 60)
    } else {
        format!("{s} saniye")
    }
}

impl App {
    fn prompt(&self) {
        let name = match (self.cur_contact(), self.cur_group(), self.cur_room()) {
            (Some(ci), _, _) => self.state.contacts[ci].name.clone(),
            (_, Some(gi), _) => format!("#{}", self.state.groups[gi].name),
            (_, _, Some(ri)) => format!("~{}", self.state.rooms[ri].name),
            _ => String::new(),
        };
        let name = match (self.cur_contact(), self.cur_group(), self.cur_room()) {
            (Some(_), _, _) => style::green(&name),
            (_, Some(_), _) => style::blue(&name),
            (_, _, Some(_)) => style::magenta(&name),
            _ => name,
        };
        let unread = self.unread_total();
        let badge = if unread > 0 { style::yellow(&format!(" ({unread} yeni)")) } else { String::new() };
        let sep = if self.current.is_some() { style::dim(":") } else { String::new() };
        print!("{}{}{}{}{} ", style::cyan("kuytu"), sep, style::bold(&name), badge, style::bold(">"));
        let _ = std::io::stdout().flush();
    }

    fn contact(&self, id: [u8; 8]) -> Option<usize> {
        self.state.contacts.iter().position(|c| c.id == id)
    }

    fn cur_contact(&self) -> Option<usize> {
        match self.current? {
            Chat::Contact(id) => self.contact(id),
            _ => None,
        }
    }

    fn cur_group(&self) -> Option<usize> {
        match self.current? {
            Chat::Group(id) => self.state.groups.iter().position(|g| g.id == id),
            _ => None,
        }
    }

    fn cur_room(&self) -> Option<usize> {
        match self.current? {
            Chat::Room(id) => self.state.rooms.iter().position(|r| r.id() == id),
            _ => None,
        }
    }

    /// Open a chat: remember it and clear its unread count.
    fn select(&mut self, chat: Chat) {
        self.current = Some(chat);
        self.unread.remove(&chat);
    }

    /// A fresh mailbox id, and the route to it for a pairing code (if I have a provider).
    fn new_route(&self) -> ([u8; 32], Option<[u8; pairing::ROUTE_LEN]>) {
        let my_mailbox = random32();
        let route = self.state.provider.as_ref().map(|p| {
            let mut r = [0u8; pairing::ROUTE_LEN];
            r[..64].copy_from_slice(&p.to_bytes());
            r[64..].copy_from_slice(&my_mailbox);
            r
        });
        (my_mailbox, route)
    }

    fn contact_by_name(&self, name: &str) -> Option<usize> {
        self.state.contacts.iter().position(|c| c.name.eq_ignore_ascii_case(name))
    }

    fn save(&self) {
        let Some(v) = &self.vault else { return };
        let json = Zeroizing::new(serde_json::to_vec(&self.state).expect("state serializes"));
        if let Err(e) = v.save(&json) {
            crate::style::err(&format!("profil kaydedilemedi: {e}"));
        }
    }

    fn check_name(&self, name: &str) -> Result<(), String> {
        if name.is_empty() || name.chars().count() > 32 || name.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err("isim 1-32 karakter olmalı, boşluk içermemeli".into());
        }
        if name.starts_with('/') {
            return Err("isim '/' ile başlayamaz".into());
        }
        if self.contact_by_name(name).is_some() {
            return Err(format!("'{name}' adında bir kişi zaten var"));
        }
        Ok(())
    }

    // ---------- sending ----------

    fn queue(&mut self, ci: usize, kind: Kind, data: Vec<u8>, ack_of: Option<[u8; 16]>) -> Option<[u8; 16]> {
        let msgid: [u8; 16] = crypto::random_bytes();
        let payload = Payload { kind, msgid, ts: now(), data };
        let c = &mut self.state.contacts[ci];
        let ad = c.session.ad.clone();
        let env = c.session.ratchet.encrypt(&payload.encode(), &ad)?;
        debug_assert_eq!(env.len(), ENVELOPE_LEN);
        let expires = (kind == Kind::Ack).then(|| now() + ACK_TTL);
        let contact = c.id;
        self.state.outbox.push(OutItem { contact, msgid, ack_of, env, expires, last_mix: None });
        Some(msgid)
    }

    fn send_text(&mut self, text: &str) {
        if let Some(gi) = self.cur_group() {
            return self.send_group_text(gi, text);
        }
        if let Some(ri) = self.cur_room() {
            return self.send_room_text(ri, text);
        }
        let Some(ci) = self.cur_contact() else {
            println!("Önce bir sohbet seç: /sohbet <isim>, /grup <isim> ya da /oda <isim>  (yardım: /yardim)");
            return;
        };
        if !self.state.contacts[ci].session.ratchet.can_send() {
            println!(
                "{} henüz ilk mesajı almadı. Davet eden tarafın programı açık olunca bağlantı kurulur, sonra yazabilirsin.",
                self.state.contacts[ci].name
            );
            return;
        }
        for part in envelope::split_text(text) {
            match self.queue(ci, Kind::Text, part.as_bytes().to_vec(), None) {
                Some(msgid) => {
                    self.state.contacts[ci].history.push(Msg { out: true, text: part, ts: now(), msgid, delivered: false })
                }
                None => crate::style::err(&format!("şifrelenemedi")),
            }
        }
        self.save();
        self.sync();
    }

    fn batch(&self) -> Vec<Vec<u8>> {
        let mut envs: Vec<Vec<u8>> =
            self.state.outbox.iter().map(|o| o.env.clone()).chain(self.state.room_out.iter().map(|r| r.env.clone())).collect();
        // Pad to a multiple of 4 (at least 4) so an observer can't count messages.
        let target = envs.len().div_ceil(4).max(1) * 4;
        while envs.len() < target {
            envs.push(envelope::decoy());
        }
        envs
    }

    fn sync(&mut self) {
        let cutoff = Instant::now() - PEER_TTL;
        self.lan_peers.retain(|_, seen| *seen > cutoff);
        let targets: HashSet<SocketAddr> = self.lan_peers.keys().chain(self.manual_peers.iter()).copied().collect();
        for to in targets {
            net::send_batch(to, self.my_port, self.batch());
        }
    }

    // ---------- receiving ----------

    fn receive(&mut self, envs: Vec<Vec<u8>>) -> usize {
        let mut got = 0;
        for env in envs {
            if env.len() == ENVELOPE_LEN && self.receive_one(&env) {
                got += 1;
            }
        }
        if got > 0 {
            self.save();
            self.sync();
        }
        got
    }

    fn receive_one(&mut self, env: &[u8]) -> bool {
        let hash = crypto::sha256(&[env]);
        if let Some(s) = self.state.seen.iter().find(|s| s.hash == hash) {
            // Duplicate: our ack may have been lost. Re-ack if none is pending.
            let (contact, msgid, kind) = (s.contact, s.msgid, s.kind);
            if kind == Kind::Ack as u8 || contact == rooms::ROOM_CONTACT {
                return false;
            }
            if let Some(o) = self.state.outbox.iter_mut().find(|o| o.ack_of == Some(msgid)) {
                o.last_mix = None; // send the pending ack through the mixnet again
                return false;
            }
            if let Some(ci) = self.contact(contact) {
                self.queue(ci, Kind::Ack, msgid.to_vec(), Some(msgid));
                return true;
            }
            return false;
        }
        if self.failed.get(&hash).is_some_and(|t| t.elapsed() < FAILED_TTL) {
            return false;
        }
        if self.receive_room(env, hash) {
            return true;
        }
        for ci in 0..self.state.contacts.len() {
            let c = &self.state.contacts[ci];
            let Some((ratchet, pt)) = c.session.ratchet.decrypt(env, &c.session.ad) else { continue };
            let Some(p) = Payload::decode(&pt) else { continue };
            self.state.contacts[ci].session.ratchet = ratchet;
            let contact = self.state.contacts[ci].id;
            self.state.seen.push(Seen { hash, contact, msgid: p.msgid, kind: p.kind as u8, at: now() });
            self.handle(ci, p);
            return true;
        }
        if self.failed.len() >= FAILED_MAX {
            self.failed.clear();
        }
        self.failed.insert(hash, Instant::now());
        false
    }

    fn handle(&mut self, ci: usize, p: Payload) {
        let name = sanitize(&self.state.contacts[ci].name);
        match p.kind {
            Kind::Text => {
                let text = String::from_utf8_lossy(&p.data).into_owned();
                // Local receive time, not the sender's claim: a forged future
                // timestamp would otherwise dodge the disappearing-message timer.
                let ts = now();
                let bell = self.mark_unread(Chat::Contact(self.state.contacts[ci].id));
                println!("\r{}{}", style::chat_line(&fmt_time(ts), None, &name, false, &sanitize(&text)), bell);
                self.state.contacts[ci].history.push(Msg { out: false, text, ts, msgid: p.msgid, delivered: true });
            }
            Kind::Ack => {
                if let Ok(id) = <[u8; 16]>::try_from(p.data.as_slice()) {
                    let cid = self.state.contacts[ci].id;
                    self.state.outbox.retain(|o| !(o.contact == cid && o.msgid == id));
                    if let Some(m) = self.state.contacts[ci].history.iter_mut().find(|m| m.msgid == id) {
                        m.delivered = true;
                    }
                }
                return;
            }
            Kind::Hello => crate::style::note(&format!("{name} ile bağlantı kuruldu. Artık yazabilirsin.")),
            Kind::Route => {
                let route = (p.data.len() == pairing::ROUTE_LEN)
                    .then(|| NodeDesc::from_bytes(&p.data[..64]).map(|n| (n, p.data[64..96].try_into().unwrap())))
                    .flatten();
                if let Some((provider, mailbox)) = route {
                    self.state.contacts[ci].peer_route = Some(PeerRoute { provider, mailbox });
                    crate::style::note(&format!("{name} mixnet üzerinden ulaşılabilir."));
                }
            }
            Kind::WipeRequest => {
                self.state.contacts[ci].history.clear();
                crate::style::note(&format!("{name} sohbet geçmişinin silinmesini istedi; bu cihazdaki geçmiş silindi."));
            }
            Kind::GroupState | Kind::GroupText | Kind::GroupIntro | Kind::GroupLeave => {
                // Ack first: handling may remove this contact (group ended).
                self.queue(ci, Kind::Ack, p.msgid.to_vec(), Some(p.msgid));
                self.handle_group(ci, p.kind, &p.data);
                return;
            }
        }
        self.queue(ci, Kind::Ack, p.msgid.to_vec(), Some(p.msgid));
    }

    // ---------- housekeeping ----------

    /// Returns true if something was printed (the prompt needs redrawing).
    fn tick(&mut self) -> bool {
        let t = now();
        let mut changed = false;
        let before = self.state.outbox.len();
        self.state.outbox.retain(|o| o.expires.is_none_or(|e| e > t));
        changed |= before != self.state.outbox.len();
        for c in &mut self.state.contacts {
            if let Some(ttl) = c.timer {
                let n = c.history.len();
                c.history.retain(|m| m.ts > t - ttl);
                changed |= n != c.history.len();
            }
        }
        for r in &mut self.state.rooms {
            if let Some(ttl) = r.timer {
                let n = r.history.len();
                r.history.retain(|m| m.ts > t - ttl);
                changed |= n != r.history.len();
            }
        }
        let n = self.state.room_out.len();
        self.state.room_out.retain(|r| r.expires > t);
        changed |= n != self.state.room_out.len();
        for g in &mut self.state.groups {
            if let Some(ttl) = g.timer {
                let n = g.history.len();
                g.history.retain(|m| m.ts > t - ttl);
                changed |= n != g.history.len();
            }
        }
        let n = self.state.invites.len();
        self.state.invites.retain(|i| i.created > t - INVITE_TTL);
        changed |= n != self.state.invites.len();
        if self.state.seen.len() > SEEN_MAX {
            let extra = self.state.seen.len() - SEEN_MAX;
            self.state.seen.drain(..extra);
            changed = true;
        }
        self.failed.retain(|_, at| at.elapsed() < FAILED_TTL);
        changed |= self.share_routes();
        changed |= self.retry_intros();
        changed |= self.flush_held();
        changed |= self.refill_mix();
        if changed {
            self.save();
        }
        self.sync();
        self.fetch();
        self.folder_exchange() > 0
    }

    // ---------- mixnet ----------

    fn route_bytes(&self, ci: usize) -> Option<[u8; pairing::ROUTE_LEN]> {
        let p = self.state.provider.as_ref()?;
        let mut r = [0u8; pairing::ROUTE_LEN];
        r[..64].copy_from_slice(&p.to_bytes());
        r[64..].copy_from_slice(&self.state.contacts[ci].my_mailbox);
        Some(r)
    }

    /// Tell every reachable contact where my mailbox is, once per provider.
    fn share_routes(&mut self) -> bool {
        let Some(provider) = self.state.provider.clone() else { return false };
        let mut changed = false;
        for ci in 0..self.state.contacts.len() {
            let c = &self.state.contacts[ci];
            if c.route_shared.as_ref() == Some(&provider) || !c.session.ratchet.can_send() {
                continue;
            }
            let Some(r) = self.route_bytes(ci) else { continue };
            if self.queue(ci, Kind::Route, r.to_vec(), None).is_some() {
                self.state.contacts[ci].route_shared = Some(provider.clone());
                changed = true;
            }
        }
        changed
    }

    fn pick_mixes(&self) -> Vec<NodeDesc> {
        let nodes = &self.state.nodes;
        if nodes.len() >= 3 {
            nodes.choose_multiple(&mut OsRng, 3).cloned().collect()
        } else {
            (0..3).filter_map(|_| nodes.choose(&mut OsRng).cloned()).collect()
        }
    }

    /// Wrap due outbox items in Sphinx packets for the constant-rate sender.
    fn refill_mix(&mut self) -> bool {
        if self.state.nodes.is_empty() {
            return false;
        }
        let t = now();
        let mut changed = false;
        // Room posts: one anonymous packet to the room's board.
        for i in 0..self.state.room_out.len() {
            if self.mix_queue.len() >= MIX_QUEUE_MAX {
                break;
            }
            let Some((board, id)) = self.state.room_out[i].post.clone() else { continue };
            let mixes = self.pick_mixes();
            if let Some(pkt) = mix::build(&mixes, &board, id, &self.state.room_out[i].env, self.hop_delay) {
                self.mix_queue.push_back(pkt);
                self.state.room_out[i].post = None;
                changed = true;
            }
        }
        for i in 0..self.state.outbox.len() {
            if self.mix_queue.len() >= MIX_QUEUE_MAX {
                break;
            }
            let o = &self.state.outbox[i];
            // Acks go once; a duplicate from the peer re-arms them.
            let due = match o.last_mix {
                None => true,
                Some(last) => o.ack_of.is_none() && t - last >= MIX_RETRY,
            };
            if !due {
                continue;
            }
            let Some(route) = self.contact(o.contact).and_then(|ci| self.state.contacts[ci].peer_route.clone()) else {
                continue;
            };
            let mixes = self.pick_mixes();
            if let Some(pkt) = mix::build(&mixes, &route.provider, route.mailbox, &o.env, self.hop_delay) {
                self.mix_queue.push_back(pkt);
                self.state.outbox[i].last_mix = Some(t);
                changed = true;
            }
        }
        changed
    }

    /// Fires at random (exponential) intervals: send one packet, real or cover.
    /// From outside, a busy and an idle client look the same.
    fn mix_tick(&mut self) {
        if self.state.nodes.is_empty() {
            return;
        }
        if let Some((to, pkt)) = self.mix_queue.pop_front() {
            return mix::send_packet(to, pkt);
        }
        let mixes = self.pick_mixes();
        let my_boxes: Vec<[u8; 32]> = self.state.contacts.iter().map(|c| c.my_mailbox).collect();
        let cover = match (&self.state.provider, my_boxes.choose(&mut OsRng)) {
            // Loop cover: comes back to my own mailbox, discarded on arrival.
            (Some(p), Some(b)) if OsRng.gen_bool(LOOP_COVER_SHARE) => mix::build(&mixes, p, *b, &envelope::decoy(), self.hop_delay),
            // Drop cover: discarded by a random last hop.
            _ => {
                let last = self.state.nodes.choose(&mut OsRng).unwrap().clone();
                mix::build(&mixes, &last, mix::DROP, &envelope::decoy(), self.hop_delay)
            }
        };
        if let Some((to, pkt)) = cover {
            mix::send_packet(to, pkt);
        }
    }

    /// Poll my provider on every tick, mail or not, with a fixed-size request.
    fn fetch(&self) {
        if let Some(p) = &self.state.provider {
            let ids: Vec<[u8; 32]> = self.state.contacts.iter().map(|c| c.my_mailbox).collect();
            for chunk in ids.chunks(mix::FETCH_IDS) {
                mix::fetch(p.clone(), chunk.to_vec(), self.tx.clone());
            }
        }
        for r in &self.state.rooms {
            if let Some(b) = &r.board {
                mix::fetch_board(b.clone(), r.id(), r.cursor, self.tx.clone());
            }
        }
    }

    // ---------- commands ----------

    fn command(&mut self, line: &str) {
        if let Some(Pending::TextImport(lines)) = self.pending.take() {
            self.pending = self.text_in_line(lines, line).map(Pending::TextImport);
            return;
        }
        if let Some(Pending::DestroyProfile) = self.pending.take() {
            if line == "EVET" {
                if let Some(v) = self.vault.take() {
                    match v.destroy() {
                        Ok(()) => println!("Profil yok edildi. Tüm kişiler, anahtarlar ve geçmiş silindi."),
                        Err(e) => crate::style::err(&format!("profil silinemedi: {e}")),
                    }
                }
                self.state = State::default();
                self.quit = true;
            } else {
                println!("Vazgeçildi.");
            }
            return;
        }
        let line = line.trim();
        if line.is_empty() {
            return;
        }
        if let Some(rest) = line.strip_prefix("//") {
            return self.send_text(&format!("/{rest}"));
        }
        if !line.starts_with('/') {
            return self.send_text(line);
        }
        let mut it = line[1..].split_whitespace();
        let cmd = it.next().unwrap_or("").to_lowercase();
        let args: Vec<&str> = it.collect();
        match cmd.as_str() {
            "yardim" | "help" | "?" => self.cmd_help(&args),
            "basla" | "start" => self.cmd_start(),
            "durum" | "status" => self.cmd_status(),
            "ara" | "search" => self.cmd_search(&args),
            "zil" | "bell" => self.cmd_bell(&args),
            "oda-yap" | "room-new" => self.cmd_room_new(&args),
            "oda-katil" | "room-join" => self.cmd_room_join(&args),
            "oda" | "room" => self.cmd_room_select(&args),
            "odalar" | "rooms" => self.cmd_rooms(),
            "oda-kod" | "room-code" => self.cmd_room_code(&args),
            "oda-ayril" | "room-leave" => self.cmd_room_leave(&args),
            "kimler" | "who" => self.cmd_who(&args),
            "takma" | "nick" => self.cmd_nick(&args),
            "klasor" | "folder" => self.cmd_folder(&args),
            "metin" | "text" => self.cmd_text_out(),
            "metin-al" | "text-in" => self.cmd_text_in(),
            "davet" | "invite" => self.cmd_invite(),
            "kabul" | "accept" => self.cmd_accept(&args),
            "onayla" | "confirm" => self.cmd_confirm(&args),
            "kisiler" | "contacts" => self.cmd_contacts(),
            "sohbet" | "chat" => self.cmd_chat(&args),
            "gecmis" | "history" => self.cmd_history(&args),
            "guvenlik" | "safety" => self.cmd_safety(&args),
            "dogrula" | "verify" => self.cmd_verify(&args),
            "guncelle" | "update" => self.cmd_update(&args),
            "sure" | "timer" => self.cmd_timer(&args),
            "sil" | "wipe" => self.cmd_wipe(&args),
            "kisi-sil" | "remove" => self.cmd_remove(&args),
            "esler" | "peers" => self.cmd_peers(),
            "baglan" | "connect" => self.cmd_connect(&args),
            "dugum" | "node" => self.cmd_node(&args),
            "dugumler" | "nodes" => self.cmd_nodes(),
            "dugum-sil" | "node-remove" => self.cmd_node_remove(&args),
            "kutu" | "mailbox" => self.cmd_mailbox(&args),
            "mixnet" => self.cmd_mixnet(),
            "grup-yap" | "group-new" => self.cmd_group_new(&args),
            "grup-ekle" | "group-add" => self.cmd_group_add(&args),
            "grup-cikar" | "group-kick" => self.cmd_group_kick(&args),
            "grup-ayril" | "group-leave" => self.cmd_group_leave(&args),
            "gruplar" | "groups" => self.cmd_groups(),
            "grup" | "group" => self.cmd_group_select(&args),
            "uyeler" | "members" => self.cmd_members(&args),
            "disa" | "export" => self.cmd_export(&args),
            "ice" | "import" => self.cmd_import(&args),
            "temizle" | "clear" => clear_screen(),
            "cikis" | "quit" | "exit" => {
                clear_screen();
                self.quit = true;
            }
            _ => println!("Bilinmeyen komut. /yardim yaz."),
        }
    }

    fn cmd_invite(&mut self) {
        let (inv, body) = pairing::create_invite(now());
        let code = pairing::encode_code(&body);
        self.state.invites.push(inv);
        self.save();
        println!("{} (karşı tarafa ver, o /kabul ile girecek):\n{}", style::bold("Davet kodu"), style::code(&code));
        println!("Kod sadece açık anahtar içerir; her kanaldan gönderilebilir. Eşleşmeden sonra");
        println!("güvenlik numarasını yüz yüze ya da sesli karşılaştırın (/guvenlik). 7 gün geçerli.");
    }

    fn cmd_accept(&mut self, args: &[&str]) {
        let [code @ .., name] = args else { return println!("Kullanım: /kabul <kod> <isim>") };
        if code.is_empty() {
            return println!("Kullanım: /kabul <kod> <isim>");
        }
        if let Err(e) = self.check_name(name) {
            return crate::style::err(&format!("{e}"));
        }
        let (my_mailbox, route) = self.new_route();
        match pairing::accept(&code.join(""), route) {
            Ok((session, code_b)) => {
                let id = crypto::random_bytes();
                let ci = self.add_contact(id, name, session);
                self.state.contacts[ci].my_mailbox = my_mailbox;
                self.state.contacts[ci].route_shared = self.state.provider.clone();
                self.save();
                println!("{} (davet edene ver, o /onayla ile girecek):\n{}", style::bold("Yanıt kodu"), style::code(&code_b));
                if route.is_some() {
                    println!("Kodun içinde posta kutun şifreli olarak var; ilk mesaj mixnet'ten gelebilir.");
                }
                println!("{name} eklendi. Davet eden onaylayınca ilk mesaj gelir, sonra yazabilirsin.");
            }
            Err(e) => crate::style::err(&format!("{e}")),
        }
    }

    fn cmd_confirm(&mut self, args: &[&str]) {
        let [code @ .., name] = args else { return println!("Kullanım: /onayla <kod> <isim>") };
        if code.is_empty() {
            return println!("Kullanım: /onayla <kod> <isim>");
        }
        if let Err(e) = self.check_name(name) {
            return crate::style::err(&format!("{e}"));
        }
        let code = match pairing::decode_code_b(&code.join("")) {
            Ok(b) => b,
            Err(e) => return crate::style::err(&format!("{e}")),
        };
        let found = self.state.invites.iter().position(|inv| pairing::b_matches(&code, inv));
        let Some(i) = found else {
            return crate::style::err(&format!("Bu yanıt kodu bekleyen davetlerinden hiçbirine ait değil (davetler 7 gün geçerli)."));
        };
        match pairing::confirm(&self.state.invites[i], &code) {
            Ok((session, route)) => {
                self.state.invites.remove(i);
                let id = crypto::random_bytes();
                let ci = self.add_contact(id, name, session);
                if let Some(r) = route
                    && let Some(provider) = NodeDesc::from_bytes(&r[..64])
                {
                    self.state.contacts[ci].peer_route = Some(PeerRoute { provider, mailbox: r[64..].try_into().unwrap() });
                }
                self.queue(ci, Kind::Hello, Vec::new(), None);
                self.select(Chat::Contact(id));
                self.save();
                self.sync();
                println!("{name} eklendi ve seçildi. Güvenlik numarasını karşılaştırın: /guvenlik");
            }
            Err(e) => crate::style::err(&format!("{e}")),
        }
    }

    fn add_contact(&mut self, id: [u8; 8], name: &str, session: Session) -> usize {
        self.state.contacts.push(Contact {
            id,
            name: name.into(),
            session,
            history: Vec::new(),
            timer: None,
            verified: false,
            my_mailbox: random32(),
            peer_route: None,
            route_shared: None,
            via_group: None,
        });
        self.save();
        self.state.contacts.len() - 1
    }

    fn cmd_contacts(&self) {
        if self.state.contacts.is_empty() {
            return println!("Henüz kişi yok. /davet ile başla.");
        }
        for c in &self.state.contacts {
            let waiting = self.state.outbox.iter().filter(|o| o.contact == c.id && o.ack_of.is_none()).count();
            let group = c.via_group.and_then(|g| self.state.groups.iter().find(|x| x.id == g)).map(|g| format!(" (#{} üyesi)", g.name));
            println!(
                "  {:<20} {}{}{}{}",
                c.name,
                if c.verified { "doğrulandı" } else { "DOĞRULANMADI" },
                if c.session.ratchet.can_send() { "" } else { ", ilk mesaj bekleniyor" },
                if waiting > 0 { format!(", {waiting} mesaj iletilmeyi bekliyor") } else { String::new() },
                format!("{}{}", self.unread_of(Chat::Contact(c.id)), group.unwrap_or_default())
            );
        }
    }

    fn cmd_chat(&mut self, args: &[&str]) {
        let Some(name) = args.first() else { return println!("Kullanım: /sohbet <isim>") };
        match self.contact_by_name(name) {
            Some(ci) => {
                self.select(Chat::Contact(self.state.contacts[ci].id));
                let c = &self.state.contacts[ci];
                if !c.verified {
                    println!("Uyarı: {} doğrulanmadı. Güvenlik numarasını karşılaştırın: /guvenlik", c.name);
                }
                self.cmd_history(&["10"]);
            }
            None => crate::style::err(&format!("'{name}' bulunamadı")),
        }
    }

    fn cmd_history(&self, args: &[&str]) {
        let n: usize = args.first().and_then(|s| s.parse().ok()).unwrap_or(50);
        if let Some(gi) = self.cur_group() {
            return self.group_history(gi, n);
        }
        if let Some(ri) = self.cur_room() {
            return self.room_history(ri, n);
        }
        let Some(ci) = self.cur_contact() else { return println!("Önce /sohbet <isim>") };
        let c = &self.state.contacts[ci];
        if c.history.is_empty() {
            return println!("(geçmiş boş)");
        }
        for m in c.history.iter().rev().take(n).rev() {
            let who = if m.out { "ben" } else { c.name.as_str() };
            let mark = if m.out { style::mark(m.delivered, "") } else { String::new() };
            println!("{}{}", style::chat_line(&fmt_time(m.ts), None, &sanitize(who), m.out, &sanitize(&m.text)), mark);
        }
    }

    fn pick(&self, args: &[&str]) -> Option<usize> {
        match args.first() {
            Some(n) => self.contact_by_name(n),
            None => self.cur_contact(),
        }
    }

    fn cmd_safety(&self, args: &[&str]) {
        let Some(ci) = self.pick(args) else { return println!("Kullanım: /guvenlik <isim>") };
        let c = &self.state.contacts[ci];
        println!(
            "{} ile güvenlik numarası:\n\n  {}\n\nKarşı taraf da aynısını görmeli. Aynıysa: /dogrula {}",
            c.name,
            pairing::safety_number(&c.session.my_id_pub, &c.session.peer_id_pub),
            c.name
        );
    }

    fn cmd_verify(&mut self, args: &[&str]) {
        let Some(ci) = self.pick(args) else { return println!("Kullanım: /dogrula <isim>") };
        self.state.contacts[ci].verified = true;
        self.save();
        println!("{} doğrulanmış olarak işaretlendi.", self.state.contacts[ci].name);
    }

    fn cmd_timer(&mut self, args: &[&str]) {
        let (ci, gi, ri) = (self.cur_contact(), self.cur_group(), self.cur_room());
        if ci.is_none() && gi.is_none() && ri.is_none() {
            return println!("Önce /sohbet, /grup ya da /oda ile bir sohbet seç");
        }
        let Some(arg) = args.first() else { return println!("Kullanım: /sure <30s|10m|2h|1d|kapali>") };
        let timer = match *arg {
            "kapali" | "off" => None,
            s => match parse_duration(s) {
                Some(d) => Some(d),
                None => return crate::style::err(&format!("süre anlaşılmadı (örnek: 30s, 10m, 2h, 1d)")),
            },
        };
        match (ci, gi, ri) {
            (Some(ci), _, _) => self.state.contacts[ci].timer = timer,
            (_, Some(gi), _) => self.state.groups[gi].timer = timer,
            (_, _, Some(ri)) => self.state.rooms[ri].timer = timer,
            _ => {}
        }
        self.tick();
        self.save();
        match timer {
            Some(d) => println!("Bu sohbette mesajlar {} sonra bu cihazdan silinecek.", fmt_duration(d)),
            None => println!("Otomatik silme kapalı."),
        }
    }

    fn cmd_wipe(&mut self, args: &[&str]) {
        match args.first().copied() {
            Some("hepsi") | Some("all") => {
                println!("Bu işlem TÜM kişileri, anahtarları ve geçmişi kalıcı olarak siler. Geri alınamaz.");
                println!("Onaylamak için büyük harflerle EVET yaz:");
                self.pending = Some(Pending::DestroyProfile);
            }
            _ if self.cur_room().is_some() => {
                let ri = self.cur_room().unwrap();
                self.state.rooms[ri].history.clear();
                self.save();
                println!("Bu odanın geçmişi bu cihazdan silindi (diğer üyelerdeki kopyalar durur).");
            }
            _ if self.cur_group().is_some() => {
                let gi = self.cur_group().unwrap();
                self.state.groups[gi].history.clear();
                self.save();
                println!("Bu grubun geçmişi bu cihazdan silindi.");
            }
            other => {
                let Some(ci) = self.cur_contact() else { return println!("Önce /sohbet <isim>") };
                self.state.contacts[ci].history.clear();
                let both = matches!(other, Some("iki") | Some("both"));
                if both {
                    if self.state.contacts[ci].session.ratchet.can_send() {
                        self.queue(ci, Kind::WipeRequest, Vec::new(), None);
                        println!("Geçmiş silindi; karşı tarafa silme isteği gönderildi (onun programı uygular, garanti değildir).");
                    } else {
                        println!("Geçmiş silindi; karşı taraf henüz bağlanmadığı için istek gönderilemedi.");
                    }
                } else {
                    println!("Bu sohbetin geçmişi bu cihazdan silindi.");
                }
                self.save();
                if both {
                    self.sync();
                }
            }
        }
    }

    fn cmd_remove(&mut self, args: &[&str]) {
        let Some(name) = args.first() else { return println!("Kullanım: /kisi-sil <isim>") };
        let Some(ci) = self.contact_by_name(name) else { return crate::style::err(&format!("'{name}' bulunamadı")) };
        let c = self.state.contacts.remove(ci);
        self.state.outbox.retain(|o| o.contact != c.id);
        self.state.seen.retain(|s| s.contact != c.id);
        if self.current == Some(Chat::Contact(c.id)) {
            self.current = None;
        }
        self.save();
        println!("{} ve tüm anahtarları silindi.", c.name);
    }

    fn cmd_peers(&self) {
        if self.lan_peers.is_empty() && self.manual_peers.is_empty() {
            println!("Görünen cihaz yok. (Bu cihaz {} portunu dinliyor.)", self.my_port);
        }
        for p in self.lan_peers.keys() {
            println!("  {p}  (yerel ağ)");
        }
        for p in &self.manual_peers {
            println!("  {p}  (elle)");
        }
    }

    fn cmd_connect(&mut self, args: &[&str]) {
        let Some(addr) = args.first() else { return println!("Kullanım: /baglan <adres:port>") };
        match addr.to_socket_addrs().ok().and_then(|mut a| a.next()) {
            Some(a) => {
                self.manual_peers.insert(a);
                self.sync();
                println!("{a} eklendi; her {} saniyede bir eşitlenecek.", TICK.as_secs());
            }
            None => crate::style::err(&format!("adres çözülemedi")),
        }
    }

    fn cmd_node(&mut self, args: &[&str]) {
        if args.is_empty() {
            return println!("Kullanım: /dugum <kod>");
        }
        match NodeDesc::from_code(&args.join("")) {
            Ok(n) if self.state.nodes.contains(&n) => println!("Bu düğüm zaten ekli."),
            Ok(n) => {
                println!("Düğüm eklendi: {}", n.addr);
                self.state.nodes.push(n);
                self.save();
                if self.state.nodes.len() < 3 {
                    println!("Uyarı: {} düğüm var. Gerçek anonimlik için farklı kişilerin çalıştırdığı en az 3 düğüm gerekir.", self.state.nodes.len());
                }
            }
            Err(e) => crate::style::err(&format!("{e}")),
        }
    }

    fn cmd_nodes(&self) {
        if self.state.nodes.is_empty() {
            return println!("Düğüm yok. Bir relay çalıştır (kuytu relay) ve kodunu /dugum ile ekle.");
        }
        for (i, n) in self.state.nodes.iter().enumerate() {
            let mine = self.state.provider.as_ref() == Some(n);
            println!("  {}. {}  anahtar {}…{}", i + 1, n.addr, data_encoding::HEXLOWER.encode(&n.key[..4]), if mine { "  (posta kutum)" } else { "" });
        }
    }

    fn cmd_node_remove(&mut self, args: &[&str]) {
        let Some(i) = args.first().and_then(|s| s.parse::<usize>().ok()).filter(|i| *i >= 1 && *i <= self.state.nodes.len()) else {
            return println!("Kullanım: /dugum-sil <no>  (numaralar: /dugumler)");
        };
        let n = self.state.nodes.remove(i - 1);
        self.save();
        println!("{} çıkarıldı.", n.addr);
    }

    fn cmd_mailbox(&mut self, args: &[&str]) {
        match args.first().copied() {
            None => println!("Kullanım: /kutu <kod|kapali>"),
            Some("kapali") | Some("off") => {
                self.state.provider = None;
                self.save();
                println!("Posta kutusu kapalı; mixnet'ten mesaj alınmayacak.");
            }
            Some(_) => match NodeDesc::from_code(&args.join("")) {
                Ok(n) => {
                    if !self.state.nodes.contains(&n) {
                        self.state.nodes.push(n.clone());
                    }
                    self.state.provider = Some(n.clone());
                    self.share_routes();
                    self.save();
                    println!("Posta kutun artık {} üzerinde. Kişilerine yeni adresin şifreli olarak bildiriliyor.", n.addr);
                    println!("Not: kutunun durduğu düğüm IP'ni ve kutularını görür (gönderenleri değil). En iyisi kendi relay'in.");
                }
                Err(e) => crate::style::err(&format!("{e}")),
            },
        }
    }

    fn cmd_mixnet(&self) {
        let reachable = self.state.contacts.iter().filter(|c| c.peer_route.is_some()).count();
        println!("Düğüm: {}   Posta kutusu: {}", self.state.nodes.len(), match &self.state.provider {
            Some(p) => p.addr.to_string(),
            None => "yok".into(),
        });
        println!("Mixnet ile ulaşılabilen kişi: {}/{}   Gönderim kuyruğu: {}", reachable, self.state.contacts.len(), self.mix_queue.len());
        match mix::SOCKS.get() {
            Some(p) => println!("Alt katman: SOCKS5 {p} (ilk düğüm ve posta kutusu IP'ni görmez)"),
            None => println!("Alt katman: doğrudan (ilk düğüm ve posta kutusu IP'ni görür; gizlemek için --socks)"),
        }
        if self.state.nodes.is_empty() {
            println!("Mixnet kapalı: düğüm ekle (/dugum).");
        } else {
            println!("Sabit hızda paket gidiyor (gerçek ya da sahte); dışarıdan ayırt edilemez.");
            if self.state.nodes.len() < 3 {
                println!("Uyarı: 3'ten az düğüm. Karıştırma zayıf; tek kişinin düğümleri her şeyi görebilir.");
            }
        }
    }

    fn cmd_export(&mut self, args: &[&str]) {
        let Some(path) = args.first() else { return println!("Kullanım: /disa <dosya>") };
        let batch = self.batch();
        let real = self.state.outbox.len();
        // Extra decoys so the file size doesn't reveal the real count.
        let mut data: Vec<u8> = batch.concat();
        let pad_to = data.len().div_ceil(16 * ENVELOPE_LEN) * 16 * ENVELOPE_LEN;
        while data.len() < pad_to {
            data.extend_from_slice(&envelope::decoy());
        }
        match std::fs::write(path, &data) {
            Ok(()) => println!(
                "{} bayt yazıldı ({} gerçek zarf, kalanı sahte; dosya rastgele veriden ayırt edilemez).",
                data.len(),
                real
            ),
            Err(e) => crate::style::err(&format!("yazılamadı: {e}")),
        }
    }

    fn cmd_import(&mut self, args: &[&str]) {
        let Some(path) = args.first() else { return println!("Kullanım: /ice <dosya>") };
        match std::fs::read(path) {
            Ok(data) => {
                let envs: Vec<Vec<u8>> = data.chunks_exact(ENVELOPE_LEN).map(|c| c.to_vec()).collect();
                let total = envs.len();
                let got = self.receive(envs);
                println!("{total} zarf tarandı, {got} tanesi sana aitti.");
            }
            Err(e) => crate::style::err(&format!("okunamadı: {e}")),
        }
    }
}

fn clear_screen() {
    style::clear_screen();
}

pub(crate) fn default_profile() -> PathBuf {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("Kuytu").join("profile.kuytu");
    }
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("kuytu").join("profile.kuytu")
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        profile: default_profile(),
        port: net::DEFAULT_PORT,
        lan: true,
        peers: Vec::new(),
        mix_rate: Duration::from_millis(2000),
        hop_delay: Duration::from_millis(1000),
        socks: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--profile" => a.profile = it.next().ok_or("--profile <dosya>")?.into(),
            "--port" => a.port = it.next().and_then(|p| p.parse().ok()).ok_or("--port <sayı>")?,
            "--no-lan" => a.lan = false,
            "--peer" => a.peers.push(it.next().ok_or("--peer <adres:port>")?),
            "--mix-rate-ms" => {
                a.mix_rate = Duration::from_millis(it.next().and_then(|p| p.parse().ok()).filter(|n| *n >= 50).ok_or("--mix-rate-ms <ms, en az 50>")?)
            }
            "--hop-delay-ms" => a.hop_delay = Duration::from_millis(it.next().and_then(|p| p.parse().ok()).ok_or("--hop-delay-ms <ms>")?),
            "--socks" => {
                a.socks = Some(it.next().and_then(|v| v.to_socket_addrs().ok()).and_then(|mut x| x.next()).ok_or("--socks <adres:port>")?)
            }
            "-h" | "--help" => {
                println!(
                    "kuytu {}\n\nKullanım: kuytu [--profile <dosya>] [--port <n>] [--no-lan] [--peer <adres:port>]... [--socks <adres:port>]\n\
                     \x20      kuytu relay [--listen <adres:port>] [--public <adres:port>] [--key <dosya>] [--dugum <kod>]...\n\
                     \x20      kuytu panik [--profile <dosya>]   panik parolasını ayarla ya da kaldır\n\n\
                     --profile  şifreli profil dosyası (varsayılan: {})\n\
                     --port     dinlenecek TCP portu (varsayılan {})\n\
                     --no-lan   yerel ağ keşfini ve dinlemeyi kapat (mixnet ve dosya çalışır)\n\
                     --peer     açılışta bu cihaza bağlan\n\
                     --mix-rate-ms   ortalama paket aralığı (varsayılan 2000)\n\
                     --hop-delay-ms  düğüm başına ortalama bekleme (varsayılan 1000)\n\
                     --socks    mixnet bağlantılarını bu SOCKS5 vekilinden geçir (Tor: 127.0.0.1:9050)\n\n\
                     relay: karıştırıcı düğüm + posta kutusu çalıştırır (varsayılan dinleme 0.0.0.0:47480)\n\
                     \x20      --dugum: sahte döngü trafiği için diğer düğümler (n-1 saldırısını fark eder)",
                    env!("CARGO_PKG_VERSION"),
                    default_profile().display(),
                    net::DEFAULT_PORT
                );
                std::process::exit(0);
            }
            other => return Err(format!("bilinmeyen seçenek: {other}")),
        }
    }
    Ok(a)
}

fn relay_main() -> ! {
    let mut a = relay::RelayArgs {
        listen: "0.0.0.0:47480".parse().unwrap(),
        public: None,
        key_file: default_profile().with_file_name("relay.key"),
        peers: Vec::new(),
        cover_every: Duration::from_millis(1000),
    };
    let mut it = std::env::args().skip(2);
    let bad = |m: &str| -> ! {
        eprintln!("kuytu relay: {m}");
        std::process::exit(2)
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--listen" => a.listen = it.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| bad("--listen <adres:port>")),
            "--public" => {
                a.public = Some(
                    it.next().and_then(|v| v.to_socket_addrs().ok()).and_then(|mut x| x.next()).unwrap_or_else(|| bad("--public <adres:port>")),
                )
            }
            "--key" => a.key_file = it.next().map(PathBuf::from).unwrap_or_else(|| bad("--key <dosya>")),
            "--dugum" | "--node" => a.peers.push(
                it.next().and_then(|c| NodeDesc::from_code(&c).ok()).unwrap_or_else(|| bad("--dugum <düğüm kodu>")),
            ),
            "--cover-ms" => {
                a.cover_every = Duration::from_millis(it.next().and_then(|v| v.parse().ok()).filter(|n| *n >= 50).unwrap_or_else(|| bad("--cover-ms <ms, en az 50>")))
            }
            other => bad(&format!("bilinmeyen seçenek: {other}")),
        }
    }
    if let Err(e) = relay::run(a) {
        eprintln!("kuytu relay: {e}");
        std::process::exit(1);
    }
    std::process::exit(0)
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("relay") => relay_main(),
        Some("panik") | Some("duress") => panic_main(),
        Some(s @ ("imzala" | "imza-anahtari")) => update::maintainer_main(s),
        _ => {}
    }
    update::cleanup_old();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("kuytu: {e}  (yardım: kuytu --help)");
            std::process::exit(2);
        }
    };
    if let Some(p) = args.socks {
        let _ = mix::SOCKS.set(p);
    }
    style::init();
    style::clear_screen();
    let mut pw = PassReader::new();
    style::banner(env!("CARGO_PKG_VERSION"));
    let (vault, state) = if Vault::exists(&args.profile) {
        let mut tries = 0;
        loop {
            let pass = pw.read("Parola: ");
            match Vault::open(&args.profile, pass.as_bytes()) {
                Ok(OpenResult::Opened(v, json)) => match serde_json::from_slice::<State>(&json) {
                    Ok(s) => break (v, s),
                    Err(e) => {
                        eprintln!("Profil bozuk: {e}");
                        std::process::exit(1);
                    }
                },
                // Panic passphrase: destroy the real profile, carry on with an
                // empty one under the same passphrase. Output stays identical.
                Ok(OpenResult::Duress) => {
                    let _ = store::wipe_file(&args.profile);
                    break new_profile(&args.profile, pass.as_bytes());
                }
                Ok(OpenResult::WrongPass) => {
                    tries += 1;
                    eprintln!("Parola yanlış.");
                    if tries >= 3 || !pw.interactive {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("Profil okunamadı: {e}");
                    std::process::exit(1);
                }
            }
        }
    } else {
        println!("Yeni profil: {}", args.profile.display());
        println!("Parola her şeyi korur; unutulursa kurtarma yolu YOK. Uzun bir cümle seç.");
        let pass = pw.new_pass("Yeni parola: ");
        new_profile(&args.profile, pass.as_bytes())
    };

    // Unlocked: a clean page (passphrase prompts gone) with what is on.
    if style::clear_screen() {
        style::banner(env!("CARGO_PKG_VERSION"));
    }
    let (tx, rx) = channel::<Event>();
    let mut app = App {
        state,
        vault: Some(vault),
        current: None,
        lan_peers: HashMap::new(),
        manual_peers: HashSet::new(),
        my_port: 0,
        failed: HashMap::new(),
        pending: None,
        quit: false,
        restart: false,
        mix_queue: VecDeque::new(),
        hop_delay: args.hop_delay,
        tx: tx.clone(),
        profile: args.profile.clone(),
        unread: HashMap::new(),
        folder_seen: HashMap::new(),
        last_drop: None,
    };

    if args.lan {
        match net::start_listener(args.port, tx.clone()) {
            Ok(p) => app.my_port = p,
            Err(e) => crate::style::err(&format!("dinleme başlatılamadı: {e}")),
        }
        if let Err(e) = net::start_beacon(app.my_port, crypto::random_bytes(), tx.clone()) {
            crate::style::err(&format!("yerel ağ keşfi kapalı: {e}"));
        }
        for p in &args.peers {
            app.cmd_connect(&[p.as_str()]);
        }
    }
    if app.my_port != 0 {
        style::status(true, "Yerel ağ açık", &format!("port {} · internet gerekmez", app.my_port));
    } else {
        style::status(false, "Yerel ağ kapalı", "mixnet, klasör, dosya ve metin yolları çalışır");
    }
    let mixnet = !app.state.nodes.is_empty();
    style::status(
        mixnet,
        if mixnet { "Mixnet açık" } else { "Mixnet kapalı" },
        &if mixnet {
            format!("{} düğüm{}", app.state.nodes.len(), mix::SOCKS.get().map(|p| format!(" · SOCKS5 {p}")).unwrap_or_default())
        } else {
            "düğüm ekle: /dugum <kod>".into()
        },
    );
    if let Some(f) = &app.state.folder {
        style::status(true, "Ortak klasör", &f.display().to_string());
    }
    println!();
    println!(
        "  {} kişi · {} grup · {} oda. Komutlar için {}.",
        app.state.contacts.len(),
        app.state.groups.len(),
        app.state.rooms.len(),
        style::cyan("/yardim")
    );
    if app.state.contacts.is_empty() && app.state.rooms.is_empty() {
        println!("  İlk kez mi? Adım adım rehber için {} yaz.", style::cyan("/basla"));
    }
    println!();

    drop(pw);
    let more_input = spawn_stdin(tx.clone());
    spawn_mix_ticker(tx.clone(), args.mix_rate);
    spawn_ticker(tx);
    app.tick();
    app.prompt();

    for ev in rx {
        match ev {
            Event::Line(l) => {
                let pasting = matches!(app.pending, Some(Pending::TextImport(_)));
                app.command(&l);
                // A blank line after each command's output keeps the screen readable.
                if !pasting && !app.quit && !l.trim().is_empty() {
                    println!();
                }
                if !app.quit {
                    let _ = more_input.send(());
                }
            }
            Event::Eof => break,
            Event::Incoming { envs, from } => {
                if let Some(f) = from {
                    app.lan_peers.insert(f, Instant::now());
                }
                if app.receive(envs) == 0 {
                    continue;
                }
            }
            Event::Peer(p) => {
                let new = app.lan_peers.insert(p, Instant::now()).is_none();
                if new {
                    app.sync();
                }
                continue;
            }
            Event::Tick => {
                if !app.tick() {
                    continue;
                }
            }
            Event::MixTick => {
                app.mix_tick();
                continue;
            }
            Event::Board { board, envs, cursor } => {
                if let Some(r) = app.state.rooms.iter_mut().find(|r| r.id() == board) {
                    r.cursor = cursor;
                }
                if app.receive(envs) == 0 {
                    app.save();
                    continue;
                }
            }
        }
        if app.quit {
            break;
        }
        app.prompt();
    }
    app.save();
    if app.restart {
        restart_self();
    }
}

/// Run the freshly installed exe in this same console with the same arguments,
/// and leave with its exit code. Our stdin thread is idle (gated), so the
/// new process gets every keystroke, its passphrase prompt included.
fn restart_self() -> ! {
    let Ok(me) = std::env::current_exe() else { exit_with("yeniden başlatılamadı; kuytu'yu kendin aç") };
    println!();
    match std::process::Command::new(me).args(std::env::args_os().skip(1)).status() {
        Ok(st) => std::process::exit(st.code().unwrap_or(0)),
        Err(e) => exit_with(&format!("yeniden başlatılamadı ({e}); kuytu'yu kendin aç")),
    }
}

/// Passphrases come from the terminal (hidden), or from stdin lines when piped.
struct PassReader {
    interactive: bool,
    lines: std::io::Lines<std::io::StdinLock<'static>>,
}

impl PassReader {
    fn new() -> PassReader {
        PassReader { interactive: std::io::stdin().is_terminal(), lines: std::io::stdin().lines() }
    }

    fn read(&mut self, prompt: &str) -> Zeroizing<String> {
        if self.interactive {
            Zeroizing::new(rpassword::prompt_password(prompt).unwrap_or_default())
        } else {
            Zeroizing::new(self.lines.next().and_then(Result::ok).unwrap_or_default())
        }
    }

    /// Ask twice; at least 8 characters. Exits when piped input is wrong.
    fn new_pass(&mut self, prompt: &str) -> Zeroizing<String> {
        loop {
            let p1 = self.read(prompt);
            if p1.chars().count() < 8 {
                eprintln!("En az 8 karakter olmalı.");
            } else {
                let p2 = self.read("Tekrar: ");
                if *p1 == *p2 {
                    return p1;
                }
                eprintln!("Parolalar aynı değil.");
            }
            if !self.interactive {
                std::process::exit(1);
            }
        }
    }
}

fn new_profile(path: &std::path::Path, pass: &[u8]) -> (Vault, State) {
    let v = Vault::create(path, pass);
    let state = State::default();
    let json = Zeroizing::new(serde_json::to_vec(&state).unwrap());
    if let Err(e) = v.save(&json) {
        eprintln!("Profil oluşturulamadı: {e}");
        std::process::exit(1);
    }
    (v, state)
}

/// `kuytu panik`: set or remove the panic passphrase.
fn panic_main() -> ! {
    let mut profile = default_profile();
    let mut it = std::env::args().skip(2);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--profile" => profile = it.next().map(PathBuf::from).unwrap_or_else(|| exit_with("--profile <dosya>")),
            other => exit_with(&format!("bilinmeyen seçenek: {other}")),
        }
    }
    if !Vault::exists(&profile) {
        exit_with("profil yok; önce kuytu'yu bir kez açıp profil oluştur");
    }
    let mut pw = PassReader::new();
    let pass = pw.read("Ana parola: ");
    let (mut v, json) = match Vault::open(&profile, pass.as_bytes()) {
        Ok(OpenResult::Opened(v, json)) => (v, json),
        Ok(_) => exit_with("parola yanlış"),
        Err(e) => exit_with(&format!("profil okunamadı: {e}")),
    };
    println!("Panik parolası: açılışta ana parola yerine bu girilirse profil sessizce yok edilir");
    println!("ve boş bir profil açılır. Dosyaya bakan biri panik parolası olup olmadığını göremez.");
    println!("Kaldırmak için boş bırakıp Enter'a bas.");
    let p1 = pw.read("Panik parolası: ");
    let result = if p1.is_empty() {
        v.set_duress(None).map(|_| "Panik parolası kaldırıldı.")
    } else {
        let p2 = pw.read("Tekrar: ");
        if *p1 != *p2 {
            exit_with("parolalar aynı değil");
        }
        if p1.chars().count() < 8 {
            exit_with("en az 8 karakter olmalı");
        }
        v.set_duress(Some(p1.as_bytes())).map(|_| "Panik parolası ayarlandı.")
    };
    match result {
        Ok(msg) => match v.save(&json) {
            Ok(()) => println!("{msg}"),
            Err(e) => exit_with(&format!("kaydedilemedi: {e}")),
        },
        Err(e) => exit_with(e),
    }
    println!("Uyarı: yok etme yalnızca bu cihazdaki dosya için geçerli; önceden alınmış kopyaları korumaz.");
    std::process::exit(0)
}

pub(crate) fn exit_with(msg: &str) -> ! {
    eprintln!("kuytu: {msg}");
    std::process::exit(2)
}

/// Reads one line each time the main loop asks (a token on the returned
/// sender), so no read is left pending when the program hands the console
/// to a restarted copy of itself.
fn spawn_stdin(tx: Sender<Event>) -> Sender<()> {
    let (more, gate) = channel::<()>();
    let _ = more.send(());
    std::thread::spawn(move || {
        // The stdin buffer is shared, so lines read ahead for the passphrase stay queued.
        let mut lines = std::io::stdin().lines();
        while gate.recv().is_ok() {
            match lines.next() {
                Some(Ok(l)) => {
                    if tx.send(Event::Line(l)).is_err() {
                        return;
                    }
                }
                _ => break,
            }
        }
        let _ = tx.send(Event::Eof);
    });
    more
}

/// Poisson process: exponential gaps with the given mean (Loopix).
fn spawn_mix_ticker(tx: Sender<Event>, mean: Duration) {
    std::thread::spawn(move || {
        loop {
            let u: f64 = OsRng.gen_range(f64::EPSILON..1.0);
            let gap = mean.mul_f64((-u.ln()).min(10.0));
            std::thread::sleep(gap);
            if tx.send(Event::MixTick).is_err() {
                return;
            }
        }
    });
}

fn spawn_ticker(tx: Sender<Event>) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(TICK);
            if tx.send(Event::Tick).is_err() {
                return;
            }
        }
    });
}

