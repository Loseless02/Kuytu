//! Groups without a group server and without a group key.
//!
//! Every group message is sent separately to each member over the pairwise
//! Double Ratchet session you already have with them. So each copy is an
//! ordinary 1024-byte envelope in an ordinary mailbox: nobody on the network
//! (relays included) can tell a group exists, how big it is, or who is in it.
//! Removing someone needs no rekeying: they simply stop getting copies.
//!
//! The creator (admin) holds the member list. Members who don't know each
//! other yet get paired automatically: the admin relays their pairing codes
//! (with the same post-quantum hybrid as manual pairing). The admin could
//! interpose in that relay, so compare safety numbers for full assurance.

use crate::envelope::{Kind, MAX_DATA};
use crate::pairing::{self, PendingInvite};
use crate::{App, Chat, PeerRoute, crypto, now, sanitize};
use crate::mix::NodeDesc;
use serde::{Deserialize, Serialize};

pub const MAX_MEMBERS: usize = 16;
/// Any contact can add you to a group; this bounds what one can make you store.
const MAX_GROUPS: usize = 64;
const NAME_BYTES: usize = 32;
const STAGE_A: u8 = b'A';
const STAGE_B: u8 = b'B';
const INTRO_HEAD: usize = 16 + 8 + 8 + 3;
const INTRO_CHUNK: usize = MAX_DATA - INTRO_HEAD;
const PARTIAL_MAX: usize = 32;
const HELD_MAX: usize = 200;

#[derive(Serialize, Deserialize)]
pub struct Group {
    pub id: [u8; 16],
    pub name: String,
    pub my_mid: [u8; 8],
    pub admin_mid: [u8; 8],
    /// Everyone but me.
    pub members: Vec<Member>,
    pub history: Vec<GMsg>,
    pub timer: Option<i64>,
    /// Introductions I started.
    pending: Vec<PendingIntro>,
    /// Pairing codes arriving in pieces.
    partial: Vec<Partial>,
    /// My messages for members not reachable yet: sent once they are.
    #[serde(default)]
    held: Vec<([u8; 8], Vec<u8>)>,
}

#[derive(Serialize, Deserialize)]
pub struct Member {
    pub mid: [u8; 8],
    pub name: String,
    /// My pairwise contact for this member, once we are paired.
    pub contact: Option<[u8; 8]>,
}

#[derive(Serialize, Deserialize)]
pub struct GMsg {
    /// None: sent by me.
    pub from: Option<[u8; 8]>,
    pub text: String,
    pub ts: i64,
    /// Per-member copies of my message, to show delivery.
    pub out_ids: Vec<[u8; 16]>,
}

#[derive(Serialize, Deserialize)]
struct PendingIntro {
    mid: [u8; 8],
    invite: PendingInvite,
    sent: i64,
}

/// Resend an unanswered introduction this often: the other member may have
/// got it before learning about the group (mixnet delivery has no order).
const INTRO_RETRY: i64 = 30;

#[derive(Serialize, Deserialize)]
struct Partial {
    from: [u8; 8],
    stage: u8,
    parts: Vec<Option<Vec<u8>>>,
}

impl Group {
    pub fn is_admin(&self) -> bool {
        self.my_mid == self.admin_mid
    }

    fn member(&self, mid: [u8; 8]) -> Option<usize> {
        self.members.iter().position(|m| m.mid == mid)
    }

    fn member_by_contact(&self, cid: [u8; 8]) -> Option<usize> {
        self.members.iter().position(|m| m.contact == Some(cid))
    }
}

fn truncate(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    let n = truncate(name, NAME_BYTES);
    out.push(n.len() as u8);
    out.extend_from_slice(n.as_bytes());
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    /// Names come from another device: neutralize terminal tricks on arrival,
    /// since they end up in the prompt and in contact names.
    fn name(&mut self) -> Option<String> {
        let n = self.byte()? as usize;
        let raw = String::from_utf8_lossy(self.take(n.min(NAME_BYTES))?).into_owned();
        Some(sanitize(&raw).chars().filter(|c| !c.is_whitespace() && *c != '\u{fffd}').collect())
    }
}

struct StateMsg {
    gid: [u8; 16],
    admin: [u8; 8],
    you: [u8; 8],
    name: String,
    members: Vec<([u8; 8], String)>,
}

fn decode_state(d: &[u8]) -> Option<StateMsg> {
    let mut r = Reader(d);
    let (gid, admin, you, name) = (r.arr()?, r.arr()?, r.arr()?, r.name()?);
    let n = (r.byte()? as usize).min(MAX_MEMBERS);
    let mut members = Vec::with_capacity(n);
    for _ in 0..n {
        members.push((r.arr()?, r.name()?));
    }
    Some(StateMsg { gid, admin, you, name, members })
}

impl App {
    pub(crate) fn group_by_name(&self, name: &str) -> Option<usize> {
        self.state.groups.iter().position(|g| g.name.eq_ignore_ascii_case(name))
    }

    fn group_by_id(&self, gid: &[u8]) -> Option<usize> {
        self.state.groups.iter().position(|g| g.id[..] == *gid)
    }

    fn sendable(&self, cid: Option<[u8; 8]>) -> Option<usize> {
        let ci = self.contact(cid?)?;
        self.state.contacts[ci].session.ratchet.can_send().then_some(ci)
    }

    fn member_name(&self, gi: usize, mid: [u8; 8]) -> String {
        let g = &self.state.groups[gi];
        g.member(mid).map(|i| sanitize(&g.members[i].name)).unwrap_or_else(|| "?".into())
    }

    /// Admin: tell every member the current list (each copy names its recipient).
    fn broadcast_state(&mut self, gi: usize, also_to: Option<([u8; 8], [u8; 8])>) {
        let g = &self.state.groups[gi];
        let mut targets: Vec<([u8; 8], [u8; 8])> = g.members.iter().filter_map(|m| Some((m.mid, m.contact?))).collect();
        targets.extend(also_to);
        for (mid, cid) in targets {
            let g = &self.state.groups[gi];
            let mut d = g.id.to_vec();
            d.extend_from_slice(&g.admin_mid);
            d.extend_from_slice(&mid);
            push_name(&mut d, &g.name);
            d.push((g.members.len() + 1) as u8);
            d.extend_from_slice(&g.my_mid);
            push_name(&mut d, ""); // me: members know me by their own contact name
            for m in &g.members {
                d.extend_from_slice(&m.mid);
                push_name(&mut d, &m.name);
            }
            if let Some(ci) = self.sendable(Some(cid)) {
                self.queue(ci, Kind::GroupState, d, None);
            }
        }
    }

    // ---------- commands ----------

    pub(crate) fn cmd_group_new(&mut self, args: &[&str]) {
        let Some(name) = args.first() else { return println!("Kullanım: /grup-yap <isim>") };
        if name.is_empty() || name.chars().count() > 32 || name.chars().any(|c| c.is_control()) {
            return crate::style::err(&format!("grup adı 1-32 karakter olmalı, boşluk içermemeli"));
        }
        if self.group_by_name(name).is_some() {
            return crate::style::err(&format!("'{name}' adında bir grup zaten var"));
        }
        let my_mid = crypto::random_bytes();
        let id = crypto::random_bytes();
        self.state.groups.push(Group {
            id,
            name: name.to_string(),
            my_mid,
            admin_mid: my_mid,
            members: Vec::new(),
            history: Vec::new(),
            timer: None,
            pending: Vec::new(),
            partial: Vec::new(),
            held: Vec::new(),
        });
        self.select(Chat::Group(id));
        self.save();
        println!("#{name} kuruldu ve seçildi. Üye ekle: /grup-ekle {name} <kişi>");
    }

    pub(crate) fn cmd_group_add(&mut self, args: &[&str]) {
        let [gname, cname] = args else { return println!("Kullanım: /grup-ekle <grup> <kişi>") };
        let Some(gi) = self.group_by_name(gname) else { return crate::style::err(&format!("'{gname}' grubu yok")) };
        let Some(ci) = self.contact_by_name(cname) else { return crate::style::err(&format!("'{cname}' bulunamadı")) };
        let g = &self.state.groups[gi];
        if !g.is_admin() {
            return crate::style::err(&format!("Bu grupta yalnızca kuran kişi üye ekleyebilir."));
        }
        let cid = self.state.contacts[ci].id;
        if g.member_by_contact(cid).is_some() {
            return println!("{cname} zaten grupta.");
        }
        if g.members.len() + 1 >= MAX_MEMBERS {
            return crate::style::err(&format!("Bir grupta en fazla {MAX_MEMBERS} kişi olabilir."));
        }
        if !self.state.contacts[ci].session.ratchet.can_send() {
            return crate::style::err(&format!("{cname} ile bağlantı henüz kurulmadı (ilk mesaj bekleniyor)."));
        }
        let name = self.state.contacts[ci].name.clone();
        let mid = crypto::random_bytes();
        self.state.groups[gi].members.push(Member { mid, name, contact: Some(cid) });
        self.broadcast_state(gi, None);
        self.save();
        self.sync();
        println!("{cname} #{gname} grubuna eklendi. Üyeler birbirleriyle otomatik eşleşecek.");
    }

    pub(crate) fn cmd_group_kick(&mut self, args: &[&str]) {
        let [gname, mname] = args else { return println!("Kullanım: /grup-cikar <grup> <üye>") };
        let Some(gi) = self.group_by_name(gname) else { return crate::style::err(&format!("'{gname}' grubu yok")) };
        if !self.state.groups[gi].is_admin() {
            return crate::style::err(&format!("Bu grupta yalnızca kuran kişi üye çıkarabilir."));
        }
        let Some(mi) = self.state.groups[gi].members.iter().position(|m| m.name.eq_ignore_ascii_case(mname)) else {
            return crate::style::err(&format!("'{mname}' bu grupta değil (üyeler: /uyeler {gname})"));
        };
        let m = self.state.groups[gi].members.remove(mi);
        // The removed member gets the new list too, sees they're out, and drops the group.
        self.broadcast_state(gi, m.contact.map(|c| (m.mid, c)));
        self.save();
        self.sync();
        println!("{mname} #{gname} grubundan çıkarıldı. Bundan sonraki mesajları almaz.");
    }

    pub(crate) fn cmd_group_leave(&mut self, args: &[&str]) {
        let Some(gname) = args.first() else { return println!("Kullanım: /grup-ayril <grup>") };
        let Some(gi) = self.group_by_name(gname) else { return crate::style::err(&format!("'{gname}' grubu yok")) };
        let g = &self.state.groups[gi];
        let gid = g.id;
        // Admin leaving closes the group for everyone; a member tells only the admin,
        // who sends everyone the new list.
        let to: Vec<Option<[u8; 8]>> = if g.is_admin() {
            g.members.iter().map(|m| m.contact).collect()
        } else {
            vec![g.member(g.admin_mid).and_then(|i| g.members[i].contact)]
        };
        for cid in to {
            if let Some(ci) = self.sendable(cid) {
                self.queue(ci, Kind::GroupLeave, gid.to_vec(), None);
            }
        }
        let admin = self.state.groups[gi].is_admin();
        self.drop_group(gi);
        self.save();
        self.sync();
        println!("#{gname} grubundan ayrıldın{}.", if admin { "; grup herkes için kapandı" } else { "" });
    }

    pub(crate) fn cmd_groups(&self) {
        if self.state.groups.is_empty() {
            return println!("Grup yok. /grup-yap <isim> ile kur.");
        }
        for g in &self.state.groups {
            let linked = g.members.iter().filter(|m| self.sendable(m.contact).is_some()).count();
            println!(
                "  #{:<19} {} üye{}{}{}",
                sanitize(&g.name),
                g.members.len() + 1,
                if g.is_admin() { ", kurucu sensin" } else { "" },
                if linked < g.members.len() { format!(", {}/{} bağlı", linked, g.members.len()) } else { String::new() },
                self.unread_of(Chat::Group(g.id))
            );
        }
    }

    pub(crate) fn cmd_group_select(&mut self, args: &[&str]) {
        let Some(name) = args.first() else { return println!("Kullanım: /grup <isim>") };
        let Some(gi) = self.group_by_name(name.trim_start_matches('#')) else { return crate::style::err(&format!("'{name}' grubu yok")) };
        self.select(Chat::Group(self.state.groups[gi].id));
        self.cmd_history(&["10"]);
    }

    pub(crate) fn cmd_members(&self, args: &[&str]) {
        let gi = match args.first() {
            Some(n) => self.group_by_name(n.trim_start_matches('#')),
            None => self.cur_group(),
        };
        let Some(gi) = gi else { return println!("Kullanım: /uyeler <grup>") };
        let g = &self.state.groups[gi];
        println!("  ben{}", if g.is_admin() { " (kurucu)" } else { "" });
        for m in &g.members {
            let state = match self.sendable(m.contact) {
                Some(ci) if self.state.contacts[ci].verified => "bağlı, doğrulandı".to_string(),
                Some(ci) => format!("bağlı (doğrulamak için: /guvenlik {})", self.state.contacts[ci].name),
                None => "eşleşme bekleniyor".into(),
            };
            println!("  {:<20} {}{}", sanitize(&m.name), state, if m.mid == g.admin_mid { " (kurucu)" } else { "" });
        }
    }

    // ---------- sending ----------

    pub(crate) fn send_group_text(&mut self, gi: usize, text: &str) {
        let gid = self.state.groups[gi].id;
        let targets: Vec<([u8; 8], String, Option<usize>)> =
            self.state.groups[gi].members.iter().map(|m| (m.mid, m.name.clone(), self.sendable(m.contact))).collect();
        if targets.is_empty() {
            return println!("Grupta henüz kimse yok. /grup-ekle ile ekle.");
        }
        let missing: Vec<String> = targets.iter().filter(|t| t.2.is_none()).map(|t| sanitize(&t.1)).collect();
        for part in crate::envelope::split_text_max(text, MAX_DATA - 16) {
            let mut d = gid.to_vec();
            d.extend_from_slice(part.as_bytes());
            let out_ids = targets.iter().filter_map(|t| self.queue(t.2?, Kind::GroupText, d.clone(), None)).collect();
            let g = &mut self.state.groups[gi];
            for t in targets.iter().filter(|t| t.2.is_none()) {
                if g.held.len() < HELD_MAX {
                    g.held.push((t.0, d.clone()));
                }
            }
            g.history.push(GMsg { from: None, text: part, ts: now(), out_ids });
        }
        if !missing.is_empty() {
            println!("({} ile bağlantı henüz kurulmadı; kurulunca iletilecek)", missing.join(", "));
        }
        self.save();
        self.sync();
    }

    fn send_intro(&mut self, gi: usize, to: [u8; 8], stage: u8, body: &[u8]) {
        let g = &self.state.groups[gi];
        let Some(ci) = self.sendable(g.member(g.admin_mid).and_then(|i| g.members[i].contact)) else { return };
        let (gid, my_mid) = (g.id, g.my_mid);
        let chunks: Vec<&[u8]> = body.chunks(INTRO_CHUNK).collect();
        for (i, c) in chunks.iter().enumerate() {
            let mut d = gid.to_vec();
            d.extend_from_slice(&my_mid);
            d.extend_from_slice(&to);
            d.extend_from_slice(&[stage, i as u8, chunks.len() as u8]);
            d.extend_from_slice(c);
            self.queue(ci, Kind::GroupIntro, d, None);
        }
    }

    /// Start pairing with members I'm not connected to (the lower id starts).
    fn start_intros(&mut self, gi: usize) {
        let g = &self.state.groups[gi];
        let todo: Vec<[u8; 8]> = g
            .members
            .iter()
            .filter(|m| m.mid != g.admin_mid && m.contact.is_none() && g.my_mid < m.mid && !g.pending.iter().any(|p| p.mid == m.mid))
            .map(|m| m.mid)
            .collect();
        for mid in todo {
            let (invite, body) = pairing::create_invite(now());
            self.state.groups[gi].pending.push(PendingIntro { mid, invite, sent: now() });
            self.send_intro(gi, mid, STAGE_A, &body);
        }
    }

    /// Called from tick: send held messages to members who became reachable.
    pub(crate) fn flush_held(&mut self) -> bool {
        let mut ready = Vec::new();
        for (gi, g) in self.state.groups.iter().enumerate() {
            for (i, (mid, _)) in g.held.iter().enumerate() {
                let cid = g.member(*mid).and_then(|m| g.members[m].contact);
                if let Some(ci) = self.sendable(cid) {
                    ready.push((gi, i, ci));
                }
            }
        }
        for (gi, i, ci) in ready.iter().rev() {
            let (_, d) = self.state.groups[*gi].held.remove(*i);
            self.queue(*ci, Kind::GroupText, d, None);
        }
        // Drop held messages for members who left.
        for g in &mut self.state.groups {
            let mids: Vec<[u8; 8]> = g.members.iter().map(|m| m.mid).collect();
            g.held.retain(|h| mids.contains(&h.0));
        }
        !ready.is_empty()
    }

    /// Called from tick: resend introductions nobody answered yet.
    pub(crate) fn retry_intros(&mut self) -> bool {
        let t = now();
        let mut due = Vec::new();
        for (gi, g) in self.state.groups.iter_mut().enumerate() {
            for p in g.pending.iter_mut().filter(|p| t - p.sent >= INTRO_RETRY) {
                p.sent = t;
                due.push((gi, p.mid, pairing::invite_body(&p.invite)));
            }
        }
        let changed = !due.is_empty();
        for (gi, mid, body) in due {
            self.send_intro(gi, mid, STAGE_A, &body);
        }
        changed
    }

    /// Forget a group, and the contacts that existed only because of it.
    fn drop_group(&mut self, gi: usize) {
        let g = self.state.groups.remove(gi);
        for m in &g.members {
            self.drop_group_contact(g.id, m.contact);
        }
        if self.current == Some(Chat::Group(g.id)) {
            self.current = None;
        }
    }

    fn drop_group_contact(&mut self, gid: [u8; 16], cid: Option<[u8; 8]>) {
        let Some(ci) = cid.and_then(|c| self.contact(c)) else { return };
        if self.state.contacts[ci].via_group == Some(gid) {
            let c = self.state.contacts.remove(ci);
            self.state.outbox.retain(|o| o.contact != c.id);
            self.state.seen.retain(|s| s.contact != c.id);
            if self.current == Some(Chat::Contact(c.id)) {
                self.current = None;
            }
        }
    }

    // ---------- receiving ----------

    pub(crate) fn handle_group(&mut self, ci: usize, kind: Kind, d: &[u8]) {
        if d.len() < 16 {
            return;
        }
        let cid = self.state.contacts[ci].id;
        let from_name = sanitize(&self.state.contacts[ci].name);
        match kind {
            Kind::GroupState => self.on_state(cid, &from_name, d),
            Kind::GroupText => {
                let Some(gi) = self.group_by_id(&d[..16]) else { return };
                let Some(mi) = self.state.groups[gi].member_by_contact(cid) else { return };
                let text = String::from_utf8_lossy(&d[16..]).into_owned();
                let bell = self.mark_unread(Chat::Group(self.state.groups[gi].id));
                let g = &mut self.state.groups[gi];
                let mid = g.members[mi].mid;
                let ts = now();
                let line = crate::style::chat_line(&crate::fmt_time(ts), Some(crate::style::group_tag(&sanitize(&g.name))), &sanitize(&g.members[mi].name), false, &sanitize(&text));
                println!("\r{line}{bell}");
                g.history.push(GMsg { from: Some(mid), text, ts, out_ids: Vec::new() });
            }
            Kind::GroupLeave => {
                let Some(gi) = self.group_by_id(&d[..16]) else { return };
                let Some(mi) = self.state.groups[gi].member_by_contact(cid) else { return };
                let g = &self.state.groups[gi];
                let gname = sanitize(&g.name);
                if g.is_admin() {
                    let m = self.state.groups[gi].members.remove(mi);
                    self.broadcast_state(gi, None);
                    crate::style::note(&format!("{} #{gname} grubundan ayrıldı.", sanitize(&m.name)));
                } else if g.members[mi].mid == g.admin_mid {
                    self.drop_group(gi);
                    crate::style::note(&format!("#{gname} grubu kurucusu tarafından kapatıldı."));
                }
            }
            Kind::GroupIntro => self.on_intro(cid, d),
            _ => {}
        }
    }

    fn on_state(&mut self, cid: [u8; 8], from_name: &str, d: &[u8]) {
        let Some(st) = decode_state(d) else { return };
        let gi = match self.group_by_id(&st.gid) {
            Some(gi) => {
                let g = &self.state.groups[gi];
                // Only the admin may change the list.
                if g.is_admin() || g.member(g.admin_mid).and_then(|i| g.members[i].contact) != Some(cid) {
                    return;
                }
                gi
            }
            None => {
                if st.admin == st.you || !st.members.iter().any(|m| m.0 == st.you) || self.state.groups.len() >= MAX_GROUPS {
                    return;
                }
                let mut name = truncate(&st.name, 32).to_string();
                if name.is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
                    name = "grup".into();
                }
                // Keep group names unique on this device.
                let base = name.clone();
                let mut n = 2;
                while self.group_by_name(&name).is_some() {
                    name = format!("{base}{n}");
                    n += 1;
                }
                self.state.groups.push(Group {
                    id: st.gid,
                    name: name.clone(),
                    my_mid: st.you,
                    admin_mid: st.admin,
                    members: vec![Member { mid: st.admin, name: from_name.to_string(), contact: Some(cid) }],
                    history: Vec::new(),
                    timer: None,
                    pending: Vec::new(),
                    partial: Vec::new(),
                    held: Vec::new(),
                });
                crate::style::note(&format!("{from_name} seni #{} grubuna ekledi. Seçmek için: /grup {}", sanitize(&name), name));
                self.state.groups.len() - 1
            }
        };
        if !st.members.iter().any(|m| m.0 == st.you) {
            let gname = sanitize(&self.state.groups[gi].name);
            self.drop_group(gi);
            return crate::style::note(&format!("#{gname} grubundan çıkarıldın."));
        }
        // Remove members no longer listed.
        let gid = st.gid;
        let gone: Vec<Member> = {
            let g = &mut self.state.groups[gi];
            let (keep, gone) = std::mem::take(&mut g.members).into_iter().partition(|m| m.mid == st.admin || st.members.iter().any(|x| x.0 == m.mid));
            g.members = keep;
            g.pending.retain(|p| st.members.iter().any(|x| x.0 == p.mid));
            gone
        };
        for m in gone {
            crate::style::note(&format!("{} #{} grubundan çıktı.", sanitize(&m.name), sanitize(&self.state.groups[gi].name)));
            self.drop_group_contact(gid, m.contact);
        }
        // Add new ones.
        for (mid, name) in st.members {
            let g = &mut self.state.groups[gi];
            if mid == st.you || mid == st.admin || g.member(mid).is_some() || g.members.len() + 1 >= MAX_MEMBERS {
                continue;
            }
            let name = if name.is_empty() { "?".into() } else { name };
            g.members.push(Member { mid, name, contact: None });
        }
        self.start_intros(gi);
    }

    fn on_intro(&mut self, cid: [u8; 8], d: &[u8]) {
        let mut r = Reader(d);
        let (Some(gid), Some(from), Some(to), Some(stage), Some(part), Some(total)) =
            (r.arr::<16>(), r.arr::<8>(), r.arr::<8>(), r.byte(), r.byte(), r.byte())
        else {
            return;
        };
        let chunk = r.0;
        let Some(gi) = self.group_by_id(&gid) else { return };
        let g = &self.state.groups[gi];
        if g.is_admin() {
            // Relay between two members; the sender must be who they claim.
            if g.member_by_contact(cid).map(|i| g.members[i].mid) != Some(from) {
                return;
            }
            if let Some(ci) = self.sendable(g.member(to).and_then(|i| g.members[i].contact)) {
                self.queue(ci, Kind::GroupIntro, d.to_vec(), None);
            }
            return;
        }
        let admin_contact = g.member(g.admin_mid).and_then(|i| g.members[i].contact);
        if admin_contact != Some(cid) || to != g.my_mid || g.member(from).is_none() || total == 0 || total > 4 || part >= total {
            return;
        }
        // Reassemble.
        let g = &mut self.state.groups[gi];
        let pi = match g.partial.iter().position(|p| p.from == from && p.stage == stage) {
            Some(i) if g.partial[i].parts.len() == total as usize => i,
            Some(i) => {
                g.partial[i].parts = vec![None; total as usize];
                i
            }
            None => {
                if g.partial.len() >= PARTIAL_MAX {
                    g.partial.remove(0);
                }
                g.partial.push(Partial { from, stage, parts: vec![None; total as usize] });
                g.partial.len() - 1
            }
        };
        g.partial[pi].parts[part as usize] = Some(chunk.to_vec());
        if g.partial[pi].parts.iter().any(Option::is_none) {
            return;
        }
        let body: Vec<u8> = g.partial.remove(pi).parts.into_iter().flatten().flatten().collect();
        let mi = g.member(from).unwrap();
        if g.members[mi].contact.is_some() {
            return;
        }
        let member_name = g.members[mi].name.clone();
        let gname = g.name.clone();
        match stage {
            STAGE_A => {
                let (my_mailbox, route) = self.new_route();
                let Ok((session, body_b)) = pairing::accept_body(&body, route) else { return };
                let id = self.add_group_contact(&member_name, &gname, gid, session);
                let ci = self.contact(id).unwrap();
                self.state.contacts[ci].my_mailbox = my_mailbox;
                self.state.contacts[ci].route_shared = self.state.provider.clone();
                self.state.groups[gi].members[mi].contact = Some(id);
                self.send_intro(gi, from, STAGE_B, &body_b);
            }
            STAGE_B => {
                let g = &mut self.state.groups[gi];
                let Some(pi) = g.pending.iter().position(|p| p.mid == from && pairing::b_matches(&body, &p.invite)) else { return };
                let Ok((session, route)) = pairing::confirm(&g.pending[pi].invite, &body) else { return };
                g.pending.remove(pi);
                let id = self.add_group_contact(&member_name, &gname, gid, session);
                let ci = self.contact(id).unwrap();
                if let Some(r) = route
                    && let Some(provider) = NodeDesc::from_bytes(&r[..64])
                {
                    self.state.contacts[ci].peer_route = Some(PeerRoute { provider, mailbox: r[64..].try_into().unwrap() });
                }
                self.state.groups[gi].members[mi].contact = Some(id);
                self.queue(ci, Kind::Hello, Vec::new(), None);
            }
            _ => return,
        }
        crate::style::note(&format!("#{}: {} ile doğrudan şifreli bağlantı kuruldu.", sanitize(&gname), sanitize(&member_name)));
    }

    fn add_group_contact(&mut self, member: &str, group: &str, gid: [u8; 16], session: pairing::Session) -> [u8; 8] {
        let base: String = format!("{}.{}", truncate(member, 16), truncate(group, 15)).chars().filter(|c| !c.is_whitespace() && !c.is_control()).collect();
        let mut name = base.clone();
        let mut n = 2;
        while self.contact_by_name(&name).is_some() {
            name = format!("{base}{n}");
            n += 1;
        }
        let id = crypto::random_bytes();
        let ci = self.add_contact(id, &name, session);
        self.state.contacts[ci].via_group = Some(gid);
        id
    }

    // ---------- views ----------

    pub(crate) fn group_history(&self, gi: usize, n: usize) {
        let g = &self.state.groups[gi];
        if g.history.is_empty() {
            return println!("(geçmiş boş)");
        }
        for m in g.history.iter().rev().take(n).rev() {
            let who = match m.from {
                None => "ben".to_string(),
                Some(mid) => self.member_name(gi, mid),
            };
            let mark = if m.from.is_none() {
                let open = m.out_ids.iter().filter(|id| self.state.outbox.iter().any(|o| o.msgid == **id)).count();
                crate::style::mark(open == 0, &format!(" ({}/{})", m.out_ids.len() - open, m.out_ids.len()))
            } else {
                String::new()
            };
            println!("{}{}", crate::style::chat_line(&crate::fmt_time(m.ts), None, &who, m.from.is_none(), &sanitize(&m.text)), mark);
        }
    }
}
