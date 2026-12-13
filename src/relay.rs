//! `kuytu relay`: one process that is both a mix node and a mailbox provider.
//! It keeps no logs about packets: no addresses, no times, no mailbox ids.
//! Only total counters are printed, once a minute.

use crate::crypto::{Key32, random_bytes};
use crate::envelope::ENVELOPE_LEN;
use crate::mix::{self, BOARD_REQ_LEN, FETCH_BATCH, FETCH_REQ_LEN, FRAME_BOARD, FRAME_FETCH, FRAME_PACKET, NodeDesc, PACKET_LEN, Processed};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use x25519_v3 as xv3;

const MAX_CONNS: usize = 256;
const MAILBOX_MAX: usize = 1000;
const MAILBOXES_MAX: usize = 100_000;
const MAILBOX_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const REPLAY_GEN: usize = 1_000_000;
/// Cap on packets waiting out their delay (~1.4 KB each), against floods.
const HELD_MAX: usize = 100_000;

pub struct RelayArgs {
    pub listen: SocketAddr,
    pub public: Option<SocketAddr>,
    pub key_file: PathBuf,
    /// Other relays, for this relay's own loop cover traffic.
    pub peers: Vec<NodeDesc>,
    pub cover_every: Duration,
}

struct Replay {
    current: HashSet<[u8; 32]>,
    previous: HashSet<[u8; 32]>,
}

impl Replay {
    /// True if new. Two generations bound memory; see README limits.
    fn insert(&mut self, tag: [u8; 32]) -> bool {
        if self.current.contains(&tag) || self.previous.contains(&tag) {
            return false;
        }
        if self.current.len() >= REPLAY_GEN {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(tag);
        true
    }
}

#[derive(Default)]
struct Stats {
    forwarded: AtomicU64,
    delivered: AtomicU64,
    dropped: AtomicU64,
    fetches: AtomicU64,
    rejected: AtomicU64,
    loops_sent: AtomicU64,
    loops_back: AtomicU64,
}

struct Shared {
    sphinx_key: xv3::StaticSecret,
    key: Key32,
    public: [u8; 32],
    replay: Mutex<Replay>,
    /// Mailbox id -> (envelope, arrival, sequence number for board reads).
    mailboxes: Mutex<HashMap<[u8; 32], VecDeque<(Vec<u8>, Instant, u64)>>>,
    seq: AtomicU64,
    scheduler: Mutex<Sender<(Instant, SocketAddr, Vec<u8>)>>,
    stats: Stats,
    /// Secret destination of this relay's own loop packets.
    loop_id: [u8; 32],
}

fn load_key(path: &PathBuf) -> std::io::Result<[u8; 32]> {
    match std::fs::read(path) {
        Ok(b) if b.len() == 32 => Ok(b.try_into().unwrap()),
        Ok(_) => Err(std::io::Error::other("anahtar dosyası bozuk (32 bayt olmalı)")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let k: [u8; 32] = random_bytes();
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(path, k)?;
            Ok(k)
        }
        Err(e) => Err(e),
    }
}

/// Best guess at this machine's LAN address (UDP connect sends nothing).
fn local_ip() -> Option<std::net::IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    Some(s.local_addr().ok()?.ip())
}

pub fn run(args: RelayArgs) -> std::io::Result<()> {
    let raw = load_key(&args.key_file)?;
    let sphinx_key = xv3::StaticSecret::from(raw);
    let public = xv3::PublicKey::from(&sphinx_key).to_bytes();
    let listener = TcpListener::bind(args.listen)?;
    let bound = listener.local_addr()?;
    let advertised = args.public.unwrap_or_else(|| {
        let ip = if bound.ip().is_unspecified() { local_ip().unwrap_or(bound.ip()) } else { bound.ip() };
        SocketAddr::new(ip, bound.port())
    });
    let desc = NodeDesc { addr: advertised, key: public };

    let (tx, rx) = channel();
    let shared = Arc::new(Shared {
        sphinx_key,
        key: Key32(raw),
        public,
        replay: Mutex::new(Replay { current: HashSet::new(), previous: HashSet::new() }),
        mailboxes: Mutex::new(HashMap::new()),
        seq: AtomicU64::new(1),
        scheduler: Mutex::new(tx),
        stats: Stats::default(),
        loop_id: random_bytes(),
    });

    println!("kuytu relay {} — karıştırıcı düğüm + posta kutusu", env!("CARGO_PKG_VERSION"));
    println!("Dinleniyor: {bound}   Duyurulan adres: {advertised}");
    crate::style::init();
    println!("Düğüm kodu (istemcilerde: /dugum <kod>, posta kutusu için: /kutu <kod>):\n{}", crate::style::code(&desc.code()));
    println!("Bu düğüm paket kaydı tutmaz; yalnızca dakikada bir toplam sayılar yazılır.");

    std::thread::spawn(move || scheduler(rx));
    let s2 = shared.clone();
    std::thread::spawn(move || stats_loop(s2));
    if !args.peers.is_empty() {
        println!("Sahte döngü trafiği açık: {} düğüm üzerinden, ortalama {} ms'de bir.", args.peers.len(), args.cover_every.as_millis());
        let (s3, me) = (shared.clone(), desc.clone());
        std::thread::spawn(move || cover_loop(s3, me, args.peers, args.cover_every));
    }

    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming().flatten() {
        if active.load(Ordering::SeqCst) >= MAX_CONNS {
            continue;
        }
        active.fetch_add(1, Ordering::SeqCst);
        let (shared, active) = (shared.clone(), active.clone());
        std::thread::spawn(move || {
            let _ = handle(stream, &shared);
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}

fn handle(mut s: TcpStream, sh: &Shared) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut kind = [0u8; 1];
    s.read_exact(&mut kind)?;
    match kind[0] {
        FRAME_PACKET => {
            let mut pkt = vec![0u8; PACKET_LEN];
            s.read_exact(&mut pkt)?;
            drop(s);
            on_packet(&pkt, sh);
        }
        FRAME_FETCH => {
            let mut body = vec![0u8; FETCH_REQ_LEN];
            s.read_exact(&mut body)?;
            let Some((ids, resp)) = mix::fetch_open(&sh.key, &sh.public, &body) else {
                sh.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            };
            let (envs, remaining) = take_mail(sh, &ids);
            sh.stats.fetches.fetch_add(1, Ordering::Relaxed);
            s.set_write_timeout(Some(Duration::from_secs(10)))?;
            s.write_all(&mix::fetch_seal(&resp, &envs, remaining))?;
        }
        FRAME_BOARD => {
            let mut body = vec![0u8; BOARD_REQ_LEN];
            s.read_exact(&mut body)?;
            let Some((board, since, resp)) = mix::board_open(&sh.key, &sh.public, &body) else {
                sh.stats.rejected.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            };
            let (envs, cursor, remaining) = read_board(sh, &board, since);
            sh.stats.fetches.fetch_add(1, Ordering::Relaxed);
            s.set_write_timeout(Some(Duration::from_secs(10)))?;
            s.write_all(&mix::board_seal(&resp, &envs, cursor, remaining))?;
        }
        _ => {}
    }
    Ok(())
}

/// Room boards are read, not emptied: every member reads the same envelopes.
fn read_board(sh: &Shared, board: &[u8; 32], since: u64) -> (Vec<Vec<u8>>, u64, u32) {
    let mut mb = sh.mailboxes.lock().unwrap();
    let Some(q) = mb.get_mut(board) else { return (Vec::new(), since, 0) };
    q.retain(|(_, at, _)| at.elapsed() < MAILBOX_TTL);
    let newer: Vec<&(Vec<u8>, Instant, u64)> = q.iter().filter(|e| e.2 > since).collect();
    let out: Vec<Vec<u8>> = newer.iter().take(FETCH_BATCH).map(|e| e.0.clone()).collect();
    let cursor = newer.iter().take(FETCH_BATCH).map(|e| e.2).last().unwrap_or(since);
    let remaining = newer.len().saturating_sub(FETCH_BATCH) as u32;
    (out, cursor, remaining)
}

fn on_packet(pkt: &[u8], sh: &Shared) {
    let Some(tag) = mix::replay_tag(pkt) else { return };
    if sh.replay.lock().unwrap().current.contains(&tag) {
        sh.stats.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let Some(processed) = mix::process(pkt, &sh.sphinx_key) else {
        sh.stats.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    };
    // Record only after a valid MAC, so garbage can't flush the replay set.
    if !sh.replay.lock().unwrap().insert(tag) {
        sh.stats.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    }
    match processed {
        Processed::Forward { to, delay, packet } => {
            let _ = sh.scheduler.lock().unwrap().send((Instant::now() + delay, to, packet));
            sh.stats.forwarded.fetch_add(1, Ordering::Relaxed);
        }
        Processed::Deliver { mailbox, .. } if mailbox == sh.loop_id => {
            sh.stats.loops_back.fetch_add(1, Ordering::Relaxed);
        }
        Processed::Deliver { mailbox, envelope } => {
            let mut mb = sh.mailboxes.lock().unwrap();
            if mb.len() >= MAILBOXES_MAX && !mb.contains_key(&mailbox) {
                return;
            }
            let q = mb.entry(mailbox).or_default();
            if q.len() >= MAILBOX_MAX {
                q.pop_front();
            }
            q.push_back((envelope, Instant::now(), sh.seq.fetch_add(1, Ordering::Relaxed)));
            sh.stats.delivered.fetch_add(1, Ordering::Relaxed);
        }
        Processed::Drop => {
            sh.stats.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Delivered mail is deleted from the relay as it is handed out.
fn take_mail(sh: &Shared, ids: &[[u8; 32]]) -> (Vec<Vec<u8>>, u32) {
    let mut mb = sh.mailboxes.lock().unwrap();
    let mut out = Vec::new();
    for id in ids {
        if let Some(q) = mb.get_mut(id) {
            q.retain(|(_, at, _)| at.elapsed() < MAILBOX_TTL);
            while out.len() < FETCH_BATCH {
                match q.pop_front() {
                    Some((e, _, _)) => out.push(e),
                    None => break,
                }
            }
        }
    }
    mb.retain(|_, q| !q.is_empty());
    let remaining: usize = ids.iter().filter_map(|id| mb.get(id)).map(|q| q.len()).sum();
    debug_assert!(out.iter().all(|e| e.len() == ENVELOPE_LEN));
    (out, remaining as u32)
}

/// Holds each packet until its sender-chosen delay passes, then forwards it.
/// Output order is therefore unrelated to input order.
fn scheduler(rx: Receiver<(Instant, SocketAddr, Vec<u8>)>) {
    let mut heap: BinaryHeap<Reverse<(Instant, u64, SocketAddr, Vec<u8>)>> = BinaryHeap::new();
    let mut seq = 0u64;
    loop {
        let wait = heap
            .peek()
            .map(|Reverse((t, ..))| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_secs(1));
        match rx.recv_timeout(wait) {
            Ok((t, to, pkt)) => {
                if heap.len() < HELD_MAX {
                    seq += 1;
                    heap.push(Reverse((t, seq, to, pkt)));
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while heap.peek().is_some_and(|Reverse((t, ..))| *t <= Instant::now()) {
            let Reverse((_, _, to, pkt)) = heap.pop().unwrap();
            mix::send_packet(to, pkt);
        }
    }
}

/// Loopix node loops: packets through two other relays back to this one.
/// They keep traffic flowing when clients are quiet, and if many stop coming
/// back, someone is likely holding or dropping traffic (an n-1 attack).
fn cover_loop(sh: Arc<Shared>, me: NodeDesc, peers: Vec<NodeDesc>, mean: Duration) {
    use rand::Rng;
    use rand::rngs::OsRng;
    use rand::seq::SliceRandom;
    loop {
        let u: f64 = OsRng.gen_range(f64::EPSILON..1.0);
        std::thread::sleep(mean.mul_f64((-u.ln()).min(10.0)));
        let route: Vec<NodeDesc> = (0..2).filter_map(|_| peers.choose(&mut OsRng).cloned()).collect();
        if let Some((to, pkt)) = mix::build(&route, &me, sh.loop_id, &crate::envelope::decoy(), Duration::from_millis(500)) {
            mix::send_packet(to, pkt);
            sh.stats.loops_sent.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn stats_loop(sh: Arc<Shared>) {
    loop {
        std::thread::sleep(Duration::from_secs(60));
        let boxes = sh.mailboxes.lock().unwrap().len();
        let st = &sh.stats;
        let (sent, back) = (st.loops_sent.swap(0, Ordering::Relaxed), st.loops_back.swap(0, Ordering::Relaxed));
        println!(
            "[dakikalık] iletilen {} | kutuya bırakılan {} | atılan sahte {} | yoklama {} | reddedilen {} | dolu kutu {}{}",
            st.forwarded.swap(0, Ordering::Relaxed),
            st.delivered.swap(0, Ordering::Relaxed),
            st.dropped.swap(0, Ordering::Relaxed),
            st.fetches.swap(0, Ordering::Relaxed),
            st.rejected.swap(0, Ordering::Relaxed),
            boxes,
            if sent > 0 { format!(" | döngü {back}/{sent} döndü") } else { String::new() }
        );
        // Loops sent in the last minute may still be in flight; only a big gap counts.
        if sent >= 20 && back * 2 < sent {
            crate::style::err(&format!("Döngü paketlerinin yarısından fazlası dönmedi: bir düğüm trafiği tutuyor ya da atıyor olabilir."));
        }
    }
}
