//! Mixnet layer (Loopix design). Sphinx packets come from the audited
//! `sphinx-packet` crate; this module only routes, frames and fetches.
//!
//!   client --(Sphinx)--> mix --> mix --> mix --> provider (mailbox) <--fetch-- recipient
//!
//! Each hop peels one layer and learns only the next hop and a random delay
//! the sender chose. All packets are the same size; replays are refused.

use crate::Event;
use crate::crypto::{Key32, dh, gen_keypair, hkdf3, open, seal};
use crate::envelope::{ENVELOPE_LEN, decoy};
use crate::pairing::{decode_code, encode_code};
use serde::{Deserialize, Serialize};
use sphinx_packet::header::{HEADER_SIZE, delays};
use sphinx_packet::packet::builder::SphinxPacketBuilder;
use sphinx_packet::payload::PAYLOAD_OVERHEAD_SIZE;
use sphinx_packet::route::{Destination, DestinationAddressBytes, Node, NodeAddressBytes};
use sphinx_packet::{ProcessedPacketData, SphinxPacket};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::mpsc::Sender;
use std::time::Duration;
use x25519_v3 as xv3;

pub const PAYLOAD_SIZE: usize = ENVELOPE_LEN + PAYLOAD_OVERHEAD_SIZE;
pub const PACKET_LEN: usize = HEADER_SIZE + PAYLOAD_SIZE;
/// Destination meaning "cover traffic: discard at the last hop".
pub const DROP: [u8; 32] = [0u8; 32];

pub const FRAME_PACKET: u8 = 1;
pub const FRAME_FETCH: u8 = 2;
/// Read a room board without deleting (rooms have many readers).
pub const FRAME_BOARD: u8 = 3;
pub const FETCH_IDS: usize = 32;
pub const FETCH_BATCH: usize = 16;
const FETCH_PT_LEN: usize = 1 + FETCH_IDS * 32;
/// Fetch frame body after the frame byte: eph key + sealed id list.
pub const FETCH_REQ_LEN: usize = 32 + 24 + FETCH_PT_LEN + 16;
const FETCH_RESP_PT_LEN: usize = 4 + 1 + FETCH_BATCH * ENVELOPE_LEN;
pub const FETCH_RESP_LEN: usize = 24 + FETCH_RESP_PT_LEN + 16;

const KIND_NODE: u8 = b'N';
const NODE_CODE_BODY: usize = 1 + 32 + 32;

/// A relay as clients know it: where it listens and its public key.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub struct NodeDesc {
    pub addr: SocketAddr,
    pub key: [u8; 32],
}

impl NodeDesc {
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&self.key);
        b[32..].copy_from_slice(&addr_bytes(&self.addr));
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<NodeDesc> {
        if b.len() != 64 {
            return None;
        }
        Some(NodeDesc { key: b[..32].try_into().ok()?, addr: bytes_addr(b[32..].try_into().ok()?)? })
    }

    pub fn code(&self) -> String {
        let mut body = vec![KIND_NODE];
        body.extend_from_slice(&self.to_bytes());
        encode_code(&body)
    }

    pub fn from_code(code: &str) -> Result<NodeDesc, &'static str> {
        let body = decode_code(code, KIND_NODE, &[NODE_CODE_BODY])?;
        NodeDesc::from_bytes(&body[1..]).ok_or("düğüm adresi okunamadı")
    }

    fn node(&self) -> Node {
        Node::new(NodeAddressBytes::from_bytes(addr_bytes(&self.addr)), xv3::PublicKey::from(self.key))
    }
}

/// SocketAddr in Sphinx's 32-byte address slot: [4|6][16 ip][2 port][pad].
pub fn addr_bytes(a: &SocketAddr) -> [u8; 32] {
    let mut b = [0u8; 32];
    match a.ip() {
        IpAddr::V4(ip) => {
            b[0] = 4;
            b[1..5].copy_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            b[0] = 6;
            b[1..17].copy_from_slice(&ip.octets());
        }
    }
    b[17..19].copy_from_slice(&a.port().to_be_bytes());
    b
}

pub fn bytes_addr(b: &[u8; 32]) -> Option<SocketAddr> {
    let port = u16::from_be_bytes([b[17], b[18]]);
    let ip = match b[0] {
        4 => IpAddr::V4(Ipv4Addr::new(b[1], b[2], b[3], b[4])),
        6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[1..17]).ok()?)),
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Build one Sphinx packet: through `mixes`, ending at `last` for `dest`.
/// Returns the first hop and the packet bytes (always PACKET_LEN).
pub fn build(mixes: &[NodeDesc], last: &NodeDesc, dest: [u8; 32], msg: &[u8], hop_delay: Duration) -> Option<(SocketAddr, Vec<u8>)> {
    let route: Vec<Node> = mixes.iter().chain(std::iter::once(last)).map(NodeDesc::node).collect();
    let first = mixes.first().unwrap_or(last).addr;
    let delays = delays::generate_from_average_duration(route.len(), hop_delay);
    let destination = Destination::new(DestinationAddressBytes::from_bytes(dest), [0u8; 16]);
    let pkt = SphinxPacketBuilder::new()
        .with_payload_size(PAYLOAD_SIZE)
        .build_packet(msg, &route, &destination, &delays)
        .ok()?;
    let bytes = pkt.to_bytes();
    debug_assert_eq!(bytes.len(), PACKET_LEN);
    Some((first, bytes))
}

pub enum Processed {
    Forward { to: SocketAddr, delay: Duration, packet: Vec<u8> },
    Deliver { mailbox: [u8; 32], envelope: Vec<u8> },
    Drop,
}

/// The packet's group element: unique per packet per hop, used as replay tag.
pub fn replay_tag(bytes: &[u8]) -> Option<[u8; 32]> {
    (bytes.len() == PACKET_LEN).then(|| bytes[..32].try_into().unwrap())
}

/// Peel one layer. None for anything malformed or not meant for this key.
pub fn process(bytes: &[u8], key: &xv3::StaticSecret) -> Option<Processed> {
    if bytes.len() != PACKET_LEN {
        return None;
    }
    let pkt = SphinxPacket::from_bytes(bytes).ok()?;
    match pkt.process(key).ok()?.data {
        ProcessedPacketData::ForwardHop { next_hop_packet, next_hop_address, delay } => Some(Processed::Forward {
            to: bytes_addr(next_hop_address.as_bytes())?,
            delay: delay.to_duration().min(Duration::from_secs(600)),
            packet: next_hop_packet.to_bytes(),
        }),
        ProcessedPacketData::FinalHop { destination, payload, .. } => {
            let mailbox = destination.as_bytes();
            if mailbox == DROP {
                return Some(Processed::Drop);
            }
            let envelope = payload.recover_plaintext().ok()?;
            (envelope.len() == ENVELOPE_LEN).then_some(Processed::Deliver { mailbox, envelope })
        }
    }
}

// ---------- encrypted mailbox fetch ----------

fn fetch_keys(shared: &Key32, eph_pub: &[u8; 32], node_pub: &[u8; 32]) -> (Key32, Key32) {
    let mut salt = eph_pub.to_vec();
    salt.extend_from_slice(node_pub);
    let (req, resp, _) = hkdf3(&salt, &shared.0, b"kuytu/v1/fetch");
    (req, resp)
}

/// Client: frame = [FRAME_FETCH] eph_pub seal(ids). Returns frame and response key.
pub fn fetch_request(node: &NodeDesc, ids: &[[u8; 32]]) -> Option<(Vec<u8>, Key32)> {
    let ids = &ids[..ids.len().min(FETCH_IDS)];
    let (eph_sec, eph_pub) = gen_keypair();
    let (req, resp) = fetch_keys(&dh(&eph_sec, &node.key)?, &eph_pub, &node.key);
    let mut pt = vec![0u8; FETCH_PT_LEN];
    pt[0] = ids.len() as u8;
    for (i, id) in ids.iter().enumerate() {
        pt[1 + i * 32..33 + i * 32].copy_from_slice(id);
    }
    let mut frame = vec![FRAME_FETCH];
    frame.extend_from_slice(&eph_pub);
    frame.extend_from_slice(&seal(&req, b"kuytu/v1/fetch-req", &pt));
    Some((frame, resp))
}

/// Relay: open a fetch body (after the frame byte).
pub fn fetch_open(node_sec: &Key32, node_pub: &[u8; 32], body: &[u8]) -> Option<(Vec<[u8; 32]>, Key32)> {
    if body.len() != FETCH_REQ_LEN {
        return None;
    }
    let eph_pub: [u8; 32] = body[..32].try_into().ok()?;
    let (req, resp) = fetch_keys(&dh(node_sec, &eph_pub)?, &eph_pub, node_pub);
    let pt = open(&req, b"kuytu/v1/fetch-req", &body[32..])?;
    let n = (pt[0] as usize).min(FETCH_IDS);
    let ids = (0..n).map(|i| pt[1 + i * 32..33 + i * 32].try_into().unwrap()).collect();
    Some((ids, resp))
}

/// Relay: fixed-size response, padded with decoys.
pub fn fetch_seal(resp: &Key32, envs: &[Vec<u8>], remaining: u32) -> Vec<u8> {
    let mut pt = Vec::with_capacity(FETCH_RESP_PT_LEN);
    pt.extend_from_slice(&remaining.to_le_bytes());
    pt.push(envs.len().min(FETCH_BATCH) as u8);
    for i in 0..FETCH_BATCH {
        match envs.get(i) {
            Some(e) => pt.extend_from_slice(e),
            None => pt.extend_from_slice(&decoy()),
        }
    }
    seal(resp, b"kuytu/v1/fetch-resp", &pt)
}

pub fn fetch_unseal(resp: &Key32, data: &[u8]) -> Option<(Vec<Vec<u8>>, u32)> {
    let pt = open(resp, b"kuytu/v1/fetch-resp", data)?;
    if pt.len() != FETCH_RESP_PT_LEN {
        return None;
    }
    let remaining = u32::from_le_bytes(pt[..4].try_into().ok()?);
    let n = (pt[4] as usize).min(FETCH_BATCH);
    let envs = (0..n).map(|i| pt[5 + i * ENVELOPE_LEN..5 + (i + 1) * ENVELOPE_LEN].to_vec()).collect();
    Some((envs, remaining))
}

// ---------- room board read (encrypted, fixed size, non-destructive) ----------

const BOARD_PT_LEN: usize = 32 + 8;
pub const BOARD_REQ_LEN: usize = 32 + 24 + BOARD_PT_LEN + 16;
const BOARD_RESP_PT_LEN: usize = 8 + 4 + 1 + FETCH_BATCH * ENVELOPE_LEN;
pub const BOARD_RESP_LEN: usize = 24 + BOARD_RESP_PT_LEN + 16;

pub fn board_request(node: &NodeDesc, board: &[u8; 32], since: u64) -> Option<(Vec<u8>, Key32)> {
    let (eph_sec, eph_pub) = gen_keypair();
    let (req, resp) = fetch_keys(&dh(&eph_sec, &node.key)?, &eph_pub, &node.key);
    let mut pt = board.to_vec();
    pt.extend_from_slice(&since.to_le_bytes());
    let mut frame = vec![FRAME_BOARD];
    frame.extend_from_slice(&eph_pub);
    frame.extend_from_slice(&seal(&req, b"kuytu/v1/board-req", &pt));
    Some((frame, resp))
}

pub fn board_open(node_sec: &Key32, node_pub: &[u8; 32], body: &[u8]) -> Option<([u8; 32], u64, Key32)> {
    if body.len() != BOARD_REQ_LEN {
        return None;
    }
    let eph_pub: [u8; 32] = body[..32].try_into().ok()?;
    let (req, resp) = fetch_keys(&dh(node_sec, &eph_pub)?, &eph_pub, node_pub);
    let pt = open(&req, b"kuytu/v1/board-req", &body[32..])?;
    Some((pt[..32].try_into().ok()?, u64::from_le_bytes(pt[32..40].try_into().ok()?), resp))
}

pub fn board_seal(resp: &Key32, envs: &[Vec<u8>], cursor: u64, remaining: u32) -> Vec<u8> {
    let mut pt = Vec::with_capacity(BOARD_RESP_PT_LEN);
    pt.extend_from_slice(&cursor.to_le_bytes());
    pt.extend_from_slice(&remaining.to_le_bytes());
    pt.push(envs.len().min(FETCH_BATCH) as u8);
    for i in 0..FETCH_BATCH {
        match envs.get(i) {
            Some(e) => pt.extend_from_slice(e),
            None => pt.extend_from_slice(&decoy()),
        }
    }
    seal(resp, b"kuytu/v1/board-resp", &pt)
}

pub fn board_unseal(resp: &Key32, data: &[u8]) -> Option<(Vec<Vec<u8>>, u64, u32)> {
    let pt = open(resp, b"kuytu/v1/board-resp", data)?;
    if pt.len() != BOARD_RESP_PT_LEN {
        return None;
    }
    let cursor = u64::from_le_bytes(pt[..8].try_into().ok()?);
    let remaining = u32::from_le_bytes(pt[8..12].try_into().ok()?);
    let n = (pt[12] as usize).min(FETCH_BATCH);
    let envs = (0..n).map(|i| pt[13 + i * ENVELOPE_LEN..13 + (i + 1) * ENVELOPE_LEN].to_vec()).collect();
    Some((envs, cursor, remaining))
}

// ---------- client network calls (background, silent on failure) ----------

/// Optional SOCKS5 proxy for every mixnet connection (Tor, an SSH -D tunnel,
/// any proxy you run). Hides your IP from the first mix and your provider.
pub static SOCKS: std::sync::OnceLock<SocketAddr> = std::sync::OnceLock::new();

fn connect(to: SocketAddr) -> std::io::Result<TcpStream> {
    let Some(proxy) = SOCKS.get() else {
        return TcpStream::connect_timeout(&to, Duration::from_secs(3));
    };
    let mut s = TcpStream::connect_timeout(proxy, Duration::from_secs(5))?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let bad = |m: &str| std::io::Error::other(m.to_string());
    // RFC 1928: greeting with "no authentication" only.
    s.write_all(&[5, 1, 0])?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    if r != [5, 0] {
        return Err(bad("SOCKS5 proxy refused"));
    }
    let mut req = vec![5, 1, 0];
    match to.ip() {
        IpAddr::V4(ip) => {
            req.push(1);
            req.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            req.push(4);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&to.port().to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[0] != 5 || head[1] != 0 {
        return Err(bad("SOCKS5 connect failed"));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n)?;
            n[0] as usize + 2
        }
        _ => return Err(bad("SOCKS5 bad reply")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest)?;
    Ok(s)
}

pub fn send_packet(to: SocketAddr, packet: Vec<u8>) {
    std::thread::spawn(move || -> std::io::Result<()> {
        let mut s = connect(to)?;
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut buf = Vec::with_capacity(1 + packet.len());
        buf.push(FRAME_PACKET);
        buf.extend_from_slice(&packet);
        s.write_all(&buf)
    });
}

/// Read a room board from `since`; keeps reading while more is waiting.
pub fn fetch_board(node: NodeDesc, board: [u8; 32], mut since: u64, tx: Sender<Event>) {
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Some((frame, resp)) = board_request(&node, &board, since) else { return };
            let result = (|| -> std::io::Result<Vec<u8>> {
                let mut s = connect(node.addr)?;
                s.set_read_timeout(Some(Duration::from_secs(30)))?;
                s.write_all(&frame)?;
                let mut out = vec![0u8; BOARD_RESP_LEN];
                s.read_exact(&mut out)?;
                Ok(out)
            })();
            let Ok(data) = result else { return };
            let Some((envs, cursor, remaining)) = board_unseal(&resp, &data) else { return };
            if cursor != since || !envs.is_empty() {
                let _ = tx.send(Event::Board { board, envs, cursor });
            }
            since = cursor;
            if remaining == 0 {
                return;
            }
        }
    });
}

/// Fetch from our provider. Fetches again right away while more is waiting.
pub fn fetch(node: NodeDesc, ids: Vec<[u8; 32]>, tx: Sender<Event>) {
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Some((frame, resp)) = fetch_request(&node, &ids) else { return };
            let result = (|| -> std::io::Result<Vec<u8>> {
                let mut s = connect(node.addr)?;
                s.set_read_timeout(Some(Duration::from_secs(30)))?;
                s.write_all(&frame)?;
                let mut out = vec![0u8; FETCH_RESP_LEN];
                s.read_exact(&mut out)?;
                Ok(out)
            })();
            let Ok(data) = result else { return };
            let Some((envs, remaining)) = fetch_unseal(&resp, &data) else { return };
            if !envs.is_empty() {
                let _ = tx.send(Event::Incoming { envs, from: None });
            }
            if remaining == 0 {
                return;
            }
        }
    });
}
