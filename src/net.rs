//! LAN transport. No internet needed: nodes find each other with a UDP
//! broadcast beacon and push envelopes over TCP. The link itself is plain:
//! envelopes are already encrypted, fixed-size and carry no recipient, so
//! every node simply sends its whole outbox (padded with decoys) to every
//! peer, and each receiver keeps only what it can decrypt.

use crate::Event;
use crate::envelope::ENVELOPE_LEN;
use socket2::{Domain, Protocol, Socket, Type};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

pub const BEACON_PORT: u16 = 47470;
pub const DEFAULT_PORT: u16 = 47471;
const MAX_BATCH: u32 = 4096;
const BEACON_LEN: usize = 10;
/// Cap on simultaneous inbound connections (each may buffer up to 4 MiB).
const MAX_CONNS: usize = 16;

/// Start the TCP listener; returns the port actually bound.
pub fn start_listener(port: u16, tx: Sender<Event>) -> std::io::Result<u16> {
    let listener = TcpListener::bind(("0.0.0.0", port))
        .or_else(|_| TcpListener::bind(("0.0.0.0", 0)))?;
    let bound = listener.local_addr()?.port();
    let active = Arc::new(AtomicUsize::new(0));
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if active.load(Ordering::SeqCst) >= MAX_CONNS {
                continue; // dropped: closes the connection
            }
            active.fetch_add(1, Ordering::SeqCst);
            let (tx, active) = (tx.clone(), active.clone());
            thread::spawn(move || {
                let _ = handle_conn(stream, tx);
                active.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Ok(bound)
}

fn handle_conn(mut s: TcpStream, tx: Sender<Event>) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let ip = s.peer_addr()?.ip();
    let mut head = [0u8; 6];
    s.read_exact(&mut head)?;
    let their_port = u16::from_le_bytes([head[0], head[1]]);
    let count = u32::from_le_bytes([head[2], head[3], head[4], head[5]]);
    if count > MAX_BATCH {
        return Ok(());
    }
    let mut envs = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let mut e = vec![0u8; ENVELOPE_LEN];
        s.read_exact(&mut e)?;
        envs.push(e);
    }
    let from = (their_port != 0).then(|| SocketAddr::new(ip, their_port));
    let _ = tx.send(Event::Incoming { envs, from });
    Ok(())
}

/// Push a batch to one peer in the background. Failures are silent.
pub fn send_batch(to: SocketAddr, my_port: u16, envs: Vec<Vec<u8>>) {
    thread::spawn(move || -> std::io::Result<()> {
        let mut s = TcpStream::connect_timeout(&to, Duration::from_secs(2))?;
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut buf = Vec::with_capacity(6 + envs.len() * ENVELOPE_LEN);
        buf.extend_from_slice(&my_port.to_le_bytes());
        buf.extend_from_slice(&(envs.len() as u32).to_le_bytes());
        for e in &envs {
            buf.extend_from_slice(e);
        }
        s.write_all(&buf)?;
        s.flush()
    });
}

/// UDP broadcast discovery. Beacon = random per-run node id (8) + TCP port (2).
pub fn start_beacon(my_port: u16, node_id: [u8; 8], tx: Sender<Event>) -> std::io::Result<()> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    sock.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), BEACON_PORT).into())?;
    let sock: UdpSocket = sock.into();
    let sender = sock.try_clone()?;

    let mut beacon = [0u8; BEACON_LEN];
    beacon[..8].copy_from_slice(&node_id);
    beacon[8..].copy_from_slice(&my_port.to_le_bytes());
    thread::spawn(move || {
        let dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), BEACON_PORT);
        loop {
            let _ = sender.send_to(&beacon, dest);
            thread::sleep(Duration::from_secs(5));
        }
    });
    thread::spawn(move || {
        let mut buf = [0u8; 64];
        while let Ok((n, src)) = sock.recv_from(&mut buf) {
            if n == BEACON_LEN && buf[..8] != node_id {
                let port = u16::from_le_bytes([buf[8], buf[9]]);
                let _ = tx.send(Event::Peer(SocketAddr::new(src.ip(), port)));
            }
        }
    });
    Ok(())
}
