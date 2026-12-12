use crate::envelope::{ENVELOPE_LEN, Kind, MAX_DATA, Payload, split_text};
use crate::pairing::{self, Session};
use crate::store::{OpenResult, Vault};

fn pair() -> (Session, Session) {
    let (inv, body_a) = pairing::create_invite(0);
    let (bob, code_b) = pairing::accept(&pairing::encode_code(&body_a), None).unwrap();
    let body_b = pairing::decode_code_b(&code_b).unwrap();
    assert!(pairing::b_matches(&body_b, &inv));
    let (alice, route) = pairing::confirm(&inv, &body_b).unwrap();
    assert!(route.is_none());
    (alice, bob)
}

fn send(s: &mut Session, text: &str) -> Vec<u8> {
    let p = Payload { kind: Kind::Text, msgid: [7; 16], ts: 1, data: text.as_bytes().to_vec() };
    let ad = s.ad.clone();
    s.ratchet.encrypt(&p.encode(), &ad).unwrap()
}

fn recv(s: &mut Session, env: &[u8]) -> Option<String> {
    let (r, pt) = s.ratchet.decrypt(env, &s.ad)?;
    s.ratchet = r;
    Some(String::from_utf8(Payload::decode(&pt)?.data).unwrap())
}

#[test]
fn pairing_agrees_and_safety_numbers_match() {
    let (a, b) = pair();
    assert_eq!(a.ad, b.ad);
    assert_eq!(
        pairing::safety_number(&a.my_id_pub, &a.peer_id_pub),
        pairing::safety_number(&b.my_id_pub, &b.peer_id_pub)
    );
    assert!(a.ratchet.can_send());
    assert!(!b.ratchet.can_send());
}

#[test]
fn conversation_out_of_order_and_many_ratchet_steps() {
    let (mut a, mut b) = pair();
    let m1 = send(&mut a, "bir");
    let m2 = send(&mut a, "iki");
    let m3 = send(&mut a, "üç");
    for m in [&m1, &m2, &m3] {
        assert_eq!(m.len(), ENVELOPE_LEN);
    }
    assert_eq!(recv(&mut b, &m3).as_deref(), Some("üç"));
    assert_eq!(recv(&mut b, &m1).as_deref(), Some("bir"));
    assert!(b.ratchet.can_send());
    let r1 = send(&mut b, "cevap");
    assert_eq!(recv(&mut b.clone(), &m2).as_deref(), Some("iki"));
    assert_eq!(recv(&mut b, &m2).as_deref(), Some("iki"));
    assert_eq!(recv(&mut a, &r1).as_deref(), Some("cevap"));
    for i in 0..50 {
        let x = send(&mut a, &format!("a{i}"));
        assert_eq!(recv(&mut b, &x), Some(format!("a{i}")));
        let y = send(&mut b, &format!("b{i}"));
        assert_eq!(recv(&mut a, &y), Some(format!("b{i}")));
    }
    // Late message from an old epoch still opens with a stored skipped key.
    let late = send(&mut a, "geç");
    let next = send(&mut a, "sonraki");
    assert_eq!(recv(&mut b, &next).as_deref(), Some("sonraki"));
    assert_eq!(recv(&mut b, &late).as_deref(), Some("geç"));
}

#[test]
fn replay_and_tamper_rejected_without_breaking_session() {
    let (mut a, mut b) = pair();
    let m1 = send(&mut a, "x");
    assert!(recv(&mut b, &m1).is_some());
    assert!(recv(&mut b, &m1).is_none(), "replay must fail");
    let m2 = send(&mut a, "y");
    for pos in [0usize, 30, 100, 500, ENVELOPE_LEN - 1] {
        let mut bad = m2.clone();
        bad[pos] ^= 1;
        assert!(recv(&mut b, &bad).is_none(), "tamper at {pos} must fail");
    }
    assert_eq!(recv(&mut b, &m2).as_deref(), Some("y"));
}

#[test]
fn other_contacts_cannot_open_envelopes() {
    let (mut a, _b) = pair();
    let (_c, mut d) = pair();
    let m = send(&mut a, "gizli");
    assert!(recv(&mut d, &m).is_none());
    assert!(recv(&mut d, &crate::envelope::decoy()).is_none());
}

#[test]
fn codes_detect_typos_and_wrong_kind() {
    let (_, body_a) = pairing::create_invite(0);
    let code_a = pairing::encode_code(&body_a);
    let mut chars: Vec<char> = code_a.chars().collect();
    chars[3] = if chars[3] == 'A' { 'B' } else { 'A' };
    let typo: String = chars.into_iter().collect();
    assert!(pairing::accept(&typo, None).is_err());
    let (inv, _) = pairing::create_invite(0);
    assert!(pairing::decode_code_b(&code_a).is_err(), "code A is not a code B");
    assert!(pairing::confirm(&inv, &body_a).is_err(), "raw code A body is not a code B");
    // Lowercase and extra spaces are accepted.
    assert!(pairing::accept(&code_a.to_lowercase().replace('-', " "), None).is_ok());
}

#[test]
fn vault_roundtrip_and_wrong_pass() {
    let dir = std::env::temp_dir().join(format!("kuytu-test-{}", std::process::id()));
    let path = dir.join("p.kuytu");
    let v = Vault::create(&path, b"dogru parola");
    v.save(b"{\"x\":1}").unwrap();
    assert!(matches!(Vault::open(&path, b"yanlis parola").unwrap(), OpenResult::WrongPass));
    match Vault::open(&path, b"dogru parola").unwrap() {
        OpenResult::Opened(v, pt) => {
            assert_eq!(&pt[..], b"{\"x\":1}");
            v.destroy().unwrap();
        }
        _ => panic!("right pass rejected"),
    }
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn duress_passphrase_is_recognized_and_hidden() {
    let dir = std::env::temp_dir().join(format!("kuytu-duress-{}", std::process::id()));
    let path = dir.join("p.kuytu");
    let mut v = Vault::create(&path, b"ana parola 123");
    assert!(v.set_duress(Some(b"ana parola 123")).is_err(), "same as main must be refused");
    v.save(b"{}").unwrap();
    let before = std::fs::read(&path).unwrap();
    v.set_duress(Some(b"panik parola 9")).unwrap();
    v.save(b"{}").unwrap();
    let after = std::fs::read(&path).unwrap();
    // Same layout and size with or without a panic passphrase.
    assert_eq!(before.len(), after.len());
    assert!(matches!(Vault::open(&path, b"panik parola 9").unwrap(), OpenResult::Duress));
    assert!(matches!(Vault::open(&path, b"baska parola").unwrap(), OpenResult::WrongPass));
    match Vault::open(&path, b"ana parola 123").unwrap() {
        OpenResult::Opened(mut v, _) => {
            v.set_duress(None).unwrap();
            v.save(b"{}").unwrap();
        }
        _ => panic!("main pass rejected"),
    }
    assert!(matches!(Vault::open(&path, b"panik parola 9").unwrap(), OpenResult::WrongPass));
    // Old layout (salt || sealed) still opens.
    let salt = [3u8; 16];
    let key = crate::crypto::derive_storage_key(b"eski parola", &salt);
    let mut old = salt.to_vec();
    old.extend_from_slice(&crate::crypto::seal(&key, b"kuytu/v1/profile", b"{}"));
    std::fs::write(&path, old).unwrap();
    assert!(matches!(Vault::open(&path, b"eski parola").unwrap(), OpenResult::Opened(..)));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn split_and_sanitize() {
    let long = "ğ".repeat(1000);
    let parts = split_text(&long);
    assert!(parts.iter().all(|p| p.len() <= MAX_DATA));
    assert_eq!(parts.concat(), long);
    let evil = "hi\x1b[2J\x1b]0;x\x07\u{202e}tset";
    let clean = crate::sanitize(evil);
    assert!(!clean.contains('\x1b') && !clean.contains('\u{202e}') && !clean.contains('\x07'));
}

// ---------- mixnet ----------

use crate::mix::{self, NodeDesc, Processed};
use x25519_v3 as xv3;

fn node(port: u16) -> (NodeDesc, xv3::StaticSecret, [u8; 32]) {
    let raw: [u8; 32] = crate::crypto::random_bytes();
    let sk = xv3::StaticSecret::from(raw);
    let addr = format!("10.0.0.{}:{}", port % 250, port).parse().unwrap();
    (NodeDesc { addr, key: xv3::PublicKey::from(&sk).to_bytes() }, sk, raw)
}

#[test]
fn sphinx_four_hops_unlinkable_and_delivered() {
    let nodes: Vec<_> = (1..=4).map(|i| node(47480 + i)).collect();
    let mixes: Vec<NodeDesc> = nodes[..3].iter().map(|n| n.0.clone()).collect();
    let mailbox: [u8; 32] = crate::crypto::random_bytes();
    let env = crate::envelope::decoy();
    let (first, mut pkt) = mix::build(&mixes, &nodes[3].0, mailbox, &env, std::time::Duration::from_millis(500)).unwrap();
    assert_eq!(first, nodes[0].0.addr);
    assert_eq!(pkt.len(), mix::PACKET_LEN);
    let mut tags = std::collections::HashSet::new();
    for (i, (desc, sk, _)) in nodes.iter().enumerate() {
        assert!(tags.insert(mix::replay_tag(&pkt).unwrap()), "tag must change every hop");
        // A wrong node cannot open it.
        let other = &nodes[(i + 1) % 4].1;
        assert!(mix::process(&pkt, other).is_none());
        match mix::process(&pkt, sk).unwrap() {
            Processed::Forward { to, packet, .. } => {
                assert_eq!(to, nodes[i + 1].0.addr);
                assert_eq!(packet.len(), mix::PACKET_LEN);
                assert_ne!(packet[32..64], pkt[32..64], "bytes must change every hop");
                pkt = packet;
            }
            Processed::Deliver { mailbox: m, envelope } => {
                assert_eq!(i, 3);
                assert_eq!(m, mailbox);
                assert_eq!(envelope, env);
            }
            Processed::Drop => panic!("not a cover packet"),
        }
        let _ = desc;
    }
}

#[test]
fn sphinx_cover_drop_and_tamper() {
    let n: Vec<_> = (1..=2).map(|i| node(47490 + i)).collect();
    let (_, pkt) = mix::build(&[n[0].0.clone()], &n[1].0, mix::DROP, &crate::envelope::decoy(), Default::default()).unwrap();
    let Processed::Forward { packet, .. } = mix::process(&pkt, &n[0].1).unwrap() else { panic!() };
    assert!(matches!(mix::process(&packet, &n[1].1), Some(Processed::Drop)));
    let mut bad = pkt.clone();
    bad[100] ^= 1;
    assert!(mix::process(&bad, &n[0].1).is_none(), "header tamper must fail MAC");
}

#[test]
fn fetch_is_encrypted_and_fixed_size() {
    let (desc, _, raw) = node(47500);
    let ids: Vec<[u8; 32]> = (0..3).map(|_| crate::crypto::random_bytes()).collect();
    let (frame, resp_key) = mix::fetch_request(&desc, &ids).unwrap();
    assert_eq!(frame.len(), 1 + mix::FETCH_REQ_LEN);
    for id in &ids {
        assert!(!frame.windows(32).any(|w| w == id), "mailbox id must not appear in clear");
    }
    let (got, relay_resp) = mix::fetch_open(&crate::crypto::Key32(raw), &desc.key, &frame[1..]).unwrap();
    assert_eq!(got, ids);
    let envs = vec![crate::envelope::decoy(); 2];
    let r1 = mix::fetch_seal(&relay_resp, &envs, 5);
    let r0 = mix::fetch_seal(&relay_resp, &[], 0);
    assert_eq!(r1.len(), mix::FETCH_RESP_LEN);
    assert_eq!(r0.len(), r1.len(), "empty and full responses look the same");
    let (back, rem) = mix::fetch_unseal(&resp_key, &r1).unwrap();
    assert_eq!((back, rem), (envs, 5));
}

#[test]
fn code_b_carries_sealed_route() {
    let (desc, _, _) = node(47510);
    let mut route = [0u8; pairing::ROUTE_LEN];
    route[..64].copy_from_slice(&desc.to_bytes());
    route[64..].copy_from_slice(&[9u8; 32]);
    let (inv, body_a) = pairing::create_invite(0);
    // Raw-body path, as group introductions use it.
    let (_, body_b) = pairing::accept_body(&body_a, Some(route)).unwrap();
    let (_, got) = pairing::confirm(&inv, &body_b).unwrap();
    assert_eq!(got.unwrap(), route);
    let (other, _) = pairing::create_invite(0);
    assert!(!pairing::b_matches(&body_b, &other));
    assert_eq!(NodeDesc::from_code(&desc.code()).unwrap(), desc);
}

#[test]
fn hybrid_pairing_needs_the_kem_secret() {
    let (inv, body_a) = pairing::create_invite(0);
    let (mut bob, mut body_b) = pairing::accept_body(&body_a, None).unwrap();
    // Flip one byte of the ML-KEM ciphertext: X25519 parts still match, but the
    // sessions must not (implicit rejection gives a different secret).
    body_b[100] ^= 1;
    let (mut alice, _) = pairing::confirm(&inv, &body_b).unwrap();
    let env = send(&mut alice, "merhaba");
    assert!(recv(&mut bob, &env).is_none());
}

#[test]
fn hostile_pairing_bodies_fail_cleanly() {
    // Random bytes in place of an ML-KEM key or ciphertext must never panic.
    for _ in 0..50 {
        let mut a = vec![0u8; pairing::CODE_A_LEN];
        crate::crypto::fill_random(&mut a);
        a[0] = b'A';
        let _ = pairing::accept_body(&a, None);
        let (inv, _) = pairing::create_invite(0);
        let mut b = vec![0u8; pairing::CODE_B_LENS[0]];
        crate::crypto::fill_random(&mut b);
        b[0] = b'B';
        let _ = pairing::confirm(&inv, &b);
    }
    assert!(pairing::accept_body(&[b'A'; 10], None).is_err());
    assert!(pairing::confirm(&pairing::create_invite(0).0, &[b'B'; 10]).is_err());
}
