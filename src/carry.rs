//! Two more ways to carry envelopes, for when there is no LAN or mixnet:
//!   - shared folder ("dead drop"): any folder both devices can reach, such
//!     as Syncthing, Dropbox, a network share or a USB stick left plugged in;
//!   - text armor: pending envelopes as base64 lines to paste into any other
//!     channel (e-mail, another messenger, a paste site).
//! Either way the carrier sees only random-looking 1 KiB blocks.

use crate::envelope::{ENVELOPE_LEN, decoy};
use crate::{App, Pending, crypto};
use data_encoding::BASE64;
use std::path::PathBuf;

const DROP_EXT: &str = "kuy";
/// Anyone with access to the folder can drop files: skip absurd sizes.
const DROP_MAX: u64 = 16 * 1024 * 1024;
const TEXT_BEGIN: &str = "-----KUYTU BASLANGIC-----";
const TEXT_END: &str = "-----KUYTU SON-----";

impl App {
    pub(crate) fn cmd_folder(&mut self, args: &[&str]) {
        match args.first().copied() {
            None => match &self.state.folder {
                Some(p) => println!("Ortak klasör: {}  (kapatmak: /klasor kapali)", p.display()),
                None => println!("Kullanım: /klasor <yol>   (iki cihazın da eriştiği bir klasör)"),
            },
            Some("kapali" | "off") => {
                self.state.folder = None;
                self.save();
                println!("Ortak klasör kapatıldı. (Klasördeki kendi dosyan duruyor; istersen elle sil.)");
            }
            Some(_) => {
                let path = PathBuf::from(args.join(" "));
                if let Err(e) = std::fs::create_dir_all(&path) {
                    return crate::style::err(&format!("klasör açılamadı: {e}"));
                }
                self.state.folder = Some(path.clone());
                self.last_drop = None;
                self.folder_seen.clear();
                self.save();
                self.folder_exchange();
                println!("Ortak klasör: {}", path.display());
                println!("Her {} saniyede bir bekleyenler buraya yazılır, diğerlerininki okunur.", crate::TICK.as_secs());
                println!("Klasörü gören biri yalnızca rastgele adlı, rastgele görünen dosyalar görür.");
            }
        }
    }

    /// Called from tick: write my envelopes if they changed, read everyone else's.
    pub(crate) fn folder_exchange(&mut self) -> usize {
        let Some(dir) = self.state.folder.clone() else { return 0 };
        let mine = dir.join(format!("{}.{DROP_EXT}", data_encoding::HEXLOWER.encode(&self.state.drop_id)));
        let real: Vec<&[u8]> = self.state.outbox.iter().map(|o| o.env.as_slice()).chain(self.state.room_out.iter().map(|r| r.env.as_slice())).collect();
        let fingerprint = crypto::sha256(&real);
        if self.last_drop != Some(fingerprint) {
            let mut data: Vec<u8> = real.concat();
            // Pad to a multiple of 16 envelopes, at least 16.
            let target = (data.len() / ENVELOPE_LEN).div_ceil(16).max(1) * 16 * ENVELOPE_LEN;
            while data.len() < target {
                data.extend_from_slice(&decoy());
            }
            let tmp = mine.with_extension("tmp");
            if std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &mine)).is_ok() {
                self.last_drop = Some(fingerprint);
            }
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { return 0 };
        let mut envs = Vec::new();
        for e in entries.flatten() {
            let p = e.path();
            if p == mine || p.extension().and_then(|x| x.to_str()) != Some(DROP_EXT) {
                continue;
            }
            let Ok(meta) = e.metadata() else { continue };
            let Ok(modified) = meta.modified() else { continue };
            if meta.len() > DROP_MAX {
                continue;
            }
            if self.folder_seen.get(&p) == Some(&modified) {
                continue;
            }
            if let Ok(data) = std::fs::read(&p) {
                self.folder_seen.insert(p, modified);
                envs.extend(data.chunks_exact(ENVELOPE_LEN).map(|c| c.to_vec()));
            }
        }
        if envs.is_empty() { 0 } else { self.receive(envs) }
    }

    pub(crate) fn cmd_text_out(&self) {
        println!("Bu bloğu olduğu gibi herhangi bir kanaldan gönder; alan /metin-al yazıp yapıştırır.\n");
        println!("{TEXT_BEGIN}");
        for env in self.batch() {
            println!("{}", BASE64.encode(&env));
        }
        println!("{TEXT_END}");
        println!("\n({} gerçek zarf, kalanı sahte; kimin için olduğu ve içerik görünmez.)", self.state.outbox.len() + self.state.room_out.len());
    }

    pub(crate) fn cmd_text_in(&mut self) {
        println!("Metin bloğunu yapıştır ({TEXT_END} satırına kadar okunur; vazgeçmek için /iptal):");
        self.pending = Some(Pending::TextImport(Vec::new()));
    }

    /// One pasted line while a text import is open. Returns false when done.
    pub(crate) fn text_in_line(&mut self, mut lines: Vec<Vec<u8>>, line: &str) -> Option<Vec<Vec<u8>>> {
        let line = line.trim();
        if line == "/iptal" || line == "/cancel" {
            println!("Vazgeçildi.");
            return None;
        }
        if line.contains("KUYTU SON") {
            let total = lines.len();
            let got = self.receive(std::mem::take(&mut lines));
            println!("{total} zarf okundu, {got} tanesi sana aitti.");
            return None;
        }
        if line.is_empty() || line.starts_with("-----") {
            return Some(lines);
        }
        match BASE64.decode(line.as_bytes()) {
            Ok(b) if b.len() == ENVELOPE_LEN => lines.push(b),
            _ => crate::style::err(&format!("bu satır bir Kuytu zarfı değil, atlandı")),
        }
        Some(lines)
    }
}
