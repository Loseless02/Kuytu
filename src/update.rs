//! `/guncelle`: update from GitHub releases, verified before it runs.
//!
//! A release carries `kuytu.exe` and `kuytu.exe.sig`. The signature is an
//! Ed25519 signature over the version and the SHA-256 of the exe, made with
//! the maintainer's offline key; the public half is compiled in below. A
//! release that is unsigned, signed by anyone else, altered, or not newer
//! than the running version is refused, so a hijacked account, repository or
//! download path cannot push code onto your machine.
//!
//! Network access goes through tools already on Windows 11: the GitHub CLI
//! (`gh`, works for private repositories once logged in) or `curl.exe`
//! (public repositories). Nothing is sent except the release request itself.

use crate::{App, crypto, style};
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const REPO: &str = "Loseless02/Kuytu";
/// Release signing public key (the private key never leaves the maintainer's machine).
const RELEASE_KEY: &str = "2e8bb0943ec110584006f32c4a7159346a72e5ad7b64870b97dfac5320962e28";
const SIG_MAGIC: &str = "kuytu-release-v1";
const EXE_ASSET: &str = "kuytu.exe";
const SIG_ASSET: &str = "kuytu.exe.sig";

pub struct Release {
    pub version: String,
    pub notes: String,
    pub published: String,
    exe_url: Option<String>,
    sig_url: Option<String>,
}

/// "1.2.10" > "1.2.9". Non-numeric parts count as 0.
pub fn newer(candidate: &str, current: &str) -> bool {
    let parse = |v: &str| -> Vec<u64> { v.trim_start_matches('v').split('.').map(|p| p.parse().unwrap_or(0)).collect() };
    parse(candidate) > parse(current)
}

fn run(cmd: &str, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new(cmd).args(args).output().ok()?;
    out.status.success().then_some(out.stdout)
}

fn has_gh() -> bool {
    run("gh", &["auth", "status"]).is_some()
}

pub fn latest() -> Result<Release, String> {
    let path = format!("repos/{REPO}/releases/latest");
    let json = run("gh", &["api", &path])
        .or_else(|| {
            run("curl.exe", &["-sfL", "-H", "Accept: application/vnd.github+json", &format!("https://api.github.com/{path}")])
        })
        .or_else(|| run("curl", &["-sfL", &format!("https://api.github.com/{path}")]))
        .ok_or_else(|| {
            "sürüm bilgisi alınamadı. İnternet var mı? Depo gizliyse bu bilgisayarda bir kez `gh auth login` gerekir.".to_string()
        })?;
    let v: serde_json::Value = serde_json::from_slice(&json).map_err(|_| "GitHub yanıtı okunamadı")?;
    let tag = v["tag_name"].as_str().ok_or("henüz yayımlanmış sürüm yok")?;
    let asset = |name: &str| {
        v["assets"].as_array()?.iter().find(|a| a["name"] == name)?["browser_download_url"].as_str().map(str::to_string)
    };
    Ok(Release {
        version: tag.trim_start_matches('v').to_string(),
        notes: v["body"].as_str().unwrap_or("").trim().to_string(),
        published: v["published_at"].as_str().unwrap_or("").chars().take(10).collect(),
        exe_url: asset(EXE_ASSET),
        sig_url: asset(SIG_ASSET),
    })
}

fn download(rel: &Release, dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    let (exe, sig) = (dir.join("kuytu.new.exe"), dir.join("kuytu.new.sig"));
    let _ = std::fs::remove_file(&exe);
    let _ = std::fs::remove_file(&sig);
    let tag = format!("v{}", rel.version);
    let tmp = dir.join("kuytu-update");
    let _ = std::fs::create_dir_all(&tmp);
    let via_gh = has_gh()
        && run("gh", &["release", "download", &tag, "-R", REPO, "-p", EXE_ASSET, "-p", SIG_ASSET, "-D", &tmp.to_string_lossy(), "--clobber"]).is_some();
    if via_gh {
        std::fs::rename(tmp.join(EXE_ASSET), &exe).map_err(|e| e.to_string())?;
        std::fs::rename(tmp.join(SIG_ASSET), &sig).map_err(|e| e.to_string())?;
    } else {
        let (Some(eu), Some(su)) = (&rel.exe_url, &rel.sig_url) else { return Err("sürümde exe ya da imza dosyası yok".into()) };
        for (url, to) in [(eu, &exe), (su, &sig)] {
            run("curl.exe", &["-sfL", "-o", &to.to_string_lossy(), url]).ok_or("indirme başarısız")?;
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    Ok((exe, sig))
}

fn signed_message(version: &str, hash_hex: &str) -> String {
    format!("{SIG_MAGIC}\n{version}\n{hash_hex}")
}

/// Check a downloaded exe against its .sig and the version we expect.
pub fn verify(exe: &[u8], sig_text: &str, expected_version: &str, key_hex: &str) -> Result<(), &'static str> {
    let lines: Vec<&str> = sig_text.lines().map(str::trim).collect();
    let [magic, version, hash_hex, sig_b64] = lines[..] else { return Err("imza dosyası bozuk") };
    if magic != SIG_MAGIC {
        return Err("imza dosyası bozuk");
    }
    if version != expected_version {
        return Err("imzadaki sürüm, yayımlanan sürümle aynı değil");
    }
    if HEXLOWER.encode(&crypto::sha256(&[exe])) != hash_hex {
        return Err("indirilen dosya imzalanan dosya değil");
    }
    let key: [u8; 32] = HEXLOWER.decode(key_hex.as_bytes()).ok().and_then(|k| k.try_into().ok()).ok_or("yerleşik anahtar bozuk")?;
    let vk = VerifyingKey::from_bytes(&key).map_err(|_| "yerleşik anahtar bozuk")?;
    let sig: [u8; 64] = BASE64.decode(sig_b64.as_bytes()).ok().and_then(|s| s.try_into().ok()).ok_or("imza bozuk")?;
    vk.verify(signed_message(version, hash_hex).as_bytes(), &Signature::from_bytes(&sig)).map_err(|_| "İMZA GEÇERSİZ: bu dosya Kuytu'nun yayın anahtarıyla imzalanmamış")
}

/// Remove the previous exe left by an update (it could not delete itself while running).
pub fn cleanup_old() {
    if let Ok(me) = std::env::current_exe() {
        let _ = std::fs::remove_file(me.with_file_name("kuytu.old.exe"));
    }
}

fn print_notes(rel: &Release) {
    println!("{} {}", style::bold(&format!("Kuytu v{}", rel.version)), style::dim(&rel.published));
    println!();
    if rel.notes.is_empty() {
        println!("  (not yok)");
    }
    for line in rel.notes.lines() {
        let l = crate::sanitize(line);
        if let Some(rest) = l.strip_prefix("- ") {
            println!("  {} {}", style::cyan("•"), rest);
        } else if l.trim().is_empty() {
            println!();
        } else {
            // Commit body lines: keep their indent under the bullet.
            println!("  {}", style::dim(l.trim_end()));
        }
    }
}

impl App {
    pub(crate) fn cmd_update(&mut self, args: &[&str]) {
        let current = env!("CARGO_PKG_VERSION");
        println!("{}", style::dim("GitHub'daki son sürüme bakılıyor…"));
        let rel = match latest() {
            Ok(r) => r,
            Err(e) => return style::err(&e),
        };
        let is_newer = newer(&rel.version, current);
        match args.first().copied() {
            Some("notlar" | "notes") => print_notes(&rel),
            Some("kur" | "install") => {
                if !is_newer {
                    return println!("Zaten güncelsin (v{current}).");
                }
                self.install(&rel);
            }
            _ if is_newer => {
                println!("{} v{current} → {}", style::bold("Yeni sürüm var:"), style::green(&format!("v{}", rel.version)));
                println!();
                print_notes(&rel);
                println!();
                println!("Kurmak ve yeniden başlatmak için: {}", style::cyan("/guncelle kur"));
            }
            _ => {
                println!("{} (v{current}). Son değişiklikleri görmek için: {}", style::green("Güncelsin"), style::cyan("/guncelle notlar"));
            }
        }
    }

    fn install(&mut self, rel: &Release) {
        let Ok(me) = std::env::current_exe() else { return style::err("programın yeri bulunamadı") };
        let dir = me.parent().unwrap_or(Path::new(".")).to_path_buf();
        println!("{}", style::dim(&format!("v{} indiriliyor…", rel.version)));
        let (new_exe, sig) = match download(rel, &dir) {
            Ok(p) => p,
            Err(e) => return style::err(&e),
        };
        let checked = std::fs::read(&new_exe).map_err(|e| e.to_string()).and_then(|bytes| {
            let sig_text = std::fs::read_to_string(&sig).map_err(|e| e.to_string())?;
            verify(&bytes, &sig_text, &rel.version, RELEASE_KEY).map_err(str::to_string)
        });
        let _ = std::fs::remove_file(&sig);
        if let Err(e) = checked {
            let _ = std::fs::remove_file(&new_exe);
            return style::err(&format!("{e}. Güncelleme yapılmadı."));
        }
        println!("{} imza doğrulandı (yayın anahtarı, sürüm, dosya özeti).", style::green("✓"));
        // A running exe can be renamed on Windows, not overwritten.
        let old = me.with_file_name("kuytu.old.exe");
        let _ = std::fs::remove_file(&old);
        if let Err(e) = std::fs::rename(&me, &old) {
            let _ = std::fs::remove_file(&new_exe);
            return style::err(&format!("eski sürüm kenara alınamadı: {e}"));
        }
        if let Err(e) = std::fs::rename(&new_exe, &me) {
            let _ = std::fs::rename(&old, &me);
            return style::err(&format!("yeni sürüm yerleştirilemedi: {e}"));
        }
        println!("{} v{} kuruldu. Yeniden başlatılıyor; parolanı tekrar soracak.", style::green("✓"), rel.version);
        self.restart = true;
        self.quit = true;
    }
}

// ---------- maintainer side: release key and signing ----------

/// Kept in the home folder, outside the repository and the profile folder.
pub fn default_key_file() -> PathBuf {
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).unwrap_or_else(|| ".".into());
    PathBuf::from(home).join(".kuytu").join("release-signing.key")
}

fn load_or_create_key(path: &Path) -> std::io::Result<SigningKey> {
    match std::fs::read(path) {
        Ok(b) if b.len() == 32 => Ok(SigningKey::from_bytes(&b.try_into().unwrap())),
        Ok(_) => Err(std::io::Error::other("anahtar dosyası bozuk")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed: [u8; 32] = crypto::random_bytes();
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(path, seed)?;
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(e) => Err(e),
    }
}

/// `kuytu imza-anahtari [--key f]`: create the release key if needed, print its public half.
/// `kuytu imzala <exe> [--key f]`: write <exe>.sig for this build's version.
pub fn maintainer_main(sub: &str) -> ! {
    let mut key = default_key_file();
    let mut file = None;
    let mut it = std::env::args().skip(2);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key = it.next().map(PathBuf::from).unwrap_or_else(|| crate::exit_with("--key <dosya>")),
            other => file = Some(PathBuf::from(other)),
        }
    }
    let sk = load_or_create_key(&key).unwrap_or_else(|e| crate::exit_with(&format!("anahtar: {e}")));
    let public = HEXLOWER.encode(sk.verifying_key().as_bytes());
    if sub == "imza-anahtari" {
        println!("Yayın anahtarı: {}", key.display());
        println!("Açık anahtar:   {public}");
        println!("Bu dosyayı yedekle ve kimseyle paylaşma; kaybolursa güncellemeler imzalanamaz.");
        std::process::exit(0);
    }
    let Some(exe) = file else { crate::exit_with("kullanım: kuytu imzala <exe>") };
    let bytes = std::fs::read(&exe).unwrap_or_else(|e| crate::exit_with(&format!("{}: {e}", exe.display())));
    let version = env!("CARGO_PKG_VERSION");
    let hash_hex = HEXLOWER.encode(&crypto::sha256(&[&bytes]));
    let sig = sk.sign(signed_message(version, &hash_hex).as_bytes());
    let text = format!("{SIG_MAGIC}\n{version}\n{hash_hex}\n{}\n", BASE64.encode(&sig.to_bytes()));
    let out = PathBuf::from(format!("{}.sig", exe.display()));
    std::fs::write(&out, &text).unwrap_or_else(|e| crate::exit_with(&e.to_string()));
    verify(&bytes, &text, version, &public).unwrap_or_else(|e| crate::exit_with(e));
    if public != RELEASE_KEY {
        eprintln!("Uyarı: bu anahtar programa gömülü yayın anahtarı değil; istemciler bu imzayı reddeder.");
    }
    println!("İmzalandı: {} (v{version})", out.display());
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_signature_checks() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let pk = HEXLOWER.encode(sk.verifying_key().as_bytes());
        let exe = b"fake exe bytes".to_vec();
        let h = HEXLOWER.encode(&crypto::sha256(&[&exe]));
        let sig = BASE64.encode(&sk.sign(signed_message("0.9.0", &h).as_bytes()).to_bytes());
        let text = format!("{SIG_MAGIC}\n0.9.0\n{h}\n{sig}\n");
        assert!(verify(&exe, &text, "0.9.0", &pk).is_ok());
        assert!(verify(b"other bytes", &text, "0.9.0", &pk).is_err(), "altered exe");
        assert!(verify(&exe, &text, "0.9.1", &pk).is_err(), "old signed build re-tagged as newer");
        let other = HEXLOWER.encode(SigningKey::from_bytes(&[6u8; 32]).verifying_key().as_bytes());
        assert!(verify(&exe, &text, "0.9.0", &other).is_err(), "someone else's key");
        assert!(verify(&exe, "garbage", "0.9.0", &pk).is_err());
        assert!(newer("0.10.0", "0.9.9") && newer("v1.0.0", "0.9.0") && !newer("0.3.0", "0.3.0") && !newer("0.2.9", "0.3.0"));
    }
}
