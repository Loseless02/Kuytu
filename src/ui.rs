//! Help topics, status, search, bell and unread counters.

use crate::{App, Chat, fmt_time, mix, sanitize};

const HELP: &str = "\
Kuytu komutları. Ayrıntı için: /yardim <konu>
Konular: baslangic, kisiler, grup, oda, baglanti, mixnet, guvenlik, hepsi

En sık kullanılanlar:
  /basla                      ilk kez mi? adım adım rehber
  /davet  /kabul  /onayla     biriyle eşleş
  /sohbet <isim>              kişiyle konuş        /grup <isim>   grupla   /oda <isim>   odada
  /kisiler  /gruplar  /odalar listeler (okunmamış sayısıyla)
  /durum                      bağlantılar ve bekleyen mesajlar
  /ara <kelime>               tüm geçmişte ara
  /guncelle                   yeni sürüm var mı? (notlar: /guncelle notlar)
  /cikis                      çık, ekranı temizle

Seçili sohbette '/' ile başlamayan her satır mesaj olarak gider. '/' ile başlayan mesaj: //metin";

const KISILER: &str = "\
Kişiler (her kişi için ayrı anahtar; hesap, telefon, kimlik yok):
  /davet                      davet kodu üret                      (/invite)
  /kabul <kod> <isim>         davet kodunu kabul et, yanıt kodu al (/accept)
  /onayla <kod> <isim>        yanıt kodunu gir, eşleşmeyi bitir    (/confirm)
  /kisiler                    kişiler                              (/contacts)
  /sohbet <isim>              sohbet seç                           (/chat)
  /gecmis [adet]              seçili sohbetin geçmişi              (/history)
  /guvenlik [isim]            güvenlik numarası; yüz yüze/sesle karşılaştır (/safety)
  /dogrula <isim>             numara aynıysa doğrulanmış işaretle  (/verify)
  /sure <30s|10m|2h|1d|kapali> seçili sohbette mesajlar bu süre sonra silinir (/timer)
  /sil                        seçili sohbetin geçmişini sil (sadece sende) (/wipe)
  /sil iki                    geçmişi sil + karşı tarafa silme isteği gönder
  /sil hepsi                  TÜM profili geri dönüşsüz yok et
  /kisi-sil <isim>            kişiyi ve anahtarlarını sil          (/remove)";

const GRUP: &str = "\
Gruplar (sunucu yok; her mesaj her üyeye ayrı ikili şifreli oturumdan gider):
  /grup-yap <isim>            grup kur (kurucu sensin)             (/group-new)
  /grup-ekle <grup> <kişi>    kişini gruba ekle                    (/group-add)
  /grup-cikar <grup> <üye>    üyeyi çıkar; sonraki mesajları almaz (/group-kick)
  /grup-ayril <grup>          ayrıl (kurucuysan grup kapanır)      (/group-leave)
  /gruplar                    gruplar                              (/groups)
  /grup <isim>                grup sohbetini seç                   (/group)
  /uyeler [grup]              üyeler ve bağlantı durumu            (/members)
Birbirini tanımayan üyeler kurucu üzerinden otomatik eşleşir. En fazla 16 kişi.";

const ODA: &str = "\
Odalar (kodu olan herkes katılır; eşleşme gerekmez, birçok kişi aynı anda konuşur):
  /oda-yap <isim>             oda kur, oda kodunu al               (/room-new)
  /oda-katil <kod> <isim>     koduyla odaya katıl                  (/room-join)
  /oda <isim>                 odayı seç                            (/room)
  /odalar                     odalar                               (/rooms)
  /kimler [oda]               son 15 dakikada yazanlar             (/who)
  /oda-kod [oda]              oda kodunu tekrar göster             (/room-code)
  /oda-ayril <oda>            ayrıl, anahtarı sil                  (/room-leave)
  /takma <ad>                 odalarda görünen takma adın          (/nick)
Grup ile farkı: odada kimlik doğrulanmaz (takma ad herkesçe seçilebilir) ve kodu sonradan
ele geçiren, saklanan mesajları okuyabilir. Kimin kim olduğu önemliyse grup kullan.";

const BAGLANTI: &str = "\
Bağlantı yolları (hepsi aynı anda çalışabilir; mesaj hangisinden önce ulaşırsa):
  Yerel ağ          aynı ağdakiler kendiliğinden bulunur; internet gerekmez
    /esler                    görülen cihazlar                     (/peers)
    /baglan <adres:port>      bir cihaza elle bağlan (WireGuard/VPN içinden de) (/connect)
  Mixnet            uzak mesafe, takip edilemez; bkz. /yardim mixnet
  Ortak klasör      Syncthing, Dropbox, ağ paylaşımı ya da takılı bir USB bellek
    /klasor <yol|kapali>      bu klasörü ölü mektup kutusu yap     (/folder)
  Dosya             USB ile elden taşı
    /disa <dosya>  /ice <dosya>                                    (/export /import)
  Metin             herhangi bir kanaldan (e-posta, başka mesajlaşma, SMS) yapıştır
    /metin                    bekleyenleri metin bloğu olarak yaz  (/text)
    /metin-al                 bloğu yapıştır (KUYTU SON satırına kadar) (/text-in)
Hiçbiri alıcıyı ya da içeriği göstermez: her zarf 1 KiB rastgele görünen veri.";

const MIXNET: &str = "\
Mixnet (Loopix tasarımı; Tor gerekmez):
  /dugum <kod>                karıştırıcı düğüm ekle (kod: kuytu relay çıktısı) (/node)
  /dugumler                   düğümler                             (/nodes)
  /dugum-sil <no>             düğümü listeden çıkar                (/node-remove)
  /kutu <kod|kapali>          posta kutumun duracağı düğüm (en iyisi kendi relay'in) (/mailbox)
  /mixnet                     mixnet durumu                        (/mixnet)
Relay çalıştırmak: kuytu relay --public <dış-ip>:47480
IP'ni ilk düğümden de gizlemek için programı --socks 127.0.0.1:9050 (Tor) ya da kendi
vekilinle (ssh -D 1080 sunucu, sonra --socks 127.0.0.1:1080) başlat.";

const GUVENLIK: &str = "\
Güvenlik:
  /guvenlik <isim>  /dogrula <isim>   araya girilmediğini doğrula (yüz yüze/sesle)
  /sure  /sil  /sil iki  /sil hepsi   silme
  kuytu panik                         (komut satırından) panik parolası: girilirse profil
                                      sessizce yok edilir, boş profil açılır
  /zil [ac|kapali]                    başka sohbetten mesaj gelince zil (/bell)
  /temizle                            ekranı ve kaydırma geçmişini temizle (/clear)
  /guncelle [notlar|kur]              imzalı yeni sürümü göster, kur, yeniden başlat (/update)

Eşleşme X25519 + ML-KEM-768 (kuantuma dayanıklı hibrit); mesajlar Double Ratchet.";

const BASLA: &str = "\
Hızlı başlangıç
1. Bir arkadaşınla eşleş. Sen: /davet  ->  çıkan kodu ona ilet (her kanaldan olur).
   O: /kabul <kod> senin_adin  ->  çıkan yanıt kodunu sana iletir.
   Sen: /onayla <yanıt> onun_adi

2. Doğrula: ikiniz de /guvenlik yazın; 60 haneli numarayı telefonda ya da yüz yüze okuyun.
   Aynıysa: /dogrula <isim>. Böylece araya kimse girmemiş olur.

3. Yaz: /sohbet <isim>, sonra yazdığın her satır gider. (✓ = ulaştı, … = yolda)

4. Bağlantı: aynı ağdaysanız kendiliğinden olur. Değilseniz: /yardim baglanti
   (en kolayı: ikinizin de eriştiği bir klasör, /klasor <yol>; en gizlisi: mixnet).

5. Birkaç kişi: /oda-yap <isim> (kodla katılınır) ya da /grup-yap <isim> (kişilerinle).

Her şey: /yardim hepsi";

impl App {
    pub(crate) fn cmd_help(&self, args: &[&str]) {
        let topic = args.first().map(|s| s.to_lowercase());
        let text = match topic.as_deref() {
            None => HELP,
            Some("baslangic" | "basla" | "start") => BASLA,
            Some("kisiler" | "kisi" | "contacts") => KISILER,
            Some("grup" | "gruplar" | "group" | "groups") => GRUP,
            Some("oda" | "odalar" | "room" | "rooms") => ODA,
            Some("baglanti" | "baglantilar" | "transport" | "connect") => BAGLANTI,
            Some("mixnet" | "dugum") => MIXNET,
            Some("guvenlik" | "security") => GUVENLIK,
            Some("hepsi" | "all") => {
                for t in [HELP, KISILER, GRUP, ODA, BAGLANTI, MIXNET, GUVENLIK] {
                    println!("{}\n", crate::style::help(t));
                }
                return;
            }
            Some(_) => "Böyle bir konu yok. Konular: baslangic, kisiler, grup, oda, baglanti, mixnet, guvenlik, hepsi",
        };
        println!("{}", crate::style::help(text));
    }

    pub(crate) fn cmd_start(&self) {
        println!("{}", crate::style::help(BASLA));
    }

    pub(crate) fn bell_for(&self, is_current: bool) -> &'static str {
        if self.state.bell && !is_current { "\x07" } else { "" }
    }

    /// Count a message for a chat that isn't open; returns the bell to print.
    pub(crate) fn mark_unread(&mut self, chat: Chat) -> &'static str {
        let current = self.current == Some(chat);
        if !current {
            *self.unread.entry(chat).or_default() += 1;
        }
        self.bell_for(current)
    }

    pub(crate) fn unread_of(&self, chat: Chat) -> String {
        match self.unread.get(&chat) {
            Some(n) if *n > 0 => format!(", {n} yeni"),
            _ => String::new(),
        }
    }

    pub(crate) fn unread_total(&self) -> usize {
        self.unread.iter().filter(|(c, _)| Some(**c) != self.current).map(|(_, n)| n).sum()
    }

    pub(crate) fn cmd_bell(&mut self, args: &[&str]) {
        match args.first().copied() {
            Some("ac" | "on") => self.state.bell = true,
            Some("kapali" | "kapat" | "off") => self.state.bell = false,
            _ => {}
        }
        self.save();
        println!("Zil {}.", if self.state.bell { "açık (başka sohbetten mesaj gelince)" } else { "kapalı" });
    }

    pub(crate) fn cmd_status(&self) {
        let s = &self.state;
        println!("Profil:       {}", self.profile.display());
        println!("Takma ad:     {}", s.nick.as_deref().unwrap_or("anon"));
        println!("Kişi {}  grup {}  oda {}  okunmamış {}", s.contacts.len(), s.groups.len(), s.rooms.len(), self.unread_total());
        if self.my_port == 0 {
            println!("Yerel ağ:     kapalı");
        } else {
            println!("Yerel ağ:     açık, port {}, görülen cihaz {}", self.my_port, self.lan_peers.len() + self.manual_peers.len());
        }
        println!(
            "Mixnet:       {} düğüm, posta kutusu {}, alt katman {}",
            s.nodes.len(),
            s.provider.as_ref().map(|p| p.addr.to_string()).unwrap_or_else(|| "yok".into()),
            mix::SOCKS.get().map(|p| format!("SOCKS5 {p}")).unwrap_or_else(|| "doğrudan".into())
        );
        println!("Ortak klasör: {}", s.folder.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "yok".into()));
        let waiting = s.outbox.iter().filter(|o| o.ack_of.is_none()).count();
        println!("Bekleyen:     {waiting} mesaj onay bekliyor, {} oda zarfı taşınıyor", s.room_out.len());
    }

    pub(crate) fn cmd_search(&self, args: &[&str]) {
        if args.is_empty() {
            return println!("Kullanım: /ara <kelime>");
        }
        let q = args.join(" ").to_lowercase();
        let mut hits = 0;
        let mut show = |label: String, ts: i64, who: &str, text: &str| {
            if hits < 40 && text.to_lowercase().contains(&q) {
                println!("[{}] {} {}: {}", fmt_time(ts), label, sanitize(who), sanitize(text));
                hits += 1;
            }
        };
        for c in &self.state.contacts {
            for m in &c.history {
                show(format!("@{}", c.name), m.ts, if m.out { "ben" } else { &c.name }, &m.text);
            }
        }
        for g in &self.state.groups {
            for m in &g.history {
                let who = match m.from {
                    None => "ben".to_string(),
                    Some(mid) => g.members.iter().find(|x| x.mid == mid).map(|x| x.name.clone()).unwrap_or_else(|| "?".into()),
                };
                show(format!("#{}", g.name), m.ts, &who, &m.text);
            }
        }
        for r in &self.state.rooms {
            for m in r.history.iter().filter(|m| m.kind == 1) {
                show(format!("~{}", r.name), m.ts, if m.out { "ben" } else { &m.nick }, &m.text);
            }
        }
        match hits {
            0 => println!("'{q}' bulunamadı."),
            40 => println!("(ilk 40 sonuç)"),
            _ => {}
        }
    }
}
