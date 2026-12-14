# Kuytu

Terminalden çalışan, sunucusuz, uçtan uca şifreli mesajlaşma. Tek dosyalık program; internet gerekmez.

**Durum: P2 prototip (mixnet, gruplar, odalar, kuantum-hibrit eşleşme).** Henüz bağımsız bir güvenlik denetiminden geçmedi; hayati işler için güvenme.

## Çalıştır

Hazır exe: [Releases](https://github.com/Loseless02/Kuytu/releases) sayfasından `kuytu.exe`'yi indir, çalıştır. Kurulum ya da ek DLL gerekmez.

Kaynaktan derlemek için Rust'a ek olarak Windows'ta MSVC bağlayıcısı (`link.exe`) gerekir:
`winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"`

```
cargo build --release
target/release/kuytu            # Windows: target\release\kuytu.exe
```

Seçenekler: `--profile <dosya>`, `--port <n>`, `--no-lan` (yerel ağı kapat), `--peer <adres:port>`,
`--mix-rate-ms <ms>` (ortalama paket aralığı, 2000), `--hop-delay-ms <ms>` (düğüm başına ortalama bekleme, 1000),
`--socks <adres:port>` (mixnet bağlantılarını bir SOCKS5 vekilinden geçir).

Relay (karıştırıcı düğüm + posta kutusu):

```
kuytu relay [--listen 0.0.0.0:47480] [--public <dış-adres:port>] [--key <dosya>] [--dugum <kod>]... [--cover-ms 1000]
```

Açılışta bir düğüm kodu yazar; istemcide `/dugum <kod>` ile eklenir, `/kutu <kod>` ile posta kutusu yapılır.
`--dugum` ile diğer relay'ler verilirse relay kendi sahte döngü paketlerini yollar ve kaçının döndüğünü sayar
(çoğu dönmüyorsa biri trafiği tutuyor ya da atıyor demektir: n-1 saldırısı uyarısı).

Panik parolası:

```
kuytu panik [--profile <dosya>]
```

Açılışta ana parola yerine panik parolası girilirse profil sessizce yok edilir ve aynı parolayla boş bir profil açılır;
ekran normal açılıştan farksızdır. Dosyaya bakan biri panik parolası olup olmadığını göremez.

Güncelleme: `/guncelle` GitHub'daki son sürüme bakar ve yeniyse değişiklik notlarını gösterir;
`/guncelle notlar` notları her zaman gösterir; `/guncelle kur` indirir, doğrular, eski exe'yi `kuytu.old.exe`
olarak kenara alır ve programı aynı pencerede yeniden başlatır. Sürüm yalnızca yayın anahtarıyla imzalıysa,
imzadaki sürüm ve dosya özeti tutuyorsa ve çalışan sürümden yeniyse kurulur; hesap ya da depo ele geçse bile
imzasız kod çalışmaz. İndirme `gh` varsa onunla, yoksa Windows'ta hazır gelen `curl.exe` ile yapılır.

Yeni sürüm yayımlamak (anahtar sahibi): `Cargo.toml`'da sürümü artır, commit et, `.\release.ps1`.
Betik derler, `kuytu imzala` ile imzalar, son sürümden beri olan commit başlıklarını not yapar ve GitHub'a yükler.
Yayın anahtarı `%USERPROFILE%\.kuytu\release-signing.key` (`kuytu imza-anahtari` açık yarısını yazar); yedekle.

Renkler yalnızca gerçek terminalde açılır; kapatmak için `NO_COLOR=1`.

İlk açılışta `/basla` adım adım rehber verir; `/yardim <konu>` konulara göre yardım
(baslangic, kisiler, grup, oda, baglanti, mixnet, guvenlik, hepsi).

## İki cihazla deneme

1. Exe tek dosya: diğer Windows cihaza `kuytu.exe`'yi kopyala (kurulum yok). Linux/macOS: `cargo build --release`.
2. İki cihazda da `kuytu` aç, birer parola seç.
3. Biri `/davet`, diğeri `/kabul <kod> <isim>`, ilki `/onayla <yanıt> <isim>`. Kodları her yoldan taşıyabilirsin
   (USB, e-posta, başka bir mesajlaşma uygulaması). Sonra iki tarafta `/guvenlik` ile numaraları karşılaştırın.
4. Bağlantı yolunu seç:
   - **Aynı Wi-Fi / ağ:** kendiliğinden bulunur. Windows güvenlik duvarı sorarsa "Özel ağ" için izin ver
     (TCP 47471, UDP 47470). Bulamazsa: `/baglan <diğer-cihaz-ip>:47471`.
   - **Farklı yerler, en kolayı:** ikinizin de eriştiği bir klasör (Syncthing, Dropbox, OneDrive): iki tarafta `/klasor <yol>`.
   - **Hiç ortak yol yoksa:** `/metin` çıktısını herhangi bir uygulamadan gönder, karşı taraf `/metin-al` ile yapıştırsın.
   - **En gizlisi:** mixnet (aşağıda); bir cihazda `kuytu relay --public <dış-ip>:47480`, port yönlendirme gerekir.
5. Birden çok kişi: `/oda-yap <isim>` (kodla katılınır) ya da `/grup-yap <isim>` (eşleşmiş kişilerle).

`/durum` hangi yolların açık olduğunu ve bekleyen mesajları gösterir.

## Eşleşme

```
A: /davet                     -> davet kodu
B: /kabul <kod> ali           -> yanıt kodu
A: /onayla <yanıt> veli
A ve B: /guvenlik             -> 60 haneli numara; yüz yüze ya da sesli karşılaştır, aynıysa /dogrula
```

Kodlar sadece açık anahtar içerir, her kanaldan gönderilebilir. Araya biri girmediğini güvenlik numarası kanıtlar.
İlk mesajı davet eden taraf atar (otomatik); karşı taraf o gelince yazabilir.
Kodlar ML-KEM anahtarı taşıdığı için uzundur (yaklaşık 2000 karakter): kopyala-yapıştır içindir.

## Gruplar

```
A: /grup-yap aile
A: /grup-ekle aile veli        (A'nın kişisi olmalı)
A: /grup-ekle aile cem
B, C: /grup aile               -> yazılan her satır gruba gider
```

Grup sunucusu ve grup anahtarı yok. Her grup mesajı, her üyeye o üyeyle olan ikili Double Ratchet oturumundan ayrı bir zarf olarak
gider. Ağdan bakan biri (relay'ler dahil) grubun varlığını, boyutunu ya da üyelerini göremez; her kopya sıradan bir 1 KiB zarftır.
Birbirini tanımayan üyeler otomatik eşleşir: kurucu, eşleşme kodlarını aralarında taşır (aynı kuantum-hibrit eşleşme).
Üye çıkarmak yeniden anahtarlama gerektirmez; çıkarılan kişiye sonraki kopyalar hiç gönderilmez.
Kurucu bu taşımada araya girebilir; tam güvence için tanıştırılan kişiyle de `/guvenlik` karşılaştır (`/uyeler` gösterir).
En fazla 16 kişi. Diğer komutlar: `/gruplar`, `/uyeler`, `/grup-cikar`, `/grup-ayril` (kurucu ayrılırsa grup kapanır).

## Odalar

```
A: /oda-yap meydan            -> oda kodu (kısa)
B, C, D: /oda-katil <kod> meydan
/takma <ad>                   odada görünen ad;  /kimler  son 15 dakikada yazanlar
```

Eşleşme gerekmez: kodu olan herkes odadadır ve aynı anda konuşabilir. Her oda mesajı da 1 KiB'lık, diğerlerinden ayırt edilemeyen
bir zarftır. Üyeler aldıkları oda zarflarını bir saat boyunca yeniden taşır; böylece mesajlar cihazdan cihaza sıçrar (küçük bir mesh):
A ile C hiç bağlı olmasa bile, B ikisine de ulaşıyorsa mesaj gider. Odayı kuranın posta kutusu varsa oda, o relay'de bir panoya da
yazılır: gönderim mixnet'ten anonim gider, üyeler panoyu şifreli ve sabit boyutlu isteklerle okur, sonradan katılan geçmişi de görür.

Gruptan farkı: odada kimlik doğrulanmaz (takma adı herkes seçebilir; `#a1b2` eki aynı adlı kişileri ayırır), oda içinde ileriye
dönük gizlilik yoktur (kodu sonradan ele geçiren, panoda ya da cihazlarda kalanları okur). Kimin kim olduğu önemliyse grup kullan.

## Taşıma yolları

| Yol | Nasıl |
|---|---|
| Yerel ağ (internetsiz) | Aynı ağdaki cihazlar kendiliğinden bulunur. Elle: `/baglan 192.168.1.20:47471` |
| USB / dosya | `/disa mesajlar.bin` → başka cihazda `/ice mesajlar.bin`. Teslim onayları da aynı yoldan döner. |
| Ortak klasör | `/klasor <yol>`: Syncthing, Dropbox, ağ paylaşımı ya da takılı USB. Her cihaz rastgele adlı tek bir dosya yazar, diğerlerininkini okur (ölü mektup kutusu). |
| Metin | `/metin` bekleyen zarfları base64 satırları olarak yazar; herhangi bir kanaldan (e-posta, başka uygulama, SMS) gönderilir, `/metin-al` ile yapıştırılır. |
| Mixnet | En az bir relay (gerçek anonimlik için farklı kişilerin çalıştırdığı 3+). Uzak mesafe, internet ya da tamamen yerel ağ. |
| Mixnet + SOCKS5 | `--socks 127.0.0.1:9050` (Tor) ya da kendi vekilin (`ssh -D 1080 sunucu` → `--socks 127.0.0.1:1080`): ilk düğüm ve posta kutusu IP'ni görmez. |
| WireGuard / özel ağ | Kod gerekmez: aynı sanal ağdaysanız `/baglan 10.0.0.2:47471`, ya da relay'leri o ağda çalıştırın. |

## Mixnet nasıl çalışır (Loopix tasarımı)

```
gönderen --Sphinx--> karıştırıcı --> karıştırıcı --> karıştırıcı --> posta kutusu <--şifreli yoklama-- alıcı
```

- **Sphinx paketleri** (`sphinx-packet`, Nym): her düğüm tek katman soyar; yalnızca bir sonraki düğümü bilir. Paketler her atlamada
  bayt bayt değişir ve hep aynı boyuttadır (1 KiB zarf + başlık), giren ile çıkan eşleştirilemez.
- **Rastgele bekletme:** gönderen her atlama için üstel dağılımlı bir bekleme seçer; düğüm paketi tutar, sıra karışır. Tor'un
  yenildiği zamanlama eşleştirmesine karşı asıl koruma budur.
- **Sabit hızda gönderim + sahte trafik:** istemci, mesaj yazsın yazmasın, rastgele (Poisson) aralıklarla tek paket yollar:
  gerçek mesaj, son düğümde atılan sahte paket ya da kendi kutusuna dönen döngü paketi. Boşta olmak ile konuşmak dışarıdan aynı görünür.
- **Tekrar koruması:** düğümler gördükleri paket etiketlerini saklar; aynı paket ikinci kez işlenmez.
- **Posta kutusu:** her kişi için ayrı kutu kimliği (iki kişin seni aynı kutuyla eşleştiremez). Yoklama 3 saniyede bir, şifreli ve
  sabit boyutlu; boş ve dolu yanıt aynı görünür. Teslim edilen mesaj düğümden silinir.
- **Önyükleme:** yanıt kodu, kabul edenin posta kutusunu yalnızca davet edenin açabileceği şekilde şifreli taşır; ilk mesaj bile mixnet'ten gider.
- **Kayıt yok:** relay paket, adres, zaman ya da kutu kimliği yazmaz; dakikada bir yalnızca toplam sayılar.

## Güvenlik tasarımı

- **Hesap, telefon, genel kimlik yok.** Her kişi için ayrı anahtar; iki kişi seni aynı kişi olarak eşleştiremez.
- **Eşleşme:** X3DH tarzı dört X25519 işlemi + ML-KEM-768 (hibrit: kırmak için ikisinin de kırılması gerekir), imza yok
  (konuşma sonradan üçüncü kişiye kanıtlanamaz). Başlık şifreleme sayesinde ratchet açık anahtarları da bu kök anahtarın altında
  kalır; trafiği bugün kaydedip yarın kuantum bilgisayarla çözmeye çalışan biri içeriğe ulaşamaz.
- **Mesajlar:** Double Ratchet + başlık şifreleme (Signal spesifikasyonu): her mesajda yeni anahtar, ileriye ve geriye dönük gizlilik.
- **Zarf:** Her mesaj tam 1024 bayt, rastgele veriden ayırt edilemez; alıcı, sürüm ya da uzunluk bilgisi açıkta yok.
  Alıcı, zarfları deneme-çözme ile bulur. Gönderimler sahte zarflarla 4'ün katına, dosyalar 16'nın katına tamamlanır.
- **Profil:** Argon2id (64 MiB) + XChaCha20-Poly1305. Dosyada sihirli bayt yok. Parola unutulursa kurtarma yolu yok.
  İsteğe bağlı panik parolası (dosyada varlığı görünmez).
- **Terminal koruması:** Karşı taraftan gelen metindeki kontrol karakterleri, ANSI kaçışları ve yön değiştirme karakterleri etkisizleştirilir.
- **Silme:** `/sure 1h` (süreli mesaj), `/sil`, `/sil iki` (karşı tarafa da istek), `/sil hepsi` (profili yok et).
- Kriptografi kendi yazılmadı: x25519-dalek, RustCrypto (chacha20poly1305, hkdf, hmac, sha2, argon2, ml-kem), sphinx-packet.

## Açık kaynak ve dürüstlük

Kod herkese açık. Bu Kuytu'yu zayıflatmaz: güvenlik kodun gizli kalmasına değil, yalnızca senin cihazındaki anahtarlara
dayanır (Kerckhoffs ilkesi). Kodu okuyan biri nasıl çalıştığını öğrenir; anahtarın olmadan mesajını açamaz. Kod kapalı olsaydı da
exe tersine çevrilip aynı şey öğrenilebilirdi. Açık olmanın gerçek bedeli şu: bir hata varsa onu bulmak herkes için daha kolay;
iyi niyetli biri bulursa düzeltilir, kötü niyetli biri bulursa kullanabilir. Signal, Tor ve WireGuard da bu yüzden açık.

Söz vermiyoruz. "Kırılamaz", "asla batmaz" gibi bir iddia yok; bugün kimse dürüstçe böyle bir şey diyemez.
- Kuytu bir kişinin projesi; kodu hiçbir bağımsız uzman denetlemedi. Hayatın buna bağlıysa tek güvencen yapma.
- Kullanılan kriptografi kendi yazılmadı, yıllardır incelenen kütüphanelerden geliyor. Ama onları bir araya getiren kod yeni ve
  hatalar en çok bu birleştirme kısmında çıkar.
- Testler (birim testleri, düşmanca girdi denemeleri, birkaç cihazlı uçtan uca senaryolar) var; test hatanın yokluğunu kanıtlamaz.
- Bir hata bulursan GitHub'da bildir; düzeltmeler imzalı sürüm olarak `/guncelle` ile gelir.

Konu konu, neyin sağlam olduğu ve neyin ters gidebileceği:

| Konu | Sağlam olan | Ters gidebilecek olan |
|---|---|---|
| Mesaj içeriği | Double Ratchet, her mesaja yeni anahtar; eski anahtar ele geçse bile eski/yeni mesajlar açılmaz | Uygulama hatası; cihazın kendisi ele geçerse ekranda ne varsa görülür |
| Eşleşme | X25519 + ML-KEM-768 hibrit; kodlar her kanaldan gönderilebilir | Güvenlik numarası karşılaştırılmazsa kod taşıyan kanal araya girebilir |
| Kimin kimle konuştuğu | Mixnet'te gecikme, karıştırma, sahte trafik; sabit boy zarflar | Kullanıcı ve düğüm azsa saklanılan kalabalık küçük; tüm düğümler tek kişideyse rotalar birleştirilebilir |
| Yerel ağ | İnternet gerekmez, içerik şifreli | Ağdaki biri bir Kuytu cihazı olduğunu ve hangi cihazların bağlandığını görür |
| Gruplar | Sunucu yok, her üyeye ayrı şifreli oturum | Kurucu tanıştırırken araya girebilir (güvenlik numarasıyla anlaşılır) |
| Odalar | Kodu olmayan okuyamaz; üyeler zarfları taşır | Kodu olan herkes okur ve yazar; kod sızarsa oda sızmıştır; üye atılamaz, yeni oda açılır |
| Ortak klasör, metin, dosya | Taşıyan (OneDrive vb.) yalnızca rastgele görünen, sabit boylu veri görür | Taşıyan ne zaman veri değiştiğini görür |
| Profil ve panik parolası | Argon2id + XChaCha20; panik parolası dosyada görünmez | Önceden alınmış kopyaları korumaz; SSD'de kalıntı kalabilir; zayıf parola kırılabilir |
| Silme | Süreli mesaj, iki taraflı silme isteği | Karşı tarafın programı uymazsa ya da ekran görüntüsü alınırsa silinmez |
| Güncelleme | Yalnızca yayın anahtarıyla imzalı, daha yeni sürüm kurulur | Yayın anahtarı çalınırsa sahte güncelleme imzalanabilir; imzalayana güvenmek zorundasın |
| Kuantum bilgisayar | Eşleşme ve mesaj içeriği hibrit korumalı | Mixnet katmanı klasik; ileride bugünkü kayıtlardan rotalar (içerik değil) çıkarılabilir |

## Bilinen sınırlar

- **Anonimlik kalabalıkla gelir.** 3 kullanıcılı bir ağda karıştırma ne kadar iyi olursa olsun saklanılan küme 3 kişidir.
  Tüm düğümler tek kişinin elindeyse o kişi rotaları birleştirebilir.
- `--socks` olmadan ilk karıştırıcı istemcinin IP'sini görür (nereye gittiğini değil); posta kutusu düğümü, kutuları yoklayan IP'yi
  görür (gönderenleri değil). En iyisi kutuyu kendi relay'inde tutmak.
- Düğüm listesi elle yönetiliyor; dizin/izin listesi yok. Bu yüzden bir gönderen, düğümleri herhangi bir adrese paket yollatabilir.
- Düğüm anahtarı dönmüyor; tekrar listesi düğüm yeniden başlayınca sıfırlanıyor. Düğüm anahtar dosyası şifresiz.
- Mixnet katmanı (Sphinx, yoklama) klasik X25519: kuantum bilgisayarlı biri bugünkü kayıtlardan ileride rotaları, yani kimin kimle
  konuştuğunu çıkarabilir (içeriği değil). Kuantuma dayanıklı Sphinx henüz araştırma aşamasında.
- Gruplarda kurucu tanıştırma sırasında araya girebilir (güvenlik numarasıyla anlaşılır). Kurucu çevrimdışıyken üye eklenemez;
  henüz eşleşmemiş üyeye giden mesaj o üyeye ulaşmaz. Tanıştırma mixnet'te varsayılan ayarlarla yaklaşık bir dakika sürer.
- Panik parolası yalnızca bu cihazdaki dosyayı yok eder; önceden alınmış kopyaları korumaz. SSD'de kalıntı kalabilir.
- Yerel ağ modu (mixnet'ten ayrı) keşif paketiyle ağda bir Kuytu cihazı olduğunu belli eder; bağlantılar kimin kimle bağlandığını
  gösterir (içerik değil). Tam gizlilik için `--no-lan` + mixnet.
- Sabit hız trafik ister: varsayılan ayarla saatte yaklaşık 2-3 MB.
- Cihaz ele geçirilip parola da bilinirse geçmiş okunur. SSD'de silinen dosyanın şifreli kalıntısı kalabilir.
- Mesajlar bellekte silinmeden önce bir süre kalabilir; swap'a düşmesi engellenmiyor.
- "Karşı taraftan sil" isteği, onun programı uyarsa çalışır.

## Yol haritası

- **P1 (bitti):** Mixnet: Sphinx, rastgele bekletme, sabit hız, sahte trafik, kör posta kutusu, `kuytu relay`.
- **P3 (bitti):** Odalar (kodla katılım, cihazdan cihaza yeniden taşıma, mixnet panosu), ortak klasör ve metin taşıma yolları,
  yardım konuları, `/basla`, `/durum`, `/ara`, okunmamış sayacı, zil.
- **P2 (bitti):** Sunucusuz gruplar (ikili oturumlarla dağıtım + otomatik tanıştırma), ML-KEM-768 hibrit eşleşme, panik parolası,
  SOCKS5 alt katmanı (Tor ya da kendi vekilin), relay döngü trafiği + n-1 uyarısı.
- **Sonra:** Düğüm dizini + anahtar döndürme, trafiği HTTPS gibi gösterme, kuantuma dayanıklı mixnet katmanı.
- **Sonra da:** Bluetooth, LoRa/Meshtastic, üye olmayanların da zarf taşıdığı tam mesh.
