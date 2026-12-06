# AğPusula T1–T9 kabul kaydı

**29 Kasım 2026 · Europe/Istanbul**

Pardus masaüstü doğrulaması ve T6 sonucu 6 Aralık 2026’da eklendi.

## Koşulan ortamlar

| Ortam | Sürüm ve kapsam |
| --- | --- |
| M4 MacBook Air | macOS 27.0.1 (26A434), arm64, Apple Clang 21.0.0, CMake 4.4.5, Ninja 1.13.2, Qt 6.12.0, TShark/dumpcap/mergecap 4.6.0. Qt Widgets sınamaları `offscreen` çalıştı. Yerel arm64 uygulama paketi CMake ile derlendi, kuruldu ve Cocoa ile başlatıldı. |
| Debian Linux CI | GitHub Actions, Ubuntu 24.04 amd64 ana makinesinde Debian 13 kapsayıcısı. GCC, dağıtım Qt 6 paketleri ve Wireshark araçlarıyla derleme ve altı CTest hedefi geçti. Kurulu sürümler iş günlüğündeki **Ortamı kaydet** adımındadır. [Debian doğrulaması](https://github.com/umT14/AgPusula/actions/runs/46299946529/job/141462315640) |
| Pardus masaüstü | Ekip, uygulamanın Pardus masaüstünde çalıştığını doğruladı. Doğrulanan akış demoda gösterilecek. |

Mac’te normal derleme, yerel kurulum ve tüm CTest hedefleri aşağıdaki
komutlarla çalıştı. CTest hedefleri `smoke`, `offline`, `findings`,
`capture`, `lifecycle` ve `resources` idi.

```sh
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix build/kurulum
```

## Sonuçlar

| ID | Durum | Kanıt |
| --- | --- | --- |
| T1 · Kurulum | Pardus masaüstü doğrulandı. Mac yerel kurulum ve Debian 13 CI derlemesi geçti. | Kurulu arm64 uygulama Cocoa’da normal hesapla ve sentetik örnekle başlatıldı. Sürüm, alan ve dosya okuma için üç TShark alt süreci tamamlandı. Debian işi GCC ve dağıtım bağımlılıklarıyla sıfırdan derlendi. |
| T2 · Canlı yakalama | Mac normal hesabı geçti. Pardus canlı yakalama sınaması bekliyor. | Son `lo0` çalıştırmasında 60.041 saniye, ilk önizleme 2.604 saniye. 30 bölümde 724 çerçeve durduruldu, PCAPNG olarak kaydedildi ve yeniden açıldı. Bağımsız TShark ile 240 sentetik DNS ve 240 HTTP çerçevesi sayıldı. |
| T3 · Dosya doğruluğu | Geçti | `ornek-1500.pcapng` 1.500 satır ve bağımsız TShark’ta 1.500 çerçeve. `pencere-2001.pcapng` önce 2–2.001 aralığını, sonra 1. çerçeveyi gösterdi. `ornek.pcap` 7 çerçeve açtı. `kesik.pcapng` için uyarı ve 6 okunabilir çerçeve doğrulandı. `ayrinti.pcapng` ile IPv4, IPv6, ARP ve seçili çerçevenin zaman bilgileri sınandı. |
| T4 · Etiketler ve kurallar | Geçti | `etiketler-30.tsv` ile 30/30 etiket eşleşti. DNS sorgusu 1, iki denemeden sonra tek bulgu üretti. 4 ve geciken 28, aynı işlem kimliğindeki ayrı sorguların NXDOMAIN yanıtları olarak eşleşti. TCP kanıtı 30. çerçeveydi. `bulgusuz.pcapng` dosyasında 8. çerçevenin yinelenen ACK olduğu bağımsız doğrulandı. Bu kayıtta iki kural da bulgu üretmedi. |
| T5 · Dışa aktarım | Geçti | 1.500 çerçeveli kaydın DNS filtresinde 215 satır CSV okuyucusuyla hücre hücre karşılaştırıldı. 12.000 çerçeveli okuma sürerken 512. çerçevede dışa aktarılan 384 satır o andaki tabloyla eşleşti. Küçük gerçek halkada 37 bölümden kalan üç dosyada 120 çerçeve ham bayt, zaman ve sıra karşılaştırmasıyla doğrulandı. Varsayılan halkada IP kimlikleri 61–1.005 olan 945 çerçeve sırasıyla yeniden okundu. İki bölüm ters zaman sırasıyla verildiğinde birleştirme giriş sırasını korudu. DNS ve TCP bulguları bölüm sınırında ve yeniden açılan PCAPNG’de doğrulandı. |
| T6 · Kullanılabilirlik | Beş katılımcılı ölçüm geçti. | Örnek dosyayı açma, DNS filtresini seçme ve bulguyu bulma görevlerinin üçünü de en az dört katılımcı yardımsız tamamladı. Hazır filtre, protokol listesi, arama ve tablo gezintisi `offscreen` klavye sınamasında geçti. |
| T7 · İzin | Mac’te izinli yakalama ve reddedilme akışı geçti. Pardus izin sınaması bekliyor. | Normal kullanıcıda ChmodBPF erişimiyle T2 geçti. Araç korumalı alanı içinde gerçek dumpcap aynı arayüzde BPF erişimini reddetti. Türkçe izin açıklaması görüldü ve ardından 7 çerçeveli dosya açıldı. Denetimli yardımcıyla aynı durum otomatik sınandı. |
| T8 · Süreç ömrü | Geçti | TShark yokluğu, izin reddi, TShark ve dumpcap beklenmedik çıkışı, pencere kapanırken okuma iptali, kaydetme iptali ve iki kez başlat/durdur sınandı. Sahip olunan çocuk PID’lerinin sonlandığı gözlendi. Yeni oturumlar sorunsuz açıldı. |
| T9 · Kaynak sınırları | Mac ve Debian sentetik testleri geçti. Hedef ölçümü bekliyor. | Mac’te 12.000 çerçeve işlendi. Satır tepesi 2.000, yavaş çözümlemede bekleyen bölüm tepesi 2/3 idi. Varsayılan halkada etkin dosya dahil ölçülen tepe 64 dosya, 965.032 bayt/dosya ve 61.696.480 bayt oldu. Geçici yazma hatası enjekte edilince 29 okunabilir çerçeve kurtarıldı. Birleştirme, yazma konumu ve kaynak hataları ile iptal sonrası aynı kayıt yeniden kaydedilebildi. |

## Tekrarlanabilir kanıt

Sentetik örneklerin çerçeve numaraları ve üreticisi
[kayıt dizininde](../tests/fixtures/README.md) açıklanır. Özel kayıt ve
ölçüm çıktıları yerel geçici dizinde kalır.

```sh
ctest --test-dir build -V -R 'offline|findings|capture|lifecycle|resources'
python3 tests/generate_fixtures.py --load-dir build/yuk
QT_QPA_PLATFORM=offscreen python3 tests/measure_resources.py build/agpusula_resources
```

Bir Mac çalıştırmasında `ps` ile 40 ms aralıkla örneklenen tepe RSS,
arayüz sınamasında 55.472 KiB, TShark’ta 120.560 KiB, dumpcap’te
8.928 KiB ve mergecap’te 137.408 KiB idi. Bunlar testte gözlenen en
büyük örneklerdir. Halka tepe ölçümü etkin dosya dahil PCAPNG dosyalarını
200 ms aralıkla ve durdurma sonunda tarar. Disk doluluğu sınaması
kısmi son bölüm ve ENOSPC bildirimi üreten denetimli alt süreçle koştu.

Mac’te bağımsız çerçeve sayımı ve DNS/TCP kanıtı aşağıdaki gibi
tekrarlanabilir. Linux’ta `TS=tshark` kullanın.

```sh
TS=/Applications/Wireshark.app/Contents/MacOS/tshark
"$TS" -n -r tests/fixtures/ornek-1500.pcapng -T fields -e frame.number | wc -l
"$TS" -n -r tests/fixtures/etiketler-30.pcapng -Y 'dns || tcp.analysis.retransmission' -T fields -e frame.number -e dns.qry.name -e dns.flags.rcode -e tcp.analysis.retransmission
shasum -a 256 tests/fixtures/etiketler-30.pcapng
```

`etiketler-30.pcapng` SHA-256 özeti
`19a3232fc8cd48134fcb442e7fd86b035d7d4cff418e907a1a2080e63dffb22d`.

### Yetkili geri döngü sınaması

Yetkili normal Mac hesabında, BPF erişimine izin veren bir terminalde
aşağıdaki komutu çalıştırın. Linux’ta aygıt `lo` olabilir. Test yalnızca
kendi IPv4 geri döngü soketlerinin iki bağlantı noktasını yakalar ve
60 saniye boyunca sentetik sorgu ve web isteği gönderir. DNS soketleri
yetki gerektirmeyen portlara bağlandığı için referans TShark kontrolü
DNS’yi `-d udp.port==PORT,dns` ile çözümler. Standart DNS eşleştirmesi
53 numaralı portu kullanan sentetik dosyalarda denetlenir.

```sh
AGPUSULA_TEST_LOOPBACK=lo0 build/agpusula_livecheck controlledLoopback
```

İzni kapalı bir hesapta aşağıdaki komut yetki reddini ve dosya moduna
dönüşü sınar. Bu komut Mac araç korumalı alanında gerçek dumpcap ile
çalıştı. Laboratuvar hesabında arayüz adını kurulu sistemden alın.

```sh
AGPUSULA_TEST_DENIED_LOOPBACK=lo0 build/agpusula_livecheck deniedLoopback
```

## Pardus 25.2 XFCE ve GNOME

1. XFCE amd64 kurulumunda normal bir hesapla oturum açın. Aşağıdaki ortam
   bilgilerini ve CMake/CTest çıktısını yerel kabul dosyasına kaydedin.
   [Pardus 25.2 masaüstü kalıpları](https://indir.pardus.org.tr/ISO/Pardus25/)
2. [Derleme adımlarıyla](../README.md#derleme) derleyip yerel kurulum
   ağacındaki `bin/AgPusula` dosyasını açın. Dosyadan örneği açın,
   DNS filtresini ve CSV’yi sınayın. Pencereyi ve sayacı görüntüleyin.
3. İzni olmayan normal hesapta **Canlı yakalama**, bir yerel arayüz ve
   **Başlat** seçin. Türkçe yardım metnini görün, ardından örneği dosyadan
   açın. T7 için `deniedLoopback` sınamasını hedef aygıtla tekrarlayın.
4. Yönetici kurulu Wireshark paketinin notlarına göre
   `sudo dpkg-reconfigure wireshark-common` ile grup temelli yakalama
   erişimini etkinleştirsin ve yetkili hesabı `wireshark` grubuna eklesin.
   Normal hesapta yeni oturum açıp `getcap` ve `id -Gn` çıktılarını
   kaydedin. [Wireshark Debian paket notu](https://sources.debian.org/src/wireshark/4.6.10-1/debian/README.Debian)
5. Yetkili arayüzde T2 komutunu çalıştırın. Ayrı bir GUI oturumunda
   arayüzü seçip bir dakikalık kontrollü DNS ve HTTP trafiği üretin.
   Önizlemeyi, durdurma sonrası diskteki aralığı, kayıt ve yeniden açmayı
   kaydedin. T9 için aynı derlemede `resources` ve RSS sınamasını koşun.
6. GNOME’da açılışı, PCAPNG açmayı, DNS filtresini, yakalamayı
   başlatıp durdurmayı ve iki dışa aktarımı tekrarlayın. Masaüstü
   oturumu türünü ve paket sürümlerini her kayıtla birlikte saklayın.

```sh
cat /etc/os-release
uname -m
printf '%s %s\n' "$XDG_CURRENT_DESKTOP" "$XDG_SESSION_TYPE"
apt-cache policy qt6-base-dev cmake ninja-build tshark wireshark-common
dpkg-query -W qt6-base-dev cmake ninja-build tshark wireshark-common
command -v tshark dumpcap mergecap
tshark --version
dumpcap --version
mergecap --version
dumpcap -D -M
id -Gn
getcap "$(command -v dumpcap)"
```

### GUI için kontrollü trafik

Yalıtılmış Pardus test sisteminde, GUI’den geri döngü arayüzünü seçin.
Aşağıdaki sunucuyu depo kökünde bir terminalde çalıştırın.
`dig` ve `curl` eksikse hedefin `bind9-dnsutils` ve `curl` paketlerini
kurun. Sunucu yalnız geri döngüden sentetik kayıt dizinini sunar.

```sh
python3 -m http.server 8080 --bind 127.0.0.1 --directory tests/fixtures
```

GUI’de **Başlat** seçtikten sonra diğer terminalden komutu çalıştırın.
Port 53’te bir hizmet olmasa da giden DNS sorgusu yakalanabilir.
Yanıt eşleştirmesini denetlemek için sentetik PCAPNG örneği kullanılır.

```sh
timeout 60s sh -c '
  while true; do
    dig @127.0.0.1 ornek.test A +norecurse +tries=1 +time=1 +noall
    curl --silent --output /dev/null http://127.0.0.1:8080/README.md
    sleep 1
  done
'
```

GUI’de **Durdur** seçin, çıktı dosyasını kaydedip yeniden açın ve HTTP
sunucusunu çalıştığı terminalde Ctrl+C ile durdurun.

## T6 ölçümünü tekrarlama

AğPusula’yı ilk kez kullanan beş kişiye aynı görevleri verin. Uygulama
açıkken `etiketler-30.pcapng` dosyasının yerini söyleyin. Katılımcıdan
dosyayı açmasını, yalnız DNS paketlerini görmesini ve yanıtı gözlenmeyen
sorgunun kanıt çerçevesini bulmasını isteyin. Her görevi yardım almadan
tamamlayıp tamamlamadığını ve takıldığı adımı kaydedin. En az dört kişi
üç görevi de bağımsız bitirirse T6 geçer.

### Yeniden uygulama için kayıt şablonu

| Katılımcı | Dosyayı açtı | DNS filtresi | Kanıt çerçevesi | Takıldığı görev |
| --- | --- | --- | --- | --- |
| K1 | | | | |
| K2 | | | | |
| K3 | | | | |
| K4 | | | | |
| K5 | | | | |

## Türkçe demo akışı

XFCE normal kullanıcı oturumunda arayüzü ve yetki durumunu gösterin.
Kontrollü DNS ve HTTP trafiğiyle **Başlat**, önizleme, **DNS** ve
**Durdur** adımlarını seslendirin. Diskteki aralığı okuyup kaydı PCAPNG
olarak kaydedin ve yeniden açın. Sentetik örnekte `yanitsiz.test`
gözlemini anlatın, 1. çerçeveye geçin ve filtreli CSV’yi açın.
İzni olmayan hesapla yardım metnini ve kapatma sonrası süreç denetimini
gösterin.
