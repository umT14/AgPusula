# AğPusula T1–T9 kabul kaydı

**1 Aralık 2026 · Europe/Istanbul**

## Koşulan ortamlar

| Ortam | Sürüm ve kapsam |
| --- | --- |
| M4 MacBook Air | macOS 27.0.1 (26A434), arm64, Apple Clang 21.0.0, CMake 4.4.5, Ninja 1.13.2, Qt 6.12.0 ve macOS sistem libpcap’i. Sekiz CTest hedefi geçti. Qt Widgets testleri `offscreen` çalıştı. Uygulama ve yardımcısı CMake ile kuruldu. Kurulu uygulama Cocoa ile açıldı. |
| Debian Linux CI | Ubuntu 24.04 amd64 çalıştırıcısındaki Debian 13 kapsayıcısında, `6334735` commit’i dağıtım Qt paketleri ve libpcap ile derlendi. Sekiz CTest hedefi geçti. Paket sürümleri iş günlüğündeki **Ortamı kaydet** adımındadır. [Debian doğrulaması](https://github.com/umT14/AgPusula/actions/runs/46715179868/job/142885195595) |
| Pardus 25.2 XFCE ve GNOME | Hedef masaüstü oturumlarına erişim bekleniyor. Temiz kurulum, arayüz izni ve masaüstü kabul adımları aşağıdadır. |
| Windows x64 | MSVC derlemesi ve Npcap ile canlı yakalama doğrulaması bekleniyor. [Windows derleme adımları](../README.md#windows--msvc-x64) |

Mac’te aşağıdaki komutlar çalıştı. CTest hedefleri `smoke`, `offline`,
`findings`, `dissector`, `capture`, `capture_file`, `lifecycle` ve
`resources` idi.

```sh
cmake -S . -B build-native -G Ninja -DBUILD_TESTING=ON
cmake --build build-native --parallel 4
env PATH=/opt/homebrew/bin:/usr/bin:/bin ctest --test-dir build-native --output-on-failure
cmake --install build-native --prefix build-native/kurulum
./build-native/kurulum/AgPusula.app/Contents/MacOS/AgPusula tests/fixtures/etiketler-30.pcapng
```

`offline`, `findings`, `dissector` ve `capture_file` hedefleri macOS’ta
AddressSanitizer ve UndefinedBehaviorSanitizer etkin bir derlemede de geçti.

## Sonuçlar

| ID | Durum | Kanıt |
| --- | --- | --- |
| T1 · Kurulum | Mac ve Debian derlemesi geçti. Pardus ve Windows masaüstleri bekliyor. | Kurulu arm64 uygulama ve Qt çalışma zamanını içeren paket, Wireshark araçlarının bulunmadığı `PATH` ile normal hesapta Cocoa üzerinden başlatıldı. Her iki pakette yardımcı `lo0` arayüzünü listeledi. |
| T2 · Canlı yakalama | Mac normal hesabı geçti. Pardus bekliyor. | `lo0` kaydı 60,044 saniye sürdü. İlk önizleme 2,194 saniyede geldi. 26 bölümde 724 çerçeve PCAPNG olarak kaydedildi ve yeniden açıldı. Dosyada 240 DNS yükü ve 240 HTTP çerçevesi doğrulandı. |
| T3 · Dosya doğruluğu | Mac geçti. | `ornek-1500.pcapng` 1.500 satır açtı. `pencere-2001.pcapng` önce 2–2.001 aralığını, sonra 1. çerçeveyi gösterdi. `ornek.pcap` 7 çerçeve açtı. `kesik.pcapng` için uyarı ve 6 okunabilir çerçeve doğrulandı. Büyük/küçük bayt sırası, PCAPNG zaman çözünürlüğü ve birden çok arayüz kimliği sınandı. |
| T4 · Etiketler ve kurallar | Mac geçti. | `etiketler-30.tsv` ile 30/30 etiket eşleşti. Yanıtsız DNS sorgusunun kanıtı 1, iki NXDOMAIN yanıtı 4 ve 28, TCP kanıtı 30. çerçeveydi. `bulgusuz.pcapng` iki kural için de boş sonuç verdi. VLAN ve IPv6, parçalı DNS, sırası değişen TCP/53 verisi, TLS, açık HTTP/2 ve bozuk DNS ayrıştırması sınandı. |
| T5 · Dışa aktarım | Mac geçti. | DNS filtresindeki 215 CSV satırı hücre hücre eşleşti. Okuma sürerken 512. çerçevede dışa aktarılan 384 satır o andaki tabloyla aynıydı. Küçük halkada kalan 120 çerçeve zaman ve ham bayt düzeyinde doğrulandı. Varsayılan halkada IP kimlikleri 46–1.005 olan 960 çerçeve sırayla yeniden okundu. DNS ve TCP bulguları üç bölümden kaydedilen dosyada yeniden üretildi. |
| T6 · Kullanılabilirlik | Beş katılımcı bekliyor. | Hazır filtre, protokol listesi, arama ve tablo gezintisi `offscreen` klavye sınamasında geçti. Katılımcı çalışması için adımlar aşağıdadır. |
| T7 · İzin | Mac geçti. Pardus hesabı bekliyor. | Yetkili BPF grubundaki normal hesapla T2 geçti. Korumalı ortamda BPF erişimi reddedildi, Türkçe izin açıklaması gösterildi ve 7 çerçeveli örnek açıldı. |
| T8 · Süreç ömrü | Mac geçti. | Yardımcı yokken dosya modu, izin reddi, yardımcının beklenmedik çıkışı, dosya okuma ve kaydetme iptali, iki kez başlat/durdur ve PID temizliği sınandı. |
| T9 · Kaynak sınırları | Mac geçti. Pardus ölçümü bekliyor. | 12.000 çerçevede satır tepesi 2.000 ve bekleyen bölüm tepesi 2/3 oldu. Etkin bölüm dahil tepe 64 dosya, 965.044 bayt/dosya, toplam 61.762.816 bayttı. Enjekte edilen disk doluluğu sonrası 29 okunabilir çerçeve kurtarıldı. Kaydetme hatası ve iptal sonrası aynı kayıt tekrar kaydedilebildi. |

## Tekrarlanabilir kanıt

Sentetik örneklerin çerçeve numaraları ve üreticisi kayıt dizininde
açıklanır. Özel kayıt ve ölçüm çıktıları yerel geçici dizinde kalır.
[Sentetik kayıt dizini](../tests/fixtures/README.md)

```sh
ctest --test-dir build -V -R 'offline|findings|dissector|capture|lifecycle|resources'
python3 tests/generate_fixtures.py --load-dir build/yuk
QT_QPA_PLATFORM=offscreen python3 tests/measure_resources.py build/agpusula_resources
```

Mac’te `ps` ile 40 ms aralıkla örneklenen tepe RSS, arayüz sınamasında
55.360 KiB ve yakalama yardımcısında 19.472 KiB idi. Halka ölçümü etkin
dosyayı ve kapanan bölümleri içerir. Kaydedilen dosyanın uzunluğu tutulan
bölümlerin toplamıyla karşılaştırıldı. Disk doluluğu sınaması kısmi son
bölüm ve disk doluluğu kodu üreten denetimli alt süreçle çalıştı.

İsteğe bağlı bir geliştirme karşılaştırmasında TShark 4.6.0,
AğPusula’nın üç bölümden kaydettiği 30 çerçeveyi yeniden açtı. Ham baytlar,
zamanlar, DNS kodları ve TCP kanıtı kaynak dosyayla eşleşti. Aşağıdaki
komutlar aynı sentetik kaydın `KAYIT` yoluna kaydedilmiş bir kopyasını
kaynakla karşılaştırır.

```sh
TS=/Applications/Wireshark.app/Contents/MacOS/tshark
KAYIT=/sentetik/pcapng-kaydi.pcapng
alanlar() {
  "$TS" -n -r "$1" -T fields -e frame.time_epoch -e @frame \
    -e dns.qry.name -e dns.flags.rcode -e tcp.analysis.retransmission
}
alanlar tests/fixtures/etiketler-30.pcapng > build/ornek-alanlar.txt
alanlar "$KAYIT" > build/kayit-alanlar.txt
diff -u build/ornek-alanlar.txt build/kayit-alanlar.txt
```

### Yetkili geri döngü sınaması

Yetkili normal Mac hesabında, BPF erişimine izin veren bir terminalde
şu komutu çalıştırın. Test yalnızca kendi IPv4 geri döngü soketlerini
kullanır ve 60 saniye boyunca sentetik sorgu ve web isteği gönderir. Bu
sınamada DNS paketleri port ve sentetik yükten sayılır. Port 53’teki DNS
eşleştirmesi sentetik dosyalarda denetlenir.

```sh
AGPUSULA_TEST_CAPTURE_HELPER="$PWD/build-native/kurulum/AgPusula.app/Contents/MacOS/agpusula-capture" \
  AGPUSULA_TEST_LOOPBACK=lo0 build-native/agpusula_livecheck controlledLoopback
```

Linux’ta grup temelli izin kurulumundan sonra kurulu yardımcıyı ve `lo`
arayüzünü belirtin. [Yakalama izinleri](../README.md#yakalama-izni)

```sh
AGPUSULA_TEST_CAPTURE_HELPER=/opt/agpusula/bin/agpusula-capture \
  AGPUSULA_TEST_LOOPBACK=lo build/agpusula_livecheck controlledLoopback
```

İzni kapalı bir hesapta `deniedLoopback` yetki reddini ve dosya moduna
dönüşü sınar. Aşağıdaki komut BPF erişimi kısıtlı Mac ortamında geçti.
Laboratuvar hesabında arayüz adını kurulu sistemden alın.

```sh
AGPUSULA_TEST_DENIED_LOOPBACK=lo0 build-native/agpusula_livecheck deniedLoopback
```

## Pardus 25.2 XFCE ve GNOME

1. XFCE amd64 kurulumunda normal bir hesapla oturum açın. Aşağıdaki ortam
   bilgilerini ve CMake/CTest çıktısını yerel kabul dosyasına kaydedin.
   [Pardus 25.2 masaüstü kalıpları](https://indir.pardus.org.tr/ISO/Pardus25/)
2. Derleyip yerel kurulum ağacındaki `bin/AgPusula` dosyasını açın.
   Örneği açıp DNS filtresini, CSV’yi ve çerçeve sayacını sınayın.
   [Derleme adımları](../README.md#derleme)
3. İzni olmayan normal hesapta **Canlı yakalama**, bir yerel arayüz ve
   **Başlat** seçin. Türkçe yardım metnini görün, ardından örneği dosyadan
   açın. T7 için `deniedLoopback` sınamasını derleme dizinindeki yardımcı
   ve `AGPUSULA_TEST_DENIED_LOOPBACK=lo` ile tekrarlayın.
4. Yönetici kurulu yardımcıya grup temelli erişim versin. Yetkili normal
   hesapta yeni oturum açıp `getcap` ve `id -Gn` çıktılarını kaydedin.
   [Linux yakalama izni komutları](../README.md#yakalama-izni)
5. `controlledLoopback` sınamasını kurulu yardımcıyla çalıştırın. GUI
   sınamasında arayüzü seçip bir dakikalık kontrollü DNS ve HTTP trafiği
   üretin. Önizlemeyi, durdurma sonrası diskteki aralığı, kaydı ve yeniden
   açmayı doğrulayın. T9 için `resources` ve RSS sınamasını çalıştırın.
6. GNOME’da açılışı, PCAPNG açmayı, DNS filtresini, yakalamayı
   başlatıp durdurmayı ve iki dışa aktarımı tekrarlayın. Masaüstü
   oturumu türünü ve paket sürümlerini her kayıtla birlikte saklayın.

```sh
cat /etc/os-release
uname -m
printf '%s %s\n' "$XDG_CURRENT_DESKTOP" "$XDG_SESSION_TYPE"
apt-cache policy qt6-base-dev cmake ninja-build libpcap-dev
dpkg-query -W qt6-base-dev cmake ninja-build libpcap-dev libpcap0.8t64
./build/agpusula-capture --list
id -Gn
getcap /opt/agpusula/bin/agpusula-capture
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
DNS eşleştirmesini denetlemek için sentetik PCAPNG örneği kullanılır.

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

## T6 katılımcı oturumu

AğPusula’yı ilk kez kullanan beş kişiye aynı görevleri verin. Uygulama
açıkken `etiketler-30.pcapng` dosyasının yerini söyleyin. Katılımcıdan
dosyayı açmasını, yalnız DNS paketlerini görmesini ve yanıtı gözlenmeyen
sorgunun kanıt çerçevesini bulmasını isteyin. Her görevi yardım almadan
tamamlayıp tamamlamadığını ve takıldığı adımı kaydedin. En az dört kişi
üç görevi de bağımsız bitirirse T6 geçer.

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
gösterin. XFCE üzerinde sesli kayıt, masaüstü erişimiyle birlikte bekliyor.
