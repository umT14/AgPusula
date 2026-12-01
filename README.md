# AğPusula

AğPusula, ağ kayıtlarını incelemek için Türkçe bir masaüstü uygulamasıdır.
PCAP ve PCAPNG dosyalarını açar, paketleri filtreler ve yakalamada gözlenen
DNS ve TCP olaylarını çerçeve kanıtlarıyla açıklar. Canlı yakalamayı, seçilen
yerel arayüzde normal kullanıcı oturumundan başlatır. AğPusula, Wireshark
kurulumu olmadan çalışır. Dosya okuma, paket çözümleme, sıralama ve PCAPNG
kaydı uygulamanın C++ bileşenleriyle yapılır.

## Derleme

C++17 derleyicisi, CMake 3.21 veya üzeri ve Qt 6.4 veya üzeri gerekir.
Qt Core, Network ve Widgets çalışma zamanı modülleridir. Testler Qt Test
ve Python 3.8 veya üzerini kullanır. Qt’nin Türkçe `qtbase_tr` çevirisi
dosya seçim penceresindeki düğmeleri yerelleştirir. Canlı yakalama yardımcısı
`agpusula-capture`, uygulamayla aynı dizine kurulur.

### Linux · Debian 13 ve Pardus 25.2

Debian 13 (trixie) üzerinde bağımlılıkları APT ile kurun. Pardus 25.2
üzerinde önce paket adaylarını kontrol edin. XFCE ve GNOME için yerinde
kabul adımları [kabul kaydında](docs/KABUL.md) yer alır.

```sh
sudo apt update
apt-cache policy qt6-base-dev cmake ninja-build libpcap-dev
sudo apt install build-essential cmake ninja-build python3 qt6-base-dev \
  qt6-translations-l10n libpcap-dev libcap2-bin
```

Depo kökünden derleyin, sınayın ve örnek kaydı açın. Diğer Linux
dağıtımlarında eşdeğer paketleri kurduktan sonra aynı komutları kullanın.
Qt özel bir konumdaysa yapılandırma komutuna
`-DCMAKE_PREFIX_PATH=/qt/kurulum/yolu` ekleyin.

```sh
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
./build/AgPusula tests/fixtures/etiketler-30.pcapng
```

Yerel kurulum için `cmake --install build --prefix build/kurulum` komutunu
kullanın. Program ve yardımcısı `build/kurulum/bin` dizinine yazılır.
Debian 13’te yakalama yardımcısının çalışma zamanı paketi `libpcap0.8t64`
paketidir. GitHub Actions, Debian 13 üzerinde sentetik testleri çalıştırır.
[Debian libpcap paketi](https://packages.debian.org/trixie/libpcap0.8t64) ·
[Linux iş akışı](.github/workflows/linux.yml)

### Windows · MSVC x64

Visual Studio 2022 veya Build Tools üzerinde **C++ ile masaüstü geliştirme**
iş yükünü, CMake’i ve Qt 6’nın **MSVC 2022 64-bit** bileşenini kurun.
[Qt Windows gereksinimleri](https://doc.qt.io/qt-6.8/windows.html) ·
[CMake Visual Studio üreteci](https://cmake.org/cmake/help/latest/generator/Visual%20Studio%2017%202022.html)

Yakalama yardımcısını derlemek için Npcap SDK arşivini açın. Canlı yakalama
için resmi Npcap sürücüsü gerekir. PCAP/PCAPNG dosyalarını inceleme ve
CSV’ye aktarma sürücü kurulmadan çalışır. [Npcap SDK ve sürücü](https://npcap.com/#download)

**Developer PowerShell for VS 2022** içinde depo köküne geçin ve
`$qtDir` ve `$npcapSdk` dizinlerini kurulumunuza göre ayarlayın.
`/utf-8` Türkçe kaynak metinlerin kodlamasını belirler.
`windeployqt`, Qt DLL’lerini ve Windows platform eklentisini
`AgPusula.exe` yanına yerleştirir.
[MSVC UTF-8 seçeneği](https://learn.microsoft.com/en-us/cpp/build/reference/utf-8-set-source-and-executable-character-sets-to-utf-8) ·
[Qt Windows dağıtımı](https://doc.qt.io/qt-6/windows-deployment.html)

```powershell
$qtDir = 'C:\Qt\6.8.3\msvc2022_64'
$npcapSdk = 'C:\SDK\npcap'
$env:Path = "$qtDir\bin;$env:Path"
cmake -S . -B build-windows -G "Visual Studio 17 2022" -A x64 "-DCMAKE_PREFIX_PATH=$qtDir" "-DAGPUSULA_PCAP_ROOT=$npcapSdk" -DCMAKE_CXX_FLAGS=/utf-8 -DBUILD_TESTING=ON
cmake --build build-windows --config Release
ctest --test-dir build-windows -C Release --output-on-failure
& "$qtDir\bin\windeployqt.exe" .\build-windows\Release\AgPusula.exe
.\build-windows\Release\AgPusula.exe .\tests\fixtures\etiketler-30.pcapng
```

Testleri derlemek için Python 3.8 veya üzerini `PATH` üzerinden erişilebilir
hale getirin. Qt bağımlılıklarını yerleştirdikten sonra `AgPusula.exe` ve
`agpusula-capture.exe` dosyalarını aynı dizinde tutun. Windows doğrulaması
bekliyor. [Kabul kaydı](docs/KABUL.md)

### macOS

Xcode Komut Satırı Araçları ve Homebrew olan bir Mac’te eksik geliştirme
bağımlılıklarını kurmak için `brew install cmake ninja qt python` komutunu
kullanın. Yakalama yardımcısı macOS SDK’sındaki libpcap başlıklarıyla
derlenir ve sistem libpcap kütüphanesine bağlanır.

Depo kökünden derleyin ve örnek kaydı açın. Qt özel bir konumdaysa
yapılandırma komutuna `-DCMAKE_PREFIX_PATH=/qt/kurulum/yolu` ekleyin.

```sh
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
./build/AgPusula.app/Contents/MacOS/AgPusula tests/fixtures/etiketler-30.pcapng
```

Finder açılışı için `open build/AgPusula.app` komutunu kullanın. Yerel
kurulum için `cmake --install build --prefix build/kurulum` komutu uygulamayı
ve yardımcısını `build/kurulum/AgPusula.app` içine yazar. Bu yerel kurulum
derlemede kullanılan Qt çalışma zamanına bağlanır.

Qt çalışma zamanını da içeren bir Mac paketi oluşturmak için `qtpaths`
ve `macdeployqt` komutlarını aynı Qt kurulumundan kullanın. Aşağıdaki
komutlar Cocoa eklentisini, Türkçe Qt çevirisini ve iki çalıştırılabilir
dosyanın Qt bağımlılıklarını pakete yerleştirir. [Qt macOS dağıtımı](https://doc.qt.io/qt-6/macos-deployment.html)

```sh
paket_dizini=$(mktemp -d /private/tmp/agpusula-dagitim.XXXXXX)
cmake --install build --prefix "$paket_dizini"
paket="$paket_dizini/AgPusula.app/Contents"
mkdir -p "$paket/PlugIns/platforms" "$paket/Resources/translations"
cp "$(qtpaths --query QT_INSTALL_PLUGINS)/platforms/libqcocoa.dylib" "$paket/PlugIns/platforms/"
cp "$(qtpaths --query QT_INSTALL_TRANSLATIONS)/qtbase_tr.qm" "$paket/Resources/translations/"
printf '%s\n' '[Paths]' 'Plugins=PlugIns' 'Translations=Resources/translations' > "$paket/Resources/qt.conf"
macdeployqt "$paket_dizini/AgPusula.app" -no-plugins \
  "-executable=$paket/MacOS/agpusula-capture" \
  "-executable=$paket/PlugIns/platforms/libqcocoa.dylib"
codesign --verify --deep --strict "$paket_dizini/AgPusula.app"
open "$paket_dizini/AgPusula.app"
```

## Örnekle başlayın

1. **Örneği aç** düğmesine basın veya **Dosya aç** ile
   `tests/fixtures/etiketler-30.pcapng` dosyasını seçin. Dosya modu için canlı
   yakalama izni gerekmez.
2. **Tüm trafik** listesinden **DNS** seçin. Örnekte altı DNS satırı vardır.
   Protokol seçimi ve arama kutusu, hazır filtreyle birlikte uygulanır.
   Aramada kaynak veya hedef IP’yi ya da `UDP` gibi bir protokolü yazın.
   **Web (HTTP/TLS)** hazır filtresi çözümlenen HTTP ve TLS trafiğini gösterir.
3. **Bulgular** sekmesinde **DNS yanıtı gözlenmedi** kaydını seçin.
   `yanitsiz.test` sorgusu iki kez gönderilmiş ve kayıt aralığında yanıtı
   görünmemiştir. **Çerçeveyi göster** düğmesi 1. çerçeveyi açar. Örnekte
   4. ve 28. çerçevelerdeki NXDOMAIN iletileri DNS yanıtı olarak sayılır.
   TCP bulgusunun kanıtı 30. çerçevedir.
4. **Görünenleri CSV’ye aktar** ile filtrelenmiş satırları kaydedin.
   Dosya UTF-8 biçimindedir ve hedefi onayladığınız andaki tablo sırasını
   içerir.

Tablo en çok 2.000 satır gösterir. Alt satırda eşleşme sayısı, açık çerçeve
aralığı ve toplam bulunur. **Önceki aralık** ve **Sonraki aralık** durdurulan
veya dosyadan açılan kayıtlarda çalışır. Bir bulgunun kanıtı daha eski bir
aralığı yükleyebilir. Kanıtı gizleyen filtreler gerektiğinde temizlenir.
Bir satırı seçince **Ayrıntı** bölümünde çerçeve numarası, yerel saat,
uçlar, bağlantı noktaları ve kısa bir Türkçe açıklama görünür.
**Sözlük**, DNS, HTTP, TLS, ICMP, TCP ve UDP’yi açıklar. Tabloda
ICMPv6 **ICMP** etiketiyle, tanınmayan protokoller **Diğer** etiketiyle gösterilir.
Çözümleyici Ethernet/VLAN, Linux cooked, geri döngü ve ham IPv4/IPv6
bağlantı türlerini destekler. Web filtresi tanınan HTTP/1, açık HTTP/2 ve
TLS/DTLS iletilerini gösterir. Şifreli HTTP içeriği ve QUIC çözümleme kapsamı
dışındadır. DNS bulgusu standart port 53 trafiğinde karşılıklı IP, port,
işlem kimliği ve soru eşleşmesine dayanır.

## Canlı yakalama

1. Yakalamaya izin verilen bir yerel arayüz için **Canlı yakalama** penceresini
   açın. Aygıt adını ve adreslerini kontrol edip **Başlat** düğmesine basın.
2. Önizleme kapanan bölümlere dayanır ve normalde yaklaşık iki saniyede
   bir güncellenir. Diskteki yaklaşık aralığı, okunan satırları ve önizleme
   durumunu ana pencerede izleyin. Yoğun trafikte önizleme geride kalabilir.
3. **Durdur** düğmesi son bölümü kapatır. AğPusula diskte kalan bölümleri
   yazım sırasıyla birlikte çözümler ve bulguları günceller.
4. **Yakalamayı PCAPNG olarak kaydet** ile pencerede belirtilen zaman
   aralığındaki tüm tutulan ham çerçeveleri kaydedin. Bir yazma sorunu ya
   da iptal sonrası aynı kayıtla yeniden deneyebilirsiniz.

Varsayılan halka iki saniye veya 900 kB’de bir yeni bölüm açar. Örnekleme
uzunluğu 65.535 bayt, etkin dosya dahil bölüm sınırı 64 ve PCAPNG bütçesi
64.000.000 bayttır. Halka dolduğunda eski bölümler çıkar. Kayıt durunca
diskteki kesin zaman aralığı gösterilir. Yakalama geçici klasöründe boş
alan 8.000.000 baytın altına inerse uygulama durdurma ister. Okunabilen
bölümler disk yazma hatasından sonra da incelenebilir.

### Yakalama izni

- **macOS.** Yöneticiniz hesabınıza `/dev/bpf*` aygıtları için erişim
  verebilir. `id -Gn` ve `ls -l /dev/bpf0` ile grup üyeliğini ve aygıt
  izinlerini kontrol edin. Grup değişikliğinden sonra oturumu yeniden
  açın. [libpcap macOS izinleri](https://github.com/the-tcpdump-group/libpcap/blob/master/doc/README.macos)
- **Debian ve Pardus.** Yetkili bir yönetici, aşağıdaki örnekte kurulu
  yakalama yardımcısına `CAP_NET_RAW` yetkisi verir ve çalıştırmayı
  `agpusula` grubuyla sınırlar. `$USER`, yetkili normal hesabın adı olmalıdır.
  Oturumu yeniden açıp `/opt/agpusula/bin/AgPusula` dosyasını normal
  hesabınızla çalıştırın. Yardımcı güncellendiğinde grup, mod ve yetkiyi
  yeniden uygulayın. [Debian yetki belgeleri](https://manpages.debian.org/trixie/manpages/capabilities.7.en.html)
- **Windows.** Npcap sürücüsünü kurun. Yakalama erişimi sürücünün kurulum
  seçimine ve hesap izinlerine bağlıdır. [Npcap kullanım kılavuzu](https://npcap.com/guide/npcap-users-guide.html)

```sh
sudo groupadd -f agpusula
sudo cmake --install build --prefix /opt/agpusula
sudo chown root:agpusula /opt/agpusula/bin/agpusula-capture
sudo chmod 0750 /opt/agpusula/bin/agpusula-capture
sudo setcap cap_net_raw=ep /opt/agpusula/bin/agpusula-capture
sudo usermod -aG agpusula "$USER"
getcap /opt/agpusula/bin/agpusula-capture
```

#### Debian ve Pardus’ta izin tanısı

Canlı yakalama, açılan `AgPusula` dosyasının yanındaki `agpusula-capture`
dosyasını çalıştırır. Örneğin `build/AgPusula` ile
`/opt/agpusula/bin/AgPusula` farklı yardımcıları kullanır. Dosya yetkisini
kurulu yardımcıya verin ve uygulamayı normal kullanıcı hesabınızdan aynı
kurulum dizininde açın. AğPusula’nın standart yakalaması için
`cap_net_raw=ep` yeterlidir. Sınırlı bir ortamda `CAP_NET_ADMIN` de
istenirse Linux yardımcının çalıştırılmasını reddedebilir.
[Linux dosya yetkileri](https://manpages.debian.org/trixie/manpages/capabilities.7.en.html)

Aşağıdaki komutları uygulamayı açtığınız normal kullanıcı oturumunda
çalıştırın. `uygulama` değişkenini açtığınız dosyanın gerçek yoluna göre
ayarlayın. `--check-interface` belirtilen arayüzü açıp kapatır ve kayıt dosyası yazmaz.

```sh
uygulama=/opt/agpusula/bin/AgPusula
yardimci="$(dirname "$(readlink -f "$uygulama")")/agpusula-capture"
id -Gn
stat -c '%A %U:%G %n' "$yardimci"
getcap "$yardimci"
findmnt -T "$yardimci" -no TARGET,OPTIONS
awk '/^(CapBnd|NoNewPrivs):/' "/proc/$$/status"
"$yardimci" --check-interface lo
```

`getcap` çıktısı seçilen yardımcı için `cap_net_raw=ep` göstermeli.
Hesabın grubunu değiştirdiyseniz masaüstü veya SSH oturumunu kapatıp yeniden
açın. `nosuid` bağlama seçeneği veya `NoNewPrivs: 1` etkinse dosya yetkisi
işleme verilmeyebilir. Yönetici, yardımcının kurulum konumunu ve işlemi
başlatan hizmetin yetki ayarlarını doğrulayabilir.
[Linux execve belgeleri](https://manpages.debian.org/trixie/manpages-dev/execve.2.en.html)

## Doğrulama ve kayıtlar

- [T1–T9 kabul kaydı](docs/KABUL.md) koşulan testleri, ölçümleri ve Pardus
  ile katılımcı oturumlarında yapılacak kontrolleri içerir.
- [Sentetik kayıtlar](tests/fixtures/README.md) kayıtların üretim adımlarını
  ve beklenen çerçeve numaralarını içerir.
- [Bağımlılıklar ve lisans notları](docs/BAGIMLILIKLAR.md) kullanılan
  bileşenleri listeler.
