# AğPusula

AğPusula, ağ kayıtlarını incelemek için Türkçe bir masaüstü uygulamasıdır.
PCAP ve PCAPNG dosyalarını açar, paketleri filtreler ve yakalamada gözlenen
DNS ve TCP olaylarını çerçeve kanıtlarıyla açıklar. Canlı yakalamayı, seçilen
yerel arayüzde normal kullanıcı oturumundan başlatır.

## Derleme

Teslim ZIP’ini açtıysanız derleme komutlarından önce terminalde ZIP’ten
çıkan ana dizine gidip kaynak kod klasörüne geçin.

```sh
cd source_code
```

GitHub deposunu klonladıysanız derleme komutlarını doğrudan depo kökünde
çalıştırın.

C++17 derleyicisi, CMake 3.21 veya üzeri ve Qt 6.4 veya üzeri gerekir.
Linux ve macOS komutları Ninja kullanır. Testler Qt Test, Qt Network ve
Python 3.8 veya üzerini kullanır. Qt’nin Türkçe `qtbase_tr` çevirisi
dosya seçim penceresindeki düğmeleri yerelleştirir.
Dosya incelemesi için TShark, canlı yakalama ve PCAPNG kaydı için ayrıca
dumpcap ve mergecap kurun. Araçların aynı Wireshark kurulumundan gelmesi
sürüm uyuşmazlığını önler. Uygulama TShark alanlarını ilk okumada denetler.

### Linux · Debian 13 ve Pardus 25.2

Debian 13 (trixie) üzerinde bağımlılıkları APT ile kurun. Pardus 25.2
üzerinde önce paket adaylarını kontrol edin. XFCE ve GNOME için yerinde
kabul adımları [kabul kaydında](docs/KABUL.md) yer alır.

```sh
sudo apt update
apt-cache policy qt6-base-dev cmake ninja-build tshark wireshark-common
sudo apt install build-essential cmake ninja-build python3 qt6-base-dev \
  qt6-translations-l10n tshark wireshark-common libcap2-bin
```

Kaynak kodun bulunduğu dizinden derleyin, sınayın ve örnek kaydı açın.
Diğer Linux dağıtımlarında eşdeğer paketleri kurduktan sonra aynı komutları
kullanın.
Qt özel bir konumdaysa yapılandırma komutuna
`-DCMAKE_PREFIX_PATH=/qt/kurulum/yolu` ekleyin.

```sh
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
./build/AgPusula tests/fixtures/etiketler-30.pcapng
```

Yerel kurulum için `cmake --install build --prefix build/kurulum` komutunu
kullanın. Çalıştırılabilir dosya `build/kurulum/bin/AgPusula` konumuna
yazılır. Debian 13 derlemesi ve CTest sonuçları GitHub Actions’ta doğrulanır.
[Linux iş akışı](.github/workflows/linux.yml)

### Windows · MSVC x64

Visual Studio 2022 veya Build Tools üzerinde **C++ ile masaüstü geliştirme**
iş yükünü, CMake’i ve Qt 6’nın **MSVC 2022 64-bit** bileşenini kurun.
[Qt Windows gereksinimleri](https://doc.qt.io/qt-6.8/windows.html) ·
[CMake Visual Studio üreteci](https://cmake.org/cmake/help/latest/generator/Visual%20Studio%2017%202022.html)

Wireshark kurulumunda **TShark** bileşenini seçin. Canlı yakalama için
Npcap gerekir. Aşağıdaki komutlar varsayılan Wireshark dizinini geçerli
PowerShell oturumunun `PATH` değişkenine ekler.
[Wireshark Windows kurulumu](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html)

**Developer PowerShell for VS 2022** içinde kaynak kodun bulunduğu dizine
geçin ve `$qtDir` örneğini kurduğunuz Qt sürümünün diziniyle değiştirin.
`/utf-8` Türkçe kaynak metinlerin kodlamasını belirler.
`windeployqt`, Qt DLL’lerini ve Windows platform eklentisini
`AgPusula.exe` yanına yerleştirir.
[MSVC UTF-8 seçeneği](https://learn.microsoft.com/en-us/cpp/build/reference/utf-8-set-source-and-executable-character-sets-to-utf-8) ·
[Qt Windows dağıtımı](https://doc.qt.io/qt-6/windows-deployment.html)

```powershell
$qtDir = 'C:\Qt\6.8.3\msvc2022_64'
$env:Path = "$env:ProgramFiles\Wireshark;$env:Path"
cmake -S . -B build-windows -G "Visual Studio 17 2022" -A x64 "-DCMAKE_PREFIX_PATH=$qtDir" -DCMAKE_CXX_FLAGS=/utf-8 -DBUILD_TESTING=OFF
cmake --build build-windows --config Release
& "$qtDir\bin\windeployqt.exe" .\build-windows\Release\AgPusula.exe
.\build-windows\Release\AgPusula.exe .\tests\fixtures\etiketler-30.pcapng
```

Windows doğrulaması bekliyor. Çalıştırılan testler
[kabul kaydında](docs/KABUL.md) yer alır.

### macOS

Xcode Komut Satırı Araçları ve Homebrew olan bir Mac’te eksik geliştirme
bağımlılıklarını kurmak için `brew install cmake ninja qt python` komutunu
kullanın. Wireshark’ı `/Applications` altına yerleştirin. AğPusula araçları
önce `PATH` içinde, ardından `/Applications/Wireshark.app/Contents/MacOS`
altında arar. [Wireshark macOS kurulumu](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html)

Kaynak kodun bulunduğu dizinden derleyin ve örnek kaydı açın. Qt özel bir
konumdaysa yapılandırma komutuna `-DCMAKE_PREFIX_PATH=/qt/kurulum/yolu` ekleyin.

```sh
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
./build/AgPusula.app/Contents/MacOS/AgPusula tests/fixtures/etiketler-30.pcapng
```

Finder açılışı için `open build/AgPusula.app` komutunu kullanın. Yerel
kurulum için `cmake --install build --prefix build/kurulum` komutu paketi
`build/kurulum/AgPusula.app` konumuna yazar.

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
ICMPv6 **ICMP** etiketiyle, kalan protokoller **Diğer** etiketiyle gösterilir.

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

- **macOS.** Wireshark dağıtımındaki `Install ChmodBPF.pkg` paketini
  kullanın ve kullanıcı oturumunu yeniden açın. Yakalama erişimini yetkili
  arayüzü açarak sınayın. [Wireshark macOS yakalama kurulumu](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html)
- **Pardus.** Kurulu `wireshark-common` paketinin
  `/usr/share/doc/wireshark-common/README.Debian` belgesini inceleyin.
  Yöneticiniz paket yapılandırmasını ve `wireshark` grubu üyeliğini
  ayarladıktan sonra oturumu yeniden açın. AğPusula’yı normal hesabınızdan
  çalıştırın. [Wireshark Debian paket notu](https://sources.debian.org/src/wireshark/4.6.10-1/debian/README.Debian)

## Doğrulama ve kayıtlar

- [T1–T9 kabul kaydı](docs/KABUL.md) koşulan testleri, ölçümleri, Pardus
  masaüstü doğrulamasını ve katılımcı oturumunun sonucunu içerir.
- [Sentetik kayıtlar](tests/fixtures/README.md) kayıtların üretim adımlarını
  ve beklenen çerçeve numaralarını içerir.
- [Bağımlılıklar ve lisans notları](docs/BAGIMLILIKLAR.md) kullanılan
  bileşenleri listeler.
