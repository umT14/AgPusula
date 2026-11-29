# AğPusula

AğPusula, ağ kayıtlarını incelemek için Türkçe bir masaüstü uygulamasıdır.
PCAP ve PCAPNG dosyalarını açar, paketleri filtreler ve yakalamada gözlenen
DNS ve TCP olaylarını çerçeve kanıtlarıyla açıklar. Canlı yakalamayı, seçilen
yerel arayüzde normal kullanıcı oturumundan başlatır.

## Derleme

C++17 derleyicisi, CMake 3.21 veya üzeri, Ninja ve Qt 6.4 veya üzeri
gerekir. Testler Qt Test, Qt Network ve Python 3.8 veya üzerini kullanır. Qt’nin Türkçe
`qtbase_tr` çevirisi dosya seçim penceresindeki düğmeleri yerelleştirir.
Dosya incelemesi için TShark, canlı yakalama ve PCAPNG kaydı için ayrıca
dumpcap ve mergecap kurun. Araçların aynı Wireshark kurulumundan gelmesi
sürüm uyuşmazlığını önler. Uygulama TShark alanlarını ilk okumada denetler.

**macOS.** Xcode Komut Satırı Araçları ve Homebrew olan bir Mac’te eksik
geliştirme bağımlılıklarını kurmak için `brew install cmake ninja qt python`
komutunu kullanın. Wireshark’ı `/Applications` altına yerleştirin. AğPusula
araçları önce `PATH` içinde, ardından
`/Applications/Wireshark.app/Contents/MacOS` altında arar.
[Wireshark macOS kurulumu](https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallOSXInstall.html)

**Pardus 25.2.** Paket adaylarını hedef sistemde kontrol edip
bağımlılıkları kurun. XFCE ve GNOME için yerinde kabul adımları
[kabul kaydında](docs/KABUL.md) yer alır.

```sh
apt-cache policy qt6-base-dev cmake ninja-build tshark wireshark-common
sudo apt update
sudo apt install build-essential cmake ninja-build python3 qt6-base-dev qt6-translations-l10n tshark wireshark-common libcap2-bin
```

Depo kökünden derleyin. Qt özel bir konumdaysa yapılandırma komutuna
`-DCMAKE_PREFIX_PATH=/qt/kurulum/yolu` ekleyin.

```sh
cmake -S . -B build -G Ninja -DBUILD_TESTING=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

macOS’ta uygulamayı açın veya örneği komut satırından yükleyin.

```sh
open build/AgPusula.app
./build/AgPusula.app/Contents/MacOS/AgPusula tests/fixtures/etiketler-30.pcapng
```

Linux’ta aynı derlemenin çalıştırılabilir dosyası `build/AgPusula` olur.

```sh
./build/AgPusula tests/fixtures/etiketler-30.pcapng
```

Yerel bir kurulum ağacı oluşturmak için
`cmake --install build --prefix build/kurulum` komutunu kullanın. macOS
paketi `build/kurulum/AgPusula.app`, Linux çalıştırılabilir dosyası
`build/kurulum/bin/AgPusula` konumuna yazılır.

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

- [T1–T9 kabul kaydı](docs/KABUL.md) koşulan testleri, ölçümleri ve Pardus
  ile katılımcı oturumlarında yapılacak kontrolleri içerir.
- [Sentetik kayıtlar](tests/fixtures/README.md) kayıtların üretim adımlarını
  ve beklenen çerçeve numaralarını içerir.
- [Bağımlılıklar ve lisans notları](docs/BAGIMLILIKLAR.md) kullanılan
  bileşenleri listeler.
