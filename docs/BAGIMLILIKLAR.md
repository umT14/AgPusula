# Bağımlılıklar ve lisans notları

| Bileşen | Kullanım |
| --- | --- |
| C++17, CMake, Ninja | Kaynak derleme |
| Qt 6 Core, Network ve Widgets | Masaüstü uygulaması, IP adresleri ve süreç yönetimi |
| Qt Test ve Python 3 | Geliştirme ve sentetik kabul sınamaları |
| libpcap | Linux ve macOS üzerinde yerel arayüzleri listeleme ve ham çerçeve okuma |
| Npcap SDK ve sürücüsü | Windows yardımcısının derlenmesi ve çalışma zamanında canlı yakalama |

Qt, ticari ve açık kaynak lisans seçenekleri sunar. Bu proje yerel Qt
kurulumuna dinamik bağlanır. Dağıtım için kullanılan Qt paketinin ve
içerdiği modüllerin lisans koşullarını o paket üzerinden kontrol edin.
[Qt lisans bilgileri](https://doc.qt.io/qt-6/licensing.html)

`agpusula-capture`, macOS ve Linux üzerinde sistem libpcap kütüphanesine
dinamik bağlanır. Yerel CMake kurulumu, AğPusula’yı ve kendi yakalama
yardımcısını kurar. libpcap BSD lisansıyla sağlanır. [libpcap lisansı](https://github.com/the-tcpdump-group/libpcap/blob/master/LICENSE)

Windows yardımcısı Npcap SDK başlıklarıyla derlenir ve canlı yakalama
sırasında sistemde kurulu Npcap kütüphanesini yükler. Kullanıcı sürücüyü
resmi dağıtımdan edinir. [Npcap dağıtım ve lisans bilgileri](https://npcap.com/)

Sentetik kayıtlar bu depodaki Python üreticisinden gelir. AğPusula
kaynaklarının dağıtım lisansını seçme kararı ekipte bekliyor.
