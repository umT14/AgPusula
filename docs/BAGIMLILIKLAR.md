# Bağımlılıklar ve lisans notları

| Bileşen | Kullanım |
| --- | --- |
| C++17, CMake, Ninja | Kaynak derleme |
| Qt 6 Core ve Widgets | Masaüstü uygulaması ve süreç yönetimi |
| Qt Test, Qt Network, Python 3 | Geliştirme ve sentetik kabul sınamaları |
| TShark, dumpcap, mergecap | Kurulu Wireshark araçları, ayrı alt süreçler |

Qt, ticari ve açık kaynak lisans seçenekleri sunar. Bu proje yerel Qt
kurulumuna dinamik bağlanır. Dağıtım için kullanılan Qt paketinin ve
içerdiği modüllerin lisans koşullarını o paket üzerinden kontrol edin.
[Qt lisans bilgileri](https://doc.qt.io/qt-6/licensing.html)

Wireshark araçlarının yerel 4.6.0 sürüm çıktıları GPL sürüm 2 veya sonrası
şartlarını bildirir. AğPusula araçları çalıştırılabilir dosya olarak çağırır.
Yerel CMake kurulumu, sistemdeki Wireshark araçlarını veya Qt paketini
yeniden paketlemeden AğPusula çalıştırılabilir dosyasını kurar.
[Wireshark lisansı](https://www.wireshark.org/faq.html#q1.5)

Sentetik kayıtlar bu depodaki Python üreticisinden gelir. AğPusula
kaynaklarının dağıtım lisansını seçme kararı ekipte bekliyor.
