# Sentetik test kayıtları

`python3 tests/generate_fixtures.py` dosyaları standart Python kütüphanesiyle
üretir. Ethernet adresleri yerel, IPv4 adresleri dokümantasyon için ayrılmış
aralıklardandır. Paketler bir ağdan alınmadı.

## ornek.pcapng

Başlangıç zamanı 2025-01-01 00:00:00 UTC. Her çerçeve arası 1 saniye.
Etiketler paket yapısına göre belirlenmiştir.

| Çerçeve | Etiket | İçerik |
| ---: | --- | --- |
| 1 | DNS | `ornek.test` için UDP sorgusu |
| 2 | HTTP | HTTP/1.1 GET |
| 3 | TLS | ClientHello |
| 4 | ICMP | IPv4 yankı isteği |
| 5 | TCP | TCP SYN |
| 6 | UDP | Üç bayt veri |
| 7 | Diğer | ARP isteği |

`ornek.pcap` aynı paketleri klasik PCAP biçiminde içerir. `kesik.pcapng`
dosyasının son üç baytı kaldırılmıştır. `ornek-1500.pcapng` ve
`pencere-2001.pcapng`, yedi çerçevelik diziyi farklı bağlantı noktaları ve
1 ms zaman aralığıyla sırasıyla 1500 ve 2001 çerçeveye tamamlar.
