# Sentetik test kayıtları

`python3 tests/generate_fixtures.py` dosyaları standart Python kütüphanesiyle
üretir. Ethernet adresleri yerel, IP adresleri dokümantasyon için ayrılmış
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

`ayrinti.pcapng`, 125 ms aralıklarla bir IPv4 TCP SYN, bir IPv6 çerçevesi
ve bir ARP isteği içerir. `offline` sınaması bu kayıtta yerel yakalama
zamanını, ilk çerçeveye göre süreyi ve IP sürümü gösterimini denetler.

## Bulgular ve etiketler

- `etiketler-30.pcapng` ve `etiketler-30.tsv`, altı protokol ve **Diğer** için
  elle belirlenen 30 etiketi içerir. DNS sorgusu 1, 6’da tekrarlanır ve yanıtı
  görülmez. Aynı işlem kimliğini kullanan 2 ve 3, sırasıyla 28 ve 4’te
  NXDOMAIN yanıtı alır. 30, 5’in TCP yeniden iletimidir.
- `sinir-a.pcapng` (1–15) ile `sinir-b.pcapng` (16–30), aynı kaydın iki
  parçasıdır. 28 ve 30 için gerekli önceki çerçeveler ilk parçadadır.
- `bulgusuz.pcapng`, NXDOMAIN ile yanıtlanan bir sorgu ve 8. çerçevede
  yinelenen TCP ACK içerir. İki kural için de bulgu beklenmez.

## Yük sınamaları

`python3 tests/generate_fixtures.py --load-dir build/yuk`, 12.000 kısa
çerçeveli `yuk-12000.pcapng` ve bölüm sınırını aşan son çerçeveler için
65.535 ve 47.000 baytlık çerçeveler içeren `halka-yuk.pcapng` üretir.
`resources` testi bu kayıtları kendi geçici klasöründe üretip temizler.
