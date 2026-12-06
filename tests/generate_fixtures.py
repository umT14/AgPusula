"""AğPusula için sentetik Ethernet çerçeveleri üretir."""

import argparse
from pathlib import Path
import ipaddress
import struct


DIRECTORY = Path(__file__).resolve().parent / "fixtures"
EPOCH_US = 1_735_689_600_000_000
CLIENT = "192.0.2.10"
SERVER = "198.51.100.53"
CLIENT_MAC = bytes.fromhex("020000000001")
SERVER_MAC = bytes.fromhex("020000000002")


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(address):
    return ipaddress.IPv4Address(address).packed


def ethernet(payload, kind, reply=False):
    source, destination = (SERVER_MAC, CLIENT_MAC) if reply else (CLIENT_MAC, SERVER_MAC)
    return destination + source + struct.pack("!H", kind) + payload


def ip_packet(protocol, payload, reply=False, identification=1):
    source, destination = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), identification, 0, 64,
        protocol, 0, ipv4(source), ipv4(destination),
    )
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return ethernet(header + payload, 0x0800, reply)


def ipv6_no_payload():
    source = ipaddress.IPv6Address("2001:db8::1").packed
    destination = ipaddress.IPv6Address("2001:db8::2").packed
    next_header = 59  # Sonraki başlık yok.
    header = struct.pack("!IHBB16s16s", 6 << 28, 0, next_header, 64, source, destination)
    return ethernet(header, 0x86DD)


def udp(source, destination, payload, reply=False, identification=1):
    header = struct.pack("!HHHH", source, destination, len(payload) + 8, 0)
    return ip_packet(17, header + payload, reply, identification)


def tcp(source, destination, sequence, flags, payload=b"", reply=False, ack=0):
    segment = struct.pack("!HHIIBBHHH", source, destination, sequence, ack, 0x50, flags,
                          8192, 0, 0) + payload
    source_ip, destination_ip = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    pseudo = struct.pack("!4s4sBBH", ipv4(source_ip), ipv4(destination_ip), 0, 6, len(segment))
    segment = segment[:16] + struct.pack("!H", checksum(pseudo + segment)) + segment[18:]
    return ip_packet(6, segment, reply)


def dns(name, transaction, response=False):
    flags = 0x8183 if response else 0x0100
    question = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split("."))
    return struct.pack("!HHHHHH", transaction, flags, 1, 0, 0, 0) + question + b"\0\0\x01\0\x01"


def tls_hello():
    body = b"\x03\x03" + bytes(range(32)) + b"\0\0\x02\x00\x2f\x01\0\0\0"
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def icmp():
    payload = struct.pack("!BBHHH4s", 8, 0, 0, 1, 1, b"ornek"[:4])
    return ip_packet(1, payload[:2] + struct.pack("!H", checksum(payload)) + payload[4:])


def arp():
    payload = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    payload += CLIENT_MAC + ipv4(CLIENT) + bytes(6) + ipv4(SERVER)
    return ethernet(payload, 0x0806)


def block(kind, payload):
    length = len(payload) + 12
    return struct.pack("<II", kind, length) + payload + struct.pack("<I", length)


def write_pcapng(path, packets, step_us=1_000_000, first_id=1):
    with path.open("wb") as output:
        output.write(block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        output.write(block(1, struct.pack("<HHI", 1, 0, 65535)))
        for index, packet in enumerate(packets, first_id):
            timestamp = EPOCH_US + (index - 1) * step_us
            payload = struct.pack("<IIIII", 0, timestamp >> 32, timestamp & 0xFFFFFFFF,
                                  len(packet), len(packet))
            output.write(block(6, payload + packet + bytes((-len(packet)) % 4)))


def write_pcap(path, packets):
    with path.open("wb") as output:
        output.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            output.write(struct.pack("<IIII", EPOCH_US // 1_000_000 + index, 0, len(packet), len(packet)))
            output.write(packet)


def sample_frames(flow_offset=0):
    # Etiketler paketleri oluşturan katmanlardan elle belirlenmiştir.
    return [
        ("DNS", udp(50001 + flow_offset, 53, dns("ornek.test", 1))),
        ("HTTP", tcp(50002 + flow_offset, 80, 100, 0x18, b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")),
        ("TLS", tcp(50003 + flow_offset, 443, 100, 0x18, tls_hello())),
        ("ICMP", icmp()),
        ("TCP", tcp(50004 + flow_offset, 4242, 100, 0x02)),
        ("UDP", udp(50005, 4444, b"abc")),
        ("Diğer", arp()),
    ]


def labelled_frames():
    missing = udp(51001, 53, dns("yanitsiz.test", 0x11))
    repeated = tcp(51003, 4242, 1000, 0x18, b"ornek veri", ack=2000)
    ordinary = [entry for index in range(3) for entry in sample_frames(100 + index * 5)[1:]]
    return [
        ("DNS", missing),
        ("DNS", udp(51002, 53, dns("gec.test", 0x22))),
        ("DNS", udp(51002, 53, dns("eslesen.test", 0x22))),
        ("DNS", udp(53, 51002, dns("eslesen.test", 0x22, True), reply=True)),
        ("TCP", repeated),
        ("DNS", missing),
        *ordinary,
        ("UDP", udp(51004, 4444, b"bir")),
        ("ICMP", icmp()),
        ("Diğer", arp()),
        ("DNS", udp(53, 51002, dns("gec.test", 0x22, True), reply=True)),
        ("Diğer", arp()),
        ("TCP", repeated),
    ]


def negative_frames():
    source, target = 51005, 4242
    ack = tcp(target, source, 2001, 0x10, reply=True, ack=1004)
    return [
        udp(51000, 53, dns("yanit.test", 0x33)),
        udp(53, 51000, dns("yanit.test", 0x33, True), reply=True),
        tcp(source, target, 1000, 0x02),
        tcp(target, source, 2000, 0x12, reply=True, ack=1001),
        tcp(source, target, 1001, 0x10, ack=2001),
        tcp(source, target, 1001, 0x18, b"abc", ack=2001),
        ack,
        ack,
    ]


def write_load_fixtures(directory):
    directory.mkdir(parents=True, exist_ok=True)
    small = (icmp() if i % 4 == 0 else udp(50005, 4444, b"veri", identification=i)
             for i in range(1, 12_001))
    write_pcapng(directory / "yuk-12000.pcapng", small, step_us=1000)
    sizes = [65_535] * 13 + [47_000, 65_535]
    large = (udp(50005, 4444, bytes(size - 42), identification=index)
             for index, size in enumerate(sizes * 67, 1))
    write_pcapng(directory / "halka-yuk.pcapng", large, step_us=1000)


def write_standard_fixtures():
    DIRECTORY.mkdir(exist_ok=True)
    example = [packet for _, packet in sample_frames()]
    write_pcapng(DIRECTORY / "ornek.pcapng", example)
    write_pcap(DIRECTORY / "ornek.pcap", example)
    write_pcapng(DIRECTORY / "ayrinti.pcapng",
                 [tcp(50004, 4242, 100, 0x02), ipv6_no_payload(), arp()], step_us=125_000)
    (DIRECTORY / "kesik.pcapng").write_bytes((DIRECTORY / "ornek.pcapng").read_bytes()[:-3])
    sequence = [packet for index in range(286) for _, packet in sample_frames(index * 5)]
    write_pcapng(DIRECTORY / "ornek-1500.pcapng", sequence[:1500], step_us=1000)
    write_pcapng(DIRECTORY / "pencere-2001.pcapng", sequence[:2001], step_us=1000)
    labelled = labelled_frames()
    packets = [packet for _, packet in labelled]
    write_pcapng(DIRECTORY / "etiketler-30.pcapng", packets)
    write_pcapng(DIRECTORY / "sinir-a.pcapng", packets[:15])
    write_pcapng(DIRECTORY / "sinir-b.pcapng", packets[15:], first_id=16)
    write_pcapng(DIRECTORY / "bulgusuz.pcapng", negative_frames())
    (DIRECTORY / "etiketler-30.tsv").write_text(
        "çerçeve\tprotokol\n" + "".join(f"{i}\t{label}\n" for i, (label, _) in enumerate(labelled, 1)),
        encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--load-dir", type=Path, help="Büyük sentetik yük kayıtlarının geçici klasörü")
    args = parser.parse_args()
    if args.load_dir:
        write_load_fixtures(args.load_dir)
    else:
        write_standard_fixtures()
