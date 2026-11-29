"""AğPusula için sentetik Ethernet çerçeveleri üretir."""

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


def sample_frames():
    # Etiketler paketleri oluşturan katmanlardan elle belirlenmiştir.
    return [
        ("DNS", udp(50001, 53, dns("ornek.test", 1))),
        ("HTTP", tcp(50002, 80, 100, 0x18, b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n")),
        ("TLS", tcp(50003, 443, 100, 0x18, tls_hello())),
        ("ICMP", icmp()),
        ("TCP", tcp(50004, 4242, 100, 0x02)),
        ("UDP", udp(50005, 4444, b"abc")),
        ("Diğer", arp()),
    ]


if __name__ == "__main__":
    DIRECTORY.mkdir(exist_ok=True)
    write_pcapng(DIRECTORY / "ornek.pcapng", [packet for label, packet in sample_frames()])
