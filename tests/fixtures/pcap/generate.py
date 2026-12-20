"""Generate the three offline, payload-free PCAP fixtures for Issue #9."""

import argparse
from collections.abc import Iterable
from ipaddress import IPv4Address
from pathlib import Path
from struct import iter_unpack, pack


CLIENT = IPv4Address("192.0.2.10").packed
SERVER = IPv4Address("198.51.100.20").packed
UDP_SERVER = IPv4Address("198.51.100.53").packed
MAC = {
    CLIENT: bytes.fromhex("020000000010"),
    SERVER: bytes.fromhex("020000000020"),
    UDP_SERVER: bytes.fromhex("020000000053"),
}
SYN = 0x02
ACK = 0x10


def _checksum(header: bytes) -> int:
    """Internet checksum for the even-length headers used here."""
    total = sum(word for (word,) in iter_unpack("!H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _frame(source: bytes, destination: bytes, protocol: int, segment: bytes) -> bytes:
    ethernet = MAC[destination] + MAC[source] + pack("!H", 0x0800)
    ip = pack("!BBHHHBB", 0x45, 0, 20 + len(segment), 0, 0x4000, 64, protocol)
    addresses = source + destination
    checksum = _checksum(ip + b"\x00\x00" + addresses)
    return ethernet + ip + pack("!H", checksum) + addresses + segment


def _tcp(
    source: bytes,
    destination: bytes,
    sport: int,
    dport: int,
    flags: int = SYN,
    seq: int = 0,
    ack: int = 0,
) -> bytes:
    pseudo = source + destination + pack("!BBH", 0, 6, 20)
    header = pack("!HHIIBBH", sport, dport, seq, ack, 0x50, flags, 8192)
    checksum = _checksum(pseudo + header + bytes(4))
    return _frame(source, destination, 6, header + pack("!HH", checksum, 0))


def _udp(source: bytes, destination: bytes, sport: int, dport: int) -> bytes:
    pseudo = source + destination + pack("!BBH", 0, 17, 8)
    header = pack("!HHH", sport, dport, 8)
    checksum = _checksum(pseudo + header + bytes(2)) or 0xFFFF
    return _frame(source, destination, 17, header + pack("!H", checksum))


def _benign_frames() -> Iterable[bytes]:
    for sport, dport in ((40000, 80), (40001, 443)):
        yield _tcp(CLIENT, SERVER, sport, dport)
        yield _tcp(SERVER, CLIENT, dport, sport, SYN | ACK, ack=1)
        yield _tcp(CLIENT, SERVER, sport, dport, ACK, seq=1, ack=1)
    yield _udp(CLIENT, UDP_SERVER, 53000, 53)
    yield _udp(UDP_SERVER, CLIENT, 53, 53000)


def _pcap(frames: Iterable[bytes], interval_us: int) -> bytes:
    # Little-endian PCAP 2.4, microsecond timestamps, Ethernet link type.
    data = bytearray(pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index, frame in enumerate(frames):
        seconds, micros = divmod(index * interval_us, 1_000_000)
        data.extend(pack("<IIII", 1 + seconds, micros, len(frame), len(frame)))
        data.extend(frame)
    return bytes(data)


def generate(directory: Path) -> None:
    scan = (_tcp(CLIENT, SERVER, 40000, port) for port in range(10000, 10020))
    rate = (_tcp(CLIENT, SERVER, port, 443) for port in range(40000, 40100))
    (directory / "benign_basic.pcap").write_bytes(_pcap(_benign_frames(), 1_000_000))
    (directory / "port_scan.pcap").write_bytes(_pcap(scan, 1_000_000))
    (directory / "high_connection_rate.pcap").write_bytes(_pcap(rate, 50_000))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path(__file__).parent)
    generate(parser.parse_args().directory)
