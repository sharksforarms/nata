"""Write deterministic, offline captures, one parsing scenario per file."""

import argparse
from pathlib import Path
import struct
import zlib

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop, Jumbo
from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Dot3, Ether
from scapy.utils import RawPcapWriter, wrpcap


def cases():
    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    ip = IP(src="192.0.2.1", dst="198.51.100.2")
    ip6 = IPv6(src="2001:db8::1", dst="2001:db8::2")
    udp = UDP(sport=50001, dport=50002)

    yield "ipv4-udp", eth / ip / udp / b"hi"
    yield "ipv6-udp", eth / ip6 / udp / b"\x00\x01\xff"
    jumbo_data = bytes(range(256)) * 255 + bytes(range(248))
    jumbo_hop = IPv6ExtHdrHopByHop(options=[Jumbo(jumboplen=16 + len(jumbo_data))])
    yield "ipv6-udp-jumbogram", eth / IPv6(
        src=ip6.src, dst=ip6.dst, plen=0
    ) / jumbo_hop / UDP(sport=50001, dport=50002, len=0) / jumbo_data
    yield "empty-udp", eth / ip / udp
    yield "icmp-echo", eth / ip / ICMP(id=42, seq=7) / b"ping"
    yield "icmp-timestamp-request", eth / ip / ICMP(
        type=13, id=42, seq=7, ts_ori=1000, ts_rx=0, ts_tx=0
    )
    yield "icmp-timestamp-reply", eth / ip / ICMP(
        type=14, id=42, seq=7, ts_ori=1000, ts_rx=1002, ts_tx=1003
    )
    yield "tcp-syn", eth / ip / TCP(sport=50001, dport=50002, seq=12345)
    yield "tcp-empty-sack", eth / ip / TCP(
        sport=50001,
        dport=50002,
        flags="A",
        options=[("SAck", ()), ("NOP", None), ("NOP", None)],
    ) / b"data"

    for name, packet, layer in [
        ("bad-ipv4-checksum", eth / ip / udp / b"hi", IP),
        ("bad-ipv6-udp-checksum", eth / ip6 / udp / b"hi", UDP),
        ("bad-tcp-checksum", eth / ip / TCP(sport=50001, dport=50002), TCP),
        ("bad-icmp-checksum", eth / ip / ICMP(id=42, seq=7) / b"ping", ICMP),
    ]:
        encoded = Ether(bytes(packet))
        encoded[layer].chksum ^= 2
        yield name, encoded
    yield "ipv4-udp-checksum-omitted", eth / ip / UDP(
        sport=50001, dport=50002, chksum=0
    ) / b"hi"

    yield "ipv6-tcp-options", eth / ip6 / TCP(
        sport=50001,
        dport=50002,
        options=[("MSS", 1460), ("SAckOK", b""), ("NOP", None), ("WScale", 7)],
    )

    # Freeze IP and UDP lengths/checksums before appending Ethernet padding.
    frame = bytes(eth / ip / udp / b"hi")
    # The five IP payload bytes after UDP are separate from Ethernet padding.
    short_udp = bytes(eth / IP(src=ip.src, dst=ip.dst, len=35) / udp / b"hi")
    yield "ipv4-udp-surplus-padding", Ether((short_udp + b"extra").ljust(60, b"\x00"))
    padded = IP(bytes(ip / udp / b"hello") + bytes(6))
    yield "raw-ipv4-padding", padded
    yield "sll-ipv4-padding", CookedLinux(proto=0x0800) / padded
    yield "sll2-ipv4-padding", CookedLinuxV2(proto=0x0800) / padded
    padded_v6 = IPv6(bytes(ip6 / udp / b"hello") + bytes(6))
    yield "raw-ipv6-padding", padded_v6
    yield "sll-ipv6-padding", CookedLinux(proto=0x86DD) / padded_v6
    yield "sll2-ipv6-padding", CookedLinuxV2(proto=0x86DD) / padded_v6
    yield "ethernet-padding", Ether(frame.ljust(60, b"\x00"))
    dot3 = Dot3(src=eth.src, dst=eth.dst) / b"\xfe\xfe\x03abc"
    yield "ethernet-length", Dot3(bytes(dot3).ljust(60, b"\x00"))
    yield "ethernet-reserved", Ether(src=eth.src, dst=eth.dst, type=1501) / bytes(46)
    # Keep fragments in separate captures so TShark cannot reassemble them.
    yield "ipv4-first-fragment", eth / IP(
        src=ip.src, dst=ip.dst, proto=17, flags="MF"
    ) / UDP(sport=50001, dport=50002, len=24, chksum=0x1234)
    yield "ipv4-middle-fragment", eth / IP(
        src=ip.src, dst=ip.dst, proto=17, flags="MF", frag=1
    ) / b"abcdefgh"
    yield "ipv4-later-fragment", eth / IP(
        src=ip.src, dst=ip.dst, proto=6, frag=1
    ) / b"abcdefgh"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    output = parser.parse_args().output
    output.mkdir(parents=True, exist_ok=True)
    for name, packet in cases():
        packet.time = 1700000000
        snaplen = 262_144 if name == "ipv6-udp-jumbogram" else 65_535
        wrpcap(str(output / f"{name}.pcap"), packet, endianness="<", snaplen=snaplen)

    # Ethernet link type, FCS-present bit, and two 16-bit words of FCS.
    frame = bytes(dict(cases())["ethernet-padding"])
    fcs = struct.pack("<I", zlib.crc32(frame))
    with RawPcapWriter(
        str(output / "ethernet-declared-fcs.pcap"), linktype=0x24000001, endianness="<"
    ) as writer:
        writer.write_header(None)
        writer.write_packet(frame + fcs, sec=1700000000)

    # A custom capture event between two distinguishable Ethernet packets.
    def block(kind, body):
        body += bytes(-len(body) % 4)
        size = len(body) + 12
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    def packet_block(packet):
        data = bytes(packet)
        header = struct.pack("<5I", 0, 0, 0, len(data), len(data))
        return block(6, header + data)

    fixtures = dict(cases())
    (output / "packets-with-capture-event.pcapng").write_bytes(
        block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        + block(1, struct.pack("<HHI", 1, 0, 65_535))
        + packet_block(fixtures["ipv4-udp"])
        + block(0x00000BAD, struct.pack("<I", 32_473) + b"capture event")
        + packet_block(fixtures["icmp-echo"])
    )


if __name__ == "__main__":
    main()
