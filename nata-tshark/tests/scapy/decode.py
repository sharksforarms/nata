"""Decode a capture into the stable field projection used by Nata tests.

This is deliberately a reader, not a packet builder: capture records are read
from their stored bytes and are passed to Scapy only for dissection.
"""

import argparse
import json
import sys

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
    Jumbo,
)
from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Dot3, Ether
from scapy.packet import NoPayload, Padding, Raw
from scapy.utils import RawPcapReader

DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW_VALUES = {12, 101}
DLT_IPV4 = 228
DLT_IPV6 = 229
DLT_LOOP = 108
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276


class UnsupportedLinkType(Exception):
    def __init__(self, frame_number, link_type):
        self.frame_number = frame_number
        self.link_type = link_type
        super().__init__(f"unsupported link type {link_type} at frame {frame_number}")


def _hex16(value):
    return f"0x{int(value):04x}"


def _hex8(value):
    return f"0x{int(value):02x}"


def _field(value):
    return [str(value)]


def _bytes_hex(data):
    return data.hex(":")


def _add_layer(layers, kind, fields):
    layers.append(
        {"kind": kind, "fields": {key: _field(value) for key, value in fields.items()}}
    )


def _layers(packet):
    while not isinstance(packet, NoPayload):
        yield packet
        packet = packet.payload


def _null_family(data, network_order=False):
    if len(data) < 4:
        raise ValueError("short NULL/LOOP header")
    if network_order:
        return int.from_bytes(data[:4], "big")
    a, b, c, d = data[:4]
    if a == 0 and b != 0 and c == 0 and d == 0:
        return b
    if a == 0 and b == 0 and c != 0:
        ethertype = (c << 8) | d
        if ethertype > 1500:
            return ethertype
        if d == 0:
            return c
    be = int.from_bytes(data[:4], "big")
    return int.from_bytes(data[:4], "little") if be > 0xFFFF else be


def _transport_payload(layer, network, extension_bytes=0, network_length=None):
    original = bytes(getattr(layer, "original", b""))
    header_len = int(layer.dataofs or 5) * 4 if isinstance(layer, TCP) else 8
    if isinstance(network, IP):
        remaining = max(0, int(network.len or 0) - int(network.ihl or 5) * 4)
    else:
        remaining = int(network.plen if network_length is None else network_length)
    available = max(0, remaining - extension_bytes - header_len)
    if isinstance(layer, UDP):
        declared = int(layer.len or 0)
        if declared >= 8:
            available = min(available, declared - 8)
    return original[header_len : header_len + available]


def _ipv4_fields(layer):
    return {
        "ip.version": layer.version,
        "ip.hdr_len": int(layer.ihl or 5) * 4,
        "ip.dsfield": _hex8(int(layer.tos) & 0xFF),
        "ip.len": layer.len,
        "ip.id": _hex16(layer.id),
        "ip.flags": _hex8(int(layer.flags)),
        "ip.frag_offset": layer.frag,
        "ip.ttl": layer.ttl,
        "ip.proto": layer.proto,
        "ip.checksum": _hex16(layer.chksum),
        "ip.src": layer.src,
        "ip.dst": layer.dst,
    }


def _ipv6_fields(layer):
    return {
        "ip.version": layer.version,
        "ipv6.version": layer.version,
        "ipv6.tclass": f"0x{int(layer.tc):08x}",
        "ipv6.flow": f"0x{int(layer.fl):06x}",
        "ipv6.plen": layer.plen,
        "ipv6.nxt": layer.nh,
        "ipv6.hlim": layer.hlim,
        "ipv6.src": layer.src,
        "ipv6.dst": layer.dst,
    }


def _tcp_fields(layer):
    return {
        "tcp.srcport": layer.sport,
        "tcp.dstport": layer.dport,
        "tcp.seq": layer.seq,
        "tcp.ack": layer.ack,
        "tcp.hdr_len": int(layer.dataofs or 5) * 4,
        "tcp.flags": f"0x{int(layer.flags):04x}",
        "tcp.window_size_value": layer.window,
        "tcp.checksum": _hex16(layer.chksum),
        "tcp.urgent_pointer": layer.urgptr,
    }


def _udp_fields(layer):
    return {
        "udp.srcport": layer.sport,
        "udp.dstport": layer.dport,
        "udp.length": layer.len,
        "udp.checksum": _hex16(layer.chksum),
    }


def _icmp_fields(layer):
    fields = {
        "icmp.type": layer.type,
        "icmp.code": layer.code,
        "icmp.checksum": _hex16(layer.chksum),
    }
    if layer.type in (0, 8, 13, 14):
        fields["icmp.ident"] = layer.id
        fields["icmp.seq"] = layer.seq
    if layer.type in (13, 14):
        fields["icmp.originate_timestamp"] = layer.ts_ori
        fields["icmp.receive_timestamp"] = layer.ts_rx
        fields["icmp.transmit_timestamp"] = layer.ts_tx
    return fields


def _scapy_packet(data, link_type):
    if link_type == DLT_EN10MB:
        if len(data) >= 14 and int.from_bytes(data[12:14], "big") <= 1500:
            return Dot3(data), 14, None
        header = Ether(data[:14])
        ethertype = int(header.type)
        if ethertype == 0x0800:
            header.add_payload(IP(data[14:]))
        elif ethertype == 0x86DD:
            header.add_payload(IPv6(data[14:]))
        elif len(data) > 14:
            header.add_payload(Raw(data[14:]))
        return header, 14, None
    if link_type == DLT_LINUX_SLL2:
        header = CookedLinuxV2(data[:20])
        protocol = int(header.proto)
        payload = (
            IP(data[20:])
            if protocol == 0x0800
            else IPv6(data[20:])
            if protocol == 0x86DD
            else None
        )
        if payload is not None:
            header.add_payload(payload)
        elif len(data) > 20:
            header.add_payload(Raw(data[20:]))
        return header, 20, None
    if link_type == DLT_LINUX_SLL:
        header = CookedLinux(data[:16])
        protocol = int(header.proto)
        payload = (
            IP(data[16:])
            if protocol == 0x0800
            else IPv6(data[16:])
            if protocol == 0x86DD
            else None
        )
        if payload is not None:
            header.add_payload(payload)
        elif len(data) > 16:
            header.add_payload(Raw(data[16:]))
        return header, 16, None
    if link_type in DLT_RAW_VALUES:
        if not data:
            raise ValueError("empty raw IP record")
        version = data[0] >> 4
        if version == 4:
            return IP(data), 0, None
        if version == 6:
            return IPv6(data), 0, None
        raise ValueError(f"unsupported raw IP version {version}")
    if link_type == DLT_IPV4:
        return IP(data), 0, None
    if link_type == DLT_IPV6:
        return IPv6(data), 0, None
    if link_type in (DLT_NULL, DLT_LOOP):
        family = _null_family(data, network_order=(link_type == DLT_LOOP))
        inner = data[4:]
        layers = [
            {
                "kind": "null",
                "fields": {
                    ("null.type" if family > 1500 else "null.family"): _field(
                        _hex16(family) if family > 1500 else family
                    )
                },
            }
        ]
        if family == 2 or (link_type == DLT_NULL and family == 0x0800):
            packet = IP(inner)
        elif family in (10, 24, 28, 30) or (link_type == DLT_NULL and family == 0x86DD):
            packet = IPv6(inner)
        else:
            return Raw(inner), 4, layers
        return packet, 4, layers
    raise UnsupportedLinkType(0, link_type)


def decode_record(data, wire_length, link_type, frame_number):
    # Extended classic-PCAP link types carry FCS metadata in upper bits.
    fcs_len = 0
    if link_type & 0x04000000:
        fcs_len = ((link_type >> 28) & 0xF) * 2
        link_type &= 0xFFFF
    if fcs_len:
        if len(data) < fcs_len:
            raise ValueError(f"frame {frame_number}: capture shorter than declared FCS")
        fcs = data[-fcs_len:]
        data = data[:-fcs_len]
    else:
        fcs = b""

    try:
        parsed, link_header_len, prefix_layers = _scapy_packet(data, link_type)
    except UnsupportedLinkType:
        raise UnsupportedLinkType(frame_number, link_type)

    layers = prefix_layers if prefix_layers is not None else []
    network = None
    extension_bytes = 0
    jumbo_payload_len = None
    sll_index = None
    trailer = b""
    fragmented_ipv4 = False
    previous = None
    for layer in _layers(parsed):
        if isinstance(layer, Dot3):
            _add_layer(
                layers,
                "eth",
                {
                    "eth.src": layer.src,
                    "eth.dst": layer.dst,
                    "eth.len": layer.len,
                },
            )
            declared_end = min(len(data), 14 + int(layer.len))
            raw_data = data[14:declared_end]
            if raw_data:
                _add_layer(layers, "raw", {"raw.data": _bytes_hex(raw_data)})
            padding_data = data[declared_end:]
            if padding_data:
                _add_layer(
                    layers, "padding", {"padding.data": _bytes_hex(padding_data)}
                )
            break
        elif isinstance(layer, Ether):
            if layer.type <= 1500:
                fields = {
                    "eth.src": layer.src,
                    "eth.dst": layer.dst,
                    "eth.len": layer.type,
                }
            elif layer.type < 1536:
                fields = {
                    "eth.src": layer.src,
                    "eth.dst": layer.dst,
                    "eth.invalid_lentype": _hex16(layer.type),
                }
            else:
                fields = {
                    "eth.src": layer.src,
                    "eth.dst": layer.dst,
                    "eth.type": _hex16(layer.type),
                }
            _add_layer(layers, "eth", fields)
        elif isinstance(layer, CookedLinuxV2):
            protocol = int(layer.proto)
            name = "sll.ltype" if protocol < 0x600 else "sll.etype"
            sll_index = len(layers)
            _add_layer(
                layers,
                "sll",
                {
                    "sll.pkttype": layer.pkttype,
                    "sll.hatype": layer.lladdrtype,
                    "sll.halen": layer.lladdrlen,
                    name: _hex16(protocol),
                    "sll.ifindex": layer.ifindex,
                    "sll.reserved": f"{int(layer.reserved) >> 8:02x}:{int(layer.reserved) & 0xFF:02x}",
                },
            )
        elif isinstance(layer, CookedLinux):
            protocol = int(layer.proto)
            name = "sll.ltype" if protocol < 0x600 else "sll.etype"
            sll_index = len(layers)
            _add_layer(
                layers,
                "sll",
                {
                    "sll.pkttype": layer.pkttype,
                    "sll.hatype": layer.lladdrtype,
                    "sll.halen": layer.lladdrlen,
                    name: _hex16(protocol),
                },
            )
        elif isinstance(layer, IP):
            network = layer
            _add_layer(layers, "ip", _ipv4_fields(layer))
            fragmented_ipv4 = bool(int(layer.flags) & 1 or int(layer.frag))
            if fragmented_ipv4:
                header_len = int(layer.ihl or 5) * 4
                payload_len = max(0, int(layer.len or header_len) - header_len)
                raw_data = bytes(getattr(layer, "original", b""))[
                    header_len : header_len + payload_len
                ]
                if raw_data:
                    _add_layer(layers, "raw", {"raw.data": _bytes_hex(raw_data)})
        elif isinstance(layer, IPv6):
            network = layer
            _add_layer(layers, "ipv6", _ipv6_fields(layer))
        elif isinstance(
            layer,
            (
                IPv6ExtHdrHopByHop,
                IPv6ExtHdrDestOpt,
                IPv6ExtHdrRouting,
                IPv6ExtHdrFragment,
            ),
        ):
            if isinstance(layer, IPv6ExtHdrFragment):
                extension_bytes += 8
            else:
                extension_bytes += (int(layer.len or 0) + 1) * 8
            if isinstance(layer, IPv6ExtHdrHopByHop):
                for option in layer.options:
                    if isinstance(option, Jumbo):
                        jumbo_payload_len = int(option.jumboplen)
        elif isinstance(layer, TCP):
            if fragmented_ipv4:
                previous = layer
                continue
            fields = _tcp_fields(layer)
            payload = (
                _transport_payload(layer, network, extension_bytes, jumbo_payload_len)
                if network is not None
                else b""
            )
            if payload:
                fields["tcp.payload"] = _bytes_hex(payload)
            _add_layer(layers, "tcp", fields)
        elif isinstance(layer, UDP):
            if fragmented_ipv4:
                previous = layer
                continue
            fields = _udp_fields(layer)
            payload = (
                _transport_payload(layer, network, extension_bytes, jumbo_payload_len)
                if network is not None
                else b""
            )
            if payload:
                fields["udp.payload"] = _bytes_hex(payload)
            _add_layer(layers, "udp", fields)
        elif isinstance(layer, ICMP):
            fields = _icmp_fields(layer)
            original = bytes(getattr(layer, "original", b""))
            payload = original[8:]
            if payload:
                fields["icmp.payload"] = _bytes_hex(payload)
            _add_layer(layers, "icmp", fields)
            break
        elif isinstance(layer, Raw) and not (
            isinstance(layer, Padding)
            or fragmented_ipv4
            or isinstance(previous, (TCP, UDP))
        ):
            payload = bytes(layer.load)
            if payload:
                _add_layer(layers, "raw", {"raw.data": _bytes_hex(payload)})
        previous = layer

    if network is not None:
        if isinstance(network, IP):
            network_end = link_header_len + int(
                network.len or int(network.ihl or 5) * 4
            )
        else:
            network_payload_len = (
                network.plen if jumbo_payload_len is None else jumbo_payload_len
            )
            network_end = link_header_len + 40 + int(network_payload_len)
        trailer = data[network_end:]
        if trailer and sll_index is not None:
            layers[sll_index]["fields"]["sll.trailer"] = [_bytes_hex(trailer)]
        elif trailer and link_type in (DLT_EN10MB, DLT_IPV4, DLT_IPV6, *DLT_RAW_VALUES):
            _add_layer(layers, "padding", {"padding.data": _bytes_hex(trailer)})

    if fcs:
        eth = next((layer for layer in layers if layer["kind"] == "eth"), None)
        if eth is not None:
            eth["fields"]["eth.fcs"] = _field(f"0x{int.from_bytes(fcs, 'big'):08x}")
            eth["fields"]["eth.fcs.status"] = _field("2")

    return {
        "frame": {
            "frame.number": _field(frame_number),
            "frame.len": _field(wire_length),
            "frame.cap_len": _field(len(data) + len(fcs)),
            "frame.link_type": _field(link_type),
        },
        "layers": layers,
    }


def decode_file(path):
    packets = []
    with RawPcapReader(str(path)) as reader:
        frame_number = 0
        while True:
            try:
                # Scapy's iterator defaults to 65,535 bytes, truncating jumbograms.
                data, metadata = reader._read_packet(size=0xFFFFFFFF)
            except EOFError:
                break
            frame_number += 1
            raw_link = getattr(metadata, "linktype", getattr(reader, "linktype", None))
            if raw_link is None:
                raise ValueError(
                    f"frame {frame_number}: Scapy did not expose a link type"
                )
            packets.append(
                decode_record(data, metadata.wirelen, int(raw_link), frame_number)
            )
    return packets


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture")
    args = parser.parse_args()
    try:
        packets = decode_file(args.capture)
    except UnsupportedLinkType as error:
        print(
            json.dumps(
                {
                    "status": "unsupported_link_type",
                    "frame": error.frame_number,
                    "link_type": error.link_type,
                }
            ),
            file=sys.stderr,
        )
        return 3
    except (OSError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(packets, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
