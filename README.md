<p align="center">
  <img src=".github/assets/nata-mascot.png" alt="Nata mascot" width="320">
</p>

<p align="center">
  <a href="https://crates.io/crates/nata"><img src="https://img.shields.io/crates/v/nata" alt="Latest Version"></a>
  <a href="https://docs.rs/nata"><img src="https://img.shields.io/docsrs/nata" alt="Rust Documentation"></a>
  <a href="https://github.com/sharksforarms/nata/actions/workflows/main.yml"><img src="https://github.com/sharksforarms/nata/actions/workflows/main.yml/badge.svg" alt="CI Status"></a>
  <a href="https://codecov.io/gh/sharksforarms/nata"><img src="https://codecov.io/gh/sharksforarms/nata/branch/master/graph/badge.svg" alt="codecov"></a>
</p>

Nata is a Rust toolkit for parsing, inspecting, constructing, and writing
network packets. It takes inspiration from [Scapy](https://scapy.net/) while
providing strongly typed protocol layers and symmetric binary serialization.

## Installation

```toml
[dependencies]
nata = "0.1"
```

## Quick start

Build a UDP packet with `/` or the builder, then parse the encoded bytes.

```rust
use nata::prelude::*;

fn main() -> Result<(), PacketError> {
    let packet = Ether::default() / Ipv4::default() / Udp::new(40000, 53) / Raw::new(b"hello");
    let bytes = packet.finalize_into_bytes()?;

    let built = Packet::builder()
        .layer(Ether::default())
        .layer(Ipv4::default())
        .layer(Udp::new(40000, 53))
        .payload(b"hello")
        .build()?;
    assert_eq!(built.to_bytes()?, bytes);

    let parsed = parse(&bytes)?;
    assert_eq!(parsed.summary(), "Ether / Ipv4 / Udp / Raw");
    assert_eq!(parsed.payload(), Some(&b"hello"[..]));
    Ok(())
}
```

`build()` and `finalize_into_bytes()` calculate protocol identifiers, lengths
and checksums. Explicit overrides are preserved. `to_bytes()` encodes stored
values without recalculating them.

Parsed packets keep their captured values. To recalculate fields after editing,
call `packet.enable_auto_fields()` before finalizing.

## Built-in layers

- Ethernet II and IEEE 802.3 framing (`Ether`, `EtherType`, `MacAddress`)
- Linux cooked capture (`LinuxSll`, `LinuxSll2`) and BSD NULL/LOOP (`Loopback`)
- IPv4 (`Ipv4`, `IpProtocol`, `Ipv4Option`)
- IPv6 (`Ipv6`, `IpProtocol`)
- ICMPv4 (`Icmp4`, `IcmpType`)
- TCP (`Tcp`, `TcpFlags`, `TcpOption`)
- UDP (`Udp`)
- Raw payload data (`Raw`)
- Trailing link padding (`Padding`)

## Features

| Feature | Default | Description |
| --- | --- | --- |
| `std` | Yes | Live interfaces via libpnet, PCAP reading and writing, PCAPNG and gzip reading |
| `libpcap` | No | Live capture and injection via libpcap. Requires `std` and libpcap development files. |

For `no_std`, disable default features and provide an [allocator](example_no_std/).

```toml
[dependencies]
nata = { version = "0.1", default-features = false }
```

## Examples

- [Build and parse a packet](examples/build_packet.rs)
- [Define a custom layer](examples/custom_layer.rs)
- [Read and write PCAP files](examples/read_write_pcap.rs)
- [Capture and send live packets](examples/read_write_interface.rs)
- [Send an ICMP ping](examples/icmp_ping.rs)

See the [API documentation](https://docs.rs/nata) for more detail.

## Development

Run the stable CI checks locally with Docker.

```sh
docker compose run --rm build just ci-stable
```

See [Differential tests with TShark](nata-tshark/README.md) for the Wireshark
and Scapy suites.

## License

Licensed under either the
[MIT license](https://github.com/sharksforarms/nata/blob/master/LICENSE-MIT) or
[Apache License 2.0](https://github.com/sharksforarms/nata/blob/master/LICENSE-APACHE).
