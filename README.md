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

## Capabilities

- Parse raw bytes into typed protocol layers and serialize them back to bytes.
- Compose packets from independently configurable layers.
- Finalize dependent fields such as IPv4 lengths, transport lengths, header
  checksums, and TCP/UDP checksums.
- Parse complete protocol stacks with built-in layer bindings, or register
  custom bindings for application protocols.
- Add custom protocols by implementing the `PacketLayer` trait.
- Read and write live packets and PCAP files. Read PCAPNG and gzip-compressed captures.
- Compile the core packet and layer APIs without `std`.

## Usage

```toml
[dependencies]
nata = "0.1"
```

See [Cargo features](#cargo-features) for optional integrations and `no_std`
configuration.

## Quick start

Build a packet with chained calls or compose the same layers with `/`.
Both forms infer protocol identifiers and resolve automatic fields in the
same order. The builder finalizes at `build()`. With `/`, choose when
to finalize.

```rust
use nata::prelude::*;
use std::net::Ipv4Addr;

fn main() -> Result<(), PacketError> {
    let ethernet = Ether::new(
        MacAddress::new([0x02, 0, 0, 0, 0, 1]),
        MacAddress::new([0x02, 0, 0, 0, 0, 2]),
    );
    let ip = Ipv4::new(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(198, 51, 100, 2),
    );

    let built = Packet::builder()
        .layer(ethernet.clone())
        .layer(ip.clone())
        .layer(Udp::new(40_000, 53))
        .payload(b"hello")
        .build()?;

    let composed = ethernet / ip / Udp::new(40_000, 53) / Raw::new(b"hello");
    let bytes = composed.finalize_into_bytes()?;
    assert_eq!(bytes, built.to_bytes()?);

    let parsed = parse(&bytes)?;
    assert_eq!(parsed.summary(), "Ether / Ipv4 / Udp / Raw");
    assert_eq!(parsed.payload(), Some(&b"hello"[..]));
    Ok(())
}
```

To start a composition with a custom layer, use `Packet::from_layer(custom)`
or `custom.into_packet()`. See [the builder example](examples/build_packet.rs).

## Encoding and editing

| Operation | Effect |
| --- | --- |
| `finalize()` | Refresh automatic fields in place, starting with protocol identifiers and then working from the payload outward |
| `to_bytes()`, `into_bytes()` | Encode stored fields exactly, borrowing or consuming the packet |
| `encode_into(&mut buffer)` | Append exact bytes to a reusable vector |
| `finalize_into_bytes()` | Finalize and consume the packet |
| `validate()` | Check supported protocol identifiers, IP versions, offsets and lengths |
| `verify_checksums()` | Return a status for each supported checksum without changing any fields |

`len()` counts layers. `encoded_len()` counts bytes. Exact packet encoding
returns `PacketError::Unresolved` if automatic fields are pending. Taking a
mutable layer reference or changing the layer list marks calculated fields
for recalculation. Use `finalize()` after editing.

Header setters pin supplied values, including zero and protocol defaults.
For example, `Ipv4::default().protocol(IpProtocol::TCP) / Udp::default()`
keeps TCP for intentional protocol tests. `validate()` reports the mismatch.
Read a managed field with `ip.protocol.get()`, override it with
`ip.protocol.set(value)`, or restore inference with `ip.protocol.reset()`.
Unknown layer pairs retain the stored protocol identifier. A standalone TCP
or UDP header needs an explicit checksum if it has no IP context.

Parsed fields retain captured values. To edit a capture and recalculate
dependent fields, opt in before finalizing. Explicit overrides survive.

```rust
use nata::prelude::*;

fn edit(bytes: &[u8]) -> Result<Vec<u8>, PacketError> {
    let mut packet = parse(bytes)?;
    packet.enable_auto_fields().set_payload(b"replacement");
    if let Some(ip) = packet.get_mut::<Ipv4>() {
        ip.ttl = 64;
    }
    packet.finalize_into_bytes()
}
```

`get::<T>()`, `get_mut::<T>()` and `remove::<T>()` select the first matching
layer. Use `get_nth::<T>(n)` or `get_all_mut::<T>()` for repeated headers.
`insert` and `replace` use zero-based layer indices. `set_payload` replaces
a terminal `Raw` layer or appends one, preserving decoded application layers.

IP and UDP lengths bound the bytes passed to each decoder. When an Ethernet
frame contains bytes after the IP datagram, the parser preserves them in a
terminal `Padding` layer. Encoding includes those bytes. Inner lengths,
checksums, and `payload()` exclude them. `set_payload()` keeps padding in place.

```rust
use nata::prelude::*;

fn main() -> Result<(), PacketError> {
    let mut packet = Ether::default() / Ipv4::default() / Udp::new(1234, 5678)
        / Raw::new(b"hi") / Padding::new([0; 16]);
    packet.finalize()?;
    assert_eq!(packet.encoded_len()?, 60);
    assert_eq!(packet.get::<Padding>().unwrap().data.len(), 16);
    assert_eq!(packet.payload(), Some(&b"hi"[..]));
    packet.remove::<Padding>();
    packet.finalize()?;
    assert_eq!(packet.encoded_len()?, 44);
    Ok(())
}
```

The builder accepts `.layer(Padding::new([0; 16]))` after `.payload(b"hi")`.
Padding is preserved verbatim when editing and is never resized automatically.

If a capture ends early but its headers can be decoded, `validate()` reports
the length mismatch. The default parser leaves all IPv4 fragment bodies as
`Raw`, including the first fragment. It does not reassemble datagrams or
recalculate transport checksums from partial data.

Live and offline PCAP readers report `PacketError::TrailingData` through
`DataLinkError::PacketError` if a parser leaves bytes unread. With custom
bindings, bind the remaining payload to `Raw` to keep it in the packet.
Use `parse_partial` on a byte slice to handle the remainder separately.

See the [API documentation](https://docs.rs/nata) and
[examples](https://github.com/sharksforarms/nata/tree/master/examples) for
custom layers, offline PCAP processing, and live packet capture and injection.

## Cargo features

Nata enables `std` by default. This provides live interfaces through the default
libpnet backend and offline PCAP file I/O. Live libpcap support is opt-in.

| Feature | Default | Description |
| --- | --- | --- |
| `std` | Yes | Live interfaces through the default libpnet backend and offline PCAP file I/O |
| `libpcap` | No | Select libpcap as the live capture and injection backend |

Enable live libpcap support with:

```toml
[dependencies]
nata = { version = "0.1", default-features = false, features = ["std", "libpcap"] }
```

For `no_std` applications, disable the default features:

```toml
[dependencies]
nata = { version = "0.1", default-features = false }
```

Packet types use allocation, so `no_std` applications must provide an
allocator. See the `example_no_std` fixture.

`libpcap` requires its development files.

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

`Parser::new()` includes bindings for Ethernet to IPv4/IPv6, IP to
ICMPv4/TCP/UDP, and TCP/UDP to raw payload data. Unknown protocols fall back to
`Raw`. Additional bindings can be registered with `Parser::bind_layer`,
allowing application protocols to participate in the same parsing pipeline.
For the common typed case, use `Parser::bind`:

```rust
let parser = Parser::new()
    .bind::<Tcp, Http>(|tcp, _rest| tcp.dport == 80);
let packet = parser.parse::<Ether>(&bytes).unwrap();
```

`parse` requires the input to be fully consumed. Use `parse_partial` when a
caller needs the remaining bytes. `bind_layer` remains available for advanced
bindings where the next layer type is selected dynamically. Return
`Some(Decoder::of::<Http>())` to select a decoder. Reuse a parser in loops.
`max_layers` defaults to 64. Set `max_bytes` to cap input size before decoding.

Implement `PacketLayer::payload_len()` to bound a custom decoder's payload.
Return `Ok(Some(n))` for a declared byte count excluding the header, or
`Ok(None)` to use the remaining input within the enclosing layer.
The default parser leaves bytes beyond that boundary for `parse_partial`.
An outer framing layer can opt into terminal padding by implementing
`accepts_padding()` for its direct child. Only that outer layer sees padding
in the `next` view passed to `finalize()`.

## I/O integrations

Packet parsing and construction work directly with byte slices and do not
require a network interface.

Use `CaptureReader::open` from `nata::datalink::pcapfile` to detect PCAP,
PCAPNG and gzip-compressed versions of either format. Its
`next_capture_packet()` returns the link type, original length and packet
bytes for comparison with TShark. Use `try_iter()` for decoded packets.

For classic PCAP, use `PcapFile::open` and `try_iter()` to decode packets. For an exact copy,
read `next_record()?` and use `write_record` with the original global header.
The [PCAP example](examples/read_write_pcap.rs) preserves the link type,
timestamp, original length and captured bytes. `PcapFileReader` and
`PcapFileWriter` also accept streams.

```rust,no_run
use nata::prelude::*;
use std::time::Duration;

fn capture() -> Result<(), nata::DataLinkError> {
    let mut interface = Interface::builder("eth0")
        .promiscuous(false)
        .read_timeout(Duration::from_secs(1))
        .buffer_size(65_536)
        .snaplen(65_535)
        .filter(|frame| frame.len() >= 14)
        .open()?;
    for packet in interface.try_iter() {
        println!("{}", packet?);
    }
    Ok(())
}
```

`Interface::open(name)` uses defaults. The filter sees backend-delivered
bytes before the user-space snap length limit and decoding. Libpcap uses the
device link type and rejects unsupported types at open. The
timeout applies to individual backend reads. It does not bound a sequence
of filtered frames. Check backend behavior on your platform.

Use `split()` to borrow both halves or `into_split()` to move them to separate
threads. `send(packet)` finalizes automatic fields. `send_bytes(&bytes)`
writes a frame unchanged. Combine custom `PacketRead` and `PacketWrite`
implementations with `Interface::from_parts`.

## Development

Run the same checks as CI inside the cached Docker environment:

```sh
docker compose run --rm build just ci-stable
```

List the available build, test, lint, and coverage commands with:

```sh
docker compose run --rm build just
```

### Differential tests with TShark

Stable CI runs two independent suites. Both decode the same capture with Nata
and TShark, then compare normalized JSON fields packet by packet. The
[comparison rules](nata-tshark/src/tshark_json.rs) cover frame metadata,
Ethernet, Linux cooked capture, BSD loopback, IPv4, IPv6, TCP, UDP and ICMP.
A match only covers the compared fields.

Docker builds TShark from the [pinned Wireshark commit](nata-tshark/wireshark-revision)
and bundles that checkout’s `test/captures` directory alongside the binary.
BuildKit caches this stage separately from the Rust tools. Rebuild after a pin
change, then run either suite locally with the same commands as CI.

```sh
docker compose build build
docker compose run --rm build just tshark-scapy
docker compose run --rm build just tshark-test
```

The [Scapy generator](nata-tshark/tests/scapy/generate.py) writes temporary
PCAPs with fixed timestamps and addresses. Both suites compare UDP payload
bytes to catch boundary errors such as Ethernet padding. Add a named
case and its [expectation](nata-tshark/tests/scapy/expectations.txt) together.
The Wireshark suite uses its own
[expectations](nata-tshark/tests/wireshark_expectations.txt).
Outside Docker, set `NATA_TSHARK` to the matching executable. The recipe
fetches a sparse checkout under `target/wireshark-tests/` unless you set
`NATA_WIRESHARK_DIR` to an existing checkout.

Use `pass` for matches. Record known differences by cause with
`xfail:mismatch` for different JSON fields, `xfail:unsupported` for opaque
link types, `xfail:parse` for packet decoding errors and `xfail:capture` for
malformed capture records. A change of category fails the suite. TShark
execution and JSON errors always fail when the reference runs. Missing captures,
unclassified captures, unexpected failures and unexpected passes fail the suite.
To inspect one case, append its filename. This prints both projections and
returns a nonzero status on any difference, including a known one.

```sh
docker compose run --rm build just tshark-scapy ethernet-padding.pcap
```

For other corpora, pass the directory containing captures and a text file
with one `relative/path.pcap pass` or `relative/path.pcap xfail:mismatch` per line.

```sh
cargo run -p nata-tshark -- suite path/to/captures expectations.txt
cargo run -p nata-tshark -- compare path/to/captures example.pcap
```

## License

Licensed under either the
[MIT license](https://github.com/sharksforarms/nata/blob/master/LICENSE-MIT) or
[Apache License 2.0](https://github.com/sharksforarms/nata/blob/master/LICENSE-APACHE).
