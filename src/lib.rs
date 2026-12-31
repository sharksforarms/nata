/*!
Nata is a network packet manipulation toolkit.

This library takes inspiration from Python's [Scapy](https://scapy.net/).

Nata enables extensible parsing and crafting of network packets.

# Layer

A [`PacketLayer`] represents the layout
of a specific protocol (such as [Tcp](crate::layer::tcp::Tcp)).

Nata has [layer implementations](./layer/trait.PacketLayer.html#implementors)
for many core network protocols.

For custom protocols or those implemented in nata already, see [layer] for examples on adding a new layer.

If you think a protocol should be included by default in nata, consider contributing! See [here](https://github.com/sharksforarms/nata) for more information.

## Example

```rust
use nata::layer::PacketLayer;
use nata::layer::ether::{Ether, EtherType, EthernetFcs, MacAddress};
# use hexlit::hex;

let data: &[u8] = &hex!("feff200001000000010000000800");

let (_rest, ether) = Ether::parse(data).unwrap();

assert_eq!(ether.ether_type.get(), EtherType::IPv4);
assert_eq!(Ether {
    src: MacAddress([0x00, 0x00, 0x01, 0x00, 0x00, 0x00]),
    dst: MacAddress([0xfe, 0xff, 0x20, 0x00, 0x01, 0x00]),
    ether_type: ether.ether_type,
}, ether);


let ether_bytes = ether.to_bytes().unwrap();
assert_eq!(data, ether_bytes);
```

# Packet

Data sent over a network such as the Internet, are split up into packets.

A [`Packet`] holds an ordered sequence of layers implementing [`PacketLayer`].

## Example

```rust

use nata::prelude::*;

let packet = Packet::builder()
    .layer(Ether::default())
    .layer(Ipv4::default())
    .layer(Tcp::default())
    .payload(b"hello world")
    .build()
    .unwrap();

// The builder has already resolved automatic fields.
let bytes = packet.to_bytes().unwrap();
let composed = Ether::default() / Ipv4::default() / Tcp::default() / Raw::new(b"hello world");
assert_eq!(bytes, composed.finalize_into_bytes().unwrap());

```

# Packet Parser

The packet parser defines the heuristics on which layer to parse next, given the current layer and
the remaining bytes.

Nata provides default bindings for the built-in layers. They cover Ethernet to
IPv4/IPv6, IPv4/IPv6 to TCP/UDP/ICMP, and transport protocols to raw payloads.

```rust
use nata::packet::Parser;
use nata::layer::{
    PacketLayer,
    ether::Ether,
    ip::ipv4::Ipv4,
    tcp::Tcp,
};
# use hexlit::hex;
# use nata::layer::LayerError;

// My custom Http layer
#[derive(Debug, Clone)]
struct Http {}

impl PacketLayer for Http {
    // ...
#     fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError>
#     where
#         Self: Sized,
#     {
#         let http = Http {};
#         Ok(([].as_ref(), http))
#     }
#
#     fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
#         unimplemented!()
#     }
}

let parser = Parser::new()
    .bind::<Tcp, Http>(|tcp, _rest| tcp.dport == 80);

// Ether / IP / TCP / "GET /example HTTP/1.1"
let test_data = hex!("ffffffffffff00000000000008004500003d0001000040067cb87f0000017f000001001400500000000000000000500220004d6b0000474554202f6578616d706c6520485454502f312e31");
let packet = parser.parse::<Ether>(&test_data).unwrap();

assert_eq!("Ether / Ipv4 / Tcp / Http", packet.summary());
```

# Interface

With the `std` feature, use `Interface` for live I/O and
`datalink::pcapfile::PcapFile` for offline captures.

## Example

```rust,no_run
#[cfg(feature = "std")]
fn main() {
use nata::{datalink::Interface, prelude::*};

// Read from a live interface using the configured backend
let int = Interface::open("lo").unwrap();

let (mut rx, mut _tx) = int.into_split();

for pkt in rx.try_iter() {
    println!("Packet: {:?}", pkt.unwrap());
}
}

#[cfg(not(feature = "std"))]
fn main() {}
```

*/
#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]

extern crate alloc;

#[cfg(test)]
#[macro_use]
extern crate std;

pub mod layer;
pub mod packet;

#[cfg(feature = "std")]
pub use datalink::{error::DataLinkError, Interface, InterfaceBuilder, PacketRead, PacketWrite};
pub use layer::{Field, LayerError, Layers, PacketLayer};
pub use packet::{Checksum, ChecksumStatus, Decoder, Packet, PacketBuilder, PacketError, Parser};

/// Parse an Ethernet packet using the built-in layer bindings.
pub fn parse(input: &[u8]) -> Result<packet::Packet, packet::PacketError> {
    packet::Parser::new().parse::<layer::ether::Ether>(input)
}

/// Parse an Ethernet packet, returning any unparsed trailing bytes.
pub fn parse_partial(input: &[u8]) -> Result<(&[u8], packet::Packet), packet::PacketError> {
    packet::Parser::new().parse_partial::<layer::ether::Ether>(input)
}

/// Convenient imports for packet construction, parsing, inspection, and I/O.
pub mod prelude {
    pub use crate::layer::{
        capture::{LinuxSll, LinuxSll2, Loop, Loopback},
        ether::{Ether, EtherType, EthernetFcs, MacAddress},
        icmp::{Icmp4, IcmpType},
        ip::{IpProtocol, Ipv4, Ipv6, Ipv6JumboHopByHop},
        padding::Padding,
        raw::Raw,
        tcp::{Tcp, TcpFlags, TcpOption},
        udp::{Udp, UdpSurplus},
        Field, LayerError, Layers, PacketLayer,
    };
    pub use crate::packet::{
        Checksum, ChecksumStatus, Decoder, IntoPacket, Packet, PacketBuilder, PacketError, Parser,
    };
    pub use crate::{parse, parse_partial};

    #[cfg(feature = "std")]
    pub use crate::datalink::{Interface, PacketRead, PacketWrite};
}

#[cfg(feature = "std")]
pub mod datalink;
