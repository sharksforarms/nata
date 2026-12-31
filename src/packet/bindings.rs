/*!
(Doc only) Default layer bindings

Documentation only module, listing the default layer bindings for [Parser](crate::packet::Parser).

# Layer Bindings

| Layer | Condition | Next Layer
|-----------|------------------|------------
| [Ether] | type == Ipv4 | [Ipv4]
| [Ether] | type == Ipv6 | [Ipv6]
| [Ipv4] | unfragmented, protocol == Tcp | [Tcp]
| [Ipv4] | unfragmented, protocol == Udp | [Udp]
| [Ipv4] | unfragmented, protocol == Icmp | [Icmp4]
| [Ipv6] | protocol == Tcp | [Tcp]
| [Ipv6] | protocol == Udp | [Udp]
| [Ipv6] | zero payload length, Hop-by-Hop header with Jumbo Payload option | [Ipv6JumboHopByHop]
| [Ipv6JumboHopByHop] | next header == Udp | [Udp]

[Ether]: crate::layer::ether::Ether
[Ipv4]: crate::layer::ip::Ipv4
[Ipv6]: crate::layer::ip::Ipv6
[Ipv6JumboHopByHop]: crate::layer::ip::Ipv6JumboHopByHop
[Udp]: crate::layer::udp::Udp
[Tcp]: crate::layer::tcp::Tcp
[Icmp4]: crate::layer::icmp::Icmp4
*/
use crate::{
    layer::{
        capture::{LinuxSll, LinuxSll2, Loop, Loopback},
        ether::{Ether, EtherType},
        icmp::Icmp4,
        ip::{IpProtocol, Ipv4, Ipv6, Ipv6JumboHopByHop},
        raw::Raw,
        tcp::Tcp,
        udp::Udp,
        PacketLayer,
    },
    packet::{Decoder, Parser},
};

pub(super) fn ether_type(next: Option<&dyn PacketLayer>) -> Option<EtherType> {
    let layer = next?.as_any();
    if layer.is::<Ipv4>() {
        Some(EtherType::IPv4)
    } else if layer.is::<Ipv6>() {
        Some(EtherType::IPv6)
    } else {
        None
    }
}

pub(super) fn protocol(next: Option<&dyn PacketLayer>, v4: bool) -> Option<IpProtocol> {
    let layer = next?.as_any();
    if layer.is::<Udp>() {
        Some(IpProtocol::UDP)
    } else if layer.is::<Tcp>() {
        Some(IpProtocol::TCP)
    } else if !v4 && layer.is::<Ipv6JumboHopByHop>() {
        Some(IpProtocol::HOPOPT)
    } else if v4 && layer.is::<Icmp4>() {
        Some(IpProtocol::ICMP)
    } else {
        None
    }
}

/// Retain the current identifier for opaque payloads and custom layers.
pub(super) fn infer_protocol(previous: &mut dyn PacketLayer, next: Option<&dyn PacketLayer>) {
    let previous = previous.as_any_mut();
    if let Some(ether) = previous.downcast_mut::<Ether>() {
        if matches!(ether.ether_type.get(), EtherType::Length(_)) {
            return;
        }
        ether
            .ether_type
            .resolve(ether_type(next).unwrap_or(ether.ether_type.get()));
    } else if let Some(ip) = previous.downcast_mut::<Ipv4>() {
        ip.protocol
            .resolve(protocol(next, true).unwrap_or(ip.protocol.get()));
    } else if let Some(ip) = previous.downcast_mut::<Ipv6>() {
        ip.next_header
            .resolve(protocol(next, false).unwrap_or(ip.next_header.get()));
    }
}

/// Create a [Parser](crate::packet::Parser) with a set of bindings using layers
/// defined in the crate
pub(crate) fn create_packetparser() -> Parser {
    let mut pb = Parser::without_bindings();

    let cooked = |protocol| match protocol {
        0x0800 => Decoder::of::<Ipv4>(),
        0x86dd => Decoder::of::<Ipv6>(),
        _ => Decoder::of::<Raw>(),
    };
    pb.bind_layer(move |link: &LinuxSll, _| Some(cooked(link.protocol)));
    pb.bind_layer(move |link: &LinuxSll2, _| Some(cooked(link.protocol)));
    pb.bind_layer(|link: &Loopback, _| {
        Some(match link.family() {
            2 => Decoder::of::<Ipv4>(),
            10 | 24 | 28 | 30 => Decoder::of::<Ipv6>(),
            0x0800 => Decoder::of::<Ipv4>(),
            0x86dd => Decoder::of::<Ipv6>(),
            _ => Decoder::of::<Raw>(),
        })
    });
    pb.bind_layer(|link: &Loop, _| {
        Some(match link.family() {
            2 => Decoder::of::<Ipv4>(),
            10 | 24 | 28 | 30 => Decoder::of::<Ipv6>(),
            _ => Decoder::of::<Raw>(),
        })
    });

    pb.bind_layer(|ether: &Ether, _rest| match ether.ether_type.get() {
        EtherType::IPv4 => Some(Decoder::of::<Ipv4>()),
        EtherType::IPv6 => Some(Decoder::of::<Ipv6>()),
        _ => Some(Decoder::of::<Raw>()),
    });

    pb.bind_layer(|ipv4: &Ipv4, _rest| match ipv4.protocol.get() {
        IpProtocol::TCP => Some(Decoder::of::<Tcp>()),
        IpProtocol::UDP => Some(Decoder::of::<Udp>()),
        IpProtocol::ICMP => Some(Decoder::of::<Icmp4>()),
        _ => Some(Decoder::of::<Raw>()),
    });

    // Bindings run in reverse order. Even a first fragment may contain only
    // part of a transport header, and its transport checksum covers all fragments.
    pb.bind_layer(|ipv4: &Ipv4, _rest| {
        (ipv4.offset != 0 || ipv4.flags & 1 != 0).then(Decoder::of::<Raw>)
    });

    pb.bind_layer(|ipv6: &Ipv6, _rest| match ipv6.next_header.get() {
        IpProtocol::HOPOPT if ipv6.length.get() == 0 => Some(Decoder::of::<Ipv6JumboHopByHop>()),
        IpProtocol::TCP => Some(Decoder::of::<Tcp>()),
        IpProtocol::UDP => Some(Decoder::of::<Udp>()),
        _ => Some(Decoder::of::<Raw>()),
    });

    pb.bind_layer(|jumbo: &Ipv6JumboHopByHop, _| match jumbo.next_header() {
        17 => Some(Decoder::of::<Udp>()),
        _ => Some(Decoder::of::<Raw>()),
    });

    pb.bind_layer(|_tcp: &Tcp, _rest| Some(Decoder::of::<Raw>()));
    pb.bind_layer(|_udp: &Udp, _rest| Some(Decoder::of::<Raw>()));

    pb
}
