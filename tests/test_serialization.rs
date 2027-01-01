#![cfg(feature = "std")]

use nata::prelude::*;

#[test]
fn empty_tcp_sack_preserves_framing_but_fails_validation() -> Result<(), PacketError> {
    let mut tcp = Tcp::new(50001, 50002);
    tcp.options.extend([
        TcpOption::SAck {
            length: 2,
            value: Vec::new(),
        },
        TcpOption::NOP,
        TcpOption::NOP,
    ]);
    let payload = b"abcdefgh";
    let bytes =
        (Ether::default() / Ipv4::default() / tcp / Raw::new(payload)).finalize_into_bytes()?;
    let packet = parse(&bytes)?;
    assert_eq!(packet.payload(), Some(&payload[..]));
    assert_eq!(packet.get::<Tcp>().unwrap().options.len(), 3);
    assert_eq!(packet.to_bytes()?, bytes);
    assert_eq!(
        packet.validate(),
        Err(PacketError::InvalidField {
            index: 2,
            field: "tcp.sack",
        })
    );
    assert!(packet
        .verify_checksums()?
        .iter()
        .all(|check| check.status == ChecksumStatus::Valid));

    // Claim one block, even though the TCP header only has four option bytes.
    let mut malformed = bytes;
    malformed[14 + 20 + 20 + 1] = 10;
    assert!(matches!(
        parse(&malformed),
        Err(PacketError::Parse { layer: "Tcp", .. })
    ));
    Ok(())
}
use pnet::packet::{icmp, ipv4, ipv6, tcp, udp, Packet as _};

fn stable_bytes(packet: &mut Packet) -> Vec<u8> {
    packet.finalize().unwrap();
    let bytes = packet.to_bytes().unwrap();
    packet.finalize().unwrap();
    assert_eq!(bytes, packet.to_bytes().unwrap());
    assert_eq!(bytes, parse(&bytes).unwrap().into_bytes().unwrap());
    bytes
}

fn checked_ipv4(frame: &[u8]) -> ipv4::Ipv4Packet<'_> {
    let ip = ipv4::Ipv4Packet::new(&frame[14..]).unwrap();
    assert_eq!(usize::from(ip.get_total_length()), frame.len() - 14);
    assert_eq!(ip.get_checksum(), ipv4::checksum(&ip));
    ip
}

#[test]
fn udp_first_write_and_payload_change() {
    let mut packet = Ether::default() / Ipv4::default() / Udp::new(40_000, 53) / Raw::new(b"hello");
    for payload in [b"hello".as_slice(), b"longer"] {
        packet.get_mut::<Raw>().unwrap().data = payload.to_vec();
        let bytes = stable_bytes(&mut packet);
        let ip = checked_ipv4(&bytes);
        assert_eq!(ip.get_next_level_protocol().0, 17);
        let udp = udp::UdpPacket::new(ip.payload()).unwrap();
        assert_eq!(udp.payload(), payload);
        assert_eq!(usize::from(udp.get_length()), 8 + payload.len());
        assert_eq!(
            udp.get_checksum(),
            udp::ipv4_checksum(&udp, &ip.get_source(), &ip.get_destination())
        );
    }
}

#[test]
fn tcp_padding_is_included_in_length_offset_and_checksum() {
    let mut tcp = Tcp::default();
    tcp.options.push(TcpOption::NOP);
    let mut packet = Ether::default() / Ipv4::default() / tcp;
    let bytes = stable_bytes(&mut packet);
    let ip = checked_ipv4(&bytes);
    assert_eq!(ip.get_total_length(), 44);
    let tcp = tcp::TcpPacket::new(ip.payload()).unwrap();
    assert_eq!(tcp.get_data_offset(), 6);
    assert_eq!(
        tcp.get_checksum(),
        tcp::ipv4_checksum(&tcp, &ip.get_source(), &ip.get_destination())
    );
}

#[test]
fn tcp_options_added_after_parse_precede_captured_eol_padding() {
    let mut packet = Ether::default() / Ipv4::default() / Tcp::default();
    packet
        .get_mut::<Tcp>()
        .unwrap()
        .options
        .push(TcpOption::NOP);
    let captured = stable_bytes(&mut packet);

    let mut packet = parse(&captured).unwrap();
    packet.enable_auto_fields();
    let tcp = packet.get_mut::<Tcp>().unwrap();
    assert_eq!(tcp.options, vec![TcpOption::NOP]);
    tcp.options.push(TcpOption::WScale {
        length: 3,
        value: 7,
    });

    let bytes = stable_bytes(&mut packet);
    let parsed = parse(&bytes).unwrap();
    assert_eq!(
        parsed.get::<Tcp>().unwrap().options,
        vec![
            TcpOption::NOP,
            TcpOption::WScale {
                length: 3,
                value: 7
            }
        ]
    );
    assert!(parsed.get::<Tcp>().unwrap().option_padding.is_empty());
}

#[test]
fn inferred_ipv6_headers_and_checksum() {
    let mut packet = Ether::default() / Ipv6::default() / Udp::new(1, 2);
    let bytes = stable_bytes(&mut packet);
    assert_eq!(&bytes[12..14], &[0x86, 0xdd]);
    let ip = ipv6::Ipv6Packet::new(&bytes[14..]).unwrap();
    assert_eq!(ip.get_version(), 6);
    assert_eq!(ip.get_next_header().0, 17);
    let udp = udp::UdpPacket::new(ip.payload()).unwrap();
    assert_eq!(
        udp.get_checksum(),
        udp::ipv6_checksum(&udp, &ip.get_source(), &ip.get_destination())
    );

    let packet = Packet::builder()
        .layer(Ipv6::default())
        .layer(Tcp::default())
        .build()
        .unwrap();
    assert_eq!(
        packet.get::<Ipv6>().unwrap().next_header.get(),
        IpProtocol::TCP
    );
}

#[test]
fn icmp_checksum_includes_appended_payload() {
    let mut packet = Ether::default() / Ipv4::default() / Icmp4::default() / Raw::new(b"hello");
    let bytes = stable_bytes(&mut packet);
    let ip = checked_ipv4(&bytes);
    assert_eq!(ip.get_next_level_protocol().0, 1);
    let icmp = icmp::IcmpPacket::new(ip.payload()).unwrap();
    assert_eq!(icmp.get_checksum(), icmp::checksum(&icmp));
}

#[test]
fn protocol_overrides_survive_serialization() {
    let packet = Ipv4::default().protocol(IpProtocol::ICMP) / Udp::default();
    assert_eq!(packet.finalize_into_bytes().unwrap()[9], 1);
    let mut packet = Ether::default() / Ipv6::default() / Tcp::default();
    packet
        .get_mut::<Ether>()
        .unwrap()
        .ether_type
        .set(EtherType::IPv4);
    packet
        .get_mut::<Ipv6>()
        .unwrap()
        .next_header
        .set(IpProtocol::IPV6NONXT);
    let bytes = packet.finalize_into_bytes().unwrap();
    assert_eq!(&bytes[12..14], &[8, 0]);
    assert_eq!(bytes[20], 59);
    let mut packet = Ipv4::default() / Udp::default();
    packet
        .get_mut::<Ipv4>()
        .unwrap()
        .protocol
        .set(IpProtocol::TCP);
    assert_eq!(packet.finalize_into_bytes().unwrap()[9], 6);
}

#[test]
fn ipv4_options_are_padded_before_computing_lengths() {
    use nata::layer::ip::ipv4::{Ipv4Option, Ipv4OptionClass, Ipv4OptionType};
    let mut ip = Ipv4::default();
    ip.options.push(Ipv4Option {
        copied: 0,
        class: Ipv4OptionClass::Control,
        option: Ipv4OptionType::NOP,
    });
    let mut packet = Ether::default() / ip / Udp::default();
    let bytes = stable_bytes(&mut packet);
    let ip = checked_ipv4(&bytes);
    assert_eq!(ip.get_header_length(), 6);
    assert_eq!(ip.get_total_length(), 32);
}

#[test]
fn ipv4_unknown_option_length_matches_its_value_and_stays_within_ihl() {
    use nata::layer::ip::ipv4::{Ipv4Option, Ipv4OptionClass, Ipv4OptionType};

    let unknown = |length, value| Ipv4Option {
        copied: 0,
        class: Ipv4OptionClass::Control,
        option: Ipv4OptionType::Unknown {
            type_: 6,
            length,
            value,
        },
    };

    let mut valid_ip = Ipv4::default();
    valid_ip.options.push(unknown(4, vec![0xaa, 0xbb]));
    let mut valid = Ether::default() / valid_ip / Udp::default();
    let bytes = stable_bytes(&mut valid);
    assert_eq!(parse(&bytes).unwrap().to_bytes().unwrap(), bytes);

    for (length, value) in [(0, vec![]), (1, vec![]), (6, vec![0, 0])] {
        let mut ip = Ipv4::default();
        ip.options.push(unknown(length, value));
        let mut packet = Ether::default() / ip / Udp::default();
        assert!(packet.finalize().is_err());
        assert!(packet.to_bytes().is_err());
    }

    let mut malformed = (Ether::default() / Ipv4::default() / Udp::default())
        .finalize_into_bytes()
        .unwrap();
    // IHL declares a four-byte option area. Its option claims six bytes,
    // which must not make the IPv4 decoder consume bytes from UDP.
    malformed[14] = 0x46;
    malformed[34..38].copy_from_slice(&[0x86, 6, 0, 0]);
    let ip_header_error = Ipv4::parse(&malformed[14..38]).unwrap_err();
    assert_eq!(Ipv4::parse(&malformed[14..]), Err(ip_header_error));
    assert!(parse(&malformed).is_err());
}

#[test]
fn sack_length_must_match_the_encoded_blocks() {
    use nata::layer::tcp::SAckData;
    let blocks = vec![SAckData { begin: 1, end: 2 }, SAckData { begin: 3, end: 4 }];
    let make = |length, value| {
        let mut tcp = Tcp::default();
        tcp.options.push(TcpOption::SAck { length, value });
        Ether::default() / Ipv4::default() / tcp
    };

    let mut packet = make(18, blocks.clone());
    let bytes = stable_bytes(&mut packet);
    packet.validate().unwrap();
    assert_eq!(&bytes[54..56], &[5, 18]);

    for mut bad in [make(10, blocks.clone()), make(26, blocks), make(10, vec![])] {
        assert!(bad.finalize().is_err());
    }

    // Editing captured options must also be checked on exact encoding.
    let mut parsed = parse(&bytes).unwrap();
    if let TcpOption::SAck { length, .. } = &mut parsed.get_mut::<Tcp>().unwrap().options[0] {
        *length = 10;
    } else {
        panic!("expected SACK");
    }
    assert!(parsed.validate().is_err());
    assert!(parsed.to_bytes().is_err());
}
