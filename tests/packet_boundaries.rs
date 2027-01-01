use core::convert::TryInto;
use nata::prelude::*;

#[test]
fn padding_round_trips_outside_ip_and_udp() -> Result<(), PacketError> {
    let mut bytes = (Ether::default() / Ipv4::default() / Udp::new(1, 2) / Raw::new(b"hi"))
        .finalize_into_bytes()?;
    let trailer = [0xab; 16];
    bytes.extend_from_slice(&trailer);
    let mut packet = parse(&bytes)?;
    assert_eq!(packet.payload(), Some(&b"hi"[..]));
    assert_eq!(packet.get::<Padding>().unwrap().data, trailer);
    assert_eq!(packet.encoded_len()?, 60);
    packet.validate()?;
    assert!(packet
        .verify_checksums()?
        .iter()
        .all(|c| c.status == ChecksumStatus::Valid));
    let mut output = vec![42];
    packet.encode_into(&mut output)?;
    assert_eq!(&output[1..], bytes);
    packet.enable_auto_fields().finalize()?;
    assert_eq!(packet.get::<Ipv4>().unwrap().length.get(), 30);
    assert_eq!(packet.get::<Udp>().unwrap().length.get(), 10);
    assert_eq!(packet.to_bytes()?, bytes);

    packet.set_payload(b"new").finalize()?;
    packet.validate()?;
    assert_eq!(packet.get::<Udp>().unwrap().length.get(), 11);
    assert!(packet.to_bytes()?.ends_with(&trailer));
    Ok(())
}

#[test]
fn ipv6_payload_length_limits_bindings_and_keeps_raw_ip_remainder() -> Result<(), PacketError> {
    let mut frame = (Ether::default() / Ipv6::default() / Udp::default()).finalize_into_bytes()?;
    frame.extend_from_slice(b"tail");
    let packet = parse(&frame)?;
    assert_eq!(packet.payload(), None);
    assert_eq!(packet.get::<Padding>().unwrap().data, b"tail");
    packet.validate()?;
    assert_eq!(packet.to_bytes()?, frame);
    let parser = Parser::new();
    let (rest, packet) = parser.parse_partial::<Ipv6>(&frame[14..])?;
    assert_eq!(rest, b"tail");
    assert!(!packet.has::<Padding>());
    assert!(matches!(
        parser.parse::<Ipv6>(&frame[14..]),
        Err(PacketError::TrailingData(4))
    ));
    Ok(())
}

#[test]
fn udp_preserves_ip_surplus_separately_from_ethernet_padding() -> Result<(), PacketError> {
    let mut frame = (Ether::default() / Ipv4::default() / Udp::default() / Raw::new(b"abc"))
        .finalize_into_bytes()?;
    frame.extend_from_slice(b"pad");
    frame[38..40].copy_from_slice(&14u16.to_be_bytes());
    let packet = parse(&frame)?;
    assert_eq!(packet.payload(), Some(&b"abc"[..]));
    assert_eq!(packet.get::<Padding>().unwrap().data, b"pad");
    assert_eq!(
        packet.validate(),
        Err(PacketError::InvalidField {
            index: 2,
            field: "length"
        })
    );
    assert_eq!(
        packet.verify_checksums()?[1].status,
        ChecksumStatus::Unverifiable
    );
    assert_eq!(packet.to_bytes()?, frame);

    frame[38..40].copy_from_slice(&9u16.to_be_bytes());
    let parser = Parser::new().bind::<Udp, Raw>(|_, bytes| {
        assert_eq!(bytes, b"a");
        true
    });
    let (rest, packet) = parser.parse_partial::<Ether>(&frame)?;
    assert_eq!(packet.payload(), Some(&b"a"[..]));
    assert!(rest.is_empty());
    assert_eq!(packet.get::<UdpSurplus>().unwrap().data, b"bc");
    assert_eq!(packet.get::<Padding>().unwrap().data, b"pad");
    assert_eq!(parse(&frame)?.to_bytes()?, frame);
    Ok(())
}

#[test]
fn udp_coverage_frame_five_preserves_wire_bytes_and_checksums() -> Result<(), PacketError> {
    // Frame 5 of Wireshark's udp_coverage.pcapng.gz.
    let mut frame = vec![
        0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00, 0x45, 0, 0, 52, 0, 5, 0, 0, 64,
        17, 0xf6, 0x95, 192, 0, 2, 10, 192, 0, 2, 20, 0x9c, 0x42, 0x9c, 0x43, 0, 20, 0xdc, 0xb4,
    ];
    frame.extend_from_slice(b"abcdefghijklmnopqrstuvwx");
    let mut packet = parse(&frame)?;
    assert_eq!(packet.payload(), Some(&b"abcdefghijkl"[..]));
    assert_eq!(packet.get::<UdpSurplus>().unwrap().data, b"mnopqrstuvwx");
    packet.validate()?;
    assert_eq!(packet.verify_checksums()?[1].status, ChecksumStatus::Valid);
    assert_eq!(packet.to_bytes()?, frame);
    packet.enable_auto_fields().finalize()?;
    assert_eq!(packet.to_bytes()?, frame);

    packet.set_payload(b"new").finalize()?;
    assert_eq!(packet.get::<Ipv4>().unwrap().length.get(), 43);
    assert_eq!(packet.get::<Udp>().unwrap().length.get(), 11);
    packet.validate()?;
    assert_eq!(packet.verify_checksums()?[1].status, ChecksumStatus::Valid);
    assert!(packet.to_bytes()?.ends_with(b"newmnopqrstuvwx"));
    Ok(())
}

#[test]
fn ipv6_udp_surplus_with_no_application_payload() -> Result<(), PacketError> {
    let frame =
        (Ipv6::default() / Udp::new(1, 2) / UdpSurplus::new(b"surplus")).finalize_into_bytes()?;
    let packet = Parser::new().parse::<Ipv6>(&frame)?;
    assert_eq!(packet.payload(), None);
    assert_eq!(packet.get::<Ipv6>().unwrap().length.get(), 15);
    assert_eq!(packet.get::<Udp>().unwrap().length.get(), 8);
    assert_eq!(packet.get::<UdpSurplus>().unwrap().data, b"surplus");
    packet.validate()?;
    assert_eq!(packet.verify_checksums()?[0].status, ChecksumStatus::Valid);
    assert_eq!(packet.to_bytes()?, frame);
    Ok(())
}

#[test]
fn udp_surplus_does_not_consume_the_remainder_if_decoding_stops_early() -> Result<(), PacketError> {
    let bytes =
        (Ipv4::default() / Udp::new(1, 2) / Raw::new(b"data") / UdpSurplus::new(b"surplus"))
            .finalize_into_bytes()?;
    let parser = Parser::without_bindings().bind::<Ipv4, Udp>(|_, _| true);
    let (rest, packet) = parser.parse_partial::<Ipv4>(&bytes)?;
    assert_eq!(rest, b"datasurplus");
    assert!(!packet.has::<UdpSurplus>());
    Ok(())
}

#[test]
fn short_capture_is_readable_but_invalid_lengths_are_detected() -> Result<(), PacketError> {
    let mut bytes = (Ipv4::default() / Udp::default() / Raw::new(b"abc")).finalize_into_bytes()?;
    bytes.pop();
    let parser = Parser::new();
    let packet = parser.parse::<Ipv4>(&bytes)?;
    assert_eq!(packet.payload(), Some(&b"ab"[..]));
    assert_eq!(packet.to_bytes()?, bytes);
    assert_eq!(
        packet.validate(),
        Err(PacketError::InvalidField {
            index: 0,
            field: "length"
        })
    );
    assert_eq!(
        packet.verify_checksums()?[1].status,
        ChecksumStatus::Unverifiable
    );
    for (offset, length, index) in [(24, 7u16, 1), (2, 19, 0)] {
        bytes[offset..offset + 2].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            parser.parse::<Ipv4>(&bytes).unwrap_err(),
            PacketError::InvalidField {
                index,
                field: "length"
            }
        );
    }
    Ok(())
}

#[test]
fn first_middle_and_last_fragments_preserve_opaque_transport_data() -> Result<(), PacketError> {
    // The first fragment has a whole UDP header but no data to verify its checksum.
    let data = [0, 1, 0, 2, 0, 24, 0x12, 0x34];
    for (offset, flags, protocol) in [
        (0, 1, IpProtocol::UDP),
        (1, 1, IpProtocol::UDP),
        (2, 0, IpProtocol::TCP),
    ] {
        let mut ip = Ipv4::default().protocol(protocol);
        ip.offset = offset;
        ip.flags = flags;
        let bytes = (ip / Raw::new(data)).finalize_into_bytes()?;
        let mut packet = Parser::new().parse::<Ipv4>(&bytes)?;
        assert_eq!(packet.summary(), "Ipv4 / Raw");
        assert_eq!(packet.payload(), Some(data.as_slice()));
        assert_eq!(packet.verify_checksums()?.len(), 1);
        packet.enable_auto_fields().finalize()?;
        packet.validate()?;
        assert_eq!(packet.to_bytes()?, bytes);
    }
    Ok(())
}

#[test]
fn composed_padding_is_editable_and_does_not_change_the_datagram() -> Result<(), PacketError> {
    let datagram = (Ether::default() / Ipv4::default() / Udp::new(1, 2) / Raw::new(b"hi"))
        .finalize_into_bytes()?;
    let composed = (Ether::default()
        / Ipv4::default()
        / Udp::new(1, 2)
        / Raw::new(b"hi")
        / Padding::new([0; 16]))
    .finalize_into_bytes()?;
    let mut packet = Packet::builder()
        .layer(Ether::default())
        .layer(Ipv4::default())
        .layer(Udp::new(1, 2))
        .payload(b"hi")
        .layer(Padding::new([0; 16]))
        .build()?;
    assert_eq!(packet.to_bytes()?, composed);
    assert_eq!(&composed[..datagram.len()], datagram);
    assert_eq!(packet.summary(), "Ether / Ipv4 / Udp / Raw / Padding");
    packet.get_mut::<Padding>().unwrap().data.fill(0xff);
    packet.finalize()?;
    assert_eq!(&packet.to_bytes()?[..datagram.len()], datagram);
    assert_eq!(packet.remove::<Padding>().unwrap().data, [0xff; 16]);
    assert_eq!(packet.finalize_into_bytes()?, datagram);
    Ok(())
}

#[test]
fn inserting_payload_before_padding_and_limiting_layers() -> Result<(), PacketError> {
    let frame = (Ether::default() / Ipv4::default() / Udp::default() / Padding::new([9; 18]))
        .finalize_into_bytes()?;
    assert!(matches!(
        Parser::new().max_layers(3).parse::<Ether>(&frame),
        Err(PacketError::LayerLimit(3))
    ));
    let mut packet = Parser::new().max_layers(4).parse::<Ether>(&frame)?;
    assert_eq!(packet.payload(), None);
    packet.enable_auto_fields().set_payload(b"hi").finalize()?;
    assert_eq!(packet.summary(), "Ether / Ipv4 / Udp / Raw / Padding");
    assert_eq!(packet.payload(), Some(&b"hi"[..]));
    assert_eq!(packet.get::<Udp>().unwrap().length.get(), 10);
    assert_eq!(packet.get::<Padding>().unwrap().data, [9; 18]);
    packet.validate()?;
    packet.push(Raw::new(b"unexpected"));
    assert!(matches!(
        packet.finalize(),
        Err(PacketError::InvalidField {
            field: "padding",
            ..
        })
    ));
    Ok(())
}

#[derive(Debug, Clone)]
struct SizedPayload(u8);

impl PacketLayer for SizedPayload {
    fn parse(bytes: &[u8]) -> Result<(&[u8], Self), LayerError> {
        let (&size, rest) = bytes.split_first().ok_or(LayerError::Incomplete(1))?;
        Ok((rest, Self(size)))
    }

    fn payload_len(&self) -> Result<Option<usize>, LayerError> {
        Ok(Some(usize::from(self.0)))
    }

    fn finalize(&mut self, _: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
        self.0 = next
            .encoded_len()?
            .try_into()
            .map_err(|_| LayerError::InvalidLength)?;
        Ok(())
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        Ok(vec![self.0])
    }
}

#[test]
fn custom_payload_bounds_keep_trailing_bytes_strict() -> Result<(), PacketError> {
    let parser = Parser::new().bind::<SizedPayload, Raw>(|_, _| true);
    let input = b"\x02hitail";
    let (rest, packet) = parser.parse_partial::<SizedPayload>(input)?;
    assert_eq!(packet.payload(), Some(&b"hi"[..]));
    assert_eq!(rest, b"tail");
    packet.validate()?;
    assert!(matches!(
        parser.parse::<SizedPayload>(input),
        Err(PacketError::TrailingData(4))
    ));
    let truncated = parser.parse::<SizedPayload>(b"\x04hi")?;
    assert!(matches!(
        truncated.validate(),
        Err(PacketError::InvalidField {
            index: 0,
            field: "length"
        })
    ));
    Ok(())
}

#[test]
fn custom_outer_layer_can_accept_padding() -> Result<(), PacketError> {
    #[derive(Debug, Clone)]
    struct Link;
    impl PacketLayer for Link {
        fn parse(bytes: &[u8]) -> Result<(&[u8], Self), LayerError> {
            Ok((bytes.get(1..).ok_or(LayerError::Incomplete(1))?, Self))
        }
        fn accepts_padding(&self, inner: &dyn PacketLayer) -> bool {
            inner.as_any().is::<SizedPayload>()
        }
        fn finalize(&mut self, _: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
            assert_eq!(next.get::<Padding>().unwrap().data, b"tail");
            Ok(())
        }
        fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
            Ok(vec![0])
        }
    }
    let parser = Parser::without_bindings()
        .bind::<Link, SizedPayload>(|_, _| true)
        .bind::<SizedPayload, Raw>(|_, _| true);
    let mut packet = parser.parse::<Link>(b"\0\x02hitail")?;
    assert_eq!(packet.payload(), Some(&b"hi"[..]));
    assert_eq!(packet.get::<Padding>().unwrap().data, b"tail");
    packet.set_payload(b"hello").finalize()?;
    packet.validate()?;
    assert_eq!(packet.to_bytes()?, b"\0\x05hellotail");
    Ok(())
}

#[test]
fn ethernet_length_and_type_ranges_round_trip() -> Result<(), PacketError> {
    for (word, expected) in [
        (0u16, EtherType::Length(0)),
        (4, EtherType::Length(4)),
        (512, EtherType::Length(512)),
        (1500, EtherType::Length(1500)),
        (1501, EtherType::Reserved(1501)),
        (1535, EtherType::Reserved(1535)),
        (1536, EtherType::NS),
    ] {
        let mut bytes = vec![0; 12];
        bytes.extend(word.to_be_bytes());
        bytes.resize(14 + usize::from(word), 0xcc);
        bytes.extend(b"tail");
        let packet = parse(&bytes)?;
        assert_eq!(packet.get::<Ether>().unwrap().ether_type.get(), expected);
        if word <= 1500 {
            assert_eq!(
                packet.payload().unwrap_or_default(),
                &bytes[14..bytes.len() - 4]
            );
            assert_eq!(packet.get::<Padding>().unwrap().data, b"tail");
        } else {
            assert_eq!(packet.payload(), Some(&bytes[14..]));
            assert!(!packet.has::<Padding>());
        }
        packet.validate()?;
        assert_eq!(packet.to_bytes()?, bytes);
    }
    Ok(())
}

#[test]
fn ethernet_length_excludes_padding_after_edits() -> Result<(), PacketError> {
    let bytes = (Ether::default().ieee8023() / Raw::new(b"abc") / Padding::new(b"pad"))
        .finalize_into_bytes()?;
    assert_eq!(&bytes[12..], b"\x00\x03abcpad");
    let mut packet = parse(&bytes)?;
    assert_eq!(packet.payload(), Some(&b"abc"[..]));
    packet.set_payload(b"longer").finalize()?;
    assert_eq!(
        packet.get::<Ether>().unwrap().ether_type.get(),
        EtherType::Length(3)
    );
    packet.enable_auto_fields().finalize()?;
    packet.validate()?;
    assert_eq!(&packet.to_bytes()?[12..], b"\x00\x06longerpad");
    assert!(matches!(
        Parser::new().max_layers(2).parse::<Ether>(&bytes),
        Err(PacketError::LayerLimit(2))
    ));
    assert!(matches!(
        Parser::without_bindings().parse::<Ether>(&bytes),
        Err(PacketError::TrailingData(6))
    ));
    Ok(())
}

#[test]
fn ethernet_length_handles_truncation_and_overrides() -> Result<(), PacketError> {
    let explicit = Ether::default().ether_type(EtherType::Length(5));
    let bytes = (explicit / Raw::new(b"abc")).finalize_into_bytes()?;
    assert_eq!(&bytes[12..], b"\x00\x05abc");
    let packet = parse(&bytes)?;
    assert_eq!(packet.payload(), Some(&b"abc"[..]));
    assert_eq!(packet.to_bytes()?, bytes);
    assert!(matches!(
        packet.validate(),
        Err(PacketError::InvalidField {
            index: 0,
            field: "length"
        })
    ));
    assert!((Ether::default().ieee8023() / Raw::new([0; 1501]))
        .finalize_into_bytes()
        .is_err());
    assert!(
        (Ether::default().ether_type(EtherType::Length(1501)) / Raw::new(b"x"))
            .finalize_into_bytes()
            .is_err()
    );
    Ok(())
}
