use nata::prelude::*;

#[test]
fn ethernet_trailer_round_trips_outside_ip_and_udp() -> Result<(), PacketError> {
    let mut bytes = (Ether::default() / Ipv4::default() / Udp::new(1, 2) / Raw::new(b"hi"))
        .finalize_into_bytes()?;
    let trailer = [0xab; 16];
    bytes.extend_from_slice(&trailer);
    let mut packet = parse(&bytes)?;
    assert_eq!(packet.payload(), Some(&b"hi"[..]));
    assert_eq!(packet.ethernet_trailer(), trailer);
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
    assert_eq!(packet.ethernet_trailer(), b"tail");
    packet.validate()?;
    assert_eq!(packet.to_bytes()?, frame);
    let parser = Parser::new();
    let (rest, packet) = parser.parse_partial::<Ipv6>(&frame[14..])?;
    assert_eq!(rest, b"tail");
    assert!(packet.ethernet_trailer().is_empty());
    assert!(matches!(
        parser.parse::<Ipv6>(&frame[14..]),
        Err(PacketError::TrailingData(4))
    ));
    Ok(())
}

#[test]
fn udp_cannot_consume_ethernet_padding_or_hide_unparsed_ip_bytes() -> Result<(), PacketError> {
    let mut frame = (Ether::default() / Ipv4::default() / Udp::default() / Raw::new(b"abc"))
        .finalize_into_bytes()?;
    frame.extend_from_slice(b"pad");
    frame[38..40].copy_from_slice(&14u16.to_be_bytes());
    let packet = parse(&frame)?;
    assert_eq!(packet.payload(), Some(&b"abc"[..]));
    assert_eq!(packet.ethernet_trailer(), b"pad");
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
    assert_eq!(rest, b"bcpad");
    assert!(packet.ethernet_trailer().is_empty());
    assert!(matches!(parse(&frame), Err(PacketError::TrailingData(5))));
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
