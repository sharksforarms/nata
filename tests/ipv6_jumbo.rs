use core::convert::TryFrom;
use nata::layer::ip::Ipv6JumboHopByHop;
use nata::prelude::*;

const IPV6: usize = 14;
const HOP: usize = IPV6 + 40;

fn frame(extension: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; HOP];
    bytes[12..14].copy_from_slice(&[0x86, 0xdd]);
    bytes[IPV6] = 0x60;
    bytes[IPV6 + 23] = 1; // ::1
    bytes[IPV6 + 39] = 2; // ::2
    bytes.extend_from_slice(extension);
    bytes
}

fn udp_jumbo(length: u32, checksum: u16) -> Vec<u8> {
    let mut extension = [17, 0, 0xc2, 4, 0, 0, 0, 0];
    extension[4..].copy_from_slice(&(length + 8).to_be_bytes());
    let mut bytes = frame(&extension);
    bytes.extend_from_slice(&[0x1a, 0x28, 0x1a, 0x28]);
    bytes.extend_from_slice(&u16::try_from(length).unwrap_or(0).to_be_bytes());
    bytes.extend_from_slice(&checksum.to_be_bytes());
    bytes.resize(HOP + 8 + length as usize, 0xff);
    bytes
}

#[test]
fn checksum_uses_upper_layer_length_and_excludes_padding() -> Result<(), PacketError> {
    // Independent Internet checksum vectors. The final one exceeds the capacity
    // of a 32-bit accumulator unless carries are folded during summation.
    for (length, checksum) in [
        (65535, 0xcc9a),
        (65536, 0xcb9a),
        (65547, 0xcc8e),
        (300009, 0x38ad),
    ] {
        let mut bytes = udp_jumbo(length, checksum);
        let udp_end = bytes.len();
        bytes.extend_from_slice(b"tail");
        let mut packet = parse(&bytes)?;
        assert_eq!(packet.get::<Ipv6>().unwrap().length.get(), 0);
        assert_eq!(
            packet.get::<Udp>().unwrap().length.get(),
            u16::try_from(length).unwrap_or(0)
        );
        let jumbo = packet.get::<Ipv6JumboHopByHop>().unwrap();
        assert_eq!(jumbo.header_bytes(), &bytes[HOP..HOP + 8]);
        assert_eq!(jumbo.jumbo_payload_length(), length + 8);
        assert_eq!(jumbo.upper_layer_length(), length);
        assert_eq!(packet.payload(), Some(&bytes[HOP + 16..udp_end]));
        assert_eq!(packet.get::<Padding>().unwrap().data, b"tail");
        packet.validate()?;
        assert_eq!(packet.verify_checksums()?[0].status, ChecksumStatus::Valid);
        assert_eq!(packet.to_bytes()?, bytes);
        packet.enable_auto_fields().finalize()?;
        assert_eq!(packet.to_bytes()?, bytes);

        bytes[udp_end - 1] ^= 0x01;
        assert_eq!(
            parse(&bytes)?.verify_checksums()?[0].status,
            ChecksumStatus::Invalid
        );
    }
    Ok(())
}

#[test]
fn preserves_options_and_recalculates_on_edit() -> Result<(), PacketError> {
    let mut bytes = udp_jumbo(65547, 0xcc8e);
    // Unknown option, Jumbo Payload, and PadN occupy a 16-octet extension.
    bytes.splice(
        HOP..HOP + 8,
        [17, 1, 0x1e, 2, 1, 2, 0xc2, 4, 0, 1, 0, 27, 1, 2, 0, 0],
    );
    let mut packet = parse(&bytes)?;
    assert_eq!(packet.to_bytes()?, bytes);
    packet.validate()?;
    assert_eq!(packet.verify_checksums()?[0].status, ChecksumStatus::Valid);
    packet
        .enable_auto_fields()
        .set_payload(vec![0xff; 300001])
        .finalize()?;
    let jumbo = packet.get::<Ipv6JumboHopByHop>().unwrap();
    assert_eq!(jumbo.jumbo_payload_length(), 300025);
    assert_eq!(packet.get::<Udp>().unwrap().checksum.get(), 0x38ad);
    assert_eq!(&jumbo.header_bytes()[..8], &bytes[HOP..HOP + 8]);
    assert_eq!(&jumbo.header_bytes()[12..], &bytes[HOP + 12..HOP + 16]);
    Parser::new()
        .parse::<Ether>(&packet.to_bytes()?)?
        .validate()?;
    Ok(())
}

#[test]
fn truncated_jumbo_keeps_only_captured_payload() -> Result<(), PacketError> {
    let mut bytes = udp_jumbo(65547, 0xcc8e);
    bytes.truncate(HOP + 19);
    bytes[HOP + 4..HOP + 8].fill(0xff); // A near-4-GiB declared size with three captured payload bytes.
    let packet = parse(&bytes)?;
    assert_eq!(packet.payload(), Some(&[0xff; 3][..]));
    assert!(packet.validate().is_err());
    assert_eq!(
        packet.verify_checksums()?[0].status,
        ChecksumStatus::Unverifiable
    );
    assert_eq!(packet.to_bytes()?, bytes);
    Ok(())
}

#[test]
fn jumbo_requires_one_complete_option_inside_the_header() {
    for header in [
        &[17][..],                                                  // Missing header length.
        &[17, 1, 0xc2, 4, 0, 1, 0, 20],                             // Truncated extension.
        &[17, 0, 1, 4, 0, 0, 0, 0],                                 // Missing jumbo option.
        &[17, 0, 0xc2, 3, 1, 0, 0, 0],                              // Incorrect option length.
        &[17, 0, 0xc2, 4, 0, 0, 0xff, 0xff],                        // Length fits in 16 bits.
        &[17, 0, 1, 6, 0, 0, 0, 0, 0xc2, 4],                        // Option extends past header.
        &[17, 1, 0xc2, 4, 0, 1, 0, 20, 0, 0, 0xc2, 4, 0, 1, 0, 20], // Duplicate.
        &[44, 0, 0xc2, 4, 0, 1, 0, 20],                             // Fragment following jumbo.
    ] {
        assert!(parse(&frame(header)).is_err(), "{:?}", header);
    }
    let mut nonzero_base = frame(&[17, 0, 0xc2, 4, 0, 1, 0, 20]);
    nonzero_base[IPV6 + 5] = 8;
    assert!(parse(&nonzero_base).is_err());
}

#[test]
fn misaligned_jumbo_option_round_trips_but_fails_validation() -> Result<(), PacketError> {
    let mut bytes = frame(&[59, 1, 0, 0, 0xc2, 4, 0, 1, 0, 0, 1, 4, 0, 0, 0, 0]);
    bytes.resize(HOP + 65536, 0x55);
    let packet = parse(&bytes)?;
    assert_eq!(packet.to_bytes()?, bytes);
    assert_eq!(
        packet.validate(),
        Err(PacketError::InvalidField {
            index: 2,
            field: "jumbo_alignment",
        })
    );
    Ok(())
}

#[test]
fn zero_lengths_stay_bounded_without_a_qualifying_jumbo() -> Result<(), PacketError> {
    let mut bytes = frame(&[0; 12]);
    bytes[IPV6 + 6] = 17;
    let packet = parse(&bytes)?;
    assert!(!packet.has::<Udp>());
    assert_eq!(packet.get::<Padding>().unwrap().data, [0; 12]);
    bytes[IPV6 + 5] = 12;
    assert!(parse(&bytes).is_err()); // Zero UDP length in an ordinary datagram.

    let mut bytes = udp_jumbo(65535, 0xcc9a);
    bytes[HOP + 12..HOP + 14].fill(0);
    assert!(parse(&bytes).is_err()); // The UDP datagram still fits in 16 bits.
    Ok(())
}

#[test]
fn small_udp_datagram_in_jumbo_payload_excludes_surplus() -> Result<(), PacketError> {
    let mut bytes = udp_jumbo(65547, 0xcc88);
    bytes[HOP + 12..HOP + 14].copy_from_slice(&9u16.to_be_bytes());
    bytes.extend_from_slice(b"pad");
    let mut packet = parse(&bytes)?;
    assert_eq!(packet.payload(), Some(&[0xff][..]));
    assert_eq!(packet.get::<UdpSurplus>().unwrap().data.len(), 65547 - 9);
    assert_eq!(packet.get::<Padding>().unwrap().data, b"pad");
    packet.validate()?;
    assert_eq!(packet.verify_checksums()?[0].status, ChecksumStatus::Valid);
    packet.enable_auto_fields().finalize()?;
    assert_eq!(packet.to_bytes()?, bytes);

    let (tail, ip) = Parser::new().parse_partial::<Ipv6>(&bytes[IPV6..])?;
    assert_eq!(tail, b"pad");
    assert!(!ip.has::<Padding>());
    Ok(())
}
