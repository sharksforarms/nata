use nata::prelude::*;

#[test]
fn builder_and_slash_share_finalization() -> Result<(), Box<dyn std::error::Error>> {
    let built = Packet::builder()
        .layer(Ether::default())
        .layer(Ipv4::default().ttl(64))
        .layer(Udp::new(42, 53))
        .payload(b"hello")
        .build()?;
    let composed =
        Ether::default() / Ipv4::default().ttl(64) / Udp::new(42, 53) / Raw::new(b"hello");
    assert!(matches!(
        composed.to_bytes(),
        Err(PacketError::Unresolved { .. })
    ));
    assert_eq!(built.to_bytes()?, composed.finalize_into_bytes()?);
    assert_eq!(built.encoded_len()?, built.to_bytes()?.len());
    built.validate()?;
    let checks = built.verify_checksums()?;
    assert_eq!(checks.len(), 2);
    assert!(checks.iter().all(|c| c.status == ChecksumStatus::Valid));
    Ok(())
}

#[test]
fn explicit_defaults_and_zero_are_preserved() -> Result<(), PacketError> {
    let mut packet = Ipv4::default().protocol(IpProtocol::TCP).checksum(0)
        / Udp::default().checksum(0).length(0);
    packet.finalize()?;
    let bytes = packet.to_bytes()?;
    assert_eq!(bytes[9], 6);
    assert_eq!(&bytes[10..12], &[0, 0]);
    assert_eq!(&bytes[24..28], &[0; 4]);
    assert!(matches!(
        packet.validate(),
        Err(PacketError::InvalidField { index: 0, .. })
    ));
    packet.get_mut::<Ipv4>().unwrap().protocol.reset();
    packet.get_mut::<Udp>().unwrap().length.reset();
    packet.finalize()?;
    packet.validate()?;
    assert_eq!(packet.verify_checksums()?[1].status, ChecksumStatus::Absent);
    let bytes = (Ether::default().ether_type(EtherType::IPv4)
        / Ipv6::default().next_header(IpProtocol::IPV6NONXT)
        / Tcp::default().offset(5).checksum(0))
    .finalize_into_bytes()?;
    assert_eq!(&bytes[12..14], &[8, 0]);
    assert_eq!(bytes[20], 59);
    Ok(())
}

#[test]
fn captured_values_are_preserved_until_editing_is_enabled() -> Result<(), PacketError> {
    let mut bytes = (Ether::default() / Ipv4::default() / Udp::default() / Raw::new(b"abc"))
        .finalize_into_bytes()?;
    bytes[24] ^= 1;
    bytes[42] ^= 1;
    let mut parsed = parse(&bytes)?;
    assert!(parsed
        .verify_checksums()?
        .iter()
        .all(|c| c.status == ChecksumStatus::Invalid));
    assert_eq!(parsed.to_bytes()?, bytes);
    assert_eq!(parsed.clone().finalize_into_bytes()?, bytes);
    parsed.get_mut::<Udp>().unwrap().checksum.set(0);
    parsed.enable_auto_fields().set_payload(b"longer");
    parsed.finalize()?;
    parsed.validate()?;
    assert_eq!(parsed.get::<Udp>().unwrap().length.get(), 14);
    assert_eq!(parsed.verify_checksums()?[0].status, ChecksumStatus::Valid);
    assert_eq!(parsed.verify_checksums()?[1].status, ChecksumStatus::Absent);
    Ok(())
}

#[test]
fn editing_is_checked_and_reinfers_protocols() -> Result<(), PacketError> {
    let mut p = Packet::new();
    assert!(p.is_empty());
    p.push(Ipv4::default())
        .push(Udp::default())
        .set_payload(b"A");
    p.finalize()?;
    assert!(p.insert(4, Raw::default()).is_err());
    assert!(p.replace(3, Raw::default()).is_err());
    let before = p.to_bytes()?;
    assert_eq!(before[9], 17);
    let old = p.replace(1, Tcp::default())?;
    assert_eq!(old.name(), "Udp");
    p.insert(0, Ether::default())?;
    p.set_payload(b"new");
    p.finalize()?;
    assert_eq!(p.to_bytes()?[23], 6);
    assert_eq!(p.payload(), Some(&b"new"[..]));
    p.insert(1, Ipv4::default())?;
    for (i, ip) in p.get_all_mut::<Ipv4>().enumerate() {
        ip.ttl = 10 + i as u8;
    }
    assert_eq!(p.get_nth::<Ipv4>(1).unwrap().ttl, 11);
    assert_eq!(p.remove::<Ipv4>().unwrap().ttl, 10);
    assert_eq!(p.get::<Ipv4>().unwrap().ttl, 11);
    assert_eq!(p.len(), 4);
    Ok(())
}

#[derive(Debug, Clone)]
struct Marker;
impl PacketLayer for Marker {
    fn parse(bytes: &[u8]) -> Result<(&[u8], Self), LayerError> {
        match bytes {
            [42, rest @ ..] => Ok((rest, Self)),
            _ => Err(LayerError::Parse("missing marker".into())),
        }
    }
    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        Ok(vec![42])
    }
}

#[test]
fn custom_bindings_preserve_error_context() -> Result<(), PacketError> {
    use std::error::Error;
    let parser = Parser::new().bind::<Udp, Marker>(|_, _| true);
    let mut bytes = (Ipv4::default() / Udp::default() / Marker).finalize_into_bytes()?;
    let packet = parser.parse::<Ipv4>(&bytes)?;
    assert!(packet.has::<Marker>());
    bytes[28] = 0;
    let err = parser.parse::<Ipv4>(&bytes).unwrap_err();
    assert!(matches!(
        err,
        PacketError::Parse {
            layer: "Marker",
            offset: 28,
            ..
        }
    ));
    assert!(err.source().is_some());
    Ok(())
}

#[test]
fn thread_guarantees() {
    fn shared<T: Send + Sync>() {}
    shared::<Packet>();
    shared::<Parser>();
    #[cfg(feature = "std")]
    {
        fn send<T: Send>() {}
        fn halves(_: (impl Send, impl Send)) {}
        send::<Interface>();
        let _ = |interface: Interface| halves(interface.into_split());
    }
}

#[test]
fn custom_layer_can_inspect_neighbors_and_reject_zero_progress() {
    #[derive(Clone, Debug)]
    struct Header(u8);
    impl PacketLayer for Header {
        fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError> {
            Ok((input, Self(0)))
        }
        fn finalize(&mut self, prev: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
            assert!(prev.get::<Udp>().is_some());
            self.0 = next.encoded_len()? as u8;
            Ok(())
        }
        fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
            Ok(vec![self.0])
        }
    }
    let mut p = Ipv4::default() / Udp::default() / Header(0);
    p.set_payload(b"abc").finalize().unwrap();
    assert_eq!(p.get::<Header>().unwrap().0, 3);
    let parser = Parser::new().bind::<Udp, Header>(|_, _| true);
    assert!(matches!(
        parser.parse::<Ipv4>(&p.to_bytes().unwrap()),
        Err(PacketError::NoProgress(28))
    ));
}

#[test]
fn reusable_encoding_and_parser_limits() -> Result<(), PacketError> {
    let mut packet = Ipv4::default() / Udp::default() / Raw::new(b"payload");
    let mut bytes = vec![7];
    assert!(packet.encode_into(&mut bytes).is_err());
    assert_eq!(bytes, [7]);
    packet.finalize()?;
    packet.encode_into(&mut bytes)?;
    assert_eq!(&bytes[1..], packet.to_bytes()?);
    assert!(matches!(
        Parser::new().max_bytes(8).parse::<Ipv4>(&bytes[1..]),
        Err(PacketError::ByteLimit(8))
    ));
    assert!(matches!(
        Parser::new().max_layers(2).parse::<Ipv4>(&bytes[1..]),
        Err(PacketError::LayerLimit(2))
    ));
    Ok(())
}
