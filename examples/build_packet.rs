use nata::prelude::*;
use std::net::Ipv4Addr;

fn main() -> Result<(), PacketError> {
    let ethernet = Ether::new(
        MacAddress::new([0x02, 0, 0, 0, 0, 1]),
        MacAddress::new([0x02, 0, 0, 0, 0, 2]),
    );
    let ip = Ipv4::new(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 2));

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
