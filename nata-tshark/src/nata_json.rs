use crate::layer_fields::{set_field, set_layer_fields, JsonFields};
use nata::{
    datalink::pcapfile::{CapturePacket, CaptureReader},
    layer::{
        ether::Ether,
        ip::{Ipv4, Ipv6},
        raw::Raw,
        udp::Udp,
    },
    packet::{Packet, Parser},
};
use pcap_file::DataLink;
use serde_json::Value;
use std::{fmt::Write, path::Path};

pub(crate) fn read_capture(path: &Path) -> Result<Vec<CapturePacket>, String> {
    let mut reader = CaptureReader::open(path)
        .map_err(|error| format!("could not open capture {}: {error:?}", path.display()))?;
    let mut packets = Vec::new();

    while let Some(packet) = reader
        .next_capture_packet()
        .map_err(|error| format!("could not read capture {}: {error:?}", path.display()))?
    {
        packets.push(packet);
    }

    Ok(packets)
}

fn parse_packet(parser: &Parser, capture_packet: &CapturePacket) -> Result<Packet, String> {
    let data = capture_packet.data.as_slice();
    let parsed = match capture_packet.link_type {
        DataLink::ETHERNET => parser.parse::<Ether>(data),
        DataLink::IPV4 => parser.parse::<Ipv4>(data),
        DataLink::IPV6 => parser.parse::<Ipv6>(data),
        DataLink::RAW => match data.first().map(|byte| byte >> 4) {
            Some(4) => parser.parse::<Ipv4>(data),
            Some(6) => parser.parse::<Ipv6>(data),
            Some(version) => return Err(format!("unsupported raw IP version {version}")),
            None => return Err("empty raw packet".to_string()),
        },
        link_type => return Err(format!("unsupported link type {link_type:?}")),
    };

    parsed.map_err(|error| format!("Nata packet parse failed: {error:?}"))
}

pub(crate) fn render_json(capture: &[CapturePacket]) -> Result<Value, String> {
    let parser = Parser::new();
    let mut packets = Vec::with_capacity(capture.len());

    for (index, capture_packet) in capture.iter().enumerate() {
        let packet = parse_packet(&parser, capture_packet)?;
        packets.push(packet_fields(&packet, capture_packet, index + 1)?);
    }

    serde_json::to_value(packets).map_err(|error| format!("could not serialize Nata JSON: {error}"))
}

fn packet_fields(
    packet: &Packet,
    capture_packet: &CapturePacket,
    packet_number: usize,
) -> Result<JsonFields, String> {
    let mut fields = JsonFields::new();
    set_field(&mut fields, "frame.number", packet_number.to_string());
    set_field(
        &mut fields,
        "frame.len",
        capture_packet.original_len.to_string(),
    );
    set_field(
        &mut fields,
        "frame.cap_len",
        capture_packet.data.len().to_string(),
    );

    let mut layers = packet.iter().peekable();
    while let Some(layer) = layers.next() {
        set_layer_fields(layer, &mut fields)?;
        if !layer.as_any().is::<Udp>() {
            continue;
        }
        let Some(raw) = layers
            .peek()
            .and_then(|next| next.as_any().downcast_ref::<Raw>())
        else {
            continue;
        };
        // TShark omits udp.payload for empty datagrams.
        if let Some((first, rest)) = raw.payload().split_first() {
            let mut bytes = String::with_capacity(3 * raw.payload().len() - 1);
            write!(bytes, "{first:02x}").unwrap();
            for byte in rest {
                write!(bytes, ":{byte:02x}").unwrap();
            }
            set_field(&mut fields, "udp.payload", bytes);
        }
    }

    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_udp_bytes_in_tshark_format() {
        for payload in [&[0x00, 0x0a, 0xff][..], &[]] {
            let data = (Ipv4::default() / Udp::new(50001, 50002) / Raw::new(payload))
                .finalize_into_bytes()
                .unwrap();
            let capture = CapturePacket {
                link_type: DataLink::IPV4,
                original_len: data.len() as u32,
                data,
            };
            let packets = render_json(&[capture]).unwrap();
            if payload.is_empty() {
                assert!(packets[0].get("udp.payload").is_none());
            } else {
                assert_eq!(packets[0]["udp.payload"], json!(["00:0a:ff"]));
            }
        }
    }
}
