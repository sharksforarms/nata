use crate::layer_fields::{set_field, set_layer_fields, JsonFields};
use nata::{
    datalink::pcapfile::{CapturePacket, CaptureReader, DataLink},
    layer::{padding::Padding, raw::Raw, udp::Udp},
    packet::{Packet, Parser},
};
use serde_json::Value;
use std::{fmt::Write, path::Path};

#[derive(Debug)]
pub(crate) enum Error {
    Capture(String),
    Parse(String),
    Unsupported(String),
    Internal(String),
}

impl From<Error> for String {
    fn from(error: Error) -> Self {
        match error {
            Error::Capture(s) | Error::Parse(s) | Error::Unsupported(s) | Error::Internal(s) => s,
        }
    }
}

pub(crate) fn read_capture(path: &Path) -> Result<Vec<CapturePacket>, Error> {
    let mut reader = CaptureReader::open(path).map_err(|error| {
        Error::Internal(format!(
            "could not open capture {}: {error:?}",
            path.display()
        ))
    })?;
    let mut packets = Vec::new();

    while let Some(packet) = reader.next_capture_packet().map_err(|error| {
        use nata::datalink::error::DataLinkError;
        let reason = format!("could not read capture {}: {error:?}", path.display());
        match error {
            DataLinkError::PcapError(_) | DataLinkError::InvalidRecord(_) => Error::Capture(reason),
            DataLinkError::IoError(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                Error::Capture(reason)
            }
            _ => Error::Internal(reason),
        }
    })? {
        packets.push(packet);
    }

    Ok(packets)
}

fn parse_packet(parser: &Parser, capture_packet: &CapturePacket) -> Result<Packet, Error> {
    let packet = capture_packet
        .decode(parser)
        .map_err(|error| Error::Parse(format!("Nata packet parse failed: {error:?}")))?;
    // An opaque frame cannot establish protocol equivalence, even if only
    // frame metadata is present in the reference projection.
    if packet
        .iter()
        .next()
        .is_some_and(|layer| layer.as_any().is::<Raw>())
    {
        return Err(Error::Unsupported(format!(
            "unsupported link type {:?}",
            capture_packet.link_type
        )));
    }
    Ok(packet)
}

pub(crate) fn render_json(capture: &[CapturePacket]) -> Result<Value, Error> {
    let parser = Parser::new();
    let mut packets = Vec::with_capacity(capture.len());

    for (index, capture_packet) in capture.iter().enumerate() {
        let packet = parse_packet(&parser, capture_packet)?;
        packets.push(packet_fields(&packet, capture_packet, index + 1).map_err(Error::Internal)?);
    }

    serde_json::to_value(packets)
        .map_err(|error| Error::Internal(format!("could not serialize Nata JSON: {error}")))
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
        set_bytes(&mut fields, "udp.payload", raw.payload());
    }
    if matches!(
        capture_packet.link_type,
        DataLink::LINUX_SLL | DataLink::LINUX_SLL2
    ) {
        if let Some(padding) = packet.get::<Padding>() {
            set_bytes(&mut fields, "sll.trailer", &padding.data);
        }
    }
    Ok(fields)
}

fn set_bytes(fields: &mut JsonFields, name: &str, data: &[u8]) {
    if let Some((first, rest)) = data.split_first() {
        let mut bytes = String::with_capacity(3 * data.len() - 1);
        write!(bytes, "{first:02x}").unwrap();
        for byte in rest {
            write!(bytes, ":{byte:02x}").unwrap();
        }
        set_field(fields, name, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nata::layer::ip::Ipv4;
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
