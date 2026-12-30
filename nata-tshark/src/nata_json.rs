use crate::layer_fields::{set_field, set_layer_fields, JsonFields};
use nata::{
    datalink::pcapfile::{CapturePacket, CaptureReader, DataLink},
    layer::{icmp::Icmp4, ip::Ipv4, padding::Padding, raw::Raw, tcp::Tcp, udp::Udp},
    packet::{ChecksumStatus, Packet, Parser},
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
    let mut reader = open_capture(path)?;
    let mut packets = Vec::new();
    while let Some(packet) = next_packet(&mut reader, path)? {
        packets.push(packet);
    }
    Ok(packets)
}

fn open_capture(path: &Path) -> Result<CaptureReader, Error> {
    CaptureReader::open(path).map_err(|error| {
        Error::Internal(format!(
            "could not open capture {}: {error:?}",
            path.display()
        ))
    })
}

fn next_packet(reader: &mut CaptureReader, path: &Path) -> Result<Option<CapturePacket>, Error> {
    reader.next_capture_packet().map_err(|error| {
        use nata::datalink::error::DataLinkError;
        let reason = format!("could not read capture {}: {error:?}", path.display());
        match error {
            DataLinkError::PcapError(_)
            | DataLinkError::PcapNgError(_)
            | DataLinkError::InvalidRecord(_) => Error::Capture(reason),
            DataLinkError::IoError(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                Error::Capture(reason)
            }
            _ => Error::Internal(reason),
        }
    })
}

fn check_link(packet: &Packet, capture_packet: &CapturePacket) -> Result<(), Error> {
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
    Ok(())
}

pub(crate) fn render_json(
    capture: &[CapturePacket],
    verify_checksums: bool,
) -> Result<Value, Error> {
    let parser = Parser::new();
    let mut packets = Vec::with_capacity(capture.len());

    for (index, capture_packet) in capture.iter().enumerate() {
        let packet = capture_packet
            .decode(&parser)
            .map_err(|error| Error::Parse(format!("Nata packet parse failed: {error:?}")))?;
        check_link(&packet, capture_packet)?;
        packets.push(
            packet_fields(&packet, capture_packet, index + 1, verify_checksums)
                .map_err(Error::Internal)?,
        );
    }

    json_value(packets)
}

#[derive(Default)]
pub(crate) struct RoundTrips {
    pub(crate) checked: usize,
    pub(crate) opaque: usize,
    pub(crate) undecodable: usize,
    pub(crate) read_errors: usize,
}

/// Check the stored wire representation even when a capture cannot be
/// projected for differential comparison.
pub(crate) fn check_capture(
    path: &Path,
    counts: &mut RoundTrips,
    verify_checksums: bool,
) -> Result<Value, Error> {
    let mut reader = open_capture(path)?;
    let parser = Parser::new();
    let mut projection = Ok(Vec::new());
    let mut index = 0;
    loop {
        let capture_packet = match next_packet(&mut reader, path) {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(error) => {
                counts.read_errors += 1;
                return Err(error);
            }
        };
        index += 1;
        let packet = match capture_packet.decode(&parser) {
            Ok(packet) => packet,
            Err(error) => {
                counts.undecodable += 1;
                if projection.is_ok() {
                    projection = Err(Error::Parse(format!("Nata packet parse failed: {error:?}")));
                }
                continue;
            }
        };

        check_round_trip(&packet, &capture_packet.data, index)?;
        counts.checked += 1;
        let link = check_link(&packet, &capture_packet);
        if link.is_err() {
            counts.opaque += 1;
        }
        if let Ok(fields) = &mut projection {
            match link.and_then(|()| {
                packet_fields(&packet, &capture_packet, index, verify_checksums)
                    .map_err(Error::Internal)
            }) {
                Ok(packet) => fields.push(packet),
                Err(error) => projection = Err(error),
            }
        }
    }
    projection.and_then(json_value)
}

fn check_round_trip(packet: &Packet, captured: &[u8], index: usize) -> Result<(), Error> {
    let encoded = packet.to_bytes().map_err(|error| {
        Error::Internal(format!("frame {index} could not be re-encoded: {error}"))
    })?;
    if encoded != captured {
        let offset = encoded
            .iter()
            .zip(captured)
            .take_while(|(encoded, captured)| encoded == captured)
            .count();
        return Err(Error::Internal(format!(
            "frame {index} round-trip mismatch at byte offset {offset} (captured {} bytes, encoded {})",
            captured.len(),
            encoded.len(),
        )));
    }
    Ok(())
}

fn json_value(packets: Vec<JsonFields>) -> Result<Value, Error> {
    serde_json::to_value(packets)
        .map_err(|error| Error::Internal(format!("could not serialize Nata JSON: {error}")))
}

fn packet_fields(
    packet: &Packet,
    capture_packet: &CapturePacket,
    packet_number: usize,
    verify_checksums: bool,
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
    if verify_checksums {
        set_checksum_status(packet, &mut fields)?;
    }
    Ok(fields)
}

fn set_checksum_status(packet: &Packet, fields: &mut JsonFields) -> Result<(), String> {
    let checks = packet
        .verify_checksums()
        .map_err(|error| error.to_string())?;
    for check in checks {
        let layer = packet
            .iter()
            .nth(check.index)
            .ok_or("checksum index out of bounds")?
            .as_any();
        let name = if layer.is::<Ipv4>() {
            "ip.checksum.status"
        } else if layer.is::<Udp>() {
            "udp.checksum.status"
        } else if layer.is::<Tcp>() {
            "tcp.checksum.status"
        } else if layer.is::<Icmp4>() {
            "icmp.checksum.status"
        } else {
            return Err("no checksum status field for layer".into());
        };
        // The numeric values exported by TShark's checksum-status fields.
        let value = match check.status {
            ChecksumStatus::Invalid => "0",
            ChecksumStatus::Valid => "1",
            ChecksumStatus::Unverifiable => "2",
            ChecksumStatus::Absent => "3",
        };
        set_field(fields, name, value.to_string());
    }
    Ok(())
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
                fcs_len: None,
                link_type: DataLink::IPV4,
                original_len: data.len() as u32,
                data,
            };
            let packets = render_json(&[capture], false).unwrap();
            if payload.is_empty() {
                assert!(packets[0].get("udp.payload").is_none());
            } else {
                assert_eq!(packets[0]["udp.payload"], json!(["00:0a:ff"]));
            }
        }
    }
}
