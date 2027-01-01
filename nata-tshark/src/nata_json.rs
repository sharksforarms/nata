use crate::{
    layer_fields::{set_field, set_layer_fields, JsonFields},
    projection::{PacketProjection, Packets, Reference},
};
use nata::{
    datalink::pcapfile::{CapturePacket, CaptureReader, DataLink},
    layer::{ether::EthernetFcs, icmp::Icmp4, padding::Padding, raw::Raw, tcp::Tcp, udp::Udp},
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
    let packets = project_capture(capture, verify_checksums)?;
    let fields: Vec<_> = packets
        .into_iter()
        .map(PacketProjection::into_flat_fields)
        .collect();
    serde_json::to_value(fields)
        .map_err(|error| Error::Internal(format!("could not serialize Nata JSON: {error}")))
}

fn project_capture(capture: &[CapturePacket], verify_checksums: bool) -> Result<Packets, Error> {
    let parser = Parser::new();
    let mut packets = Vec::with_capacity(capture.len());

    for (index, capture_packet) in capture.iter().enumerate() {
        let packet = capture_packet
            .decode(&parser)
            .map_err(|error| Error::Parse(format!("Nata packet parse failed: {error:?}")))?;
        check_link(&packet, capture_packet)?;
        packets.push(
            packet_projection(
                &packet,
                capture_packet,
                index + 1,
                Reference::Tshark,
                verify_checksums,
            )
            .map_err(Error::Internal)?,
        );
    }

    Ok(packets)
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
    reference: Reference,
    verify_checksums: bool,
) -> Result<Packets, Error> {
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
                packet_projection(&packet, &capture_packet, index, reference, verify_checksums)
                    .map_err(Error::Internal)
            }) {
                Ok(packet) => fields.push(packet),
                Err(error) => projection = Err(error),
            }
        }
    }
    projection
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

fn packet_projection(
    packet: &Packet,
    capture_packet: &CapturePacket,
    packet_number: usize,
    reference: Reference,
    verify_checksums: bool,
) -> Result<PacketProjection, String> {
    let mut projection = PacketProjection::default();
    let frame = &mut projection.frame;
    set_field(frame, "frame.number", packet_number.to_string());
    set_field(frame, "frame.len", capture_packet.original_len.to_string());
    set_field(
        frame,
        "frame.cap_len",
        capture_packet.data.len().to_string(),
    );
    if reference == Reference::Scapy {
        set_field(
            frame,
            "frame.link_type",
            u32::from(capture_packet.link_type).to_string(),
        );
    }

    let mut checks = if verify_checksums {
        packet
            .verify_checksums()
            .map_err(|error| error.to_string())?
    } else {
        Vec::new()
    }
    .into_iter()
    .peekable();
    let cooked_link = matches!(
        capture_packet.link_type,
        DataLink::LINUX_SLL | DataLink::LINUX_SLL2
    );
    let mut layers = packet.iter().enumerate().peekable();
    while let Some((index, layer)) = layers.next() {
        let mut fields = JsonFields::new();
        set_layer_fields(layer, &mut fields)?;
        let any = layer.as_any();
        let payload_field = if any.is::<Udp>() {
            Some("udp.payload")
        } else if reference == Reference::Scapy && any.is::<Tcp>() {
            Some("tcp.payload")
        } else {
            None
        };
        if let Some(name) = payload_field {
            if let Some(raw) = layers
                .peek()
                .and_then(|(_, next)| next.as_any().downcast_ref::<Raw>())
            {
                set_bytes(&mut fields, name, raw.payload());
                // The captured bytes are already represented by the transport layer.
                layers.next();
            }
        }
        if reference == Reference::Scapy {
            if let Some(icmp) = any.downcast_ref::<Icmp4>() {
                set_bytes(&mut fields, "icmp.payload", &icmp.data);
            }
            if let Some(raw) = any.downcast_ref::<Raw>() {
                set_bytes(&mut fields, "raw.data", raw.payload());
            }
            if let Some(padding) = any.downcast_ref::<Padding>().filter(|_| !cooked_link) {
                set_bytes(&mut fields, "padding.data", &padding.data);
            }
        }
        if fields.is_empty() {
            continue;
        }
        let kind = if fields.contains_key("ipv6.version") {
            "ipv6"
        } else {
            fields
                .keys()
                .next()
                .and_then(|field| field.split_once('.'))
                .map(|(protocol, _)| protocol)
                .ok_or("layer projection has no protocol")?
        }
        .to_owned();
        if checks.peek().is_some_and(|check| check.index == index) {
            let value = match checks.next().unwrap().status {
                ChecksumStatus::Invalid => "0",
                ChecksumStatus::Valid => "1",
                ChecksumStatus::Unverifiable => "2",
                ChecksumStatus::Absent => "3",
            };
            set_field(
                &mut fields,
                &format!("{kind}.checksum.status"),
                value.to_string(),
            );
        }
        if any.is::<EthernetFcs>() {
            let ethernet = projection
                .layers
                .iter_mut()
                .find(|layer| layer.kind == "eth")
                .ok_or("FCS projection has no enclosing Ethernet layer")?;
            ethernet.fields.extend(fields);
        } else {
            projection.push_layer(kind, fields);
        }
    }

    if cooked_link {
        if let Some((padding, cooked)) = packet.get::<Padding>().zip(
            projection
                .layers
                .iter_mut()
                .find(|layer| layer.kind == "sll"),
        ) {
            set_bytes(&mut cooked.fields, "sll.trailer", &padding.data);
        }
    }
    Ok(projection)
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
