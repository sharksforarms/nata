use deku::prelude::DekuContainerWrite;
use nata::layer::{
    capture::{LinuxSll, LinuxSll2, Loop, Loopback},
    ether::{Ether, EtherType, EthernetFcs},
    icmp::{Icmp4, IcmpType},
    ip::{Ipv4, Ipv6, Ipv6JumboHopByHop},
    padding::Padding,
    raw::Raw,
    tcp::Tcp,
    udp::{Udp, UdpSurplus},
    PacketLayer,
};
use std::{
    collections::BTreeMap,
    convert::TryInto,
    net::{Ipv4Addr, Ipv6Addr},
};

pub(crate) type JsonFields = BTreeMap<String, Vec<String>>;

/// Converts one Nata layer into the fields used by the TShark comparison.
pub(crate) trait TsharkFields {
    fn set_fields(&self, fields: &mut JsonFields) -> Result<(), String>;
}

pub(crate) fn set_layer_fields(
    layer: &dyn PacketLayer,
    fields: &mut JsonFields,
) -> Result<(), String> {
    if let Some(link) = layer.as_any().downcast_ref::<Loopback>() {
        if link.family() > 1500 {
            set_field(fields, "null.type", format!("0x{:04x}", link.family()));
        } else {
            set_field(fields, "null.family", link.family().to_string());
        }
        return Ok(());
    }
    if let Some(link) = layer.as_any().downcast_ref::<Loop>() {
        set_field(fields, "null.family", link.family().to_string());
        return Ok(());
    }
    if let Some(link) = layer.as_any().downcast_ref::<LinuxSll>() {
        set_cooked_fields(
            fields,
            link.protocol,
            link.packet_type,
            link.hardware_type,
            link.address_len,
        );
        return Ok(());
    }
    if let Some(link) = layer.as_any().downcast_ref::<LinuxSll2>() {
        set_cooked_fields(
            fields,
            link.protocol,
            link.packet_type.into(),
            link.hardware_type,
            link.address_len.into(),
        );
        set_field(fields, "sll.ifindex", link.interface_index.to_string());
        set_field(
            fields,
            "sll.reserved",
            format!("{:02x}:{:02x}", link.reserved[0], link.reserved[1]),
        );
        return Ok(());
    }
    if let Some(layer_value) = layer.as_any().downcast_ref::<Ether>() {
        return layer_value.set_fields(fields);
    }
    if let Some(fcs) = layer.as_any().downcast_ref::<EthernetFcs>() {
        if let Ok::<[u8; 4], _>(bytes) = fcs.as_bytes().try_into() {
            set_field(
                fields,
                "eth.fcs",
                format!("0x{:08x}", u32::from_be_bytes(bytes)),
            );
            // FCS bytes are compared independently of CRC validation.
            set_field(fields, "eth.fcs.status", "2".into());
        }
        return Ok(());
    }
    if let Some(layer_value) = layer.as_any().downcast_ref::<Ipv4>() {
        return layer_value.set_fields(fields);
    }
    if let Some(layer_value) = layer.as_any().downcast_ref::<Ipv6>() {
        return layer_value.set_fields(fields);
    }
    if let Some(layer_value) = layer.as_any().downcast_ref::<Tcp>() {
        return layer_value.set_fields(fields);
    }
    if let Some(layer_value) = layer.as_any().downcast_ref::<Udp>() {
        return layer_value.set_fields(fields);
    }
    if let Some(layer_value) = layer.as_any().downcast_ref::<Icmp4>() {
        return layer_value.set_fields(fields);
    }
    // TShark has no separate field for the opaque UDP surplus bytes.
    if layer.as_any().is::<Raw>()
        || layer.as_any().is::<Padding>()
        || layer.as_any().is::<UdpSurplus>()
        || layer.as_any().is::<Ipv6JumboHopByHop>()
    {
        return Ok(());
    }

    Err(format!("no TShark field adapter for Nata layer: {layer:?}"))
}

fn set_cooked_fields(
    fields: &mut JsonFields,
    protocol: u16,
    packet_type: u16,
    hardware: u16,
    address_len: u16,
) {
    set_field(fields, "sll.pkttype", packet_type.to_string());
    set_field(fields, "sll.hatype", hardware.to_string());
    set_field(fields, "sll.halen", address_len.to_string());
    let key = if protocol < 0x600 {
        "sll.ltype"
    } else {
        "sll.etype"
    };
    set_field(fields, key, format!("0x{protocol:04x}"));
}

impl TsharkFields for Ether {
    fn set_fields(&self, fields: &mut JsonFields) -> Result<(), String> {
        set_field(fields, "eth.src", self.src.to_string());
        set_field(fields, "eth.dst", self.dst.to_string());
        match self.ether_type.get() {
            EtherType::Length(length) => set_field(fields, "eth.len", length.to_string()),
            EtherType::Reserved(word) => {
                set_field(fields, "eth.invalid_lentype", format!("0x{word:04x}"))
            }
            kind => {
                let word = encoded_u16(&kind, "Ethernet type")?;
                set_field(fields, "eth.type", format!("0x{word:04x}"));
            }
        }
        Ok(())
    }
}

impl TsharkFields for Ipv4 {
    fn set_fields(&self, fields: &mut JsonFields) -> Result<(), String> {
        set_field(fields, "ip.version", self.version.to_string());
        set_field(fields, "ip.hdr_len", (self.ihl.get() * 4).to_string());
        set_field(
            fields,
            "ip.dsfield",
            format!("0x{:02x}", (self.dscp << 2) | self.ecn),
        );
        set_field(fields, "ip.len", self.length.get().to_string());
        set_field(fields, "ip.id", format!("0x{:04x}", self.identification));
        set_field(fields, "ip.flags", format!("0x{:02x}", self.flags));
        set_field(fields, "ip.frag_offset", self.offset.to_string());
        set_field(fields, "ip.ttl", self.ttl.to_string());
        set_field(
            fields,
            "ip.proto",
            encoded_u8(&self.protocol.get(), "IP protocol")?.to_string(),
        );
        set_field(
            fields,
            "ip.checksum",
            format!("0x{:04x}", self.checksum.get()),
        );
        set_field(fields, "ip.src", Ipv4Addr::from(self.src).to_string());
        set_field(fields, "ip.dst", Ipv4Addr::from(self.dst).to_string());
        Ok(())
    }
}

impl TsharkFields for Ipv6 {
    fn set_fields(&self, fields: &mut JsonFields) -> Result<(), String> {
        set_field(fields, "ip.version", self.version.to_string());
        set_field(fields, "ipv6.version", self.version.to_string());
        set_field(
            fields,
            "ipv6.tclass",
            format!("0x{:08x}", (u32::from(self.ds) << 2) | u32::from(self.ecn)),
        );
        set_field(fields, "ipv6.flow", format!("0x{:06x}", self.label));
        set_field(fields, "ipv6.plen", self.length.get().to_string());
        set_field(
            fields,
            "ipv6.nxt",
            encoded_u8(&self.next_header.get(), "IP protocol")?.to_string(),
        );
        set_field(fields, "ipv6.hlim", self.hop_limit.to_string());
        set_field(fields, "ipv6.src", Ipv6Addr::from(self.src).to_string());
        set_field(fields, "ipv6.dst", Ipv6Addr::from(self.dst).to_string());
        Ok(())
    }
}

impl TsharkFields for Tcp {
    fn set_fields(&self, fields: &mut JsonFields) -> Result<(), String> {
        set_field(fields, "tcp.srcport", self.sport.to_string());
        set_field(fields, "tcp.dstport", self.dport.to_string());
        set_field(fields, "tcp.seq", self.seq.to_string());
        set_field(fields, "tcp.ack", self.ack.to_string());
        set_field(fields, "tcp.hdr_len", (self.offset.get() * 4).to_string());
        let flags = encoded_u16(&self.flags, "TCP flags")? >> 4;
        set_field(fields, "tcp.flags", format!("0x{flags:04x}"));
        set_field(fields, "tcp.window_size_value", self.window.to_string());
        set_field(
            fields,
            "tcp.checksum",
            format!("0x{:04x}", self.checksum.get()),
        );
        set_field(fields, "tcp.urgent_pointer", self.urgptr.to_string());
        Ok(())
    }
}

impl TsharkFields for Udp {
    fn set_fields(&self, fields: &mut JsonFields) -> Result<(), String> {
        set_field(fields, "udp.srcport", self.sport.to_string());
        set_field(fields, "udp.dstport", self.dport.to_string());
        set_field(fields, "udp.length", self.length.get().to_string());
        set_field(
            fields,
            "udp.checksum",
            format!("0x{:04x}", self.checksum.get()),
        );
        Ok(())
    }
}

impl TsharkFields for Icmp4 {
    fn set_fields(&self, fields: &mut JsonFields) -> Result<(), String> {
        set_field(
            fields,
            "icmp.type",
            encoded_u8(&self.icmp_type, "ICMP type")?.to_string(),
        );
        set_field(fields, "icmp.code", self.code.to_string());
        set_field(
            fields,
            "icmp.checksum",
            format!("0x{:04x}", self.checksum.get()),
        );
        let timestamp = matches!(
            self.icmp_type,
            IcmpType::TimestampRequest | IcmpType::TimestampReply
        );
        if timestamp || matches!(self.icmp_type, IcmpType::EchoRequest | IcmpType::EchoReply) {
            set_field(
                fields,
                "icmp.ident",
                ((self.message >> 16) as u16).to_string(),
            );
            set_field(fields, "icmp.seq", (self.message as u16).to_string());
        }
        if timestamp {
            for (field, bytes) in [
                "icmp.originate_timestamp",
                "icmp.receive_timestamp",
                "icmp.transmit_timestamp",
            ]
            .iter()
            .zip(self.data.as_chunks::<4>().0)
            {
                set_field(fields, field, u32::from_be_bytes(*bytes).to_string());
            }
        }
        Ok(())
    }
}

pub(crate) fn set_field(fields: &mut JsonFields, name: &str, value: String) {
    fields.entry(name.to_string()).or_default().push(value);
}

fn encoded_u8<T: DekuContainerWrite>(value: &T, name: &str) -> Result<u8, String> {
    let bytes = value
        .to_bytes()
        .map_err(|error| format!("could not serialize {name}: {error:?}"))?;
    bytes
        .first()
        .copied()
        .ok_or_else(|| format!("{name} serialized to no bytes"))
}

fn encoded_u16<T: DekuContainerWrite>(value: &T, name: &str) -> Result<u16, String> {
    let bytes = value
        .to_bytes()
        .map_err(|error| format!("could not serialize {name}: {error:?}"))?;
    let bytes: [u8; 2] = bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| format!("{name} serialized to {} bytes", bytes.len()))?;
    Ok(u16::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nata::layer::tcp::TcpFlags;

    #[test]
    fn tcp_flags_match_tshark_bit_values() {
        let flags = TcpFlags {
            syn: 1,
            ack: 1,
            ..Default::default()
        };

        assert_eq!(0x0012, encoded_u16(&flags, "TCP flags").unwrap() >> 4);
    }

    #[test]
    fn repeated_fields_are_preserved() {
        let mut fields = JsonFields::new();
        set_field(&mut fields, "ip.src", "192.0.2.1".to_string());
        set_field(&mut fields, "ip.src", "192.0.2.2".to_string());

        assert_eq!(
            Some(&vec!["192.0.2.1".to_string(), "192.0.2.2".to_string()]),
            fields.get("ip.src")
        );
    }

    #[test]
    fn projects_complete_icmp_timestamp_fields_from_truncated_data() {
        let mut fields = JsonFields::new();
        let timestamp = Icmp4::new(IcmpType::TimestampReply)
            .message(0x0002_0001)
            .data([0, 0, 3, 232, 0, 0, 0, 10, 0, 0]);
        timestamp.set_fields(&mut fields).unwrap();
        assert_eq!(fields["icmp.ident"], ["2"]);
        assert_eq!(fields["icmp.seq"], ["1"]);
        assert_eq!(fields["icmp.originate_timestamp"], ["1000"]);
        assert_eq!(fields["icmp.receive_timestamp"], ["10"]);
        assert!(!fields.contains_key("icmp.transmit_timestamp"));
    }
}
