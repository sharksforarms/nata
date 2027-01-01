//! IPv6 Hop-by-Hop Options headers carrying the RFC 2675 Jumbo Payload option.
use super::{IpProtocol, Ipv6};
use crate::layer::{Field, LayerError, Layers, PacketLayer};
use alloc::{string::ToString, vec::Vec};
use core::convert::TryFrom;

/// A captured Hop-by-Hop Options header containing one Jumbo Payload option.
/// All options and their original ordering and padding are retained.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6JumboHopByHop {
    bytes: Vec<u8>,
    jumbo_position: usize,
    jumbo_payload_length: Field<u32>,
}

impl Ipv6JumboHopByHop {
    /// The protocol immediately after this extension header.
    pub fn next_header(&self) -> u8 {
        self.bytes[0]
    }

    /// Entire Hop-by-Hop Options header, including the Next Header field.
    pub fn header_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// IPv6 payload length advertised by the Jumbo Payload option.
    pub fn jumbo_payload_length(&self) -> u32 {
        self.jumbo_payload_length.get()
    }

    /// Declared number of octets following this extension header.
    pub fn upper_layer_length(&self) -> u32 {
        // The header is at most 2048 octets and the jumbo length exceeds 65535.
        self.jumbo_payload_length() - self.bytes.len() as u32
    }

    pub(crate) fn is_aligned(&self) -> bool {
        // RFC 2675 places the option type at 4n + 2, so its value starts at 4n.
        self.jumbo_position % 4 == 0
    }

    // Inspect only the extension's declared bytes, without allocating the
    // advertised payload. Offsets are relative to the start of this header.
    fn inspect(input: &[u8]) -> Result<(&[u8], usize, u32), LayerError> {
        let units = input
            .get(1)
            .ok_or(LayerError::Incomplete(2_usize.saturating_sub(input.len())))?;
        let len = (usize::from(*units) + 1) * 8;
        let header = input
            .get(..len)
            .ok_or(LayerError::Incomplete(len.saturating_sub(input.len())))?;
        let mut jumbo = None;
        let mut pos = 2;
        while pos < len {
            let kind = header[pos];
            if kind == 0 {
                // Pad1
                pos += 1;
                continue;
            }
            let size = *header.get(pos + 1).ok_or(LayerError::InvalidLength)?;
            let end = pos + 2 + usize::from(size);
            let value = header.get(pos + 2..end).ok_or(LayerError::InvalidLength)?;
            if kind == 0xc2 {
                let &[a, b, c, d] = value else {
                    return Err(LayerError::InvalidLength);
                };
                let length = u32::from_be_bytes([a, b, c, d]);
                if length <= u32::from(u16::MAX) || jumbo.is_some() {
                    return Err(LayerError::Parse(
                        "invalid IPv6 Jumbo Payload option".to_string(),
                    ));
                }
                if header[0] == 44 {
                    return Err(LayerError::Parse("fragmented IPv6 jumbogram".to_string()));
                }
                jumbo = Some((pos + 2, length));
            }
            pos = end;
        }
        let (position, length) = jumbo
            .ok_or_else(|| LayerError::Parse("missing IPv6 Jumbo Payload option".to_string()))?;
        Ok((header, position, length))
    }

    /// Look ahead within the enclosing packet before applying the IPv6 payload bound.
    pub(crate) fn payload_bound(ip: &Ipv6, remaining: &[u8]) -> Result<usize, LayerError> {
        let len = usize::from(ip.length.get());
        if ip.next_header.get() != IpProtocol::HOPOPT || remaining.is_empty() {
            return Ok(len);
        }
        if len != 0 {
            // Non-jumbo Hop-by-Hop payloads remain opaque. A Jumbo Payload
            // option may never override a nonzero IPv6 length.
            if Self::inspect(&remaining[..len.min(remaining.len())]).is_ok() {
                return Err(LayerError::Parse(
                    "Jumbo Payload option with nonzero IPv6 length".to_string(),
                ));
            }
            return Ok(len);
        }
        let (_, _, length) = Self::inspect(remaining)?;
        Ok(length as usize)
    }

    pub(crate) fn udp_parent(prev: Layers<'_>) -> Option<(&Ipv6, &Self)> {
        let mut layers = prev.iter().rev();
        let jumbo = layers.next()?.as_any().downcast_ref::<Self>()?;
        let ip = layers.next()?.as_any().downcast_ref::<Ipv6>()?;
        (ip.length.get() == 0
            && ip.next_header.get() == IpProtocol::HOPOPT
            && jumbo.next_header() == 17)
            .then_some((ip, jumbo))
    }
}

impl PacketLayer for Ipv6JumboHopByHop {
    fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError> {
        let (header, jumbo_position, length) = Self::inspect(input)?;
        Ok((
            &input[header.len()..],
            Self {
                bytes: header.to_vec(),
                jumbo_position,
                jumbo_payload_length: Field::captured(length),
            },
        ))
    }

    automatic_fields!(jumbo_payload_length);

    fn finalize(&mut self, _prev: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
        if self.jumbo_payload_length.is_auto() {
            let total = next
                .encoded_len()?
                .checked_add(self.bytes.len())
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > u32::from(u16::MAX))
                .ok_or_else(|| {
                    LayerError::Finalize("IPv6 jumbo payload length out of range".to_string())
                })?;
            self.jumbo_payload_length.resolve(total);
            self.bytes[self.jumbo_position..self.jumbo_position + 4]
                .copy_from_slice(&total.to_be_bytes());
        }
        Ok(())
    }

    fn encoded_len(&self) -> Result<usize, LayerError> {
        Ok(self.bytes.len())
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        Ok(self.bytes.clone())
    }

    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<(), LayerError> {
        buffer.extend_from_slice(&self.bytes);
        Ok(())
    }
}
