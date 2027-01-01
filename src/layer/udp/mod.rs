/*!
UDP layer
*/

use crate::layer::ip::{IpProtocol, Ipv4, Ipv6, Ipv6JumboHopByHop};
use crate::layer::Field;
use crate::layer::{LayerError, Layers, PacketLayer};
use alloc::{format, string::ToString, vec::Vec};
use core::convert::TryFrom;
use deku::prelude::*;

mod surplus;
pub use surplus::UdpSurplus;

/**
UDP Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|            Length             |            Checksum           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
*/
#[derive(Debug, Default, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(endian = "big")]
pub struct Udp {
    /// Source Port
    pub sport: u16,
    /// Destination Port
    pub dport: u16,
    /// Length of UDP header and payload
    pub length: Field<u16>,
    /// Checksum
    pub checksum: Field<u16>,
}

impl Udp {
    const HEADER_LEN: usize = 8;

    pub(crate) fn effective_length(&self, prev: Layers<'_>) -> Result<u32, LayerError> {
        if self.length.get() == 0 {
            if let Some((_, jumbo)) = Ipv6JumboHopByHop::udp_parent(prev) {
                let length = jumbo.upper_layer_length();
                if length > u32::from(u16::MAX) {
                    return Ok(length);
                }
            }
        }
        let length = u32::from(self.length.get());
        if length < Self::HEADER_LEN as u32 {
            return Err(LayerError::InvalidLength);
        }
        Ok(length)
    }

    pub(crate) fn contextual_payload_len(
        &self,
        prev: Layers<'_>,
    ) -> Result<Option<usize>, LayerError> {
        Ok(Some(
            self.effective_length(prev)? as usize - Self::HEADER_LEN,
        ))
    }

    /// Override the checksum field, including with zero.
    pub fn checksum(mut self, value: u16) -> Self {
        self.checksum.set(value);
        self
    }

    /// Override the length field, including with zero.
    pub fn length(mut self, value: u16) -> Self {
        self.length.set(value);
        self
    }

    /// Construct a UDP header with the supplied ports.
    pub fn new(sport: u16, dport: u16) -> Self {
        Self {
            sport,
            dport,
            ..Self::default()
        }
    }

    /// Set the source port.
    pub fn sport(mut self, sport: u16) -> Self {
        self.sport = sport;
        self
    }

    /// Set the destination port.
    pub fn dport(mut self, dport: u16) -> Self {
        self.dport = dport;
        self
    }
}

/// Ipv6 pseudo header used in udp checksum calculation
#[derive(Debug, PartialEq, Clone, DekuWrite)]
#[deku(endian = "big")]
struct Ipv6PseudoHeader {
    src: u128,
    dst: u128,
    length: u32,
    zeros: [u8; 3],
    next_header: IpProtocol,
}

impl Ipv6PseudoHeader {
    fn new(ipv6: &Ipv6, udp_length: u32) -> Self {
        Ipv6PseudoHeader {
            src: ipv6.src,
            dst: ipv6.dst,
            length: udp_length,
            zeros: [0; 3],
            next_header: ipv6.next_header.get(),
        }
    }
}

/// Ipv4 pseudo header used in udp checksum calculation
#[derive(Debug, PartialEq, Clone, DekuWrite)]
#[deku(endian = "big")]
struct Ipv4PseudoHeader {
    src: u32,
    dst: u32,
    zeros: u8,
    protocol: IpProtocol,
    length: u16,
}

impl Ipv4PseudoHeader {
    fn new(ipv4: &Ipv4, udp_length: u16) -> Self {
        Ipv4PseudoHeader {
            src: ipv4.src,
            dst: ipv4.dst,
            zeros: 0,
            protocol: ipv4.protocol.get(),
            length: udp_length,
        }
    }
}

impl PacketLayer for Udp {
    fn payload_len(&self) -> Result<Option<usize>, LayerError> {
        self.contextual_payload_len(Layers(&[]))
    }

    automatic_fields!(length, checksum);
    fn finalize(&mut self, prev: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
        let udp_payload = next.to_bytes()?;

        // length of udp header + udp_payload
        let udp_length = Self::HEADER_LEN
            .checked_add(udp_payload.len())
            .ok_or_else(|| LayerError::Finalize("UDP length overflow".to_string()))?;

        let jumbo_parent = Ipv6JumboHopByHop::udp_parent(prev);
        let wire_length = match u16::try_from(udp_length) {
            Ok(length) => length,
            Err(_) if jumbo_parent.is_some() => 0,
            Err(_) => {
                return Err(LayerError::Finalize(format!(
                    "Invalid Udp length {} > {}",
                    udp_length,
                    u16::MAX
                )))
            }
        };
        self.length.resolve(wire_length);

        // Update the udp checksum
        if let Some(prev_layer) = prev.last() {
            let ip_pseudo_header = if let Some(ipv4) = prev_layer.as_any().downcast_ref::<Ipv4>() {
                Some(Ipv4PseudoHeader::new(ipv4, self.length.get()).to_bytes()?)
            } else if let Some((ipv6, _)) = jumbo_parent {
                let length = u32::try_from(udp_length).map_err(|_| LayerError::InvalidLength)?;
                let mut pseudo = Ipv6PseudoHeader::new(ipv6, length);
                pseudo.next_header = IpProtocol::UDP;
                Some(pseudo.to_bytes()?)
            } else if let Some(ipv6) = prev_layer.as_any().downcast_ref::<Ipv6>() {
                Some(Ipv6PseudoHeader::new(ipv6, u32::from(self.length.get())).to_bytes()?)
            } else {
                None
            };

            if let Some(ip_pseudo_header) = ip_pseudo_header {
                let mut data = ip_pseudo_header;
                if !self.checksum.is_auto() {
                    return Ok(());
                }
                self.checksum.resolve(0);
                data.extend(PacketLayer::to_bytes(self)?);
                data.extend(udp_payload);

                self.checksum.resolve(match super::ip::checksum(&data) {
                    0 => 0xffff, // Zero on the wire means the checksum was omitted.
                    checksum => checksum,
                });
            }
        }

        Ok(())
    }

    fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError>
    where
        Self: Sized,
    {
        let ((rest, bit_offset), udp) = Udp::from_bytes((input, 0))?;
        debug_assert_eq!(0, bit_offset);
        Ok((rest, udp))
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        Ok(DekuContainerWrite::to_bytes(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::ip::{Ipv4, Ipv6};
    use crate::layer::LayerOwned;
    use crate::layer::PacketLayer;
    use alloc::boxed::Box;
    use hexlit::hex;
    use rstest::*;
    use std::convert::TryFrom;

    macro_rules! declare_test_layer {
        ($name:ident, $size:tt) => {
            #[derive(Debug, Default, Clone)]
            struct $name {}
            #[allow(dead_code)]
            impl $name {
                fn new() -> Self {
                    Self {}
                }
                fn boxed() -> Box<dyn PacketLayer> {
                    Box::new(Self {})
                }
            }
            impl PacketLayer for $name {
                fn finalize(
                    &mut self,
                    _prev: Layers<'_>,
                    _next: Layers<'_>,
                ) -> Result<(), LayerError> {
                    unimplemented!()
                }

                fn parse(_input: &[u8]) -> Result<(&[u8], Self), LayerError>
                where
                    Self: Sized,
                {
                    unimplemented!()
                }

                fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
                    Ok([0u8; $size].to_vec())
                }
            }
        };
    }

    declare_test_layer!(Layer0, 0);
    declare_test_layer!(Layer100, 100);

    #[rstest(input, expected,
        case(
            &hex!("ff02ff35002907a9"),
            Udp {
                sport: 65282,
                dport: 65333,
                length: Field::captured(41),
                checksum: Field::captured(0x07a9),
            },
        ),
    )]
    fn test_udp_rw(input: &[u8], expected: Udp) {
        let ret_read = Udp::try_from(input).unwrap();
        assert_eq!(expected, ret_read);

        let ret_write = PacketLayer::to_bytes(&ret_read).unwrap();
        assert_eq!(input.to_vec(), ret_write);
    }

    #[test]
    fn test_udp_default() {
        assert_eq!(
            Udp {
                sport: 0,
                dport: 0,
                length: Field::auto(0),
                checksum: Field::auto(0),
            },
            Udp::default()
        )
    }

    #[test]
    fn test_udp_finalize_checksum_v4() {
        let expected_checksum = 0x0057;

        let ipv4 = Box::new(Ipv4::default());

        let mut udp = Udp::default();

        udp.finalize(
            Layers(&[ipv4]),
            Layers(&[Layer100::boxed(), Layer0::boxed(), Layer100::boxed()]),
        )
        .unwrap();

        assert_eq!(expected_checksum, udp.checksum.get());
    }

    #[test]
    fn test_udp_finalize_checksum_v6() {
        let expected_checksum = 0x0023;

        let ipv6 = Box::new(Ipv6::default());

        let mut udp = Udp::default();

        udp.finalize(
            Layers(&[ipv6]),
            Layers(&[Layer100::boxed(), Layer0::boxed(), Layer100::boxed()]),
        )
        .unwrap();

        assert_eq!(expected_checksum, udp.checksum.get());
    }

    #[rstest(expected_length, layers,
        case::none(8, &[]),
        case::empty(8, &[Layer0::boxed()]),
        case::empty(108, &[Layer100::boxed()]),
        case::empty(208, &[Layer100::boxed(), Layer0::boxed(), Layer100::boxed()]),
    )]
    fn test_ipv4_finalize_length(expected_length: u16, layers: &[LayerOwned]) {
        let mut udp = Udp::default();

        // Finalize should update the length
        udp.finalize(Layers(&[]), Layers(layers)).unwrap();
        assert_ne!(0, udp.length.get());

        assert_eq!(expected_length, udp.length.get());
    }

    #[test]
    fn test_udp_finalize() {
        let mut udp = Udp::default();
        assert_eq!(0, udp.checksum.get());
        assert_eq!(0, udp.length.get());

        let ipv4 = Box::new(Ipv4::default());
        udp.finalize(Layers(&[ipv4]), Layers(&[Layer100::boxed()]))
            .unwrap();

        // Only these fields should change during a finalize
        let expected_udp = Udp {
            checksum: Field::computed(0x011F),
            length: Field::computed(108),
            ..Default::default()
        };

        assert_eq!(expected_udp, udp);
    }
}
