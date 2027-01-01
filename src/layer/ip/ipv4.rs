/*!
  Ipv4
*/
use crate::layer::{LayerError, Layers, PacketLayer};

use super::IpProtocol;
use crate::layer::Field;
use alloc::{string::ToString, vec, vec::Vec};
use core::{convert::TryFrom, net::Ipv4Addr};
use deku::prelude::*;

/// Ipv4 option class
#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(
    id_type = "u8",
    bits = "2",
    ctx = "endian: deku::ctx::Endian",
    endian = "endian"
)]
#[allow(missing_docs)]
pub enum Ipv4OptionClass {
    #[deku(id = "0")]
    Control,
    #[deku(id = "1")]
    Reserved1,
    #[deku(id = "2")]
    Debug,
    #[deku(id = "3")]
    Reserved2,
}

/// Ipv4 option type
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(
    id_type = "u8",
    bits = "5",
    ctx = "endian: deku::ctx::Endian",
    endian = "endian"
)]
pub enum Ipv4OptionType {
    /// End of Option List
    #[deku(id = "0")]
    EOOL,
    /// No Operation
    #[deku(id = "1")]
    NOP,
    /// Unknown
    #[deku(id_pat = "_")]
    Unknown {
        /// option type
        type_: u8,
        /// option length
        #[deku(update = "{u8::try_from(
            value.len()
            .checked_add(2)
            .ok_or_else(|| DekuError::Parse(\"overflow when updating ipv4 option length\".into()))?
        )?}")]
        length: u8,
        /// option value
        #[deku(
            count = "length.checked_sub(2).ok_or_else(|| DekuError::Parse(\"overflow when parsing ipv4 option\".into()))?",
            assert = "*length >= 2 && value.len().checked_add(2) == Some(usize::from(*length))"
        )]
        value: Vec<u8>,
    },
}

/// Ipv4 option
#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(ctx = "endian: deku::ctx::Endian", endian = "endian")]
#[allow(missing_docs)]
pub struct Ipv4Option {
    #[deku(bits = 1)]
    pub copied: u8,
    pub class: Ipv4OptionClass,
    pub option: Ipv4OptionType,
}

/**
Ipv4 Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|Version|  IHL  |    DSCP   |ECN|         Total Length          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|         Identification        |Flags|      Fragment Offset    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Time to Live |    Protocol   |         Header Checksum       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Source Address                          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Destination Address                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options                    |    Padding    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
*/
#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(endian = "big")]
pub struct Ipv4 {
    /// Version
    #[deku(bits = "4")]
    pub version: u8,
    /// Internet Header Length
    #[deku(bits = "4")]
    pub ihl: Field<u8>,
    /// Differentiated Services Code Point
    #[deku(bits = "6")]
    pub dscp: u8,
    /// Explicit Congestion Notification
    #[deku(bits = "2")]
    pub ecn: u8,
    /// Total Length
    pub length: Field<u16>,
    /// Identification
    pub identification: u16,
    /// Flags
    #[deku(bits = "3")]
    pub flags: u8,
    /// Fragment Offset
    #[deku(bits = "13")]
    pub offset: u16,
    /// Time To Live
    pub ttl: u8,
    /// Protocol
    pub protocol: Field<IpProtocol>,
    /// Header checksum
    pub checksum: Field<u16>,
    /// Source IP Address
    pub src: u32,
    /// Destination IP Address
    pub dst: u32,
    /// List of ipv4 options
    #[deku(bytes_read = "ihl.get().saturating_sub(5) * 4")]
    pub options: Vec<Ipv4Option>,
}

impl Ipv4 {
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

    /// Override the ihl field, including with zero.
    pub fn ihl(mut self, value: u8) -> Self {
        self.ihl.set(value);
        self
    }

    /// Construct an IPv4 header with the supplied addresses and packet-safe
    /// defaults for crafting.
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr) -> Self {
        Self {
            src: u32::from(src),
            dst: u32::from(dst),
            ttl: 64,
            ..Self::default()
        }
    }

    /// Return the source address as an [`Ipv4Addr`].
    pub fn src_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.src)
    }

    /// Return the destination address as an [`Ipv4Addr`].
    pub fn dst_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.dst)
    }

    /// Set the time-to-live field.
    pub fn ttl(mut self, ttl: u8) -> Self {
        self.ttl = ttl;
        self
    }

    /// Set the payload protocol field.
    pub fn protocol(mut self, protocol: IpProtocol) -> Self {
        self.protocol.set(protocol);
        self
    }

    /// Update the checksum field
    pub fn update_checksum(&mut self) -> Result<(), LayerError> {
        let mut ipv4 = PacketLayer::to_bytes(self)?;

        // Bytes 10, 11 are the checksum. Clear them and re-calculate.
        ipv4[10] = 0x00;
        ipv4[11] = 0x00;

        self.checksum.reset();
        self.checksum.resolve(super::checksum(&ipv4));

        Ok(())
    }
}

impl Default for Ipv4 {
    fn default() -> Self {
        Ipv4 {
            version: 4,
            ihl: Field::auto(5),
            ecn: 0,
            dscp: 0,
            length: Field::auto(0),
            identification: 0,
            flags: 0,
            offset: 0,
            ttl: 0,
            protocol: Field::auto(IpProtocol::default()),
            checksum: Field::auto(0x0000),
            src: 0x7F000001,
            dst: 0x7F000001,
            options: vec![],
        }
    }
}

impl PacketLayer for Ipv4 {
    fn payload_len(&self) -> Result<Option<usize>, LayerError> {
        usize::from(self.length.get())
            .checked_sub(usize::from(self.ihl.get().max(5)) * 4)
            .map(Some)
            .ok_or(LayerError::InvalidLength)
    }

    automatic_fields!(protocol, ihl, length, checksum);
    fn finalize(&mut self, _prev: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
        let header_len = self.encoded_len()?;
        let words = header_len.div_ceil(4);
        if words > 15 {
            return Err(LayerError::Finalize(
                "IPv4 header exceeds 60 bytes".to_string(),
            ));
        }
        for _ in header_len..words * 4 {
            self.options.push(Ipv4Option {
                copied: 0,
                class: Ipv4OptionClass::Control,
                option: Ipv4OptionType::EOOL,
            });
        }
        self.ihl.resolve(words as u8);
        self.length.resolve(
            u16::try_from(
                (words * 4)
                    .checked_add(next.encoded_len()?)
                    .ok_or_else(|| {
                        LayerError::Finalize(
                            "Overflow occured when calculating ipv4 length".to_string(),
                        )
                    })?,
            )
            .map_err(|_e| {
                LayerError::Finalize("Could not convert layer length to u16".to_string())
            })?,
        );

        if self.checksum.is_auto() {
            self.update_checksum()?;
        }

        Ok(())
    }

    fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError>
    where
        Self: Sized,
    {
        let ihl = input.first().ok_or(LayerError::Incomplete(1))? & 0x0f;
        if ihl < 5 {
            return Err(LayerError::InvalidLength);
        }
        let header_len = usize::from(ihl) * 4;
        let (header, payload) = input
            .split_at_checked(header_len)
            .ok_or_else(|| LayerError::Incomplete(header_len - input.len()))?;
        Ok((payload, Ipv4::try_from(header)?))
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        Ok(DekuContainerWrite::to_bytes(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::LayerOwned;
    use crate::layer::{LayerError, PacketLayer};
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
            &hex!("4500004b0f490000801163a591fea0ed91fd02cb"),
            Ipv4 {
                version: 4,
                ihl: Field::captured(5),
                ecn: 0,
                dscp: 0,
                length: Field::captured(75),
                identification: 0x0f49,
                flags: 0,
                offset: 0,
                ttl: 128,
                protocol: Field::captured(IpProtocol::UDP),
                checksum: Field::captured(0x63a5),
                src: 0x91FEA0ED,
                dst: 0x91FD02CB,
                options: vec![],
            },
        ),

        case::with_option(
            &hex!("4f00007c000040004001fd307f0000017f00000186280000000101220001ae0000000000000000000000000000000000000000000000000000000001"),
            Ipv4 {
                version: 4,
                ihl: Field::captured(15),
                ecn: 0,
                dscp: 0,
                length: Field::captured(124),
                identification: 0,
                flags: 2,
                offset: 0,
                ttl: 64,
                protocol: Field::captured(IpProtocol::ICMP),
                checksum: Field::captured(0xfd30),
                src: 0x7F000001,
                dst: 0x7F000001,
                options: vec![
                    Ipv4Option {
                        copied: 1,
                        class: Ipv4OptionClass::Control,
                        option: Ipv4OptionType::Unknown { type_: 6, length: 40, value: vec![0, 0, 0, 1, 1, 34, 0, 1, 174, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] }
                    }
                ],
            },
        ),
    )]
    fn test_ipv4_rw(input: &[u8], expected: Ipv4) {
        let ret_read = Ipv4::try_from(input).unwrap();
        assert_eq!(expected, ret_read);

        let ret_write = PacketLayer::to_bytes(&ret_read).unwrap();
        assert_eq!(input.to_vec(), ret_write);
    }

    #[test]
    fn test_ipv4_default() {
        assert_eq!(
            Ipv4 {
                version: 4,
                ihl: Field::auto(5),
                ecn: 0,
                dscp: 0,
                length: Field::auto(0),
                identification: 0,
                flags: 0,
                offset: 0,
                ttl: 0,
                protocol: Field::auto(IpProtocol::TCP),
                checksum: Field::auto(0x0000),
                src: 0x7F000001,
                dst: 0x7F000001,
                options: vec![],
            },
            Ipv4::default()
        );
    }

    #[test]
    fn test_ipv4_checksum_update() {
        let expected_checksum = 0x9010;

        let mut ipv4 =
            Ipv4::try_from(hex!("450002070f4540008006 AABB 91fea0ed41d0e4df").as_ref()).unwrap();

        // Update the checksum
        ipv4.update_checksum().unwrap();

        assert_eq!(expected_checksum, ipv4.checksum.get());
    }

    #[test]
    fn test_ipv4_finalize_checksum() {
        let expected_checksum = 0x9203;

        let mut ipv4 =
            Ipv4::try_from(hex!("450002070f4540008006 AABB 91fea0ed41d0e4df").as_ref()).unwrap();

        ipv4.enable_auto_fields();
        ipv4.finalize(Layers(&[]), Layers(&[])).unwrap();

        assert_eq!(expected_checksum, ipv4.checksum.get());
    }

    #[rstest(expected_length, layers,
        case::none(20, &[]),
        case::empty(20, &[Layer0::boxed()]),
        case::empty(120, &[Layer100::boxed()]),
        case::empty(220, &[Layer100::boxed(), Layer0::boxed(), Layer100::boxed()]),
    )]
    fn test_ipv4_finalize_length(expected_length: u16, layers: &[LayerOwned]) {
        let mut ipv4 = Ipv4::default();

        // Finalize should update the length
        ipv4.finalize(Layers(&[]), Layers(layers)).unwrap();
        assert_ne!(0, ipv4.length.get());

        assert_eq!(expected_length, ipv4.length.get());
    }

    #[test]
    fn test_ipv4_finalize() {
        let mut ipv4 = Ipv4::default();
        assert_eq!(0, ipv4.checksum.get());
        assert_eq!(0, ipv4.length.get());

        ipv4.finalize(Layers(&[Layer100::boxed()]), Layers(&[Layer100::boxed()]))
            .unwrap();

        // Only these fields should change during a finalize
        let expected_ipv4 = Ipv4 {
            ihl: Field::computed(5),
            checksum: Field::computed(0xBC7E),
            length: Field::computed(120),
            ..Default::default()
        };
        assert_eq!(expected_ipv4, ipv4);
    }
}
