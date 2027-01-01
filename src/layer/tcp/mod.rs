/*!
TCP layer
*/
use crate::layer::ip::{IpProtocol, Ipv4, Ipv6};
use crate::layer::Field;
use crate::layer::{LayerError, Layers, PacketLayer};
use alloc::{string::ToString, vec::Vec};
use core::convert::TryFrom;
use deku::prelude::*;

mod options;
pub use options::{SAckData, TcpOption, TimestampData};

#[derive(Debug, Default, Clone, PartialEq, DekuRead, DekuWrite)]
#[deku(
    endian = "endian",
    ctx = "endian: deku::ctx::Endian",
    ctx_default = "deku::ctx::Endian::Big"
)]
#[allow(missing_docs)]
pub struct TcpFlags {
    #[deku(bits = "3")]
    pub reserved: u8,
    #[deku(bits = "1")]
    pub nonce: u8,
    /// Congestion Window Reduced (CWR)
    #[deku(bits = "1")]
    pub crw: u8,
    /// ECN-Echo
    #[deku(bits = "1")]
    pub ecn: u8,
    #[deku(bits = "1")]
    pub urgent: u8,
    #[deku(bits = "1")]
    pub ack: u8,
    #[deku(bits = "1")]
    pub push: u8,
    #[deku(bits = "1")]
    pub reset: u8,
    #[deku(bits = "1")]
    pub syn: u8,
    #[deku(bits = "1")]
    pub fin: u8,
}

impl core::fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}{}{}{}{}",
            if self.syn == 1 { "S" } else { "" },
            if self.push == 1 { "P" } else { "" },
            if self.ack == 1 { "A" } else { "" },
            if self.fin == 1 { "F" } else { "" },
            if self.reset == 1 { "R" } else { "" },
        )
    }
}

impl TcpFlags {
    /// Construct flags with all bits cleared.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the SYN flag.
    pub fn syn(mut self) -> Self {
        self.syn = 1;
        self
    }

    /// Set the ACK flag.
    pub fn ack(mut self) -> Self {
        self.ack = 1;
        self
    }

    /// Set the PSH flag.
    pub fn push(mut self) -> Self {
        self.push = 1;
        self
    }

    /// Set the FIN flag.
    pub fn fin(mut self) -> Self {
        self.fin = 1;
        self
    }

    /// Set the RST flag.
    pub fn reset(mut self) -> Self {
        self.reset = 1;
        self
    }

    /// Construct SYN+ACK flags.
    pub fn syn_ack() -> Self {
        Self::new().syn().ack()
    }
}

/**
TCP Header

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          Source Port          |       Destination Port        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        Sequence Number                        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Acknowledgment Number                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Data |           |U|A|P|R|S|F|                               |
| Offset| Reserved  |R|C|S|S|Y|I|            Window             |
|       |           |G|K|H|T|N|N|                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|           Checksum            |         Urgent Pointer        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Options                    |    Padding    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                             data                              |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
*/
#[derive(Debug, PartialEq, Clone)]
#[allow(missing_docs)]
pub struct Tcp {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    /// size of tcp header in 32-bit words
    pub offset: Field<u8>,
    pub flags: TcpFlags,
    pub window: u16,
    pub checksum: Field<u16>,
    pub urgptr: u16,
    pub options: Vec<TcpOption>,
    /// Opaque option bytes beginning with the captured EOL marker.
    /// These bytes are preserved after editable options during encoding.
    pub option_padding: Vec<u8>,
}

#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(endian = "big")]
struct TcpHeader {
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    #[deku(bits = "4")]
    offset: Field<u8>,
    flags: TcpFlags,
    window: u16,
    checksum: Field<u16>,
    urgptr: u16,
}

impl Default for Tcp {
    fn default() -> Self {
        Tcp {
            sport: 0,
            dport: 0,
            seq: 0,
            ack: 0,
            offset: Field::auto(5),
            flags: TcpFlags::default(),
            window: 0,
            checksum: Field::auto(0),
            urgptr: 0,
            options: Vec::new(),
            option_padding: Vec::new(),
        }
    }
}

impl Tcp {
    fn fixed_header(&self) -> TcpHeader {
        TcpHeader {
            sport: self.sport,
            dport: self.dport,
            seq: self.seq,
            ack: self.ack,
            offset: self.offset,
            flags: self.flags.clone(),
            window: self.window,
            checksum: self.checksum,
            urgptr: self.urgptr,
        }
    }

    fn from_header(header: TcpHeader) -> Self {
        Self {
            sport: header.sport,
            dport: header.dport,
            seq: header.seq,
            ack: header.ack,
            offset: header.offset,
            flags: header.flags,
            window: header.window,
            checksum: header.checksum,
            urgptr: header.urgptr,
            options: Vec::new(),
            option_padding: Vec::new(),
        }
    }

    /// Override the checksum field, including with zero.
    pub fn checksum(mut self, value: u16) -> Self {
        self.checksum.set(value);
        self
    }

    /// Override the offset field, including with zero.
    pub fn offset(mut self, value: u8) -> Self {
        self.offset.set(value);
        self
    }

    /// Construct a TCP header with the supplied ports.
    pub fn new(sport: u16, dport: u16) -> Self {
        Self {
            sport,
            dport,
            window: 65_535,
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

    /// Set the sequence number.
    pub fn seq(mut self, seq: u32) -> Self {
        self.seq = seq;
        self
    }

    /// Set the acknowledgment number.
    pub fn ack(mut self, ack: u32) -> Self {
        self.ack = ack;
        self
    }

    /// Set the TCP flags.
    pub fn flags(mut self, flags: TcpFlags) -> Self {
        self.flags = flags;
        self
    }

    /// Set the receive window.
    pub fn window(mut self, window: u16) -> Self {
        self.window = window;
        self
    }
}

/// Ipv6 pseudo header used in tcp checksum calculation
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
    fn new(ipv6: &Ipv6, tcp_length: u32) -> Self {
        Ipv6PseudoHeader {
            src: ipv6.src,
            dst: ipv6.dst,
            length: tcp_length,
            zeros: [0; 3],
            next_header: ipv6.next_header.get(),
        }
    }
}

/// Ipv4 pseudo header used in tcp checksum calculation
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
    fn new(ipv4: &Ipv4, tcp_length: u16) -> Self {
        Ipv4PseudoHeader {
            src: ipv4.src,
            dst: ipv4.dst,
            zeros: 0,
            protocol: ipv4.protocol.get(),
            length: tcp_length,
        }
    }
}

impl PacketLayer for Tcp {
    automatic_fields!(offset, checksum);
    fn finalize(&mut self, prev: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
        // Captured zero bytes after EOL are alignment padding. Let automatic
        // offset calculation regenerate up to three of them after edits.
        if self.offset.is_auto()
            && self.option_padding.len() <= 3
            && self.option_padding.iter().all(|byte| *byte == 0)
        {
            self.option_padding.clear();
        }
        let tcp_header = {
            let data = PacketLayer::to_bytes(self)?; // TODO: We could verify options length instead

            // align tcp header to 32-bit boundary for offset calculation
            let words = data.len().div_ceil(4);
            if words > 15 {
                return Err(LayerError::Finalize(
                    "TCP header exceeds 60 bytes".to_string(),
                ));
            }
            self.offset.resolve(words as u8);
            let mut data = PacketLayer::to_bytes(self)?;

            // Clear checksum bytes for calculation
            data[16] = 0x00;
            data[17] = 0x00;

            data
        };
        let tcp_header_len = tcp_header.len();

        // Update the tcp checksum
        if let Some(prev_layer) = prev.last() {
            let tcp_payload = next.to_bytes()?;

            // length of tcp header + tcp_payload
            let tcp_length = tcp_header_len
                .checked_add(tcp_payload.len())
                .ok_or_else(|| {
                    LayerError::Finalize(
                        "Overflow occured when calculating length for tcp (v4) checksum"
                            .to_string(),
                    )
                })?;

            let ip_pseudo_header = if let Some(ipv4) = prev_layer.as_any().downcast_ref::<Ipv4>() {
                Some(
                    Ipv4PseudoHeader::new(
                        ipv4,
                        u16::try_from(tcp_length).map_err(|_e| {
                            LayerError::Finalize("Failed to convert tcp_length to u16".to_string())
                        })?,
                    )
                    .to_bytes()?,
                )
            } else if let Some(ipv6) = prev_layer.as_any().downcast_ref::<Ipv6>() {
                Some(
                    Ipv6PseudoHeader::new(
                        ipv6,
                        u32::try_from(tcp_length).map_err(|_e| {
                            LayerError::Finalize("Failed to convert tcp_length to u32".to_string())
                        })?,
                    )
                    .to_bytes()?,
                )
            } else {
                None
            };

            if let Some(ip_pseudo_header) = ip_pseudo_header {
                let mut data = ip_pseudo_header;
                data.extend(tcp_header);
                data.extend(tcp_payload);

                self.checksum.resolve(super::ip::checksum(&data));
            }
        }

        Ok(())
    }

    fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError>
    where
        Self: Sized,
    {
        // Keep malformed option lengths from reading through the data offset.
        let words = input
            .get(12)
            .ok_or_else(|| LayerError::Incomplete(20 - input.len()))?
            >> 4;
        let header_len = usize::from(words) * 4;
        if header_len < 20 {
            return Err(LayerError::InvalidLength);
        }
        let (header, payload) = input
            .split_at_checked(header_len)
            .ok_or_else(|| LayerError::Incomplete(header_len - input.len()))?;
        let fixed_bytes = header
            .get(..20)
            .ok_or_else(|| LayerError::Incomplete(20 - header.len()))?;
        let ((_, bit_offset), fixed) = TcpHeader::from_bytes((fixed_bytes, 0))?;
        debug_assert_eq!(bit_offset, 0);
        let mut tcp = Tcp::from_header(fixed);
        let mut option_bytes = &header[20..];
        while !option_bytes.is_empty() {
            let ((remaining, bit_offset), option) = TcpOption::from_bytes((option_bytes, 0))?;
            debug_assert_eq!(bit_offset, 0);
            if matches!(option, TcpOption::EOL) {
                tcp.option_padding = option_bytes.to_vec();
                break;
            }
            if remaining.len() >= option_bytes.len() {
                return Err(LayerError::Parse(
                    "TCP option parser made no progress".into(),
                ));
            }
            tcp.options.push(option);
            option_bytes = remaining;
        }
        Ok((payload, tcp))
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        if self
            .options
            .iter()
            .position(|option| matches!(option, TcpOption::EOL))
            .is_some_and(|index| index + 1 != self.options.len())
        {
            return Err(LayerError::Finalize(
                "TCP options cannot follow an end-of-list option".to_string(),
            ));
        }
        if !self.option_padding.is_empty() && self.option_padding[0] != 0 {
            return Err(LayerError::Finalize(
                "TCP option padding must begin with an end-of-list option".to_string(),
            ));
        }
        let mut bytes = DekuContainerWrite::to_bytes(&self.fixed_header())?;
        for option in &self.options {
            bytes.extend(DekuContainerWrite::to_bytes(option)?);
        }
        bytes.extend_from_slice(&self.option_padding);
        let option_len = bytes.len() - 20;
        let alignment = (4 - option_len % 4) % 4;
        bytes.resize(bytes.len() + alignment, 0);
        if bytes.len() > 60 {
            return Err(LayerError::Finalize(
                "TCP header exceeds 60 bytes".to_string(),
            ));
        }
        Ok(bytes)
    }
}

impl TryFrom<&[u8]> for Tcp {
    type Error = LayerError;

    fn try_from(input: &[u8]) -> Result<Self, Self::Error> {
        let (remaining, tcp) = Tcp::parse(input)?;
        if !remaining.is_empty() {
            return Err(LayerError::Parse(
                "trailing bytes after TCP header".to_string(),
            ));
        }
        Ok(tcp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            &hex!("0d2c005038affe14114c618c501825bca9580000"),
            Tcp {
                sport: 3372,
                dport: 80,
                seq: 951057940,
                ack: 290218380,
                offset: Field::captured(5),
                flags: TcpFlags { ack: 1, push: 1, ..TcpFlags::default()},
                window: 9660,
                checksum: Field::captured(0xa958),
                urgptr: 0,
                options: Vec::new(),
                option_padding: Vec::new(),
            },
        ),
        case(
            &hex!("c213005086eebc64e4d6bb98b01000c49afc00000101080ad3845879407337de0101050ae4d6c0f0e4d6cba0"),
            Tcp {
                sport: 49683,
                dport: 80,
                seq: 2263792740,
                ack: 3839277976,
                offset: Field::captured(11),
                flags: TcpFlags { ack: 1, ..TcpFlags::default()},
                window: 196,
                checksum: Field::captured(0x9afc),
                urgptr: 0,
                options: vec![
                    TcpOption::NOP, TcpOption::NOP,
                    TcpOption::Timestamp {
                        length: 10,
                        value: TimestampData {
                            start: 3548665977,
                            end: 1081292766
                        }
                    },
                    TcpOption::NOP, TcpOption::NOP,
                    TcpOption::SAck {
                        length: 10,
                        value: vec![SAckData { begin: 3839279344, end: 3839282080 }]
                    },
                ]
                ,
                option_padding: Vec::new(),
            },
        ),
        #[should_panic(expected = "InvalidLength")]
        case(
            &hex!("0d2c005038affe14114c618c101825bca9580000"),
            Tcp::default(),
        ),
        #[should_panic(expected = "Incomplete(40)")]
        case(
            &hex!("ffffffffffffffffffffffffffffffffffffffff"),
            Tcp::default(),
        )
    )]
    fn test_tcp_rw(input: &[u8], expected: Tcp) {
        let ret_read = Tcp::try_from(input).unwrap();
        assert_eq!(expected, ret_read);

        let ret_write = PacketLayer::to_bytes(&ret_read).unwrap();
        assert_eq!(input.to_vec(), ret_write);
    }

    #[test]
    fn unknown_option_cannot_extend_past_tcp_header() {
        let mut bytes = hex!("0d2c005038affe14114c618c600225bca95800002204abcddeadbeef");
        let (payload, tcp) = Tcp::parse(&bytes).unwrap();
        assert_eq!(payload, &bytes[24..]);
        assert_eq!(PacketLayer::to_bytes(&tcp).unwrap(), bytes[..24]);
        bytes[21] = 8;
        assert!(Tcp::parse(&bytes).is_err());
    }

    #[test]
    fn tcp_try_from_rejects_trailing_payload_bytes() {
        let bytes = hex!("0000000000000000000000005000000000000000aabb");
        assert!(Tcp::try_from(&bytes[..]).is_err());
        let (remaining, _) = Tcp::parse(&bytes).unwrap();
        assert_eq!(remaining, &hex!("aabb")[..]);
    }

    #[test]
    fn tcp_option_padding_must_begin_with_eol() {
        let tcp = Tcp {
            option_padding: vec![0x02, 0x04, 0x05, 0xb4],
            ..Tcp::default()
        };
        assert!(tcp.to_bytes().is_err());
    }

    #[test]
    fn semantic_options_cannot_follow_explicit_eol() {
        let tcp = Tcp {
            options: vec![TcpOption::EOL, TcpOption::NOP],
            ..Tcp::default()
        };
        assert!(tcp.to_bytes().is_err());
    }

    #[test]
    fn tcp_captured_zero_padding_resizes_after_options_are_edited() {
        let mut bytes = [0u8; 60];
        bytes[12] = 0xf0;
        bytes[20..59].fill(1); // 39 NOP options
        bytes[59] = 0; // EOL
        let mut tcp = Tcp::try_from(&bytes[..]).unwrap();
        assert_eq!(tcp.options.len(), 39);
        assert_eq!(tcp.option_padding, vec![0]);
        tcp.offset.reset();
        tcp.options.push(TcpOption::NOP);
        tcp.finalize(Layers(&[]), Layers(&[])).unwrap();
        assert_eq!(tcp.offset.get(), 15);
        assert_eq!(tcp.to_bytes().unwrap().len(), 60);
    }

    #[test]
    fn test_tcp_default() {
        assert_eq!(
            Tcp {
                sport: 0,
                dport: 0,
                seq: 0,
                ack: 0,
                offset: Field::auto(5),
                flags: TcpFlags::default(),
                window: 0,
                checksum: Field::auto(0),
                urgptr: 0,
                options: Vec::new(),
                option_padding: Vec::new(),
            },
            Tcp::default()
        )
    }

    #[test]
    fn test_tcp_finalize_offset() {
        let mut tcp = Tcp::default();
        assert_eq!(5, tcp.offset.get());
        tcp.finalize(Layers(&[]), Layers(&[])).unwrap();
        assert_eq!(5, tcp.offset.get());

        // Extend the tcp options by 32 bits
        tcp.options.push(TcpOption::NOP);
        tcp.options.push(TcpOption::NOP);
        tcp.options.push(TcpOption::NOP);
        tcp.options.push(TcpOption::NOP);

        tcp.finalize(Layers(&[]), Layers(&[])).unwrap();
        assert_eq!(6, tcp.offset.get());
    }

    #[test]
    fn test_tcp_finalize_offset_unaligned() {
        let mut tcp = Tcp::default();
        assert!(tcp.options.is_empty());

        // Already aligned
        tcp.finalize(Layers(&[]), Layers(&[])).unwrap();
        assert!(tcp.options.is_empty());

        // Extend the tcp options to be unaligned
        tcp.options.push(TcpOption::NOP);
        tcp.options.push(TcpOption::NOP);
        assert_eq!(vec![TcpOption::NOP; 2], tcp.options);

        tcp.finalize(Layers(&[]), Layers(&[])).unwrap();

        // Wire padding is calculated separately and doesn't enter options.
        assert_eq!(vec![TcpOption::NOP; 2], tcp.options);
        assert_eq!(tcp.to_bytes().unwrap().len(), 24);
    }

    #[test]
    fn test_tcp_finalize_checksum_v4() {
        let expected_checksum = 0xB11A;

        let ipv4 = Box::new(Ipv4::default());

        let mut tcp = Tcp::default();

        tcp.finalize(
            Layers(&[ipv4]),
            Layers(&[Layer100::boxed(), Layer0::boxed(), Layer100::boxed()]),
        )
        .unwrap();

        assert_eq!(expected_checksum, tcp.checksum.get());
    }

    #[test]
    fn test_tcp_finalize_checksum_v6() {
        let expected_checksum = 0xB0E6;

        let ipv6 = Box::new(Ipv6::default());

        let mut tcp = Tcp::default();

        tcp.finalize(
            Layers(&[ipv6]),
            Layers(&[Layer100::boxed(), Layer0::boxed(), Layer100::boxed()]),
        )
        .unwrap();

        assert_eq!(expected_checksum, tcp.checksum.get());
    }

    #[test]
    fn test_tcp_finalize() {
        let mut tcp = Tcp::default();
        assert_eq!(0, tcp.checksum.get());
        assert_eq!(5, tcp.offset.get());

        tcp.options.push(TcpOption::NOP);
        let ipv4 = Box::new(Ipv4::default());
        tcp.finalize(Layers(&[ipv4]), Layers(&[Layer100::boxed()]))
            .unwrap();

        // Only these fields should change during a finalize
        let expected_tcp = Tcp {
            checksum: Field::computed(0xA07A),
            offset: Field::computed(6),
            options: vec![TcpOption::NOP],
            option_padding: Vec::new(),
            ..Default::default()
        };

        assert_eq!(expected_tcp, tcp);
    }
}
