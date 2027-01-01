use crate::layer::LayerError;
use alloc::vec::Vec;
use core::convert::TryFrom;
use deku::prelude::*;

fn is_unknown_kind(kind: u8) -> bool {
    !matches!(kind, 0 | 1 | 2 | 3 | 4 | 5 | 8)
}

#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(ctx = "endian: deku::ctx::Endian", endian = "endian")]
#[allow(missing_docs)]
pub struct SAckData {
    pub begin: u32,
    pub end: u32,
}

#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(ctx = "endian: deku::ctx::Endian", endian = "endian")]
#[allow(missing_docs)]
pub struct TimestampData {
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, PartialEq, Clone, DekuRead, DekuWrite)]
#[deku(
    id_type = "u8",
    endian = "endian",
    ctx = "endian: deku::ctx::Endian",
    ctx_default = "deku::ctx::Endian::Big"
)]
#[allow(missing_docs, clippy::upper_case_acronyms)]
pub enum TcpOption {
    #[deku(id = "0x00")]
    EOL,
    #[deku(id = "0x01")]
    NOP,
    #[deku(id = "0x02")]
    MSS {
        #[deku(assert_eq = "4")]
        length: u8,
        value: u16,
    },
    #[deku(id = "0x03")]
    WScale {
        #[deku(assert_eq = "3")]
        length: u8,
        value: u8,
    },
    #[deku(id = "0x04")]
    SAckOK {
        #[deku(assert_eq = "2")]
        length: u8,
    },
    /// Selective acknowledgment. A captured option can have no blocks.
    /// Packet validation reports an empty option as invalid.
    #[deku(id = "0x05")]
    SAck {
        #[deku(update = "{u8::try_from(
            value.len()
            .checked_mul(8)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| DekuError::Parse(\"overflow when parsing SAckData length\".into()))?
        )?}")]
        #[deku(assert = "*length >= 2 && (*length - 2) % 8 == 0")]
        length: u8,
        #[deku(
            count = "(*length - 2) / 8",
            assert = "value.len() == usize::from((*length - 2) / 8)"
        )]
        value: Vec<SAckData>,
    },
    #[deku(id = "0x08")]
    Timestamp {
        #[deku(assert_eq = "10")]
        length: u8,
        value: TimestampData,
    },
    /// An unrecognized option, including its original kind and body.
    #[deku(id_pat = "_")]
    Unknown {
        kind: u8,
        #[deku(
            assert = "is_unknown_kind(*kind) && *length >= 2",
            update = "u8::try_from(value.len() + 2)?"
        )]
        length: u8,
        #[deku(
            count = "*length - 2",
            assert = "value.len() + 2 == usize::from(*length)"
        )]
        value: Vec<u8>,
    },
}

impl TcpOption {
    /// Build an unrecognized option with a wire length derived from its body.
    ///
    /// Returns an error for kinds assigned to the typed variants or bodies
    /// whose encoded length cannot fit in the TCP option length byte.
    pub fn unknown(kind: u8, value: Vec<u8>) -> Result<Self, LayerError> {
        if !is_unknown_kind(kind) {
            return Err(LayerError::Finalize(
                "TCP option kind is already represented by a typed variant".into(),
            ));
        }
        let length = value
            .len()
            .checked_add(2)
            .and_then(|length| u8::try_from(length).ok())
            .ok_or_else(|| LayerError::Finalize("TCP option body is too long".into()))?;
        Ok(Self::Unknown {
            kind,
            length,
            value,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hexlit::hex;
    use rstest::rstest;

    #[test]
    fn unknown_options_preserve_bytes_and_respect_lengths() {
        for bytes in [&hex!("2202")[..], &hex!("1e04abcd"), &hex!("060601020304")] {
            let (rest, option) = TcpOption::from_bytes((bytes, 0)).unwrap();
            assert_eq!(rest, (&[][..], 0));
            assert_eq!(option.to_bytes().unwrap(), bytes);
        }
        for bytes in [&hex!("2200")[..], &hex!("2201"), &hex!("2204aa")] {
            assert!(TcpOption::from_bytes((bytes, 0)).is_err());
        }
    }

    #[test]
    fn unrecognized_option_kinds_cannot_alias_typed_options() {
        for kind in [6, 30, 34, 253, 254, 255] {
            let option = TcpOption::unknown(kind, Vec::new()).unwrap();
            assert_eq!(option.to_bytes().unwrap(), [kind, 2]);
            let wire = [kind, 2];
            let (rest, parsed) = TcpOption::from_bytes((&wire, 0)).unwrap();
            assert_eq!(rest, (&[][..], 0));
            assert_eq!(parsed, option);
        }

        for kind in [0, 1, 2, 3, 4, 5, 8] {
            assert!(TcpOption::unknown(kind, Vec::new()).is_err());
            let direct = TcpOption::Unknown {
                kind,
                length: 2,
                value: Vec::new(),
            };
            assert!(direct.to_bytes().is_err());
        }
        assert!(TcpOption::unknown(6, vec![0; 254]).is_err());
    }

    #[test]
    fn rejects_malformed_option_lengths() {
        for bytes in [
            &hex!("0201BBAA")[..],
            &hex!("0301AA"),
            &hex!("0401"),
            &hex!("0809d3845879407337de"),
            &hex!("0501"),
            &hex!("050be4d6c0f0e4d6cba000"),
        ] {
            assert!(TcpOption::from_bytes((bytes, 0)).is_err(), "{:?}", bytes);
        }
    }

    #[rstest(input, expected,
        case(&hex!("00"), TcpOption::EOL),
        case(&hex!("01"), TcpOption::NOP),
        case(&hex!("0204BBAA"), TcpOption::MSS { length: 4, value: 0xBBAA }),
        case(&hex!("0303AA"), TcpOption::WScale { length: 3, value: 0xAA }),
        case(&hex!("0402"), TcpOption::SAckOK { length: 2 }),
        case(&hex!("0502"), TcpOption::SAck { length: 2, value: vec![] }),
        case(&hex!("050ae4d6c0f0e4d6cba0"), TcpOption::SAck {
            length: 10,
            value: vec![SAckData { begin: 3839279344, end: 3839282080 }]
        }),
        case(&hex!("080ad3845879407337de"), TcpOption::Timestamp {
            length: 10,
            value: TimestampData {
                start: 3548665977,
                end: 1081292766
            }
        }),


        // Errors
        #[should_panic(expected = "Assertion")]
        case::sack_length_underflow(&hex!("0500e4d6c0f0e4d6cba0"), TcpOption::EOL),
    )]
    fn test_tcp_option(input: &[u8], expected: TcpOption) {
        let (_rest, option) = TcpOption::from_bytes((input, 0)).unwrap();
        assert_eq!(expected, option);
    }

    #[rstest(sack_len,
        case::max(31),

        #[should_panic]
        case::overflow(32),
    )]
    fn test_sack_update_overflow(sack_len: usize) {
        let mut sack = TcpOption::SAck {
            length: 0,
            value: vec![SAckData { begin: 0, end: 0 }; sack_len],
        };

        sack.update().unwrap();

        if let TcpOption::SAck { length, value } = sack {
            assert_eq!(value.len() * 8 + 2, length as usize);
        } else {
            unreachable!()
        }
    }
}
