//! Link headers supplied by cooked and loopback capture devices.
//! Fields are preserved as captured, including unused address bytes.

use super::{LayerError, PacketLayer};
use alloc::vec::Vec;
use deku::prelude::*;

/// Linux cooked capture header, version 1.
#[derive(Clone, Debug, PartialEq, Eq, DekuRead, DekuWrite)]
#[deku(endian = "big")]
pub struct LinuxSll {
    /// Direction and delivery type.
    pub packet_type: u16,
    /// ARPHRD hardware type.
    pub hardware_type: u16,
    /// Original link address length.
    pub address_len: u16,
    /// Address truncated or padded to eight bytes.
    pub address: [u8; 8],
    /// Packet protocol in Linux ETH_P numbering.
    pub protocol: u16,
}

/// Linux cooked capture header, version 2.
#[derive(Clone, Debug, PartialEq, Eq, DekuRead, DekuWrite)]
#[deku(endian = "big")]
pub struct LinuxSll2 {
    /// Packet protocol in Linux ETH_P numbering.
    pub protocol: u16,
    /// Reserved bytes preserved for exact serialization.
    pub reserved: [u8; 2],
    /// Capturing interface index.
    pub interface_index: u32,
    /// ARPHRD hardware type.
    pub hardware_type: u16,
    /// Direction and delivery type.
    pub packet_type: u8,
    /// Original link address length.
    pub address_len: u8,
    /// Address truncated or padded to eight bytes.
    pub address: [u8; 8],
}

/// BSD NULL or LOOP header. NULL uses the capturing host's byte order.
#[derive(Clone, Debug, PartialEq, Eq, DekuRead, DekuWrite)]
pub struct Loopback {
    /// Original address family bytes.
    pub family_bytes: [u8; 4],
}

impl Loopback {
    /// Decode the address family in either byte order for cross-platform captures.
    pub fn family(&self) -> u32 {
        let be = u32::from_be_bytes(self.family_bytes);
        if be > u16::MAX.into() {
            u32::from_le_bytes(self.family_bytes)
        } else {
            be
        }
    }
}

macro_rules! capture_header {
    ($header:ty, $size:expr $(, $padded:ty)?) => {
        impl PacketLayer for $header {
            $(
                fn accepts_padding(&self, inner: &dyn PacketLayer) -> bool {
                    inner.as_any().is::<$padded>()
                }
            )?
            fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError> {
                let ((rest, _), header) = Self::from_bytes((input, 0))?;
                Ok((rest, header))
            }
            fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
                Ok(DekuContainerWrite::to_bytes(self)?)
            }
            fn encoded_len(&self) -> Result<usize, LayerError> {
                Ok($size)
            }
        }
    };
}

capture_header!(LinuxSll, 16, super::ip::Ipv4);
capture_header!(LinuxSll2, 20, super::ip::Ipv4);
capture_header!(Loopback, 4);
