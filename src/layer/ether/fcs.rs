use crate::layer::{LayerError, PacketLayer};
use alloc::vec::Vec;

/// Captured Ethernet frame check sequence, after the frame body and padding.
///
/// The original bytes are preserved even if the CRC is incorrect or the
/// capture ends partway through it. Editing the packet does not repair it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFcs {
    bytes: [u8; 4],
    captured_len: usize,
}

impl EthernetFcs {
    /// Store a complete FCS in wire byte order.
    pub fn new(bytes: [u8; 4]) -> Self {
        Self {
            bytes,
            captured_len: 4,
        }
    }

    /// Bytes captured for the FCS, in their original wire order.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.captured_len]
    }
}

impl PacketLayer for EthernetFcs {
    fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError> {
        if input.is_empty() {
            return Err(LayerError::Incomplete(4));
        }
        let captured_len = input.len().min(4);
        let (captured, rest) = input.split_at(captured_len);
        let mut bytes = [0; 4];
        bytes[..captured_len].copy_from_slice(captured);
        Ok((
            rest,
            Self {
                bytes,
                captured_len,
            },
        ))
    }

    fn encoded_len(&self) -> Result<usize, LayerError> {
        Ok(self.captured_len)
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        Ok(self.as_bytes().to_vec())
    }

    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<(), LayerError> {
        buffer.extend_from_slice(self.as_bytes());
        Ok(())
    }
}
