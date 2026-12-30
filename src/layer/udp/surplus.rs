use crate::layer::{LayerError, PacketLayer};
use alloc::vec::Vec;

/// Opaque bytes after a UDP datagram and within its enclosing IP payload.
///
/// Place this after the UDP payload and before any link padding. These bytes
/// are outside the UDP length and checksum. They can carry UDP options as
/// described in RFC 9868, but this layer does not interpret them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UdpSurplus {
    /// Exact bytes in the surplus area.
    pub data: Vec<u8>,
}

impl UdpSurplus {
    /// Copy the supplied surplus bytes.
    pub fn new(data: impl AsRef<[u8]>) -> Self {
        Self {
            data: data.as_ref().to_vec(),
        }
    }
}

impl PacketLayer for UdpSurplus {
    fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError> {
        Ok((&input[input.len()..], Self::new(input)))
    }

    fn encoded_len(&self) -> Result<usize, LayerError> {
        Ok(self.data.len())
    }

    fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
        Ok(self.data.clone())
    }

    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<(), LayerError> {
        buffer.extend_from_slice(&self.data);
        Ok(())
    }
}
