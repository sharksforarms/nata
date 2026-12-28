//! Trailing bytes outside the encapsulated packet.

use super::{LayerError, PacketLayer};
use alloc::vec::Vec;

/// Link padding preserved on the wire, outside the inner payload and checksums.
/// Place padding at the end of a packet, after any [raw payload](super::raw::Raw).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Padding {
    /// Exact bytes, which need not be zero.
    pub data: Vec<u8>,
}

impl Padding {
    /// Copy the supplied padding bytes.
    pub fn new(data: impl AsRef<[u8]>) -> Self {
        Self {
            data: data.as_ref().to_vec(),
        }
    }
}

impl PacketLayer for Padding {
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
