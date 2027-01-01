/*!
  Packet error
*/
use crate::layer::LayerError;

/// Error parsing or generating a packet
#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub enum PacketError {
    /// Recoverable error containing the amount of bytes required to continue parsing
    Incomplete(usize),
    /// Error parsing a layer
    LayerError(LayerError),
    /// Strict parsing found trailing bytes after the parsed packet
    TrailingData(usize),
    /// Index lies outside the requested operation's range.
    InvalidIndex(usize),
    /// A field needs finalization before exact encoding.
    Unresolved {
        /// Header name.
        layer: &'static str,
        /// Header field.
        field: &'static str,
    },
    /// An invalid field value or inconsistency between fields.
    InvalidField {
        /// Layer index.
        index: usize,
        /// Header field.
        field: &'static str,
    },
    /// Parser failed at the given byte offset.
    Parse {
        /// Starting layer or binding name.
        layer: &'static str,
        /// Byte offset at the start of the failed decode.
        offset: usize,
        /// Original decode error.
        source: LayerError,
    },
    /// A binding returned without consuming input.
    NoProgress(usize),
    /// Input exceeded the configured byte limit.
    ByteLimit(usize),
    /// Decoding another layer would exceed this limit.
    LayerLimit(usize),
}

impl From<LayerError> for PacketError {
    fn from(err: LayerError) -> Self {
        match err {
            LayerError::Incomplete(size) => PacketError::Incomplete(size),
            _ => PacketError::LayerError(err),
        }
    }
}

impl core::fmt::Display for PacketError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Incomplete(n) => write!(f, "incomplete packet, need {n} bytes"),
            Self::LayerError(e) => e.fmt(f),
            Self::TrailingData(n) => write!(f, "{n} trailing bytes"),
            Self::InvalidIndex(i) => write!(f, "invalid layer index {i}"),
            Self::Unresolved { layer, field } => {
                write!(f, "unresolved {layer}.{field}, finalize the packet first")
            }
            Self::InvalidField { index, field } => write!(f, "invalid {field} in layer {index}"),
            Self::Parse {
                layer,
                offset,
                source,
            } => write!(f, "{layer} at byte {offset}: {source}"),
            Self::ByteLimit(limit) => write!(f, "packet exceeds {limit} bytes"),
            Self::LayerLimit(limit) => write!(f, "packet exceeds {limit} layers"),
            Self::NoProgress(offset) => write!(f, "parser made no progress at byte {offset}"),
        }
    }
}
impl core::error::Error for PacketError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Parse { source, .. } | Self::LayerError(source) => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn test_from() {
        let layer_error = LayerError::Incomplete(8);
        let packet_error = PacketError::from(layer_error);
        assert_eq!(PacketError::Incomplete(8), packet_error);

        let layer_error = LayerError::Parse("some error".to_string());
        let packet_error = PacketError::from(layer_error.clone());
        assert_eq!(PacketError::LayerError(layer_error), packet_error);
    }
}
