/*!
  Layer error
*/
use alloc::string::String;
use deku::DekuError;

/// Error parsing or building a layer
#[derive(Debug, PartialEq, Clone)]
#[non_exhaustive]
pub enum LayerError {
    /// Recoverable error when reading a layer, needs more data
    Incomplete(usize),
    /// The declared length is smaller than the header.
    InvalidLength,
    /// Parsing error when reading a layer
    Parse(String),
    /// Error during finalization
    Finalize(String),
    /// Deku Error
    DekuError(DekuError),
}

impl From<DekuError> for LayerError {
    fn from(e: DekuError) -> Self {
        match e {
            DekuError::Incomplete(need) => LayerError::Incomplete(need.byte_size()),
            _ => LayerError::DekuError(e),
        }
    }
}

impl core::fmt::Display for LayerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("declared length is smaller than the header"),
            Self::Incomplete(n) => write!(f, "incomplete layer, need {n} bytes"),
            Self::Parse(s) => write!(f, "cannot parse layer: {s}"),
            Self::Finalize(s) => write!(f, "cannot finalize layer: {s}"),
            Self::DekuError(e) => e.fmt(f),
        }
    }
}
impl core::error::Error for LayerError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::DekuError(e) => Some(e),
            _ => None,
        }
    }
}
