/*!
  Datalink error
*/
use crate::packet::PacketError;

/// Data link errors
#[derive(Debug)]
#[non_exhaustive]
pub enum DataLinkError {
    /// Error during packet reading or writing
    PacketError(PacketError),
    /// Interface not found
    InterfaceNotFound,
    /// Unhandled interface type
    UnhandledInterfaceType,
    /// IO Error
    #[cfg(feature = "std")]
    IoError(std::io::Error),
    /// Error writing to interface buffer
    BufferError,
    /// Pcap file error
    PcapError(pcap_file::PcapError),
    /// Invalid timestamp or frame size.
    InvalidRecord(String),
    /// Invalid live capture setting.
    InvalidSetting(&'static str),
    /// Setting unavailable with this backend.
    UnsupportedSetting(&'static str),
    /// End of file
    Eof,
}

impl From<PacketError> for DataLinkError {
    fn from(e: PacketError) -> Self {
        DataLinkError::PacketError(e)
    }
}

#[cfg(feature = "std")]
impl From<pcap_file::PcapError> for DataLinkError {
    fn from(e: pcap_file::PcapError) -> Self {
        match e {
            pcap_file::PcapError::IoError(e) => DataLinkError::IoError(e),
            _ => DataLinkError::PcapError(e),
        }
    }
}

#[cfg(feature = "std")]
impl From<std::io::Error> for DataLinkError {
    fn from(e: std::io::Error) -> Self {
        DataLinkError::IoError(e)
    }
}

impl core::fmt::Display for DataLinkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PacketError(e) => e.fmt(f),
            Self::InterfaceNotFound => f.write_str("interface not found"),
            Self::UnhandledInterfaceType => f.write_str("unsupported interface type"),
            Self::IoError(e) => e.fmt(f),
            Self::BufferError => f.write_str("insufficient interface buffer"),
            Self::PcapError(e) => e.fmt(f),
            Self::InvalidRecord(e) => f.write_str(e),
            Self::InvalidSetting(setting) => write!(f, "invalid capture setting: {setting}"),
            Self::UnsupportedSetting(setting) => {
                write!(f, "unsupported capture setting: {setting}")
            }
            Self::Eof => f.write_str("end of capture"),
        }
    }
}
impl core::error::Error for DataLinkError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::PacketError(e) => Some(e),
            Self::IoError(e) => Some(e),
            Self::PcapError(e) => Some(e),
            _ => None,
        }
    }
}
