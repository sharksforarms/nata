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
    PcapError(pcap_file::pcap::PcapError),
    /// PCAPNG file error
    PcapNgError(pcap_file::pcapng::PcapNgError),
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
impl From<pcap_file::pcap::PcapError> for DataLinkError {
    fn from(error: pcap_file::pcap::PcapError) -> Self {
        use pcap_file::pcap::{PcapError, PcapReadError, PcapWriteError};
        match error {
            PcapError::Read(PcapReadError::Io(error))
            | PcapError::Write(PcapWriteError::Io(error))
            | PcapError::Write(PcapWriteError::FieldWriteFailed(_, error)) => Self::IoError(error),
            error => Self::PcapError(error),
        }
    }
}

#[cfg(feature = "std")]
impl From<pcap_file::pcapng::PcapNgReadError> for DataLinkError {
    fn from(error: pcap_file::pcapng::PcapNgReadError) -> Self {
        use pcap_file::pcapng::PcapNgReadError;
        match error {
            PcapNgReadError::Io(error) => Self::IoError(error),
            error => Self::PcapNgError(error.into()),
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
            Self::PcapNgError(e) => e.fmt(f),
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
            Self::PcapNgError(e) => Some(e),
            _ => None,
        }
    }
}
