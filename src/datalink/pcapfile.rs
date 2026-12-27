//! PCAP streams. Copy records directly to preserve metadata and original bytes.
use super::{DataLinkError, PacketRead, PacketWrite};
use crate::{
    layer::{ether::Ether, raw::Raw},
    Packet, PacketError, Parser,
};
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
pub use pcap_file::{pcap::PcapHeader, DataLink, TsResolution};
use std::{
    borrow::Cow,
    convert::TryFrom,
    fs::File,
    io::{Read, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// One capture record. The captured length is `data.len()`.
#[derive(Clone, Debug, PartialEq)]
pub struct CaptureRecord<'a> {
    /// Time since the Unix epoch.
    pub timestamp: Duration,
    /// Original wire length, including any truncated bytes.
    pub original_len: u32,
    /// Link type declared by the input file.
    pub link_type: DataLink,
    /// Exact captured bytes, independent of decoding.
    pub data: Cow<'a, [u8]>,
}

impl CaptureRecord<'_> {
    /// Decode Ethernet records and preserve other link types as raw layers.
    pub fn decode(&self, parser: &Parser) -> Result<Packet, PacketError> {
        match self.link_type {
            DataLink::ETHERNET => parser.parse::<Ether>(&self.data),
            _ => parser.parse::<Raw>(&self.data),
        }
    }

    /// Retain a record after advancing the reader.
    pub fn into_owned(self) -> CaptureRecord<'static> {
        CaptureRecord {
            timestamp: self.timestamp,
            original_len: self.original_len,
            link_type: self.link_type,
            data: Cow::Owned(self.data.into_owned()),
        }
    }
}

/// File-based convenience constructors.
pub struct PcapFile;

/// Streaming PCAP reader.
pub struct PcapFileReader<R: Read = File> {
    parser: Parser,
    reader: PcapReader<R>,
}

/// Streaming PCAP writer.
pub struct PcapFileWriter<W: Write = File> {
    link_type: DataLink,
    writer: PcapWriter<W>,
}

impl PcapFile {
    /// Open a PCAP file for reading.
    pub fn open(path: impl AsRef<Path>) -> Result<PcapFileReader, DataLinkError> {
        PcapFileReader::new(File::open(path)?)
    }
    /// Open a PCAP file with custom packet bindings.
    pub fn open_with_parser(
        path: impl AsRef<Path>,
        parser: Parser,
    ) -> Result<PcapFileReader, DataLinkError> {
        PcapFileReader::with_parser(File::open(path)?, parser)
    }
    /// Create a new Ethernet capture.
    pub fn create(path: impl AsRef<Path>) -> Result<PcapFileWriter, DataLinkError> {
        Self::create_with_header(path, PcapHeader::default())
    }
    /// Create a capture using the source header when copying records.
    pub fn create_with_header(
        path: impl AsRef<Path>,
        header: PcapHeader,
    ) -> Result<PcapFileWriter, DataLinkError> {
        PcapFileWriter::with_header(File::create(path)?, header)
    }
}

impl<R: Read> PcapFileReader<R> {
    /// Read from a byte stream with default bindings.
    pub fn new(reader: R) -> Result<Self, DataLinkError> {
        Self::with_parser(reader, Parser::new())
    }
    /// Read from a byte stream with the supplied parser.
    pub fn with_parser(reader: R, parser: Parser) -> Result<Self, DataLinkError> {
        Ok(Self {
            reader: PcapReader::new(reader)?,
            parser,
        })
    }
    /// Original capture header, including timestamp precision and link type.
    pub fn header(&self) -> PcapHeader {
        self.reader.header()
    }
    /// Read one record without parsing or repairing it.
    pub fn next_record(&mut self) -> Result<Option<CaptureRecord<'_>>, DataLinkError> {
        read_record(&mut self.reader)
    }
}

fn read_record<R: Read>(
    reader: &mut PcapReader<R>,
) -> Result<Option<CaptureRecord<'_>>, DataLinkError> {
    let header = reader.header();
    let Some(raw) = reader.next_raw_packet().transpose()? else {
        return Ok(None);
    };
    // Only the captured length is bounded by snaplen. A truncated frame's
    // original length can exceed it, which pcap-file 2's next_packet rejects.
    if raw.incl_len > header.snaplen || raw.incl_len > raw.orig_len {
        return Err(DataLinkError::InvalidRecord(
            "invalid captured length".into(),
        ));
    }
    let record = raw.try_into_pcap_packet(header.ts_resolution, u32::MAX)?;
    Ok(Some(CaptureRecord {
        timestamp: record.timestamp,
        original_len: record.orig_len,
        link_type: header.datalink,
        data: record.data,
    }))
}

impl<R: Read + Send> PacketRead for PcapFileReader<R> {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        let record = read_record(&mut self.reader)?.ok_or(DataLinkError::Eof)?;
        Ok(record.decode(&self.parser)?)
    }
}

impl<W: Write> PcapFileWriter<W> {
    /// Start a PCAP stream with the supplied global header.
    pub fn with_header(writer: W, header: PcapHeader) -> Result<Self, DataLinkError> {
        Ok(Self {
            link_type: header.datalink,
            writer: PcapWriter::with_header(writer, header)?,
        })
    }
    /// Write a record without decoding. Reject mismatched link types.
    pub fn write_record(&mut self, record: &CaptureRecord<'_>) -> Result<(), DataLinkError> {
        if record.link_type != self.link_type {
            return Err(DataLinkError::InvalidRecord(
                "capture link type mismatch".into(),
            ));
        }
        self.writer.write_packet(&PcapPacket::new(
            record.timestamp,
            record.original_len,
            &record.data,
        ))?;
        Ok(())
    }
    /// Recover the underlying stream.
    pub fn into_inner(self) -> W {
        self.writer.into_writer()
    }
}

impl<W: Write + Send> PacketWrite for PcapFileWriter<W> {
    fn send_bytes(&mut self, data: &[u8]) -> Result<(), DataLinkError> {
        let original_len = u32::try_from(data.len())
            .map_err(|_| DataLinkError::InvalidRecord("frame exceeds u32::MAX".into()))?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| DataLinkError::InvalidRecord(e.to_string()))?;
        self.write_record(&CaptureRecord {
            timestamp,
            original_len,
            link_type: self.link_type,
            data: Cow::Borrowed(data),
        })
    }
}
