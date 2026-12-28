//! PCAP and PCAPNG streams. Copy records directly to preserve metadata and original bytes.
use super::{DataLinkError, PacketRead, PacketWrite};
use crate::{
    layer::{
        capture::{LinuxSll, LinuxSll2, Loopback},
        ether::Ether,
        ip::{Ipv4, Ipv6},
        raw::Raw,
    },
    Packet, PacketError, Parser,
};
use flate2::read::MultiGzDecoder;
use pcap_file::pcap::{PcapPacket, PcapReader, PcapWriter};
use pcap_file::pcapng::{Block, PcapNgReader};
pub use pcap_file::{pcap::PcapHeader, DataLink, TsResolution};
use std::{
    borrow::Cow,
    convert::{TryFrom, TryInto},
    fs::File,
    io::{Cursor, Read, Write},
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

pub(super) fn decode_frame(
    parser: &Parser,
    link: DataLink,
    data: &[u8],
) -> Result<Packet, PacketError> {
    match link {
        DataLink::LINUX_SLL => parser.parse::<LinuxSll>(data),
        DataLink::LINUX_SLL2 => parser.parse::<LinuxSll2>(data),
        DataLink::NULL | DataLink::LOOP => parser.parse::<Loopback>(data),
        DataLink::ETHERNET => parser.parse::<Ether>(data),
        DataLink::IPV4 => parser.parse_complete::<Ipv4>(data, true),
        DataLink::IPV6 => parser.parse::<Ipv6>(data),
        DataLink::RAW => match data.first().map(|b| b >> 4) {
            Some(4) => parser.parse_complete::<Ipv4>(data, true),
            Some(6) => parser.parse::<Ipv6>(data),
            _ => parser.parse::<Raw>(data),
        },
        _ => parser.parse::<Raw>(data),
    }
}

impl CapturePacket {
    /// Decode with the capture link type, preserving unsupported frames as raw bytes.
    pub fn decode(&self, parser: &Parser) -> Result<Packet, PacketError> {
        decode_frame(parser, self.link_type, &self.data)
    }
}

impl CaptureRecord<'_> {
    /// Decode with the capture link type, preserving unsupported frames as raw bytes.
    pub fn decode(&self, parser: &Parser) -> Result<Packet, PacketError> {
        decode_frame(parser, self.link_type, &self.data)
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

/// A packet record read from a PCAP or PCAPNG capture.
#[derive(Debug)]
pub struct CapturePacket {
    /// The link-layer type associated with the packet.
    pub link_type: DataLink,
    /// The original packet length before capture truncation.
    pub original_len: u32,
    /// The captured packet bytes.
    pub data: Vec<u8>,
}

enum ReaderKind {
    Pcap {
        reader: PcapReader<Box<dyn Read + Send>>,
    },
    PcapNg {
        reader: PcapNgReader<Box<dyn Read + Send>>,
        interfaces: Vec<PcapNgInterface>,
    },
}

#[derive(Clone, Copy)]
struct PcapNgInterface {
    link_type: DataLink,
    snaplen: u32,
}

/// Auto-detect classic PCAP, PCAPNG and gzip-compressed captures.
/// For an exact copy of a classic PCAP file use [`PcapFileReader`] instead.
pub struct CaptureReader {
    filename: String,
    packet_parser: Parser,
    reader: ReaderKind,
}

impl CaptureReader {
    /// Open a capture with default bindings.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DataLinkError> {
        Self::open_with_parser(path, Parser::new())
    }

    /// Open a capture with the supplied packet bindings.
    pub fn open_with_parser(
        path: impl AsRef<Path>,
        packet_parser: Parser,
    ) -> Result<Self, DataLinkError> {
        let path = path.as_ref();
        let source = source_with_optional_gzip(File::open(path)?)?;
        Self::from_source(&path.display().to_string(), source, packet_parser)
    }

    #[cfg(test)]
    fn from_bytes(
        filename: &str,
        file_bytes: Vec<u8>,
        packet_parser: Parser,
    ) -> Result<Self, DataLinkError> {
        let source = source_with_optional_gzip(Cursor::new(file_bytes))?;
        Self::from_source(filename, source, packet_parser)
    }

    fn from_source(
        filename: &str,
        mut source: Box<dyn Read + Send>,
        packet_parser: Parser,
    ) -> Result<Self, DataLinkError> {
        let mut format_magic = [0; 4];
        let format_magic_len = read_prefix(source.as_mut(), &mut format_magic)?;
        let is_pcapng =
            format_magic_len == format_magic.len() && format_magic == [0x0a, 0x0d, 0x0d, 0x0a];
        let source: Box<dyn Read + Send> =
            Box::new(Cursor::new(format_magic[..format_magic_len].to_vec()).chain(source));

        let reader = if is_pcapng {
            ReaderKind::PcapNg {
                reader: PcapNgReader::new(source)?,
                interfaces: Vec::new(),
            }
        } else {
            let reader = PcapReader::new(source)?;
            ReaderKind::Pcap { reader }
        };

        Ok(Self {
            filename: filename.to_string(),
            packet_parser,
            reader,
        })
    }

    /// Read the next raw packet record, preserving its capture metadata.
    pub fn next_capture_packet(&mut self) -> Result<Option<CapturePacket>, DataLinkError> {
        with_next_capture_packet(
            &self.filename,
            &mut self.reader,
            |link_type, original_len, data| {
                Ok(CapturePacket {
                    link_type,
                    original_len,
                    data: data.to_vec(),
                })
            },
        )
    }
}

fn with_next_capture_packet<T, F>(
    filename: &str,
    reader: &mut ReaderKind,
    mut process: F,
) -> Result<Option<T>, DataLinkError>
where
    F: FnMut(DataLink, u32, &[u8]) -> Result<T, DataLinkError>,
{
    match reader {
        ReaderKind::Pcap { reader } => read_record(reader)?
            .map(|record| process(record.link_type, record.original_len, &record.data))
            .transpose(),
        ReaderKind::PcapNg { reader, interfaces } => loop {
            let block = match reader.next_block() {
                Some(Ok(block)) => block,
                Some(Err(error)) => return Err(error.into()),
                None => return Ok(None),
            };

            match block {
                Block::EnhancedPacket(packet) => {
                    let link_type =
                        pcapng_link_type(interfaces, packet.interface_id as usize, filename)?;
                    return process(link_type, packet.original_len, packet.data.as_ref()).map(Some);
                }
                Block::Packet(packet) => {
                    let link_type =
                        pcapng_link_type(interfaces, packet.interface_id as usize, filename)?;
                    return process(link_type, packet.original_len, packet.data.as_ref()).map(Some);
                }
                Block::SimplePacket(packet) => {
                    let interface = interfaces.first().copied().ok_or_else(|| {
                        DataLinkError::InvalidRecord(format!(
                            "simple packet in {} has no interface description",
                            filename
                        ))
                    })?;
                    let original_len = packet.original_len;
                    let captured_len = captured_len(original_len, interface.snaplen, filename)?;
                    let data = packet.data.as_ref();
                    if data.len() < captured_len {
                        return Err(DataLinkError::InvalidRecord(format!(
                            "simple packet in {} is shorter than its captured length {}",
                            filename, captured_len
                        )));
                    }
                    return process(interface.link_type, original_len, &data[..captured_len])
                        .map(Some);
                }
                Block::SectionHeader(_) => interfaces.clear(),
                Block::InterfaceDescription(interface) => interfaces.push(PcapNgInterface {
                    link_type: interface.linktype,
                    snaplen: interface.snaplen,
                }),
                Block::NameResolution(_)
                | Block::InterfaceStatistics(_)
                | Block::SystemdJournalExport(_)
                | Block::Unknown(_) => {}
            }
        },
    }
}

fn pcapng_link_type(
    interfaces: &[PcapNgInterface],
    interface_id: usize,
    filename: &str,
) -> Result<DataLink, DataLinkError> {
    interfaces
        .get(interface_id)
        .map(|interface| interface.link_type)
        .ok_or_else(|| {
            DataLinkError::InvalidRecord(format!(
                "packet in {} references missing interface {}",
                filename, interface_id
            ))
        })
}

fn captured_len(original_len: u32, snaplen: u32, filename: &str) -> Result<usize, DataLinkError> {
    let captured_len = if snaplen == 0 {
        original_len
    } else {
        snaplen.min(original_len)
    };
    captured_len.try_into().map_err(|_| {
        DataLinkError::InvalidRecord(format!(
            "simple packet in {} has an unsupported captured length {}",
            filename, captured_len
        ))
    })
}

impl PacketRead for CaptureReader {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        let filename = self.filename.as_str();
        let packet_parser = &self.packet_parser;
        let packet = with_next_capture_packet(filename, &mut self.reader, |link_type, _, data| {
            Ok(decode_frame(packet_parser, link_type, data)?)
        })?;
        packet.ok_or(DataLinkError::Eof)
    }
}

fn source_with_optional_gzip<R>(mut source: R) -> Result<Box<dyn Read + Send>, DataLinkError>
where
    R: Read + Send + 'static,
{
    let mut compression_magic = [0; 2];
    let compression_magic_len = read_prefix(&mut source, &mut compression_magic)?;
    let source: Box<dyn Read + Send> =
        Box::new(Cursor::new(compression_magic[..compression_magic_len].to_vec()).chain(source));

    if compression_magic_len == compression_magic.len() && compression_magic == [0x1f, 0x8b] {
        Ok(Box::new(MultiGzDecoder::new(source)))
    } else {
        Ok(source)
    }
}

fn read_prefix<R: Read + ?Sized>(
    reader: &mut R,
    prefix: &mut [u8],
) -> Result<usize, DataLinkError> {
    let mut length = 0;
    while length < prefix.len() {
        let read = reader.read(&mut prefix[length..])?;
        if read == 0 {
            break;
        }
        length += read;
    }
    Ok(length)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_file::pcapng::{
        blocks::{
            enhanced_packet::EnhancedPacketBlock, interface_description::InterfaceDescriptionBlock,
            packet::PacketBlock, simple_packet::SimplePacketBlock,
        },
        PcapNgWriter,
    };
    use std::{borrow::Cow, time::Duration};

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn gzip_member_boundaries_do_not_end_the_capture() {
        let bytes = include_bytes!("../../tests/pcaps/test_pcap_read_write.pcap");
        let records = |data| {
            let mut reader = CaptureReader::from_bytes("test", data, Parser::new()).unwrap();
            let mut packets = Vec::new();
            while let Some(packet) = reader.next_capture_packet().unwrap() {
                packets.push(packet.data);
            }
            packets
        };
        let expected = records(bytes.to_vec());
        let first_end = 24 + 16 + expected[0].len();
        for split in [first_end, first_end - 1, 2] {
            let mut data = gzip(&bytes[..split]);
            data.extend(gzip(&bytes[split..]));
            assert_eq!(records(data), expected, "split at {split}");
        }
    }

    #[test]
    fn corrupt_later_gzip_member_is_an_error() {
        let bytes = include_bytes!("../../tests/pcaps/test_pcap_read_write.pcap");
        let mut data = gzip(&bytes[..24]);
        let mut member = gzip(&bytes[24..]);
        member.pop();
        data.extend(member);
        let mut reader = CaptureReader::from_bytes("test", data, Parser::new()).unwrap();
        loop {
            match reader.next_capture_packet() {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("silently ignored truncated gzip member"),
                Err(_) => break,
            }
        }
    }

    #[test]
    fn reads_all_pcapng_packet_block_types() {
        let data = vec![0u8; 14];
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        writer
            .write_pcapng_block(InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535))
            .unwrap();
        writer
            .write_pcapng_block(EnhancedPacketBlock {
                interface_id: 0,
                timestamp: Duration::ZERO,
                original_len: data.len() as u32,
                data: Cow::Owned(data.clone()),
                options: vec![],
            })
            .unwrap();
        writer
            .write_pcapng_block(PacketBlock {
                interface_id: 0,
                drop_count: 0,
                timestamp: 0,
                captured_len: data.len() as u32,
                original_len: data.len() as u32,
                data: Cow::Owned(data.clone()),
                options: vec![],
            })
            .unwrap();
        writer
            .write_pcapng_block(SimplePacketBlock {
                original_len: data.len() as u32,
                data: Cow::Owned(data.clone()),
            })
            .unwrap();

        let mut reader =
            CaptureReader::from_bytes("test.pcapng", writer.into_inner(), Parser::new()).unwrap();
        let mut packets = Vec::new();
        while let Some(packet) = reader.next_capture_packet().unwrap() {
            packets.push(packet);
        }

        assert_eq!(packets.len(), 3);
        assert!(packets
            .iter()
            .all(|packet| packet.link_type == DataLink::ETHERNET));
        assert!(packets
            .iter()
            .all(|packet| packet.original_len == data.len() as u32));
        assert!(packets.iter().all(|packet| packet.data == data));
    }
}
