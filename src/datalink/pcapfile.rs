//! PCAP and PCAPNG streams. Copy records directly to preserve metadata and original bytes.
use super::{DataLinkError, PacketRead, PacketWrite};
use crate::{
    layer::{
        capture::{LinuxSll, LinuxSll2, Loop, Loopback},
        ether::Ether,
        ip::{Ipv4, Ipv6},
        raw::Raw,
    },
    Packet, PacketError, Parser,
};
use flate2::read::MultiGzDecoder;
use pcap_file::pcap::{PcapError, PcapPacket, PcapReader, PcapWriter};
use pcap_file::pcapng::{
    blocks::{
        enhanced_packet::EnhancedPacketOption,
        interface_description::{InterfaceDescriptionBlock, InterfaceDescriptionOption},
        packet::PacketOption,
    },
    Block, PcapNgReader,
};
pub use pcap_file::{
    pcap::{PcapHeader, PcapTsResolution as TsResolution},
    DataLink,
};
use std::{
    borrow::Cow,
    convert::TryFrom,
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
    /// Declared frame check sequence length in bytes, when available.
    pub fcs_len: Option<u8>,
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
        DataLink::NULL => parser.parse::<Loopback>(data),
        DataLink::LOOP => parser.parse::<Loop>(data),
        DataLink::ETHERNET => parser.parse::<Ether>(data),
        DataLink::IPV4 => parser.parse_complete::<Ipv4>(data, true),
        DataLink::IPV6 => {
            parser.parse_complete::<Ipv6>(data, ipv6_has_nonzero_payload_length(data))
        }
        DataLink::RAW => match data.first().map(|b| b >> 4) {
            Some(4) => parser.parse_complete::<Ipv4>(data, true),
            Some(6) => parser.parse_complete::<Ipv6>(data, ipv6_has_nonzero_payload_length(data)),
            _ => parser.parse::<Raw>(data),
        },
        _ => parser.parse::<Raw>(data),
    }
}

fn ipv6_has_nonzero_payload_length(data: &[u8]) -> bool {
    data.get(4..6).is_some_and(|length| length != [0, 0])
}

fn decode_captured_frame(
    parser: &Parser,
    link: DataLink,
    original_len: u32,
    fcs_len: Option<u8>,
    data: &[u8],
) -> Result<Packet, PacketError> {
    if link == DataLink::ETHERNET && fcs_len == Some(4) {
        let Some(frame_len) = original_len.checked_sub(4) else {
            return Err(PacketError::Incomplete(4 - original_len as usize));
        };
        // A truncated capture may have captured none or only part of the FCS.
        if let Ok(frame_len) = usize::try_from(frame_len) {
            if data.len() > frame_len && data.len() - frame_len <= 4 {
                return parser.parse_ethernet_with_fcs(data, data.len() - frame_len);
            }
        }
    }
    decode_frame(parser, link, data)
}

impl CapturePacket {
    /// Decode with the capture link type, preserving unsupported frames as raw bytes.
    pub fn decode(&self, parser: &Parser) -> Result<Packet, PacketError> {
        decode_captured_frame(
            parser,
            self.link_type,
            self.original_len,
            self.fcs_len,
            &self.data,
        )
    }
}

impl CaptureRecord<'_> {
    /// Decode with the capture link type, preserving unsupported frames as raw bytes.
    pub fn decode(&self, parser: &Parser) -> Result<Packet, PacketError> {
        decode_captured_frame(
            parser,
            self.link_type,
            self.original_len,
            self.fcs_len,
            &self.data,
        )
    }

    /// Retain a record after advancing the reader.
    pub fn into_owned(self) -> CaptureRecord<'static> {
        CaptureRecord {
            timestamp: self.timestamp,
            original_len: self.original_len,
            link_type: self.link_type,
            fcs_len: self.fcs_len,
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
    fcs_len: Option<u8>,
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
            reader: PcapReader::new(reader).map_err(PcapError::from)?,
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
    let Some(record) = reader.next_packet().transpose().map_err(PcapError::from)? else {
        return Ok(None);
    };
    let (link_type, fcs_len) = pcap_link_info(header.datalink);
    Ok(Some(CaptureRecord {
        timestamp: record.timestamp(),
        original_len: record.orig_len(),
        link_type,
        fcs_len,
        data: record.into_data(),
    }))
}

fn pcap_link_info(datalink: DataLink) -> (DataLink, Option<u8>) {
    let word = u32::from(datalink);
    // The P bit marks the high nibble as a count of 16-bit FCS words.
    if word & 0x0400_0000 != 0 && word & 0x0bff_0000 == 0 {
        (DataLink::from(word & 0xffff), Some((word >> 28) as u8 * 2))
    } else {
        (datalink, None)
    }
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
        let (link_type, fcs_len) = pcap_link_info(header.datalink);
        Ok(Self {
            link_type,
            fcs_len,
            writer: PcapWriter::with_header(writer, header).map_err(PcapError::from)?,
        })
    }
    /// Write a record without decoding. Reject mismatched link types.
    pub fn write_record(&mut self, record: &CaptureRecord<'_>) -> Result<(), DataLinkError> {
        if record.link_type != self.link_type {
            return Err(DataLinkError::InvalidRecord(
                "capture link type mismatch".into(),
            ));
        }
        if record.fcs_len != self.fcs_len {
            return Err(DataLinkError::InvalidRecord(
                "capture FCS length mismatch".into(),
            ));
        }
        let packet = PcapPacket::new(record.timestamp, record.original_len, record.data.as_ref())
            .map_err(PcapError::from)?;
        self.writer.write_packet(&packet).map_err(PcapError::from)?;
        Ok(())
    }
    /// Recover the underlying stream.
    pub fn into_inner(self) -> W {
        self.writer.into_inner()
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
            fcs_len: self.fcs_len,
            data: Cow::Borrowed(data),
        })
    }
}

/// A packet record read from a PCAP or PCAPNG capture.
#[derive(Debug)]
pub struct CapturePacket {
    /// The link-layer type associated with the packet.
    pub link_type: DataLink,
    /// Declared frame check sequence length in bytes, when available.
    pub fcs_len: Option<u8>,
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
    },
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
            }
        } else {
            let reader = PcapReader::new(source).map_err(PcapError::from)?;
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
            |link_type, original_len, fcs_len, data| {
                Ok(CapturePacket {
                    link_type,
                    original_len,
                    fcs_len,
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
    F: FnMut(DataLink, u32, Option<u8>, &[u8]) -> Result<T, DataLinkError>,
{
    match reader {
        ReaderKind::Pcap { reader } => read_record(reader)?
            .map(|record| {
                process(
                    record.link_type,
                    record.original_len,
                    record.fcs_len,
                    &record.data,
                )
            })
            .transpose(),
        ReaderKind::PcapNg { reader } => loop {
            let (block, state) = match reader.next_block() {
                Some(Ok(block)) => block,
                Some(Err(error)) => return Err(error.into()),
                None => return Ok(None),
            };

            match block {
                Block::EnhancedPacket(packet) => {
                    let flags = packet.options.iter().find_map(|option| match option {
                        EnhancedPacketOption::Flags(flags) => Some(*flags),
                        _ => None,
                    });
                    let (link_type, fcs_len) = pcapng_link_info(
                        state.interfaces(),
                        packet.interface_id as usize,
                        flags,
                        filename,
                    )?;
                    return process(
                        link_type,
                        packet.original_len,
                        fcs_len,
                        packet.data.as_ref(),
                    )
                    .map(Some);
                }
                Block::Packet(packet) => {
                    let flags = packet.options.iter().find_map(|option| match option {
                        PacketOption::Flags(flags) => Some(*flags),
                        _ => None,
                    });
                    let (link_type, fcs_len) = pcapng_link_info(
                        state.interfaces(),
                        packet.interface_id as usize,
                        flags,
                        filename,
                    )?;
                    return process(
                        link_type,
                        packet.original_len,
                        fcs_len,
                        packet.data.as_ref(),
                    )
                    .map(Some);
                }
                Block::SimplePacket(packet) => {
                    let (link_type, fcs_len) =
                        pcapng_link_info(state.interfaces(), 0, None, filename)?;
                    return process(
                        link_type,
                        packet.original_len,
                        fcs_len,
                        packet.data.as_ref(),
                    )
                    .map(Some);
                }
                _ => {}
            }
        },
    }
}

fn pcapng_link_info(
    interfaces: &[InterfaceDescriptionBlock<'_>],
    interface_id: usize,
    packet_flags: Option<u32>,
    filename: &str,
) -> Result<(DataLink, Option<u8>), DataLinkError> {
    let interface = interfaces.get(interface_id).ok_or_else(|| {
        DataLinkError::InvalidRecord(format!(
            "packet in {} references missing interface {}",
            filename, interface_id
        ))
    })?;
    // Packet flags give the FCS length in octets and override the interface.
    // A zero flag value leaves the interface setting in effect.
    let fcs_len = packet_flags
        .map(|flags| ((flags >> 5) & 0xf) as u8)
        .filter(|&len| len != 0)
        .or_else(|| {
            interface.options.iter().find_map(|option| match option {
                // Some PCAPNG writers stored the byte count here. Wireshark
                // treats four as a four-byte FCS for Ethernet captures.
                InterfaceDescriptionOption::IfFcsLen(4)
                    if interface.linktype == DataLink::ETHERNET =>
                {
                    Some(4)
                }
                InterfaceDescriptionOption::IfFcsLen(bits) if bits % 8 == 0 => Some(bits / 8),
                _ => None,
            })
        });
    Ok((interface.linktype, fcs_len))
}

impl PacketRead for CaptureReader {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        let filename = self.filename.as_str();
        let packet_parser = &self.packet_parser;
        let packet = with_next_capture_packet(
            filename,
            &mut self.reader,
            |link_type, original_len, fcs_len, data| {
                Ok(decode_captured_frame(
                    packet_parser,
                    link_type,
                    original_len,
                    fcs_len,
                    data,
                )?)
            },
        )?;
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
            enhanced_packet::EnhancedPacketBlock,
            interface_description::{InterfaceDescriptionBlock, InterfaceDescriptionOption},
            packet::PacketBlock,
            simple_packet::SimplePacketBlock,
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
    fn reads_all_pcapng_packet_block_types_with_interface_timezone() {
        let data = vec![0u8; 14];
        let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
        let mut interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
        interface
            .options
            .push(InterfaceDescriptionOption::IfTzone(3600));
        writer.write_pcapng_block(interface).unwrap();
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
                timestamp: Duration::ZERO,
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
