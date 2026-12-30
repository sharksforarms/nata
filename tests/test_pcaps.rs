#![cfg(feature = "std")]

use flate2::{write::GzEncoder, Compression};
use nata::{
    datalink::{
        pcapfile::{CaptureReader, PcapFile},
        PacketRead,
    },
    layer::{ether::Ether, raw::Raw},
    packet::Packet,
};
use pcap_file::{
    pcapng::{
        blocks::{
            enhanced_packet::EnhancedPacketBlock, interface_description::InterfaceDescriptionBlock,
            packet::PacketBlock, simple_packet::SimplePacketBlock,
        },
        PcapNgWriter,
    },
    DataLink,
};
use std::{
    borrow::Cow,
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

macro_rules! gen_pcap_rw_test {
    ($name:ident, $count:expr, $body:expr) => {
        #[test]
        #[cfg_attr(miri, ignore)]
        fn $name() {
            let mut interface =
                PcapFile::open(concat!("./tests/pcaps/", stringify!($name), ".pcap")).unwrap();

            let mut count = 0;
            for pkt in interface.try_iter() {
                let pkt = pkt.unwrap();
                $body(&pkt);

                let bytes1 = pkt.clone().into_bytes().unwrap();
                let bytes2 = pkt.into_bytes().unwrap();

                assert_eq!(bytes1, bytes2);
                count += 1;
            }

            assert_eq!($count, count);
        }
    };
}

gen_pcap_rw_test!(test_pcap_read_write, 14, |pkt: &Packet| {
    let first_layer = pkt.iter().next().unwrap();
    assert!(first_layer.as_any().is::<Ether>());
});

gen_pcap_rw_test!(test_pcap_unhandled_read_write, 1, |pkt: &Packet| {
    // since these are not handled in nata, there should only be a single Raw layer per packet
    assert_eq!(1, pkt.len());
    let first_layer = pkt.iter().next().unwrap();
    assert!(first_layer.as_any().is::<Raw>());
});

#[test]
#[cfg_attr(miri, ignore)]
fn pcap_reader_reports_trailing_data_and_continues() {
    use nata::{
        datalink::error::DataLinkError,
        packet::{PacketError, Parser},
    };
    let mut reader = PcapFile::open_with_parser(
        "./tests/pcaps/test_pcap_read_write.pcap",
        Parser::without_bindings(),
    )
    .unwrap();
    let mut packets = reader.try_iter();
    assert!(packets.next().unwrap().is_ok());
    assert!(matches!(
        packets.next(),
        Some(Err(DataLinkError::PacketError(PacketError::TrailingData(
            4
        ))))
    ));
    assert!(matches!(
        packets.next(),
        Some(Err(DataLinkError::PacketError(PacketError::TrailingData(
            20
        ))))
    ));
}

#[test]
fn records_retain_header_timestamp_and_wire_bytes() {
    use nata::datalink::pcapfile::{PcapFileReader, PcapFileWriter};
    for input in [
        include_bytes!("pcaps/test_pcap_read_write.pcap").as_slice(),
        include_bytes!("pcaps/test_pcap_unhandled_read_write.pcap").as_slice(),
    ] {
        let mut reader = PcapFileReader::new(input).unwrap();
        let mut writer = PcapFileWriter::with_header(Vec::new(), reader.header()).unwrap();
        while let Some(record) = reader.next_record().unwrap() {
            writer.write_record(&record).unwrap();
        }
        assert_eq!(writer.into_inner(), input);
    }
}

#[test]
fn truncated_capture_retains_original_length() {
    use nata::datalink::pcapfile::*;
    let header = PcapHeader {
        snaplen: 3,
        ..Default::default()
    };
    let mut writer = PcapFileWriter::with_header(Vec::new(), header).unwrap();
    let record = CaptureRecord {
        timestamp: std::time::Duration::from_secs(1),
        original_len: 60,
        link_type: header.datalink,
        data: vec![1, 2, 3].into(),
    };
    writer.write_record(&record).unwrap();
    let bytes = writer.into_inner();
    let mut reader = PcapFileReader::new(bytes.as_slice()).unwrap();
    assert_eq!(record, reader.next_record().unwrap().unwrap());
    assert!(reader.next_record().unwrap().is_none());
}

#[test]
fn test_pcapng_public_interface_reads_packet_blocks() {
    let path = temporary_capture_path("pcapng");
    fs::write(&path, pcapng_bytes()).unwrap();

    let packets = read_raw_packets(&path);
    fs::remove_file(path).unwrap();

    assert_eq!(packets, vec![vec![1, 2, 3], vec![4, 5], vec![6, 7, 8]]);
}

#[test]
fn test_gzip_pcapng_public_interface_reads_packet_blocks() {
    let path = temporary_capture_path("pcapng.gz");
    let file = fs::File::create(&path).unwrap();
    let mut encoder = GzEncoder::new(file, Compression::default());
    encoder.write_all(&pcapng_bytes()).unwrap();
    encoder.finish().unwrap();

    let packets = read_raw_packets(&path);
    fs::remove_file(path).unwrap();

    assert_eq!(packets, vec![vec![1, 2, 3], vec![4, 5], vec![6, 7, 8]]);
}

fn read_raw_packets(path: &Path) -> Vec<Vec<u8>> {
    let mut interface = CaptureReader::open(path).unwrap();
    interface
        .try_iter()
        .map(|packet| packet.unwrap().to_bytes().unwrap())
        .collect()
}

fn pcapng_bytes() -> Vec<u8> {
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    writer
        .write_pcapng_block(InterfaceDescriptionBlock::new(DataLink::RAW, 3))
        .unwrap();
    writer
        .write_pcapng_block(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: std::time::Duration::ZERO,
            original_len: 4,
            data: Cow::Owned(vec![1, 2, 3]),
            options: vec![],
        })
        .unwrap();
    writer
        .write_pcapng_block(PacketBlock {
            interface_id: 0,
            drop_count: 0,
            timestamp: 0,
            captured_len: 2,
            original_len: 4,
            data: Cow::Owned(vec![4, 5]),
            options: vec![],
        })
        .unwrap();
    writer
        .write_pcapng_block(SimplePacketBlock {
            original_len: 4,
            data: Cow::Owned(vec![6, 7, 8, 9]),
        })
        .unwrap();
    writer.into_inner()
}

fn temporary_capture_path(extension: &str) -> PathBuf {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    env::temp_dir().join(format!(
        "nata-pcap-test-{}-{id}.{extension}",
        std::process::id()
    ))
}

#[test]
fn ip_capture_records_decode_using_the_declared_link_type() {
    use nata::{datalink::pcapfile::CaptureRecord, prelude::*};
    for (ip, link, summary) in [
        (
            (Ipv4::default() / Udp::default())
                .finalize_into_bytes()
                .unwrap(),
            DataLink::IPV4,
            "Ipv4 / Udp",
        ),
        (
            (Ipv6::default() / Udp::default())
                .finalize_into_bytes()
                .unwrap(),
            DataLink::IPV6,
            "Ipv6 / Udp",
        ),
    ] {
        for link_type in [link, DataLink::RAW] {
            let record = CaptureRecord {
                timestamp: std::time::Duration::ZERO,
                original_len: ip.len() as u32,
                link_type,
                data: Cow::Borrowed(&ip),
            };
            let packet = record.decode(&Parser::new()).unwrap();
            assert_eq!(packet.summary(), summary);
            assert_eq!(packet.to_bytes().unwrap(), ip);
        }
    }
}

#[test]
fn cooked_and_loopback_frames_keep_their_headers() {
    use nata::{datalink::pcapfile::CapturePacket, prelude::*};
    let mut sll = vec![0; 16];
    sll[14..].copy_from_slice(&0x0800u16.to_be_bytes());
    let mut sll2 = vec![0; 20];
    sll2[..2].copy_from_slice(&0x86ddu16.to_be_bytes());
    for (link_type, mut data, v6) in [
        (DataLink::LINUX_SLL, sll, false),
        (DataLink::LINUX_SLL2, sll2, true),
        (DataLink::NULL, 2u32.to_le_bytes().to_vec(), false),
        (DataLink::NULL, 30u32.to_be_bytes().to_vec(), true),
        (DataLink::LOOP, 2u32.to_be_bytes().to_vec(), false),
    ] {
        let ip = if v6 {
            Ipv6::default() / Udp::default()
        } else {
            Ipv4::default() / Udp::default()
        };
        let short = CapturePacket {
            link_type,
            original_len: data.len() as u32,
            data: data[1..].to_vec(),
        };
        let truncated = short.decode(&Parser::new());
        data.extend(ip.finalize_into_bytes().unwrap());
        let record = CapturePacket {
            link_type,
            original_len: data.len() as u32,
            data,
        };
        let packet = record.decode(&Parser::new()).unwrap();
        assert!(packet.has::<Udp>(), "{:?}", link_type);
        assert!(truncated.is_err());
        assert_eq!(packet.has::<Ipv6>(), v6);
        assert_eq!(packet.to_bytes().unwrap(), record.data);
        packet.validate().unwrap();
    }
}

#[test]
fn raw_and_cooked_ipv4_padding_stays_outside_the_datagram() {
    use nata::{datalink::pcapfile::CapturePacket, prelude::*};
    let parser = Parser::new();
    let ip = (Ipv4::default() / Udp::new(5000, 5001) / Raw::new(b"hello"))
        .finalize_into_bytes()
        .unwrap();
    let mut sll = vec![0; 16];
    sll[14..].copy_from_slice(&0x0800u16.to_be_bytes());
    let mut sll2 = vec![0; 20];
    sll2[..2].copy_from_slice(&0x0800u16.to_be_bytes());
    for (link_type, mut data) in [
        (DataLink::RAW, vec![]),
        (DataLink::IPV4, vec![]),
        (DataLink::LINUX_SLL, sll),
        (DataLink::LINUX_SLL2, sll2),
    ] {
        let start = data.len();
        data.extend_from_slice(&ip);
        data.extend_from_slice(&[0; 6]);
        let mut record = CapturePacket {
            link_type,
            original_len: data.len() as u32,
            data,
        };
        let mut packet = record.decode(&parser).unwrap();
        assert_eq!(packet.payload(), Some(&b"hello"[..]));
        assert_eq!(packet.get::<Padding>().unwrap().data, [0; 6]);
        packet.validate().unwrap();
        assert!(packet
            .verify_checksums()
            .unwrap()
            .iter()
            .all(|c| c.status == ChecksumStatus::Valid));
        assert_eq!(packet.to_bytes().unwrap(), record.data);
        assert!(matches!(
            record.decode(&Parser::new().max_layers(packet.len() - 1)),
            Err(PacketError::LayerLimit(_))
        ));
        assert!(matches!(
            parser.parse::<Ipv4>(&record.data[start..]),
            Err(PacketError::TrailingData(6))
        ));
        assert!(matches!(
            record.decode(&Parser::without_bindings()),
            Err(PacketError::TrailingData(_))
        ));
        packet
            .enable_auto_fields()
            .set_payload(b"edit")
            .finalize()
            .unwrap();
        assert_eq!(packet.get::<Ipv4>().unwrap().length.get(), 32);
        assert_eq!(packet.get::<Udp>().unwrap().length.get(), 12);
        assert!(packet.to_bytes().unwrap().ends_with(&[0; 6]));
        // UDP ends one byte inside the IP datagram. That byte is not padding.
        record.data[start + 24..start + 26].copy_from_slice(&12u16.to_be_bytes());
        let packet = record.decode(&parser).unwrap();
        assert_eq!(packet.payload(), Some(&b"hell"[..]));
        assert_eq!(packet.get::<UdpSurplus>().unwrap().data, b"o");
        assert_eq!(packet.get::<Padding>().unwrap().data, [0; 6]);
        packet.validate().unwrap();
        assert_eq!(packet.to_bytes().unwrap(), record.data);
    }
}
