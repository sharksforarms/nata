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
        fcs_len: None,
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
fn classic_pcap_declared_fcs_preserves_full_and_partial_trailers() {
    use nata::{datalink::pcapfile::*, prelude::*};
    let header = PcapHeader {
        datalink: DataLink::from(0x2400_0001),
        ..PcapHeader::default()
    };
    let mut frame = (Ether::default() / Ipv4::default() / Udp::new(1, 2) / Raw::new(b"data"))
        .finalize_into_bytes()
        .unwrap();
    frame.resize(60, 0);
    frame.extend_from_slice(&[1, 2, 3, 4]);

    let mut writer = PcapFileWriter::with_header(Vec::new(), header).unwrap();
    for len in [58, 62, 64] {
        writer
            .write_record(&CaptureRecord {
                timestamp: std::time::Duration::ZERO,
                original_len: 64,
                link_type: DataLink::ETHERNET,
                fcs_len: Some(4),
                data: Cow::Borrowed(&frame[..len]),
            })
            .unwrap();
    }
    let bytes = writer.into_inner();
    let mut reader = PcapFileReader::new(bytes.as_slice()).unwrap();
    let mut copy = PcapFileWriter::with_header(Vec::new(), reader.header()).unwrap();
    for len in [58, 62, 64] {
        let record = reader.next_record().unwrap().unwrap().into_owned();
        assert_eq!(record.fcs_len, Some(4));
        assert_eq!(record.link_type, DataLink::ETHERNET);
        let packet = record.decode(&Parser::new()).unwrap();
        assert_eq!(packet.payload(), Some(&b"data"[..]));
        assert_eq!(
            packet.get::<EthernetFcs>().map(EthernetFcs::as_bytes),
            (len > 60).then(|| &frame[60..len]),
        );
        assert_eq!(
            packet.get::<Padding>().unwrap().data,
            frame[46..len.min(60)]
        );
        assert_eq!(packet.to_bytes().unwrap(), frame[..len]);
        packet.validate().unwrap();
        copy.write_record(&record).unwrap();
    }
    assert_eq!(copy.into_inner(), bytes);
}

#[test]
fn pcapng_ethernet_fcs_uses_interface_and_packet_metadata() {
    use nata::{datalink::pcapfile::*, prelude::*};
    use pcap_file::pcapng::blocks::{
        enhanced_packet::EnhancedPacketOption, interface_description::InterfaceDescriptionOption,
        packet::PacketOption,
    };

    let frame = (Ether::default()
        / Ipv4::default()
        / Udp::new(1, 2)
        / Raw::new(b"data")
        / EthernetFcs::new([1, 2, 3, 4]))
    .finalize_into_bytes()
    .unwrap();
    let mut writer = PcapNgWriter::new(Vec::new()).unwrap();
    for bits in [0, 32, 4] {
        let mut interface = InterfaceDescriptionBlock::new(DataLink::ETHERNET, 65_535);
        interface
            .options
            .push(InterfaceDescriptionOption::IfFcsLen(bits));
        writer.write_pcapng_block(interface).unwrap();
    }
    let data = Cow::Borrowed(frame.as_slice());
    writer
        .write_pcapng_block(EnhancedPacketBlock {
            interface_id: 0,
            timestamp: std::time::Duration::ZERO,
            original_len: frame.len() as u32,
            data: data.clone(),
            options: vec![EnhancedPacketOption::Flags(4 << 5)],
        })
        .unwrap();
    writer
        .write_pcapng_block(PacketBlock {
            interface_id: 1,
            drop_count: 0,
            timestamp: std::time::Duration::ZERO,
            original_len: frame.len() as u32,
            data: data.clone(),
            options: vec![PacketOption::Flags(2 << 5)],
        })
        .unwrap();
    for interface_id in [1, 2] {
        writer
            .write_pcapng_block(EnhancedPacketBlock {
                interface_id,
                timestamp: std::time::Duration::ZERO,
                original_len: frame.len() as u32,
                data: data.clone(),
                options: vec![],
            })
            .unwrap();
    }
    let path = temporary_capture_path("pcapng");
    fs::write(&path, writer.into_inner()).unwrap();
    let mut reader = CaptureReader::open(&path).unwrap();
    let mut stream = CaptureReader::open(&path).unwrap();
    for expected in [4, 2, 4, 4] {
        let record = reader.next_capture_packet().unwrap().unwrap();
        assert_eq!(record.fcs_len, Some(expected));
        let packet = record.decode(&Parser::new()).unwrap();
        assert_eq!(packet.payload(), Some(&b"data"[..]));
        let fcs = packet.get::<EthernetFcs>().map(EthernetFcs::as_bytes);
        assert_eq!(fcs, (expected == 4).then_some(&[1, 2, 3, 4][..]));
        assert_eq!(packet.to_bytes().unwrap(), frame);
        assert_eq!(stream.read().unwrap().to_bytes().unwrap(), frame);
    }
    fs::remove_file(path).unwrap();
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
            timestamp: std::time::Duration::ZERO,
            original_len: 4,
            data: Cow::Owned(vec![4, 5]),
            options: vec![],
        })
        .unwrap();
    writer
        .write_pcapng_block(SimplePacketBlock {
            original_len: 4,
            data: Cow::Owned(vec![6, 7, 8]),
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
                fcs_len: None,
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
            fcs_len: None,
            link_type,
            original_len: data.len() as u32,
            data: data[1..].to_vec(),
        };
        let truncated = short.decode(&Parser::new());
        data.extend(ip.finalize_into_bytes().unwrap());
        let record = CapturePacket {
            fcs_len: None,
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
fn null_decodes_irix_and_legacy_linux_family_headers() {
    use nata::{datalink::pcapfile::CapturePacket, prelude::*};
    let ip4 = (Ipv4::default() / Udp::default())
        .finalize_into_bytes()
        .unwrap();
    let ip6 = (Ipv6::default() / Udp::default())
        .finalize_into_bytes()
        .unwrap();
    for (family, payload, want_v6) in [
        (&[0x00, 0x02, 0x00, 0x00][..], &ip4, false),
        (&[0x00, 0x00, 0x02, 0x00][..], &ip4, false),
        (&[0x00, 0x00, 0x08, 0x00][..], &ip4, false),
        (&[0x00, 0x08, 0x00, 0x00][..], &ip4, false),
        (&[0x00, 0x00, 0x86, 0xdd][..], &ip6, true),
    ] {
        let mut data = family.to_vec();
        data.extend_from_slice(payload);
        let packet = CapturePacket {
            fcs_len: None,
            link_type: DataLink::NULL,
            original_len: data.len() as u32,
            data: data.clone(),
        }
        .decode(&Parser::new())
        .unwrap();
        assert_eq!(packet.has::<Ipv6>(), want_v6, "family={family:02x?}");
        assert!(packet.has::<Udp>());
        assert_eq!(packet.to_bytes().unwrap(), data);
    }
}

#[test]
fn loop_uses_strict_network_order_family() {
    use nata::{datalink::pcapfile::CapturePacket, prelude::*};
    let ip = (Ipv4::default() / Udp::default())
        .finalize_into_bytes()
        .unwrap();
    for family in [2u32.to_be_bytes(), 2u32.to_le_bytes()] {
        let mut data = family.to_vec();
        data.extend_from_slice(&ip);
        let packet = CapturePacket {
            fcs_len: None,
            link_type: DataLink::LOOP,
            original_len: data.len() as u32,
            data,
        }
        .decode(&Parser::new())
        .unwrap();
        assert_eq!(packet.has::<Ipv4>(), family == 2u32.to_be_bytes());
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
            fcs_len: None,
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

#[test]
fn raw_and_cooked_ipv6_padding_stays_outside_the_datagram() {
    use nata::{datalink::pcapfile::CapturePacket, prelude::*};
    let ip = (Ipv6::default() / Udp::new(5000, 5001) / Raw::new(b"hello"))
        .finalize_into_bytes()
        .unwrap();
    let mut sll = vec![0; 16];
    sll[14..].copy_from_slice(&0x86ddu16.to_be_bytes());
    let mut sll2 = vec![0; 20];
    sll2[..2].copy_from_slice(&0x86ddu16.to_be_bytes());
    for (link_type, mut data) in [
        (DataLink::RAW, vec![]),
        (DataLink::IPV6, vec![]),
        (DataLink::LINUX_SLL, sll),
        (DataLink::LINUX_SLL2, sll2),
    ] {
        let start = data.len();
        data.extend_from_slice(&ip);
        data.extend_from_slice(&[0; 6]);
        let record = CapturePacket {
            fcs_len: None,
            link_type,
            original_len: data.len() as u32,
            data: data.clone(),
        };
        let packet = record.decode(&Parser::new()).unwrap();
        assert_eq!(packet.payload(), Some(&b"hello"[..]));
        assert_eq!(packet.get::<Padding>().unwrap().data, [0; 6]);
        assert_eq!(packet.to_bytes().unwrap(), data);
        assert!(matches!(
            Parser::new().parse::<Ipv6>(&data[start..]),
            Err(PacketError::TrailingData(6))
        ));
        packet.validate().unwrap();
    }
    // A zero payload length is reserved for empty IPv6 packets and jumbograms.
    // Without a parsed Jumbo Payload option, retain the bytes as trailing data.
    let mut jumbo_shape = vec![0; 40];
    jumbo_shape[0] = 0x60;
    jumbo_shape[6] = 59;
    jumbo_shape.extend_from_slice(&[1, 2, 3, 4]);
    let record = CapturePacket {
        fcs_len: None,
        link_type: DataLink::RAW,
        original_len: jumbo_shape.len() as u32,
        data: jumbo_shape,
    };
    assert!(matches!(
        record.decode(&Parser::new()),
        Err(PacketError::TrailingData(4))
    ));
}
