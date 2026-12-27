#![cfg(feature = "std")]

use nata::{
    datalink::{pcapfile::PcapFile, PacketRead},
    layer::{ether::Ether, raw::Raw},
    packet::Packet,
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
