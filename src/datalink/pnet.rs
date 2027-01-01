/*!
Packet interface implementation using `libpnet`
*/
#[cfg(not(feature = "libpcap"))]
use pnet::datalink as backend;
use pnet::datalink::DataLinkReceiver;
#[cfg(not(feature = "libpcap"))]
use pnet::datalink::{Channel, DataLinkSender};

use super::pcapfile::{decode_frame, DataLink};
use super::{DataLinkError, FrameFilter, Interface, InterfaceBuilder, PacketRead, PacketWrite};
use crate::{
    layer::ether::MacAddress,
    packet::{Packet, Parser},
};
use alloc::boxed::Box;

/// Pnet reader
pub struct PnetReader {
    link_type: DataLink,
    packet_parser: Parser,
    filter: Option<FrameFilter>,
    snaplen: usize,
    reader: Box<dyn DataLinkReceiver + 'static>,
}

/// Pnet writer
pub struct PnetWriter {
    #[cfg(feature = "libpcap")]
    writer: pcap::Capture<pcap::Active>,
    #[cfg(not(feature = "libpcap"))]
    writer: Box<dyn DataLinkSender + 'static>,
}

pub(super) fn open(options: InterfaceBuilder) -> Result<Interface, DataLinkError> {
    let InterfaceBuilder {
        name,
        parser,
        timeout,
        buffer,
        promiscuous,
        snaplen,
        filter,
    } = options;
    if snaplen == 0 || buffer.is_some_and(|n| n == 0 || n > i32::MAX as usize) {
        return Err(DataLinkError::InvalidSetting("buffer size or snaplen"));
    }
    if timeout.is_some_and(|t| t.as_millis() == 0 || t.as_millis() > i32::MAX as u128) {
        return Err(DataLinkError::InvalidSetting("read timeout"));
    }
    #[cfg(all(windows, not(feature = "libpcap")))]
    if timeout.is_some() {
        return Err(DataLinkError::UnsupportedSetting("read timeout"));
    }
    #[cfg(not(feature = "libpcap"))]
    let (tx, rx, mac, link_type) = {
        let config = backend::Config {
            promiscuous,
            read_timeout: timeout,
            read_buffer_size: buffer.unwrap_or_else(|| backend::Config::default().read_buffer_size),
            ..Default::default()
        };
        let interface = backend::interfaces()
            .into_iter()
            .find(|iface| iface.name == name)
            .ok_or(DataLinkError::InterfaceNotFound)?;
        match backend::channel(&interface, config)? {
            Channel::Ethernet(tx, rx) => (tx, rx, interface.mac, DataLink::ETHERNET),
            _ => return Err(DataLinkError::UnhandledInterfaceType),
        }
    };

    #[cfg(feature = "libpcap")]
    let (tx, rx, mac, link_type) = {
        let device = pcap::Device::list()
            .map_err(std::io::Error::other)?
            .into_iter()
            .find(|iface| iface.name == name)
            .ok_or(DataLinkError::InterfaceNotFound)?;
        let mut capture = pcap::Capture::from_device(device)
            .map_err(std::io::Error::other)?
            .promisc(promiscuous);
        if let Some(timeout) = timeout {
            capture = capture.timeout(timeout.as_millis() as i32);
        }
        if let Some(buffer) = buffer {
            capture = capture.buffer_size(buffer as i32);
        }
        let rx = capture.open().map_err(std::io::Error::other)?;
        let link_type = capture_link_type(rx.get_datalink())?;
        // A blocking next_packet must never hold a lock needed by sendpacket.
        let tx = pcap::Capture::from_device(name.as_str())
            .map_err(std::io::Error::other)?
            .open()
            .map_err(std::io::Error::other)?;
        let mac = pnet::datalink::interfaces()
            .into_iter()
            .find(|iface| iface.name == name)
            .and_then(|iface| iface.mac);
        (tx, Box::new(PcapReceiver(rx)), mac, link_type)
    };

    Ok(Interface::from_parts(
        PnetReader {
            link_type,
            packet_parser: parser,
            reader: rx,
            filter,
            snaplen,
        },
        PnetWriter { writer: tx },
        mac.map(|v| MacAddress(v.octets())),
    ))
}

#[cfg(feature = "libpcap")]
struct PcapReceiver(pcap::Capture<pcap::Active>);

#[cfg(feature = "libpcap")]
impl DataLinkReceiver for PcapReceiver {
    fn next(&mut self) -> std::io::Result<&[u8]> {
        self.0
            .next_packet()
            .map(|packet| packet.data)
            .map_err(std::io::Error::other)
    }
}

#[cfg(feature = "libpcap")]
fn capture_link_type(link: pcap::Linktype) -> Result<DataLink, DataLinkError> {
    // Live DLT numbers (especially RAW and LOOP) vary by platform.
    match link.get_name().as_deref() {
        Ok("EN10MB") => Ok(DataLink::ETHERNET),
        Ok("RAW") => Ok(DataLink::RAW),
        Ok("IPV4") => Ok(DataLink::IPV4),
        Ok("IPV6") => Ok(DataLink::IPV6),
        Ok("NULL") => Ok(DataLink::NULL),
        Ok("LOOP") => Ok(DataLink::LOOP),
        Ok("LINUX_SLL") => Ok(DataLink::LINUX_SLL),
        Ok("LINUX_SLL2") => Ok(DataLink::LINUX_SLL2),
        _ => Err(DataLinkError::UnhandledInterfaceType),
    }
}

impl PacketRead for PnetReader {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        loop {
            let frame = self.reader.next()?;
            if self.filter.as_ref().is_some_and(|accept| !accept(frame)) {
                continue;
            }
            return Ok(decode_frame(
                &self.packet_parser,
                self.link_type,
                &frame[..self.snaplen.min(frame.len())],
            )?);
        }
    }
}

impl PacketWrite for PnetWriter {
    fn send_bytes(&mut self, data: &[u8]) -> Result<(), DataLinkError> {
        #[cfg(feature = "libpcap")]
        return Ok(self
            .writer
            .sendpacket(data)
            .map_err(std::io::Error::other)?);
        #[cfg(not(feature = "libpcap"))]
        if let Some(res) = self.writer.send_to(data, None) {
            Ok(res?)
        } else {
            Err(DataLinkError::BufferError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::PacketError;
    #[cfg(not(feature = "libpcap"))]
    use pnet::datalink;

    #[cfg(not(feature = "libpcap"))]
    #[test]
    fn selected_channel_matches_feature() {
        // Function items have distinct types even when signatures match.
        fn same_function<T>(_: T, _: T) {}
        same_function(backend::channel, datalink::channel);
    }

    #[cfg(feature = "libpcap")]
    #[test]
    fn native_link_types() {
        let raw = pcap::Linktype::from_name("RAW").unwrap();
        assert_eq!(capture_link_type(raw).unwrap(), DataLink::RAW);
        assert!(matches!(
            capture_link_type(pcap::Linktype::PPP),
            Err(DataLinkError::UnhandledInterfaceType)
        ));
    }

    #[test]
    fn filters_before_limiting_decode_length() {
        struct Frames(u8);
        impl DataLinkReceiver for Frames {
            fn next(&mut self) -> std::io::Result<&[u8]> {
                self.0 += 1;
                match self.0 {
                    1 => Ok(&[1; 17]),
                    2 => Ok(&[2; 17]),
                    _ => panic!("unexpected read"),
                }
            }
        }
        let mut reader = PnetReader {
            link_type: DataLink::ETHERNET,
            packet_parser: Parser::without_bindings(),
            filter: Some(Box::new(|data| data.len() == 17 && data[0] == 2)),
            snaplen: 14,
            reader: Box::new(Frames(0)),
        };
        assert_eq!(reader.read().unwrap().to_bytes().unwrap(), [2; 14]);
        assert!(matches!(
            Interface::builder("unused").snaplen(0).open(),
            Err(DataLinkError::InvalidSetting(_))
        ));
    }

    #[test]
    fn live_reader_reports_trailing_data() {
        struct Frame;
        impl DataLinkReceiver for Frame {
            fn next(&mut self) -> std::io::Result<&[u8]> {
                // Ethernet II with three unparsed bytes. A zero length declares padding.
                Ok(&[0xff; 17])
            }
        }
        let mut reader = PnetReader {
            link_type: DataLink::ETHERNET,
            packet_parser: Parser::without_bindings(),
            reader: Box::new(Frame),
            filter: None,
            snaplen: usize::MAX,
        };
        assert!(matches!(
            reader.read(),
            Err(DataLinkError::PacketError(PacketError::TrailingData(3)))
        ));
    }
}
