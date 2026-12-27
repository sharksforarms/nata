/*!
Packet interface implementation using `libpnet`
*/
#[cfg(not(feature = "libpcap"))]
use pnet::datalink as backend;
#[cfg(feature = "libpcap")]
use pnet::datalink::pcap as backend;
use pnet::datalink::{Channel, DataLinkReceiver, DataLinkSender};

use super::{DataLinkError, FrameFilter, Interface, InterfaceBuilder, PacketRead, PacketWrite};
use crate::{
    layer::ether::{Ether, MacAddress},
    packet::{Packet, Parser},
};
use alloc::boxed::Box;

/// Pnet reader
pub struct PnetReader {
    packet_parser: Parser,
    filter: Option<FrameFilter>,
    snaplen: usize,
    reader: Box<dyn DataLinkReceiver + 'static>,
}

/// Pnet writer
pub struct PnetWriter {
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
    #[cfg_attr(feature = "libpcap", allow(clippy::needless_update))]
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

    // libpcap lists capture devices without MAC addresses.
    #[cfg(not(feature = "libpcap"))]
    let mac = interface.mac;
    #[cfg(feature = "libpcap")]
    let mac = interface.mac.or_else(|| {
        pnet::datalink::interfaces()
            .into_iter()
            .find(|iface| iface.name == name)
            .and_then(|iface| iface.mac)
    });

    let (tx, rx) = match backend::channel(&interface, config) {
        Ok(Channel::Ethernet(tx, rx)) => Ok((tx, rx)),
        Ok(_) => Err(DataLinkError::UnhandledInterfaceType),
        Err(e) => Err(DataLinkError::IoError(e)),
    }?;

    Ok(Interface::from_parts(
        PnetReader {
            packet_parser: parser,
            reader: rx,
            filter,
            snaplen,
        },
        PnetWriter { writer: tx },
        mac.map(|v| MacAddress(v.octets())),
    ))
}

impl PacketRead for PnetReader {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        loop {
            let frame = self.reader.next()?;
            if self.filter.as_ref().is_some_and(|accept| !accept(frame)) {
                continue;
            }
            return Ok(self
                .packet_parser
                .parse::<Ether>(&frame[..self.snaplen.min(frame.len())])?);
        }
    }
}

impl PacketWrite for PnetWriter {
    fn send_bytes(&mut self, data: &[u8]) -> Result<(), DataLinkError> {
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
    use pnet::datalink;

    #[test]
    fn selected_channel_matches_feature() {
        // Function items have distinct types even when signatures match.
        fn same_function<T>(_: T, _: T) {}
        #[cfg(feature = "libpcap")]
        same_function(backend::channel, datalink::pcap::channel);
        #[cfg(not(feature = "libpcap"))]
        same_function(backend::channel, datalink::channel);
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
                Ok(&[0; 17])
            }
        }
        let mut reader = PnetReader {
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
