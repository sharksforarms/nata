/*!
Read and Write packets over an interface

# Interface Types

[`Interface`] is the backend-neutral API for opening a live network interface.
The selected capture backend is configured through crate features; applications
do not need to name it. Use [`pcapfile::PcapFile`] when the resource is an
offline PCAP file. [`pcapfile::CaptureReader`] also accepts PCAPNG and gzip input.

# Example

The fallible iterator preserves capture and parse errors:

```rust,no_run
use nata::datalink::{Interface, PacketRead};

let interface = Interface::open("lo").unwrap();
let (mut reader, _writer) = interface.into_split();

for packet in reader.try_iter() {
    println!("Packet: {:?}", packet.unwrap());
}
```

Combine custom readers and writers with [`Interface::from_parts`].
*/

#[cfg(feature = "std")]
pub mod pcapfile;

mod pnet;

pub mod error;

use crate::datalink::error::DataLinkError;
use crate::layer::ether::MacAddress;
use crate::packet::{Packet, Parser};
use alloc::boxed::Box;

use std::time::Duration;
type FrameFilter = Box<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Configuration for opening a live capture.
#[must_use]
pub struct InterfaceBuilder {
    name: String,
    parser: Parser,
    timeout: Option<Duration>,
    buffer: Option<usize>,
    promiscuous: bool,
    snaplen: usize,
    filter: Option<FrameFilter>,
}

impl InterfaceBuilder {
    /// Choose the parser used for accepted frames.
    pub fn parser(mut self, parser: Parser) -> Self {
        self.parser = parser;
        self
    }
    /// Request a backend read timeout. This is per read, not a deadline for a filtered stream.
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
    /// Configure the backend receive buffer in bytes.
    pub fn buffer_size(mut self, bytes: usize) -> Self {
        self.buffer = Some(bytes);
        self
    }
    /// Request promiscuous mode (enabled by default).
    pub fn promiscuous(mut self, enabled: bool) -> Self {
        self.promiscuous = enabled;
        self
    }
    /// Limit the bytes passed to the parser after filtering in user space.
    /// A truncated header can produce a decode error.
    pub fn snaplen(mut self, bytes: usize) -> Self {
        self.snaplen = bytes;
        self
    }
    /// Select frames in user space before truncation or decoding.
    pub fn filter(mut self, accept: impl Fn(&[u8]) -> bool + Send + Sync + 'static) -> Self {
        self.filter = Some(Box::new(accept));
        self
    }
    /// Open the configured capture device.
    pub fn open(self) -> Result<Interface, DataLinkError> {
        pnet::open(self)
    }
}

/// A live interface or a pair of custom packet streams.
pub struct Interface {
    reader: InterfaceReader,
    writer: InterfaceWriter,
}

/// Receive half of an interface.
pub struct InterfaceReader {
    reader: Box<dyn PacketRead>,
    mac: Option<MacAddress>,
}
/// Send half of an interface.
pub struct InterfaceWriter {
    writer: Box<dyn PacketWrite>,
    mac: Option<MacAddress>,
}

impl Interface {
    /// Configure a live capture before opening it.
    pub fn builder(name: impl AsRef<str>) -> InterfaceBuilder {
        InterfaceBuilder {
            name: name.as_ref().to_owned(),
            parser: Parser::new(),
            timeout: None,
            buffer: None,
            promiscuous: true,
            snaplen: usize::MAX,
            filter: None,
        }
    }
    /// Open a live interface with default settings.
    pub fn open(name: impl AsRef<str>) -> Result<Self, DataLinkError> {
        Self::builder(name).open()
    }

    /// Assemble an interface from custom streams.
    pub fn from_parts(
        reader: impl PacketRead + 'static,
        writer: impl PacketWrite + 'static,
        mac: Option<MacAddress>,
    ) -> Self {
        Self {
            reader: InterfaceReader {
                reader: Box::new(reader),
                mac: mac.clone(),
            },
            writer: InterfaceWriter {
                writer: Box::new(writer),
                mac,
            },
        }
    }
    /// Receive one packet.
    pub fn recv(&mut self) -> Result<Packet, DataLinkError> {
        self.reader.read()
    }
    /// Send one packet, resolving automatic fields.
    pub fn send(&mut self, packet: Packet) -> Result<(), DataLinkError> {
        self.writer.send(packet)
    }
    /// Borrow both halves independently.
    pub fn split(&mut self) -> (&mut InterfaceReader, &mut InterfaceWriter) {
        (&mut self.reader, &mut self.writer)
    }
    /// Move the receive and send halves out of the interface.
    pub fn into_split(self) -> (InterfaceReader, InterfaceWriter) {
        (self.reader, self.writer)
    }
    /// Interface hardware address, if available.
    pub fn mac_address(&self) -> Option<&MacAddress> {
        self.reader.mac_address()
    }
}

impl InterfaceReader {
    /// Interface hardware address, if available.
    pub fn mac_address(&self) -> Option<&MacAddress> {
        self.mac.as_ref()
    }
}
impl InterfaceWriter {
    /// Interface hardware address, if available.
    pub fn mac_address(&self) -> Option<&MacAddress> {
        self.mac.as_ref()
    }
}

impl PacketRead for InterfaceReader {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        self.reader.read()
    }
}
impl PacketWrite for InterfaceWriter {
    fn send_bytes(&mut self, bytes: &[u8]) -> Result<(), DataLinkError> {
        self.writer.send_bytes(bytes)
    }
}
impl PacketRead for Interface {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        self.recv()
    }
}
impl PacketWrite for Interface {
    fn send_bytes(&mut self, bytes: &[u8]) -> Result<(), DataLinkError> {
        self.writer.send_bytes(bytes)
    }
}

/// Packet read on an interface
pub trait PacketRead: Send {
    /// Read one packet.
    ///
    /// Implementations use [`DataLinkError::Eof`] to signal a normal end of a
    /// finite source such as a PCAP file.
    fn read(&mut self) -> Result<Packet, DataLinkError>;

    /// Read the next packet, treating end-of-file as a normal end of stream.
    fn next_packet(&mut self) -> Result<Option<Packet>, DataLinkError> {
        match self.read() {
            Ok(packet) => Ok(Some(packet)),
            Err(DataLinkError::Eof) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Iterate over packets while preserving read and parse errors.
    fn try_iter(&mut self) -> impl Iterator<Item = Result<Packet, DataLinkError>> + '_
    where
        Self: Sized,
    {
        PacketTryIter { reader: self }
    }
}

impl<T: PacketRead + ?Sized> PacketRead for Box<T> {
    fn read(&mut self) -> Result<Packet, DataLinkError> {
        (**self).read()
    }
}

/// A fallible packet iterator backed by a [`PacketRead`] implementation.
struct PacketTryIter<'a, R: PacketRead + ?Sized> {
    reader: &'a mut R,
}

impl<R: PacketRead + ?Sized> Iterator for PacketTryIter<'_, R> {
    type Item = Result<Packet, DataLinkError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.reader.next_packet() {
            Ok(Some(packet)) => Some(Ok(packet)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        }
    }
}

/// Packet write on an interface
pub trait PacketWrite: Send {
    /// Resolve automatic fields and send a packet.
    fn send(&mut self, packet: Packet) -> Result<(), DataLinkError> {
        self.send_bytes(&packet.finalize_into_bytes()?)
    }

    /// Send the supplied frame unchanged.
    fn send_bytes(&mut self, bytes: &[u8]) -> Result<(), DataLinkError>;
}

impl<T: PacketWrite + ?Sized> PacketWrite for Box<T> {
    fn send_bytes(&mut self, bytes: &[u8]) -> Result<(), DataLinkError> {
        (**self).send_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Sink(std::sync::mpsc::Sender<Vec<u8>>);
    impl PacketWrite for Sink {
        fn send_bytes(&mut self, data: &[u8]) -> Result<(), DataLinkError> {
            self.0.send(data.to_vec()).unwrap();
            Ok(())
        }
    }

    #[test]
    fn split_and_replay() {
        use crate::prelude::*;
        let (tx, rx) = std::sync::mpsc::channel();
        let mut interface = Interface::from_parts(
            EofReader { yielded: false },
            Sink(tx),
            Some(MacAddress::default()),
        );
        let (reader, writer) = interface.split();
        assert_eq!(reader.mac_address(), writer.mac_address());
        assert!(reader.try_iter().next().unwrap().unwrap().is_empty());
        let packet = Ipv4::default() / Udp::default();
        writer.send(packet.clone()).unwrap();
        assert_eq!(rx.recv().unwrap(), packet.finalize_into_bytes().unwrap());
        let (mut reader, mut writer) = interface.into_split();
        assert!(reader.next_packet().unwrap().is_none());
        writer.send_bytes(&[1, 2, 3]).unwrap();
        assert_eq!(rx.recv().unwrap(), [1, 2, 3]);
    }

    struct EofReader {
        yielded: bool,
    }

    impl PacketRead for EofReader {
        fn read(&mut self) -> Result<Packet, DataLinkError> {
            if self.yielded {
                Err(DataLinkError::Eof)
            } else {
                self.yielded = true;
                Ok(Packet::new())
            }
        }
    }

    struct ErrorReader;

    impl PacketRead for ErrorReader {
        fn read(&mut self) -> Result<Packet, DataLinkError> {
            Err(DataLinkError::BufferError)
        }
    }

    #[test]
    fn test_packet_try_iter_stops_at_eof() {
        let mut reader = EofReader { yielded: false };
        let mut packets = reader.try_iter();

        assert!(matches!(packets.next(), Some(Ok(_))));
        assert!(packets.next().is_none());
    }

    #[test]
    fn test_packet_try_iter_preserves_errors() {
        let mut reader = ErrorReader;
        let mut packets = reader.try_iter();

        assert!(matches!(
            packets.next(),
            Some(Err(DataLinkError::BufferError))
        ));
    }
}
