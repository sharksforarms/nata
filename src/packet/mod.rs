/*!
Packet parsing and construction.
*/

use crate::layer::{IntoLayer, LayerOwned, PacketLayer};
use alloc::{boxed::Box, string::String, vec, vec::Vec};
use core::{any::TypeId, fmt, ops::Div};
use hashbrown::HashMap;

mod bindings;

pub mod error;
pub use error::PacketError;

use crate::layer::{padding::Padding, raw::Raw, LayerError, Layers};
mod validation;
pub use validation::{Checksum, ChecksumStatus};

/// A packet is an ordered collection of [`PacketLayer`]s.
#[derive(Debug, Default, Clone)]
pub struct Packet {
    layers: Vec<LayerOwned>,
}

#[derive(Clone, Copy)]
struct PacketBounds {
    frame_end: usize,
    padding_start: usize,
    // UDP layer index and the end of the UDP datagram.
    udp_surplus: Option<(usize, usize)>,
}

impl Packet {
    /// Create an empty packet
    pub fn new() -> Self {
        Self::default()
    }

    /// Start building a packet without exposing its erased layer storage.
    pub fn builder() -> PacketBuilder {
        PacketBuilder::default()
    }

    /// Construct a packet containing one layer.
    pub fn from_layer<L: IntoLayer>(layer: L) -> Self {
        Self {
            layers: vec![layer.into_layer()],
        }
    }

    fn from_boxed_layers(layers: Vec<LayerOwned>) -> Self {
        Self { layers }
    }

    /// Number of layers, including raw payload and padding.
    pub fn len(&self) -> usize {
        self.layers.len()
    }

    /// Whether this packet has no layers.
    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Append a layer. Resolve automatic fields with [`Self::finalize`].
    pub fn push<L: IntoLayer>(&mut self, layer: L) -> &mut Self {
        self.invalidate();
        self.layers.push(layer.into_layer());
        self
    }

    /// Insert before index, or append at len(). Invalid indices leave the packet intact.
    pub fn insert(&mut self, index: usize, layer: impl IntoLayer) -> Result<(), PacketError> {
        if index > self.len() {
            return Err(PacketError::InvalidIndex(index));
        }
        self.invalidate();
        self.layers.insert(index, layer.into_layer());
        Ok(())
    }

    /// Replace one layer and return the previous layer.
    pub fn replace(
        &mut self,
        index: usize,
        layer: impl IntoLayer,
    ) -> Result<LayerOwned, PacketError> {
        if index >= self.len() {
            return Err(PacketError::InvalidIndex(index));
        }
        let old = core::mem::replace(&mut self.layers[index], layer.into_layer());
        self.invalidate();
        Ok(old)
    }

    /// Remove the first matching layer and return it.
    pub fn remove<T: PacketLayer>(&mut self) -> Option<T> {
        let index = self
            .layers
            .iter()
            .position(|layer| layer.as_any().is::<T>())?;
        let old: Box<dyn core::any::Any> = self.layers.remove(index);
        self.invalidate();
        old.downcast::<T>().ok().map(|value| *value)
    }

    fn payload_end(&self) -> usize {
        let start = self.padding_start(self.frame_end());
        if start > 0 && self.layers[start - 1].as_any().is::<UdpSurplus>() {
            start - 1
        } else {
            start
        }
    }

    fn frame_end(&self) -> usize {
        if self
            .layers
            .last()
            .is_some_and(|layer| layer.as_any().is::<EthernetFcs>())
        {
            self.len() - 1
        } else {
            self.len()
        }
    }

    fn padding_start(&self, frame_end: usize) -> usize {
        self.layers[..frame_end]
            .iter()
            .rposition(|layer| !layer.as_any().is::<Padding>())
            .map_or(0, |index| index + 1)
    }

    fn checked_bounds(&self) -> Result<PacketBounds, PacketError> {
        let frame_end = self.frame_end();
        if let Some(index) = self
            .layers
            .iter()
            .position(|layer| layer.as_any().is::<EthernetFcs>())
        {
            if index != frame_end
                || !self
                    .layers
                    .first()
                    .is_some_and(|layer| layer.as_any().is::<Ether>())
            {
                return Err(PacketError::InvalidField {
                    index,
                    field: "ethernet.fcs",
                });
            }
        }
        let end = self.padding_start(frame_end);
        if let Some(index) = self.layers[..end]
            .iter()
            .position(|layer| layer.as_any().is::<Padding>())
        {
            return Err(PacketError::InvalidField {
                index,
                field: "padding",
            });
        }
        let udp_surplus = if let Some(index) = self.layers[..end]
            .iter()
            .position(|layer| layer.as_any().is::<UdpSurplus>())
        {
            let udp = self.layers[..index]
                .iter()
                .rposition(|layer| layer.as_any().is::<Udp>());
            let Some(udp) = udp
                .filter(|&udp| index + 1 == end && is_udp_ip_parent(Layers(&self.layers[..udp])))
            else {
                return Err(PacketError::InvalidField {
                    index,
                    field: "udp_surplus",
                });
            };
            Some((udp, index))
        } else {
            None
        };
        Ok(PacketBounds {
            frame_end,
            padding_start: end,
            udp_surplus,
        })
    }

    // Only the enclosing link layer can include terminal padding in its view.
    fn layer_end(&self, index: usize, bounds: PacketBounds) -> usize {
        let end = bounds.padding_start;
        if index == 0
            && end > 1
            && end < bounds.frame_end
            && self.layers[0].accepts_padding(self.layers[1].as_ref())
        {
            bounds.frame_end
        } else if let Some((udp, surplus)) = bounds.udp_surplus {
            if (udp..surplus).contains(&index) {
                return surplus;
            }
            end
        } else {
            end
        }
    }

    /// Borrow the final raw payload before [UdpSurplus], [Padding], and [EthernetFcs].
    pub fn payload(&self) -> Option<&[u8]> {
        self.layers[..self.payload_end()]
            .last()?
            .as_any()
            .downcast_ref::<Raw>()
            .map(Raw::payload)
    }

    /// Replace or insert the raw payload before [UdpSurplus], [Padding], and [EthernetFcs].
    pub fn set_payload(&mut self, payload: impl AsRef<[u8]>) -> &mut Self {
        let end = self.payload_end();
        self.invalidate();
        let raw = Raw::new(payload).into_layer();
        if end > 0 && self.layers[end - 1].as_any().is::<Raw>() {
            self.layers[end - 1] = raw;
        } else {
            self.layers.insert(end, raw);
        }
        self
    }

    fn invalidate(&mut self) {
        for layer in &mut self.layers {
            layer.invalidate();
        }
    }

    /// Recalculate captured fields on the next finalization, except for user overrides.
    pub fn enable_auto_fields(&mut self) -> &mut Self {
        for layer in &mut self.layers {
            layer.enable_auto_fields();
        }
        self
    }

    /// Infer protocol identifiers, then finalize from the payload outward.
    pub fn finalize(&mut self) -> Result<(), PacketError> {
        let bounds = self.checked_bounds()?;
        for i in 0..bounds.padding_start {
            let limit = self.layer_end(i, bounds);
            let (prev, next) = self.layers[..limit].split_at_mut(i + 1);
            bindings::infer_protocol(prev[i].as_mut(), next.first().map(|l| l.as_ref()));
        }
        for i in (0..bounds.padding_start).rev() {
            let limit = self.layer_end(i, bounds);
            let (prev, rest) = self.layers[..limit].split_at_mut(i);
            let (current, next) = rest.split_at_mut(1);
            current[0].finalize(Layers(prev), Layers(next))?;
            Self::check_ready(current[0].as_ref())?;
        }
        Ok(())
    }

    fn check_ready(layer: &dyn PacketLayer) -> Result<(), PacketError> {
        if let Some(field) = layer.pending_field() {
            return Err(PacketError::Unresolved {
                layer: layer.name(),
                field,
            });
        }
        Ok(())
    }

    /// Iterate over the packet's layers without exposing the backing boxes.
    pub fn iter(&self) -> impl Iterator<Item = &dyn PacketLayer> {
        self.layers.iter().map(|layer| layer.as_ref())
    }

    /// Return the first layer of type `T`.
    pub fn get<T: PacketLayer + 'static>(&self) -> Option<&T> {
        self.layers
            .iter()
            .find_map(|layer| layer.as_any().downcast_ref::<T>())
    }

    /// Borrow the first matching layer and mark automatic fields for recalculation.
    pub fn get_mut<T: PacketLayer + 'static>(&mut self) -> Option<&mut T> {
        let index = self
            .layers
            .iter()
            .position(|layer| layer.as_any().is::<T>())?;
        self.invalidate();
        self.layers[index].as_any_mut().downcast_mut::<T>()
    }

    /// Return all layers of type `T`.
    pub fn get_all<T: PacketLayer + 'static>(&self) -> impl Iterator<Item = &T> {
        self.layers
            .iter()
            .filter_map(|layer| layer.as_any().downcast_ref::<T>())
    }

    /// Return whether the packet contains a layer of type `T`.
    pub fn has<T: PacketLayer + 'static>(&self) -> bool {
        self.get::<T>().is_some()
    }

    /// Get the zero-based nth occurrence of a layer type.
    pub fn get_nth<T: PacketLayer>(&self, n: usize) -> Option<&T> {
        self.get_all::<T>().nth(n)
    }

    /// Mutably borrow all matching layers, invalidating calculated fields.
    pub fn get_all_mut<T: PacketLayer>(&mut self) -> impl Iterator<Item = &mut T> {
        self.invalidate();
        self.layers
            .iter_mut()
            .filter_map(|layer| layer.as_any_mut().downcast_mut::<T>())
    }

    /// Return a compact, slash-separated layer summary.
    pub fn summary(&self) -> String {
        let mut summary = String::new();
        for (index, layer) in self.iter().enumerate() {
            if index != 0 {
                summary.push_str(" / ");
            }
            summary.push_str(layer.name());
        }
        summary
    }

    /// Size of the stored wire representation, in bytes.
    pub fn encoded_len(&self) -> Result<usize, PacketError> {
        self.iter().try_for_each(Self::check_ready)?;
        Ok(crate::layer::utils::length_of_layers(&self.layers)?)
    }

    /// Encode stored fields exactly. Unresolved automatic fields are an error.
    pub fn to_bytes(&self) -> Result<Vec<u8>, PacketError> {
        let mut bytes = Vec::new();
        self.encode_into(&mut bytes)?;
        Ok(bytes)
    }

    /// Append stored fields without recalculation. On error, discard appended bytes.
    pub fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<(), PacketError> {
        let start = buffer.len();
        let result = self.iter().try_for_each(|layer| {
            Self::check_ready(layer)?;
            layer.encode_into(buffer)?;
            Ok(())
        });
        if result.is_err() {
            buffer.truncate(start);
        }
        result
    }

    /// Consume the packet and encode stored fields without recalculation.
    pub fn into_bytes(self) -> Result<Vec<u8>, PacketError> {
        self.to_bytes()
    }

    /// Resolve automatic fields and consume the packet.
    pub fn finalize_into_bytes(mut self) -> Result<Vec<u8>, PacketError> {
        self.finalize()?;
        self.into_bytes()
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.summary())
    }
}

/// A fluent packet builder.
#[derive(Debug, Default)]
pub struct PacketBuilder {
    packet: Packet,
}

impl PacketBuilder {
    /// Append a layer to the packet being built.
    pub fn layer<L: IntoLayer>(mut self, layer: L) -> Self {
        self.packet.push(layer);
        self
    }

    /// Append a raw payload layer.
    pub fn payload<P: AsRef<[u8]>>(mut self, payload: P) -> Self {
        self.packet.push(Raw::new(payload));
        self
    }

    /// Finalize and return the completed packet.
    pub fn build(mut self) -> Result<Packet, PacketError> {
        self.packet.finalize()?;
        Ok(self.packet)
    }
}

/// Convert one layer into a packet so additional layers can be composed with
/// the `/` operator.
pub trait IntoPacket {
    /// Convert this layer into a packet.
    fn into_packet(self) -> Packet;
}

impl<L: IntoLayer> IntoPacket for L {
    fn into_packet(self) -> Packet {
        Packet::from_layer(self)
    }
}

impl<L: IntoLayer> Div<L> for Packet {
    type Output = Packet;

    fn div(mut self, layer: L) -> Self::Output {
        self.push(layer);
        self
    }
}

macro_rules! compose {
    ($($ty:ty),+) => {$(
        impl<L: IntoLayer> Div<L> for $ty {
            type Output = Packet;
            fn div(self, layer: L) -> Packet { self.into_packet() / layer }
        }
    )+}
}
use crate::layer::{
    capture::{LinuxSll, LinuxSll2, Loop, Loopback},
    ether::{Ether, EthernetFcs},
    icmp::Icmp4,
    ip::{Ipv4, Ipv6, Ipv6JumboHopByHop},
    tcp::Tcp,
    udp::{Udp, UdpSurplus},
};
compose!(LinuxSll, LinuxSll2, Loopback, Loop, Ether, Ipv4, Ipv6, Tcp, Udp, Icmp4, Raw, Padding);

fn is_udp_ip_parent(prev: Layers<'_>) -> bool {
    if Ipv6JumboHopByHop::udp_parent(prev).is_some() {
        return true;
    }
    let Some(layer) = prev.last().map(|l| l.as_any()) else {
        return false;
    };
    layer.is::<Ipv6>()
        || layer
            .downcast_ref::<Ipv4>()
            .is_some_and(|ip| ip.offset == 0 && ip.flags & 1 == 0)
}

type DecodeFn = fn(&[u8]) -> Result<(&[u8], LayerOwned), crate::LayerError>;

/// A named decoder selected by a dynamic [`Parser::bind_layer`] callback.
#[derive(Clone, Copy)]
pub struct Decoder {
    name: &'static str,
    decode: DecodeFn,
}

impl Decoder {
    /// Decode the next layer as `T`.
    pub fn of<T: PacketLayer>() -> Self {
        Self {
            name: core::any::type_name::<T>()
                .rsplit("::")
                .next()
                .unwrap_or("Layer"),
            decode: |bytes| T::parse(bytes).map(|(rest, layer)| (rest, layer.into_layer())),
        }
    }
}

type LayerBinding = Box<dyn Fn(&dyn PacketLayer, &[u8]) -> Option<Decoder> + Send + Sync>;

/**
Parse a [Packet] given layer binding rules

A layer binding specifies which [PacketLayer] to read next,
given the current parsed layer and remaining data.

Bindings are executed in reverse order. This allows clients to push new bindings to extend
existing behaviour.
*/
pub struct Parser {
    layer_bindings: HashMap<TypeId, Vec<LayerBinding>>,
    max_layers: usize,
    max_bytes: usize,
}

impl Parser {
    /// Create a packet parser with default bindings.
    ///
    /// IPv4 fragment bodies stay in [Raw], including the first fragment.
    /// The parser does not reassemble datagrams. If a capture ends early
    /// but the headers decode, use [Packet::validate] to detect missing bytes.
    pub fn new() -> Self {
        Parser::default()
    }

    /// Create a packet parser without any default bindings
    pub fn without_bindings() -> Self {
        Parser {
            layer_bindings: HashMap::new(),
            max_layers: 64,
            max_bytes: usize::MAX,
        }
    }

    /// Limit decoded layers, including the first header and payload (default 64).
    pub fn max_layers(mut self, limit: usize) -> Self {
        self.max_layers = limit;
        self
    }
    /// Reject input slices above this byte count before parsing (unlimited by default).
    pub fn max_bytes(mut self, limit: usize) -> Self {
        self.max_bytes = limit;
        self
    }

    /// Add a typed, chainable binding from one layer to another.
    ///
    /// The predicate receives the current layer and the remaining input. If
    /// it returns `true`, `To` is parsed next. Bindings added later take
    /// precedence over earlier bindings for the same source layer.
    pub fn bind<From, To>(
        mut self,
        predicate: impl 'static + Send + Sync + Fn(&From, &[u8]) -> bool,
    ) -> Self
    where
        From: PacketLayer + 'static,
        To: PacketLayer + 'static,
    {
        self.bind_layer(move |layer: &From, rest| {
            if predicate(layer, rest) {
                Some(Decoder::of::<To>())
            } else {
                None
            }
        });
        self
    }

    /// Add an advanced dynamic binding to the packet parser.
    ///
    /// The callback receives the current typed layer and remaining input. It
    /// may return any layer parser, which is useful when one source layer can
    /// lead to multiple protocol types. For a fixed destination type, prefer
    /// the chainable [`Parser::bind`] API.
    pub fn bind_layer<LayerType: PacketLayer + 'static, F>(&mut self, f: F)
    where
        F: 'static + Send + Sync + Fn(&LayerType, &[u8]) -> Option<Decoder>,
    {
        self.layer_bindings
            .entry(TypeId::of::<LayerType>())
            .or_default()
            .push(Box::new(move |layer, rest| {
                f(layer.as_any().downcast_ref()?, rest)
            }));
    }

    /// Parse a complete packet from bytes.
    ///
    /// Decoding requires readable layer boundaries and returns an error if the
    /// parser stops before consuming all input. Use [Packet::validate] and
    /// [Packet::verify_checksums] to check a decoded packet. Use
    /// [`Parser::parse_partial`] when trailing bytes are expected.
    pub fn parse<T: PacketLayer + 'static>(&self, input: &[u8]) -> Result<Packet, PacketError> {
        self.parse_complete::<T>(input, false)
    }

    /// Parse an Ethernet frame whose captured FCS size is known.
    ///
    /// Pass four for a complete FCS or fewer bytes for a truncated FCS.
    /// The FCS is retained without validation.
    pub fn parse_ethernet_with_fcs(
        &self,
        input: &[u8],
        fcs_len: usize,
    ) -> Result<Packet, PacketError> {
        if input.len() > self.max_bytes {
            return Err(PacketError::ByteLimit(self.max_bytes));
        }
        if fcs_len > 4 {
            return Err(PacketError::InvalidField {
                index: 0,
                field: "ethernet.fcs",
            });
        }
        let split = input
            .len()
            .checked_sub(fcs_len)
            .ok_or(PacketError::Incomplete(fcs_len.saturating_sub(input.len())))?;
        let (frame, fcs) = input.split_at(split);
        let mut packet = self.parse::<Ether>(frame)?;
        if !fcs.is_empty() {
            if packet.len() >= self.max_layers {
                return Err(PacketError::LayerLimit(self.max_layers));
            }
            packet.layers.push(EthernetFcs::parse(fcs)?.1.into_layer());
        }
        Ok(packet)
    }

    // A raw capture can carry padding beyond the first header's declared
    // payload. Standalone parsing must still report that remainder.
    pub(crate) fn parse_complete<T: PacketLayer>(
        &self,
        input: &[u8],
        allow_outer_padding: bool,
    ) -> Result<Packet, PacketError> {
        let (rest, packet) = self.parse_inner::<T>(input, allow_outer_padding)?;
        if rest.is_empty() {
            Ok(packet)
        } else {
            Err(PacketError::TrailingData(rest.len()))
        }
    }

    /// Parse a packet, returning any unparsed trailing data.
    pub fn parse_partial<'a, T: PacketLayer + 'static>(
        &self,
        input: &'a [u8],
    ) -> Result<(&'a [u8], Packet), PacketError> {
        self.parse_inner::<T>(input, false)
    }

    fn parse_inner<'a, T: PacketLayer>(
        &self,
        input: &'a [u8],
        allow_outer_padding: bool,
    ) -> Result<(&'a [u8], Packet), PacketError> {
        if input.len() > self.max_bytes {
            return Err(PacketError::ByteLimit(self.max_bytes));
        }
        let mut layers: Vec<LayerOwned> = vec![];
        let mut offset = 0;
        let mut end = input.len();
        let mut padding_start = None;
        let mut udp_surplus = None;
        let mut decoder = Decoder::of::<T>();
        loop {
            if layers.len() >= self.max_layers {
                return Err(PacketError::LayerLimit(self.max_layers));
            }
            let rest = &input[offset..end];
            let (remaining, layer) =
                (decoder.decode)(rest).map_err(|source| PacketError::Parse {
                    layer: decoder.name,
                    offset,
                    source,
                })?;
            if remaining.len() >= rest.len() && !remaining.is_empty() {
                return Err(PacketError::NoProgress(offset));
            }
            let consumed = rest.len() - remaining.len();
            let any = layer.as_any();
            let payload_len = if let Some(ip) = any.downcast_ref::<Ipv6>() {
                Ipv6JumboHopByHop::payload_bound(ip, remaining).map(Some)
            } else if let Some(udp) = any.downcast_ref::<Udp>() {
                udp.contextual_payload_len(Layers(&layers))
            } else {
                layer.payload_len()
            }
            .map_err(|source| match source {
                LayerError::InvalidLength => PacketError::InvalidField {
                    index: layers.len(),
                    field: "length",
                },
                source => PacketError::Parse {
                    layer: decoder.name,
                    offset,
                    source,
                },
            })?;
            if let Some(len) = payload_len {
                // Keep short captures readable. Validation reports missing bytes.
                let payload_end = offset + consumed + len.min(remaining.len());
                if payload_end < end
                    && layer.as_any().is::<Udp>()
                    && is_udp_ip_parent(Layers(&layers))
                {
                    udp_surplus = Some(payload_end..end);
                }
                end = payload_end;
                if end < input.len()
                    && ((layers.is_empty()
                        && (allow_outer_padding || layer.allows_frame_padding()))
                        || (layers.len() == 1 && layers[0].accepts_padding(layer.as_ref())))
                {
                    padding_start = Some(end);
                }
            }
            offset += consumed;
            let rest = &input[offset..end];
            let next = if rest.is_empty() {
                None
            } else {
                self.layer_bindings
                    .get(&layer.as_any().type_id())
                    .and_then(|callbacks| {
                        callbacks
                            .iter()
                            .rev()
                            .find_map(|callback| callback(layer.as_ref(), rest))
                    })
            };
            layers.push(layer);
            match next {
                Some(next) => decoder = next,
                None => break,
            }
        }
        // Preserve the surplus only when the complete UDP payload was decoded.
        if let Some(range) = udp_surplus.filter(|range| range.start == offset) {
            if layers.len() >= self.max_layers {
                return Err(PacketError::LayerLimit(self.max_layers));
            }
            offset = range.end;
            layers.push(UdpSurplus::new(&input[range]).into_layer());
        }
        // If decoding stopped early, return one contiguous remainder.
        if padding_start == Some(offset) {
            if layers.len() >= self.max_layers {
                return Err(PacketError::LayerLimit(self.max_layers));
            }
            layers.push(Padding::new(&input[offset..]).into_layer());
            offset = input.len();
        }
        Ok((&input[offset..], Packet::from_boxed_layers(layers)))
    }
}

impl Default for Parser {
    fn default() -> Self {
        bindings::create_packetparser()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::{LayerError, PacketLayer};

    macro_rules! declare_test_layer {
        ($name:ident, $bytes:tt) => {
            #[derive(Debug, Clone)]
            struct $name {}
            #[allow(dead_code)]
            impl $name {
                fn new() -> Self {
                    Self {}
                }
            }
            impl PacketLayer for $name {
                fn finalize(
                    &mut self,
                    _prev: Layers<'_>,
                    _next: Layers<'_>,
                ) -> Result<(), LayerError> {
                    Ok(())
                }

                fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError>
                where
                    Self: Sized,
                {
                    let (val, rest) = input.split_at($bytes.len());
                    assert_eq!(val, $bytes);
                    Ok((rest, Self {}))
                }

                fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
                    Ok($bytes.to_vec())
                }
            }
        };
    }

    declare_test_layer!(Layer0, b"layer0");
    declare_test_layer!(Layer1, b"layer1");
    declare_test_layer!(Layer2, b"layer2");

    #[test]
    fn test_packet_owned_layers() {
        let mut packet = Packet::from_layer(Layer0::new());
        packet.push(Layer1::new());
        assert_eq!(2, packet.len());
    }

    #[test]
    fn test_packet_bytes() {
        let layer0 = Box::new(Layer0::new());
        let layer1 = Box::new(Layer1::new());
        let layer2 = Box::new(Layer2::new());

        let layers: Vec<LayerOwned> = vec![layer0, layer1, layer2];
        let packet = Packet::from_boxed_layers(layers);
        assert_eq!(b"layer0layer1layer2".to_vec(), packet.into_bytes().unwrap());
    }

    #[test]
    fn test_packet_finalize_lengths() {
        // test a range on lengths for the packet finalize function
        for i in 0..5 {
            let layers: Vec<LayerOwned> = (0..i)
                .map(|_| Box::new(Layer0::new()) as LayerOwned)
                .collect();
            let mut packet = Packet::from_boxed_layers(layers);
            packet.finalize().unwrap();
        }
    }

    #[test]
    fn test_packet_finalize() {
        #[derive(Debug, PartialEq, Clone)]
        struct TestLayer {
            count: u8,                // count increases every time the layer is finalized
            expected_num_prev: usize, // expected number of previous layers when finalized is called
            expected_num_next: usize, // expected number of next layers when finalized is called
        }

        impl TestLayer {
            fn new(expected_num_prev: usize, expected_num_next: usize) -> Self {
                Self {
                    count: 0,
                    expected_num_prev,
                    expected_num_next,
                }
            }
        }

        impl PacketLayer for TestLayer {
            fn finalize(&mut self, prev: Layers<'_>, next: Layers<'_>) -> Result<(), LayerError> {
                assert_eq!(self.expected_num_prev, prev.len());
                assert_eq!(self.expected_num_next, next.len());
                self.count += 1;
                Ok(())
            }

            fn parse(_input: &[u8]) -> Result<(&[u8], Self), LayerError>
            where
                Self: Sized,
            {
                unimplemented!()
            }

            fn to_bytes(&self) -> Result<Vec<u8>, LayerError> {
                unimplemented!()
            }
        }

        let layers: Vec<LayerOwned> = vec![
            Box::new(TestLayer::new(0, 2)),
            Box::new(TestLayer::new(1, 1)),
            Box::new(TestLayer::new(2, 0)),
        ];
        let mut packet = Packet::from_boxed_layers(layers);
        packet.finalize().unwrap();

        // Get layers back as `TestLayer`
        let test_layers: Vec<_> = packet.get_all::<TestLayer>().collect();

        assert_eq!(3, test_layers.len());
        for layer in test_layers {
            assert_eq!(1, layer.count);
        }
    }

    #[test]
    fn test_packet_parser_bind_layer() {
        let mut pb = Parser::without_bindings();
        assert_eq!(0, pb.layer_bindings.len());

        pb.bind_layer(|_from: &Layer0, _rest| Some(Decoder::of::<Layer1>()));
        assert_eq!(1, pb.layer_bindings.len());
        assert_eq!(
            1,
            pb.layer_bindings
                .get(&TypeId::of::<Layer0>())
                .unwrap()
                .len()
        );

        pb.bind_layer(|_from: &Layer0, _rest| Some(Decoder::of::<Layer1>()));
        assert_eq!(1, pb.layer_bindings.len());
        assert_eq!(
            2,
            pb.layer_bindings
                .get(&TypeId::of::<Layer0>())
                .unwrap()
                .len()
        );
    }

    #[test]
    fn test_packet_parser_bind_layer_rest() {
        let mut pb = Parser::without_bindings();
        assert_eq!(0, pb.layer_bindings.len());

        pb.bind_layer(|_from: &Layer0, rest| {
            assert_eq!(8, rest.len());
            Some(Decoder::of::<Layer1>())
        });

        assert_eq!(1, pb.layer_bindings.len());

        pb.parse_partial::<Layer0>(b"layer0").unwrap();
    }

    #[test]
    fn test_packet_parser_none() {
        let mut pb = Parser::without_bindings();
        assert_eq!(0, pb.layer_bindings.len());

        {
            pb.bind_layer(|_from: &Layer0, _rest| None);

            let (rest, packet) = pb.parse_partial::<Layer0>(b"layer0").unwrap();
            let mut layers = packet.iter();
            assert!(rest.is_empty());
            assert!(layers.next().unwrap().as_any().is::<Layer0>());
            assert!(layers.next().is_none());
        }

        {
            pb.bind_layer(|_from: &Layer0, _rest| Some(Decoder::of::<Layer1>()));

            let (rest, packet) = pb.parse_partial::<Layer0>(b"layer0layer1").unwrap();
            let mut layers = packet.iter();
            assert!(rest.is_empty());
            assert!(layers.next().unwrap().as_any().is::<Layer0>());
            assert!(layers.next().unwrap().as_any().is::<Layer1>());
            assert!(layers.next().is_none());
        }
    }

    #[test]
    fn test_packet_binding_order() {
        let mut pb = Parser::without_bindings();
        assert_eq!(0, pb.layer_bindings.len());

        {
            pb.bind_layer(|_from: &Layer0, _rest| Some(Decoder::of::<Layer1>()));

            let (rest, packet) = pb.parse_partial::<Layer0>(b"layer0layer1").unwrap();
            let mut layers = packet.iter();
            assert!(rest.is_empty());
            assert!(layers.next().unwrap().as_any().is::<Layer0>());
            assert!(layers.next().unwrap().as_any().is::<Layer1>());
            assert!(layers.next().is_none());
        }

        {
            pb.bind_layer(|_from: &Layer0, _rest| Some(Decoder::of::<Layer2>()));

            let (rest, packet) = pb.parse_partial::<Layer0>(b"layer0layer2").unwrap();
            let mut layers = packet.iter();
            assert!(rest.is_empty());
            assert!(layers.next().unwrap().as_any().is::<Layer0>());
            assert!(layers.next().unwrap().as_any().is::<Layer2>());
            assert!(layers.next().is_none());
        }
    }

    #[test]
    fn test_packet_builder_and_typed_access() {
        use crate::layer::{
            ether::{Ether, MacAddress},
            ip::{IpProtocol, Ipv4},
            raw::Raw,
            udp::Udp,
        };
        use core::net::Ipv4Addr;

        let mut packet = Packet::builder()
            .layer(Ether::new(
                MacAddress::new([0x02, 0, 0, 0, 0, 1]),
                MacAddress::new([0x02, 0, 0, 0, 0, 2]),
            ))
            .layer(
                Ipv4::new(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 2))
                    .protocol(IpProtocol::UDP),
            )
            .layer(Udp::new(40_000, 53))
            .payload(b"hello")
            .build()
            .unwrap();

        assert!(packet.has::<Ether>());
        assert_eq!(40_000, packet.get::<Udp>().unwrap().sport);
        assert_eq!(b"hello", packet.get::<Raw>().unwrap().payload());

        packet.get_mut::<Ipv4>().unwrap().ttl = 42;
        assert_eq!(42, packet.get::<Ipv4>().unwrap().ttl);

        let packet_ref = &packet;
        assert_eq!(4, packet_ref.len());
        assert!(packet_ref.has::<Raw>());
        assert_eq!("Ether / Ipv4 / Udp / Raw", packet_ref.summary());

        packet.finalize().unwrap();
        let bytes = packet.to_bytes().unwrap();
        let parsed = Parser::new()
            .parse::<crate::layer::ether::Ether>(&bytes)
            .unwrap();
        assert_eq!(b"hello", parsed.get::<Raw>().unwrap().payload());
    }

    #[test]
    fn test_packet_slash_composition() {
        use crate::layer::{
            ether::{Ether, MacAddress},
            ip::Ipv4,
            raw::Raw,
            udp::Udp,
        };
        use core::net::Ipv4Addr;

        let mut packet = Ether::new(MacAddress::default(), MacAddress::default()).into_packet()
            / Ipv4::new(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 2))
            / Udp::new(1, 2)
            / Raw::new(b"payload");

        assert_eq!("Ether / Ipv4 / Udp / Raw", packet.summary());
        packet.finalize().unwrap();
        let bytes = packet.to_bytes().unwrap();
        assert_eq!(packet.summary(), crate::parse(&bytes).unwrap().summary());
    }

    #[test]
    fn test_parser_typed_binding_and_strict_parse() {
        let parser = Parser::without_bindings().bind::<Layer0, Layer1>(|_, _| true);
        let packet = parser.parse::<Layer0>(b"layer0layer1").unwrap();
        assert_eq!("Layer0 / Layer1", packet.summary());

        let error = Parser::without_bindings()
            .parse::<Layer0>(b"layer0tail")
            .unwrap_err();
        assert_eq!(PacketError::TrailingData(4), error);
    }
}
