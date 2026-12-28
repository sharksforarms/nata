/*!
Layer parsing and construction

A layer is a slice of a packet, the protocol definition.

A packet layer is represented by [`PacketLayer`].

Internally, nata uses [deku](https://github.com/sharksforarms/deku) to easily handle the
symmetric serialization and deserialization of layers.
*/
use alloc::{boxed::Box, vec::Vec};
use core::any::Any;

mod field;
pub use field::Field;

// Register the fields controlled by Packet::finalize for each built-in layer.
macro_rules! automatic_fields {
    ($($field:ident),+) => {
        fn pending_field(&self) -> Option<&'static str> {
            $(
                if self.$field.pending() {
                    return Some(stringify!($field));
                }
            )+
            None
        }

        fn enable_auto_fields(&mut self) {
            $(self.$field.edit();)+
        }

        fn invalidate(&mut self) {
            $(
                if self.$field.is_auto() {
                    self.$field.reset();
                }
            )+
        }
    }
}

pub mod error;
pub(crate) mod utils;
pub use error::LayerError;

pub mod capture;
pub mod ether;
pub mod icmp;
pub mod ip;
pub mod padding;
pub mod raw;
pub mod tcp;
pub mod udp;

#[doc(hidden)]
pub trait AsAny: Any {
    fn as_any(&self) -> &dyn Any;
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

// AsAny is implemented on all `Any` values so `PacketLayer` can support typed
// downcasts.
impl<T: Any> AsAny for T {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

/// Read-only neighboring layers supplied to a custom finalizer.
#[derive(Clone, Copy)]
pub struct Layers<'a>(pub(crate) &'a [LayerOwned]);

impl<'a> Layers<'a> {
    /// Number of adjacent layers in this view.
    pub fn len(self) -> usize {
        self.0.len()
    }
    /// Whether there are no layers.
    pub fn is_empty(self) -> bool {
        self.0.is_empty()
    }
    /// Visit layers in wire order.
    pub fn iter(self) -> impl DoubleEndedIterator<Item = &'a dyn PacketLayer> {
        self.0.iter().map(|layer| layer.as_ref())
    }
    /// Last layer in wire order.
    pub fn last(self) -> Option<&'a dyn PacketLayer> {
        self.iter().next_back()
    }
    /// First layer of the requested type.
    pub fn get<T: PacketLayer>(self) -> Option<&'a T> {
        self.iter().find_map(|l| l.as_any().downcast_ref())
    }
    /// Combined length of all layers.
    pub fn encoded_len(self) -> Result<usize, LayerError> {
        utils::length_of_layers(self.0)
    }
    /// Serialize these layers in wire order.
    pub fn to_bytes(self) -> Result<Vec<u8>, LayerError> {
        utils::layers_to_bytes(self.0)
    }
}

/// A packet layer that can be parsed, finalized, and serialized.
///
/// New layers only need to implement this trait. Because packets are
/// cloneable, implementors must also be `Clone` (or provide a
/// [`LayerClone`] implementation).
pub trait PacketLayer: core::fmt::Debug + AsAny + LayerClone + Send + Sync + 'static {
    /// Declared payload size in bytes, excluding this header. The parser
    /// bounds the next decoder by this size and the available input. Return
    /// `None` to inherit the enclosing boundary, or `Some(0)` for no payload.
    fn payload_len(&self) -> Result<Option<usize>, LayerError> {
        Ok(None)
    }

    /// Preserve bytes beyond this layer's own declared payload as padding
    /// when it is the outermost frame. Padding is excluded from its length.
    fn allows_frame_padding(&self) -> bool {
        false
    }

    /// Whether the outermost layer accepts padding after this directly
    /// encapsulated layer's declared payload. Other trailing bytes remain
    /// unconsumed. Only an accepting outer layer sees padding in `finalize`.
    fn accepts_padding(&self, _inner: &dyn PacketLayer) -> bool {
        false
    }

    /// First unresolved field, if this layer needs finalization.
    fn pending_field(&self) -> Option<&'static str> {
        None
    }
    /// Allow recalculation of captured fields, preserving user overrides.
    fn enable_auto_fields(&mut self) {}
    /// Mark calculated fields stale after editing a packet.
    fn invalidate(&mut self) {}

    /// Finalize a layer. Packets finalize from the payload outward, so all
    /// layers in `next` have already been finalized.
    ///
    /// Previous and next layers are passed as arguments to update fields in relation to previous
    /// and next layers.
    ///
    /// This can be used to update inter-dependant fields such as
    /// checksums, lengths, etc.
    fn finalize(&mut self, _prev: Layers<'_>, _next: Layers<'_>) -> Result<(), LayerError> {
        Ok(())
    }

    /// Parse a layer from bytes
    ///
    /// Returns the remaining un-parsed data and the layer type
    fn parse(input: &[u8]) -> Result<(&[u8], Self), LayerError>
    where
        Self: Sized;

    /// Serialize the layer to bytes
    fn to_bytes(&self) -> Result<Vec<u8>, LayerError>;

    /// Append the layer to an existing buffer. Override to avoid a temporary allocation.
    fn encode_into(&self, buffer: &mut Vec<u8>) -> Result<(), LayerError> {
        buffer.extend(self.to_bytes()?);
        Ok(())
    }

    /// Return a short display name for this layer.
    fn name(&self) -> &'static str {
        core::any::type_name::<Self>()
            .rsplit("::")
            .next()
            .unwrap_or("Layer")
    }

    /// Return the serialized length in bytes of the layer
    ///
    /// This method calls `to_bytes` and returns the length.
    ///
    /// Implement this method if there's a more efficient way of
    /// retrieving the serialized length (for example if it's a static length)
    fn encoded_len(&self) -> Result<usize, LayerError> {
        Ok(self.to_bytes()?.len())
    }
}

/// A boxed [`PacketLayer`].
pub type LayerOwned = Box<dyn PacketLayer>;

/// Trait used to make a [`PacketLayer`] cloneable.
pub trait LayerClone {
    /// Clone a layer
    fn clone_box(&self) -> Box<dyn PacketLayer>;
}

impl<T: 'static + PacketLayer + Clone> LayerClone for T {
    fn clone_box(&self) -> Box<dyn PacketLayer> {
        Box::new(self.clone())
    }
}

impl Clone for Box<dyn PacketLayer> {
    fn clone(&self) -> Box<dyn PacketLayer> {
        self.clone_box()
    }
}

/// Convert a concrete layer into the erased representation used by a
/// [`Packet`](crate::packet::Packet).
pub trait IntoLayer {
    /// Convert this value into an owned packet layer.
    fn into_layer(self) -> LayerOwned;
}

impl<T: PacketLayer + 'static> IntoLayer for T {
    fn into_layer(self) -> LayerOwned {
        Box::new(self)
    }
}

impl IntoLayer for LayerOwned {
    fn into_layer(self) -> LayerOwned {
        self
    }
}
