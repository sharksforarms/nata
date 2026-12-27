//! Wire fields whose values can be supplied or calculated.
use deku::{
    no_std_io::{Read, Seek, Write},
    prelude::*,
};

/// A header field with a stored value and an explicit calculation policy.
/// Use `set` to pin even zero or a protocol default, and `reset` to undo it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field<T> {
    value: T,
    state: State,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Pending,
    Computed,
    Captured,
    Explicit,
}

impl<T> Field<T> {
    /// Start automatic calculation with a fallback for unknown layer pairs.
    pub const fn auto(value: T) -> Self {
        Self {
            value,
            state: State::Pending,
        }
    }
    /// Preserve the supplied value during finalization.
    pub const fn explicit(value: T) -> Self {
        Self {
            value,
            state: State::Explicit,
        }
    }
    /// Read the stored value, which may be a placeholder before finalization.
    pub fn get(&self) -> T
    where
        T: Copy,
    {
        self.value
    }
    /// Override automatic calculation.
    pub fn set(&mut self, value: T) {
        *self = Self::explicit(value);
    }
    /// Request recalculation on the next finalization.
    pub fn reset(&mut self) {
        self.state = State::Pending;
    }
    /// Whether finalization is allowed to update this field.
    pub fn is_auto(&self) -> bool {
        matches!(self.state, State::Pending | State::Computed)
    }
    pub(crate) fn pending(&self) -> bool {
        self.state == State::Pending
    }
    pub(crate) fn edit(&mut self) {
        if self.state != State::Explicit {
            self.reset();
        }
    }
    pub(crate) fn resolve(&mut self, value: T) {
        if self.is_auto() {
            self.value = value;
            self.state = State::Computed;
        }
    }
    #[cfg(test)]
    pub(crate) fn computed(value: T) -> Self {
        Self {
            value,
            state: State::Computed,
        }
    }
    pub(crate) fn captured(value: T) -> Self {
        Self {
            value,
            state: State::Captured,
        }
    }
}

impl<T: Default> Default for Field<T> {
    fn default() -> Self {
        Self::auto(T::default())
    }
}
impl<T> From<T> for Field<T> {
    fn from(value: T) -> Self {
        Self::explicit(value)
    }
}

impl<'a, C, T: DekuReader<'a, C>> DekuReader<'a, C> for Field<T> {
    fn from_reader_with_ctx<R: Read + Seek>(r: &mut Reader<R>, ctx: C) -> Result<Self, DekuError> {
        T::from_reader_with_ctx(r, ctx).map(Self::captured)
    }
}
impl<C, T: DekuWriter<C>> DekuWriter<C> for Field<T> {
    fn to_writer<W: Write + Seek>(&self, w: &mut Writer<W>, ctx: C) -> Result<(), DekuError> {
        self.value.to_writer(w, ctx)
    }
}
