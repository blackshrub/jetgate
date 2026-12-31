//! Bytes on their way, wherever they lie.
use crate::{buffers::Lent, own, runtime};
use std::{
    collections::VecDeque,
    fs::File,
    mem,
    ops::{Deref, DerefMut, Range},
    rc::Rc,
    sync::Arc,
};

/// Memory to write into. It is used again after it is dropped.
pub struct Text(Vec<u8>);

impl Text {
    pub fn new() -> Self {
        Self(runtime::spare_text())
    }
}

impl Default for Text {
    fn default() -> Self {
        Self::new()
    }
}

impl From<Vec<u8>> for Text {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl Deref for Text {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.0
    }
}

impl DerefMut for Text {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        runtime::keep_text(mem::take(&mut self.0));
    }
}

enum Place {
    Nowhere,
    Text(Text),
    Lent(Lent),
    Fixed(&'static [u8]),
    Shared(Rc<dyn Shared>),
}

/// Bytes that others use too.
pub trait Shared {
    fn bytes(&self) -> &[u8];

    /// A file with all of them, if it is better to send that.
    fn file(&self) -> Option<Arc<File>> {
        None
    }
}

impl<T: AsRef<[u8]>> Shared for T {
    fn bytes(&self) -> &[u8] {
        self.as_ref()
    }
}

/// Some bytes, and what keeps them where they are.
pub struct Part {
    place: Place,
    from: usize,
    to: usize,
}

impl Part {
    pub const EMPTY: Self = Self { place: Place::Nowhere, from: 0, to: 0 };

    pub fn lent(lent: Lent, length: usize) -> Self {
        Self { place: Place::Lent(lent), from: 0, to: length }
    }

    pub fn fixed(bytes: &'static [u8]) -> Self {
        Self { place: Place::Fixed(bytes), from: 0, to: bytes.len() }
    }

    /// A part of something that others use too.
    pub fn shared(bytes: Rc<dyn Shared>, from: usize, to: usize) -> Self {
        let to = to.min(bytes.bytes().len());
        Self { from: from.min(to), to, place: Place::Shared(bytes) }
    }

    /// The bytes for somebody who keeps them, without a copy if they are a whole text.
    pub fn into_bytes(self) -> Vec<u8> {
        match self {
            Self { place: Place::Text(mut text), from: 0, to } if to == text.len() => mem::take(&mut *text),
            part => part.to_vec(),
        }
    }

    // The same as those of the bytes, but nobody has to look for these.
    pub fn len(&self) -> usize {
        self.to - self.from
    }

    pub fn is_empty(&self) -> bool {
        self.from == self.to
    }

    /// Leaves out the first bytes.
    pub fn skip(&mut self, count: usize) {
        self.from = (self.from + count).min(self.to);
        if self.is_empty() {
            *self = Self::EMPTY;
        }
    }

    /// Leaves out all but the first bytes.
    pub fn shorten(&mut self, length: usize) {
        self.to = self.to.min(self.from + length);
    }

    /// Puts something right before the bytes, without moving them if there is room.
    pub fn prepend(&mut self, bytes: &[u8]) {
        if let Place::Lent(lent) = &mut self.place
            && let Some(earlier) = lent.write_before(self.from, bytes)
        {
            (self.from, self.to) = (self.from + earlier - bytes.len(), self.to + earlier);
            return;
        }
        let mut text = Text::new();
        text.reserve(bytes.len() + self.len());
        text.extend_from_slice(bytes);
        text.extend_from_slice(self);
        *self = text.into();
    }

    /// Whether it lies somewhere else in any case, so that it costs no memory of its own.
    pub fn is_shared(&self) -> bool {
        matches!(self.place, Place::Shared(_) | Place::Fixed(_))
    }

    /// A file that holds these bytes at this place, if it is better to send that.
    pub fn file(&self) -> Option<(Arc<File>, Range<u64>)> {
        let Place::Shared(bytes) = &self.place else { return None };
        let file = if self.len() < own::MUCH { None } else { bytes.file() }?;
        Some((file, self.from as u64..self.to as u64))
    }

    /// Whether it lies in a buffer that all connections of the worker share.
    pub fn is_lent(&self) -> bool {
        matches!(self.place, Place::Lent(_))
    }

    /// Whether this much can be put right before the bytes without moving them.
    pub fn has_room(&self, length: usize) -> bool {
        matches!(&self.place, Place::Lent(lent) if length <= self.from + lent.room())
    }

    /// Two parts, the first of this length.
    pub fn split(mut self, at: usize) -> (Self, Self) {
        let first = match &self.place {
            Place::Fixed(bytes) => Self { place: Place::Fixed(bytes), from: self.from, to: self.from + at },
            Place::Shared(bytes) => Self { place: Place::Shared(bytes.clone()), from: self.from, to: self.from + at },
            _ => {
                let mut text = Text::new();
                text.extend_from_slice(&self[..at]);
                text.into()
            }
        };
        self.skip(at);
        (first, self)
    }

    /// Adds bytes at the end. They are copied, and what was there is too if there is no room behind it.
    pub fn append(&mut self, bytes: &[u8]) {
        if let Place::Lent(lent) = &mut self.place
            && lent.write_after(self.to, bytes)
        {
            self.to += bytes.len();
            return;
        }
        if let Place::Text(text) = &mut self.place {
            text.truncate(self.to);
            text.extend_from_slice(bytes);
            self.to = text.len();
            return;
        }
        let mut text = Text::new();
        text.reserve(self.len() + bytes.len());
        text.extend_from_slice(self);
        text.extend_from_slice(bytes);
        *self = text.into();
    }

    /// The bytes, if nobody else can see them.
    pub fn bytes_mut(&mut self) -> Option<&mut [u8]> {
        match &mut self.place {
            Place::Text(text) => Some(&mut text[self.from..self.to]),
            Place::Lent(lent) => Some(&mut lent.bytes_mut()[self.from..self.to]),
            _ => None,
        }
    }
}

impl From<Text> for Part {
    fn from(text: Text) -> Self {
        Self { from: 0, to: text.len(), place: Place::Text(text) }
    }
}

impl Deref for Part {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        let all = match &self.place {
            Place::Nowhere => &[],
            Place::Text(text) => &text[..],
            Place::Lent(lent) => lent.bytes(),
            Place::Fixed(bytes) => bytes,
            Place::Shared(bytes) => bytes.bytes(),
        };
        &all[self.from..self.to]
    }
}

/// What waits for somebody, in the order in which it came.
///
/// The library of the system keeps pieces of this size for whoever needs some next. A long one would get new pages from the kernel each time.
#[derive(Default)]
pub struct Pieces(VecDeque<Part>);

impl Pieces {
    const SIZE: usize = 64 * 1024;

    /// Adds a part at the end. Others can use the buffer that it came in again.
    pub fn add(&mut self, part: Part) {
        if part.is_empty() {
            return;
        }
        if part.is_shared() {
            return self.0.push_back(part);
        }
        // Each of many small ones would need more room than there is in it.
        if let Some(last) = self.0.back_mut()
            && matches!(last.place, Place::Text(_))
            && last.len() + part.len() <= Self::SIZE
        {
            return last.append(&part);
        }
        // After the first one, more follow.
        let mut text = Vec::with_capacity(if self.is_empty() { part.len() } else { Self::SIZE.max(part.len()) });
        text.extend_from_slice(&part);
        self.0.push_back(Text::from(text).into());
    }

    pub fn next(&mut self) -> Option<Part> {
        self.0.pop_front()
    }

    pub fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(|part| &**part)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many bytes there are.
    pub fn size(&self) -> usize {
        self.iter().map(<[u8]>::len).sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_joins() {
        let bytes = Rc::new(b"0123456789");
        for part in [Part::fixed(b"0123456789"), Part::shared(bytes, 0, 10), Text::from(b"0123456789".to_vec()).into()] {
            let (mut first, mut second) = part.split(4);
            assert_eq!((&*first, &*second), (&b"0123"[..], &b"456789"[..]));
            first.append(b"ab");
            second.skip(1);
            second.shorten(3);
            second.prepend(b"cd");
            assert_eq!((&*first, &*second), (&b"0123ab"[..], &b"cd567"[..]));
        }
    }

    #[test]
    fn pieces_come_out_as_they_went_in() {
        let mut pieces = Pieces::default();
        let all: Vec<u8> = (0..300_000u32).map(|n| (n / 7) as u8).collect();
        for (n, part) in all.chunks(9_000).enumerate() {
            let shared = n % 11 == 5;
            pieces.add(if shared { Part::shared(Rc::new(part.to_vec()), 0, part.len()) } else { Text::from(part.to_vec()).into() });
        }
        assert_eq!(pieces.size(), all.len());
        assert!(pieces.iter().count() < 12 && pieces.iter().all(|piece| piece.len() <= Pieces::SIZE), "small ones are put together");
        let mut came = Vec::new();
        while let Some(part) = pieces.next() {
            came.extend_from_slice(&part);
        }
        assert!(came == all && pieces.is_empty());
    }
}
