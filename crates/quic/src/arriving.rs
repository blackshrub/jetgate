//! Puts the data of a stream, or of CRYPTO frames, back in order, RFC 9000 sections 2.2, 4.5, 7.5 and 21.6.
//!
//! Every piece is copied out of its packet, so that nothing here keeps a large receive buffer alive. A small one is appended to the
//! piece before it when it continues that one: a client that writes little at a time is honest. What waits then takes at most about
//! twice its own size, and only holes between tiny pieces cost more. Those are what the limit is for.
use crate::error::Error;
use bytes::{Bytes, BytesMut};
use std::collections::{BTreeMap, VecDeque};

/// RFC 9000 section 19.8.
const LARGEST: u64 = (1 << 62) - 1;
/// What a waiting piece costs besides its data: its place in a tree that is half full, and the smallest allocation.
const OVERHEAD: usize = 160;
/// Less than half a packet: appended to the piece before it, not kept alone.
const SMALL: usize = 750;
/// Small pieces are joined up to this size. More would be copied too often while it grows.
const JOINED: usize = 4096;
/// What may be held for each byte between the first one not read and the highest one seen. That distance is never more than the window.
const TIMES: u64 = 3;
/// And this much besides, for about 200 tiny pieces with holes between them.
const BESIDES: u64 = 32 * 1024;

#[derive(Debug)]
enum Piece {
    Whole(Bytes),
    Joined(BytesMut),
}

impl Piece {
    fn len(&self) -> usize {
        match self {
            Piece::Whole(data) => data.len(),
            Piece::Joined(data) => data.len(),
        }
    }

    fn cost(&self) -> usize {
        OVERHEAD
            + match self {
                Piece::Whole(data) => data.len(),
                Piece::Joined(data) => data.capacity(),
            }
    }

    fn into_bytes(self) -> Bytes {
        match self {
            Piece::Whole(data) => data,
            Piece::Joined(data) => data.freeze(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Arriving {
    /// The next to be read, or what is left of it.
    front: Bytes,
    /// Follows `front` without a hole.
    queue: VecDeque<Piece>,
    /// Where `front` and `queue` end.
    tail: u64,
    /// Behind `tail`, by offset, never overlapping. The first one can start right at `tail`, once the hole before it is filled.
    later: BTreeMap<u64, Piece>,
    /// The cost of all pieces in `queue` and `later`.
    held: usize,
    consumed: u64,
    highest: u64,
    /// How many different bytes have arrived.
    arrived: u64,
    size: Option<u64>,
}

impl Arriving {
    /// The data of a STREAM frame. The caller has checked the windows.
    /// A client that fills the memory with tiny pieces breaks no rule of the RFC, so it gets `Error::Internal`: the server gives up.
    pub fn insert(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<(), Error> {
        let end = offset.checked_add(data.len() as u64).filter(|&end| end <= LARGEST).ok_or(Error::FrameEncoding)?;
        if fin {
            self.finish(end)?;
        } else if self.size.is_some_and(|size| end > size) {
            return Err(Error::FinalSize);
        }
        self.highest = self.highest.max(end);
        if data.is_empty() {
            Ok(())
        } else if offset == self.tail && self.later.is_empty() {
            self.keep(offset, data)
        } else {
            self.fill(offset, data)
        }
    }

    /// The data of a CRYPTO frame, which has no window: at most `ahead` bytes behind what has been read, RFC 9000 section 7.5.
    pub fn insert_crypto(&mut self, offset: u64, data: &[u8], ahead: u64) -> Result<(), Error> {
        let end = offset.saturating_add(data.len() as u64);
        if end > self.consumed.saturating_add(ahead) {
            return Err(Error::CryptoBufferExceeded);
        }
        self.insert(offset, data, false).map_err(|_| Error::CryptoBufferExceeded)
    }

    /// The final size, from a frame with FIN or from RESET_STREAM. It never changes, and nothing lies behind it.
    pub fn finish(&mut self, size: u64) -> Result<(), Error> {
        if self.size.is_some_and(|known| known != size) || size < self.highest {
            return Err(Error::FinalSize);
        }
        self.size = Some(size);
        self.highest = size;
        Ok(())
    }

    /// Stores what falls into holes. What came first stays, even when the copy says something else.
    fn fill(&mut self, mut offset: u64, mut data: &[u8]) -> Result<(), Error> {
        let before = self.later.range(..=offset).next_back().map_or(0, |(start, piece)| start + piece.len() as u64);
        let mut covered = self.tail.max(before);
        loop {
            let old = covered.saturating_sub(offset);
            if old >= data.len() as u64 {
                return Ok(());
            }
            data = &data[old as usize..];
            offset += old;
            let next = self.later.range(offset..).next().map(|(&start, piece)| (start, start + piece.len() as u64));
            let (start, end) = next.unwrap_or((u64::MAX, u64::MAX));
            let (hole, rest) = data.split_at((start - offset).min(data.len() as u64) as usize);
            if !hole.is_empty() {
                self.keep(offset, hole)?;
            }
            offset += hole.len() as u64;
            data = rest;
            covered = end;
        }
    }

    /// Nothing of `data` is there yet.
    fn keep(&mut self, offset: u64, data: &[u8]) -> Result<(), Error> {
        let in_order = offset == self.tail;
        self.arrived += data.len() as u64;
        if in_order {
            let nothing_waits = self.tail == self.consumed;
            self.tail += data.len() as u64;
            if nothing_waits {
                self.front = Bytes::copy_from_slice(data);
                return Ok(());
            }
        }
        let small = data.len() < SMALL;
        if small && let Some(joined) = self.joined_before(offset, in_order, data.len()) {
            let before = joined.capacity();
            joined.extend_from_slice(data);
            self.held += joined.capacity() - before;
            return self.check();
        }
        let piece = if small { Piece::Joined(BytesMut::from(data)) } else { Piece::Whole(Bytes::copy_from_slice(data)) };
        self.held += piece.cost();
        if in_order {
            self.queue.push_back(piece);
        } else {
            self.later.insert(offset, piece);
        }
        self.check()
    }

    /// The piece that ends at `offset`, if `more` bytes can be appended to it.
    fn joined_before(&mut self, offset: u64, in_order: bool, more: usize) -> Option<&mut BytesMut> {
        let before = if in_order {
            self.queue.back_mut()
        } else {
            self.later
                .range_mut(..offset)
                .next_back()
                .filter(|(start, piece)| **start + piece.len() as u64 == offset)
                .map(|(_, piece)| piece)
        };
        match before {
            Some(Piece::Joined(joined)) if joined.len() + more <= JOINED => Some(joined),
            _ => None,
        }
    }

    fn check(&self) -> Result<(), Error> {
        let most = TIMES * (self.highest - self.consumed) + BESIDES;
        if self.held as u64 > most { Err(Error::Internal) } else { Ok(()) }
    }

    /// The next piece in order, at most `most` bytes of it.
    pub fn read(&mut self, most: usize) -> Option<Bytes> {
        if self.front.is_empty() {
            self.front = self.next_piece()?;
        }
        let data = if self.front.len() <= most { std::mem::take(&mut self.front) } else { self.front.split_to(most) };
        self.consumed += data.len() as u64;
        (!data.is_empty()).then_some(data)
    }

    fn next_piece(&mut self) -> Option<Bytes> {
        let piece = match self.queue.pop_front() {
            Some(piece) => piece,
            None => {
                let first = self.later.first_entry().filter(|first| *first.key() == self.tail)?;
                let piece = first.remove();
                self.tail += piece.len() as u64;
                piece
            }
        };
        self.held -= piece.cost();
        Some(piece.into_bytes())
    }

    /// How many bytes have been read.
    pub fn consumed(&self) -> u64 {
        self.consumed
    }

    /// The highest offset seen, which is what counts against the windows, RFC 9000 section 4.1.
    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// Whether the client has nothing more to send. The stream is at its end when `read` gives nothing after that.
    #[cfg(test)]
    pub fn all_arrived(&self) -> bool {
        self.size == Some(self.arrived)
    }

    /// The memory that waiting pieces take. Not in it: the one piece that is read next, at most `JOINED` bytes.
    pub fn held(&self) -> usize {
        self.held
    }

    /// Whether `read` gives something, or has come to the end.
    pub fn is_readable(&self) -> bool {
        self.tail > self.consumed
            || self.size == Some(self.consumed)
            || self.later.first_key_value().is_some_and(|(&start, _)| start == self.tail)
    }

    pub fn is_at_end(&self) -> bool {
        self.size == Some(self.consumed)
    }

    pub fn has_size(&self) -> bool {
        self.size.is_some()
    }

    /// Nobody wants the rest. Only the highest offset and the final size still count. Returns how much had not been read.
    pub fn give_up(&mut self) -> u64 {
        let (highest, size) = (self.highest, self.size);
        let unread = highest - self.consumed;
        *self = Self { tail: highest, consumed: highest, highest, size, ..Self::default() };
        unread
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 16) as usize
    }

    fn counted(stream: &Arriving) -> usize {
        stream.queue.iter().chain(stream.later.values()).map(Piece::cost).sum()
    }

    fn insert(stream: &mut Arriving, offset: usize, data: &[u8]) -> Result<(), Error> {
        stream.insert(offset as u64, data, false)
    }

    /// Random pieces that cover the text, some of them twice, and as many others that overlap them.
    fn pieces(state: &mut u64, length: usize, largest: usize) -> Vec<(usize, usize)> {
        let (mut pieces, mut start) = (Vec::new(), 0);
        while start < length {
            let end = length.min(start + 1 + random(state) % largest);
            pieces.push((start, end));
            if random(state).is_multiple_of(4) {
                pieces.push((start, end));
            }
            let other = random(state) % length;
            pieces.push((other, length.min(other + random(state) % largest)));
            start = end;
        }
        pieces
    }

    #[test]
    fn any_order_gives_the_text() {
        let mut state = 0x9e37_79b9_7f4a_7c15;
        for round in 0..120 {
            let (length, largest) = [(300, 4), (5_000, 300), (40_000, 1400)][round % 3];
            let text: Vec<u8> = (0..length).map(|_| random(&mut state) as u8).collect();
            let mut pieces = pieces(&mut state, length, largest);
            // From nearly in order to no order at all.
            let distance = [1, 3, 30, pieces.len()][round % 4];
            for at in 0..pieces.len() {
                let other = (at + random(&mut state) % distance).min(pieces.len() - 1);
                pieces.swap(at, other);
            }
            let (mut stream, mut result) = (Arriving::default(), Vec::new());
            let (mut there, mut highest) = (vec![false; length], 0);
            for (start, end) in pieces {
                stream.insert(start as u64, &text[start..end], end == length).unwrap();
                there[start..end].fill(true);
                highest = highest.max(end);
                while random(&mut state) % 3 == 1 {
                    let most = random(&mut state) % 2000;
                    let data = stream.read(most).unwrap_or_default();
                    assert!(data.len() <= most);
                    result.extend_from_slice(&data);
                }
                assert_eq!(stream.held(), counted(&stream));
                assert_eq!((stream.highest(), stream.consumed()), (highest as u64, result.len() as u64));
                assert_eq!(stream.all_arrived(), there.iter().all(|&there| there));
            }
            while let Some(data) = stream.read(usize::MAX) {
                result.extend_from_slice(&data);
            }
            assert!(result == text && stream.all_arrived());
            assert_eq!((stream.held(), stream.later.len(), stream.queue.len()), (0, 0, 0));
        }
    }

    #[test]
    fn in_order_nothing_waits() {
        let mut stream = Arriving::default();
        for number in 0..100 {
            assert!(!stream.is_readable());
            stream.insert(u64::from(number) * 1200, &[number; 1200], false).unwrap();
            assert_eq!((stream.queue.capacity(), stream.later.len(), stream.held()), (0, 0, 0));
            assert!(stream.is_readable());
            assert_eq!(stream.read(200).unwrap(), [number; 200][..]);
            assert_eq!(stream.read(usize::MAX).unwrap(), [number; 1000][..]);
            assert_eq!(stream.read(usize::MAX), None);
        }
    }

    #[test]
    fn what_nobody_wants_takes_no_memory() {
        let mut stream = Arriving::default();
        for offset in [0, 2000, 5000] {
            insert(&mut stream, offset, &[1; 1000]).unwrap();
        }
        stream.read(600).unwrap();
        assert_eq!(stream.give_up(), 5400);
        assert_eq!((stream.held(), stream.highest(), stream.consumed()), (0, 6000, 6000));
        assert!(!stream.is_readable() && !stream.has_size());
        // Only the end of what comes later is told, and it has to fit.
        stream.insert(7000, &[], false).unwrap();
        assert_eq!(stream.insert(6000, &[], true), Err(Error::FinalSize));
        stream.insert(8000, &[], true).unwrap();
        assert!(stream.has_size() && stream.read(9).is_none());
    }

    #[test]
    fn the_first_one_counts() {
        let mut stream = Arriving::default();
        insert(&mut stream, 2, b"cd").unwrap();
        insert(&mut stream, 6, b"gh").unwrap();
        insert(&mut stream, 0, b"abXXefXXij").unwrap();
        insert(&mut stream, 0, b"YYYYYYYYYY").unwrap();
        let mut result = Vec::new();
        while let Some(data) = stream.read(3) {
            result.extend_from_slice(&data);
        }
        assert_eq!(result, b"abcdefghij");
    }

    /// Every second byte of a window of 1 MB, each in a datagram of its own.
    #[test]
    fn tiny_pieces_with_holes() {
        const WINDOW: usize = 1 << 20;
        for far_first in [false, true] {
            let mut stream = Arriving::default();
            if far_first {
                insert(&mut stream, WINDOW - 1, b"x").unwrap();
            }
            let mut sent = 0;
            let error = loop {
                sent += 1;
                if let Err(error) = insert(&mut stream, sent * 2, b"x") {
                    break error;
                }
                assert!(stream.held() as u64 <= TIMES * WINDOW as u64 + BESIDES);
            };
            assert_eq!(error, Error::Internal);
            assert_eq!(stream.held(), counted(&stream));
            assert!(stream.held() as u64 <= TIMES * WINDOW as u64 + BESIDES + 1 + OVERHEAD as u64);
            let expected = if far_first { 19_000..20_000 } else { 200..250 };
            assert!(expected.contains(&sent), "{sent}");
        }
        assert!(size_of::<(u64, Piece)>() * 2 + 32 <= OVERHEAD);
    }

    /// Nobody reads, and the client sends its window byte by byte, or in pieces just large enough not to be copied.
    #[test]
    fn small_pieces_without_holes() {
        for (size, start) in [(1, 0), (1, 1), (100, 0), (100, 1), (749, 1), (750, 0), (750, 1)] {
            let mut stream = Arriving::default();
            for number in 0..100_000 / size {
                insert(&mut stream, start + number * size, &vec![1; size]).unwrap();
            }
            assert!(stream.held() <= 3 * 100_000, "{size}: {}", stream.held());
        }
    }

    #[test]
    fn the_final_size_never_changes() {
        let with_fin = |stream: &mut Arriving, offset, data: &[u8]| stream.insert(offset, data, true);
        let mut stream = Arriving::default();
        insert(&mut stream, 0, b"abc").unwrap();
        assert_eq!(with_fin(&mut stream, 0, b"ab"), Err(Error::FinalSize));
        with_fin(&mut stream, 5, b"").unwrap();
        assert!(!stream.all_arrived());
        assert_eq!(stream.highest(), 5);
        assert_eq!(with_fin(&mut stream, 6, b""), Err(Error::FinalSize));
        assert_eq!(with_fin(&mut stream, 3, b"d"), Err(Error::FinalSize));
        assert_eq!(insert(&mut stream, 4, b"ef"), Err(Error::FinalSize));
        assert_eq!(insert(&mut stream, 6, b""), Err(Error::FinalSize));
        assert_eq!(stream.finish(4), Err(Error::FinalSize));
        assert_eq!(stream.finish(5), Ok(()));
        with_fin(&mut stream, 3, b"de").unwrap();
        with_fin(&mut stream, 3, b"de").unwrap();
        assert!(stream.all_arrived());
        assert_eq!(stream.read(9).unwrap(), "abc");
        assert_eq!(stream.read(9).unwrap(), "de");
        assert_eq!(stream.read(9), None);

        let mut empty = Arriving::default();
        assert!(!empty.all_arrived());
        with_fin(&mut empty, 0, b"").unwrap();
        assert!(empty.all_arrived());
        assert_eq!(empty.read(9), None);
    }

    #[test]
    fn the_largest_offset() {
        let mut stream = Arriving::default();
        assert_eq!(stream.insert(LARGEST, b"a", false), Err(Error::FrameEncoding));
        assert_eq!(stream.insert(u64::MAX, b"a", true), Err(Error::FrameEncoding));
        stream.insert(LARGEST - 1, b"a", true).unwrap();
        stream.insert(LARGEST - 2, b"ab", false).unwrap();
        assert_eq!((stream.highest(), stream.later.len()), (LARGEST, 2));
    }

    #[test]
    fn crypto_has_a_limit() {
        let mut stream = Arriving::default();
        let data = [1; 1000];
        for offset in [3096, 1000, 2000] {
            stream.insert_crypto(offset, &data, 4096).unwrap();
        }
        assert_eq!(stream.insert_crypto(3097, &data, 4096), Err(Error::CryptoBufferExceeded));
        assert_eq!(stream.insert_crypto(u64::MAX, &data, 4096), Err(Error::CryptoBufferExceeded));
        stream.insert_crypto(0, &data, 4096).unwrap();
        assert_eq!(stream.read(1).unwrap().len(), 1);
        stream.insert_crypto(3097, &data, 4096).unwrap();
        assert_eq!(stream.highest(), 4097);
    }
}
