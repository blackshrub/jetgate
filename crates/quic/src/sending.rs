//! What one stream has to send, until the client has it, RFC 9000 sections 2.2, 3.1 and 13.3.
//!
//! A piece is kept as it was given, so a file from the cache goes out to a thousand clients from one place in memory. Packets remember
//! which bytes they carried, not the bytes.
use bytes::Bytes;
use std::collections::VecDeque;

/// What a piece costs besides its data. An application that writes byte by byte then reaches the window before the memory is full.
pub const OVERHEAD: usize = 64;

/// From the first number up to, but without, the second one: lowest first, and none touches the next.
#[derive(Debug, Default)]
struct Spans(Vec<(u64, u64)>);

impl Spans {
    fn add(&mut self, mut start: u64, mut end: u64) {
        let from = self.0.partition_point(|span| span.1 < start);
        let to = from + self.0[from..].partition_point(|span| span.0 <= end);
        if from < to {
            (start, end) = (start.min(self.0[from].0), end.max(self.0[to - 1].1));
        }
        self.0.splice(from..to, [(start, end)]);
    }

    fn remove(&mut self, start: u64, end: u64) {
        let from = self.0.partition_point(|span| span.1 <= start);
        let to = from + self.0[from..].partition_point(|span| span.0 < end);
        if from < to {
            let (before, behind) = ((self.0[from].0, start), (end, self.0[to - 1].1));
            self.0.splice(from..to, [before, behind].into_iter().filter(|span| span.0 < span.1));
        }
    }
}

/// Bytes of the stream that go into one frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub start: u64,
    pub end: u64,
    /// The stream ends here.
    pub fin: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum End {
    /// More can be written.
    #[default]
    Open,
    /// The last byte is known, and the client has to hear of it.
    Due,
    Sent,
    Arrived,
}

#[derive(Debug, Default)]
pub struct Sending {
    pieces: VecDeque<Bytes>,
    /// Where the first piece starts.
    start: u64,
    /// Where the last one ends.
    written: u64,
    /// Everything below has left at least once.
    sent: u64,
    /// The piece in which `sent` lies, and where it starts, so that nobody has to look for it in a large answer.
    current: (usize, u64),
    /// Has to leave again.
    lost: Spans,
    /// What the client has.
    arrived: Spans,
    /// How far the client lets us go, RFC 9000 section 4.1.
    limit: u64,
    end: End,
}

impl Sending {
    pub fn new(limit: u64) -> Self {
        Self { limit, ..Self::default() }
    }

    /// The caller has seen to it that there is room, and that the stream has no end yet.
    pub fn write(&mut self, data: Bytes) {
        if !data.is_empty() {
            self.written += data.len() as u64;
            self.pieces.push_back(data);
        }
    }

    pub fn finish(&mut self) {
        if self.end == End::Open {
            self.end = End::Due;
        }
    }

    pub fn is_open(&self) -> bool {
        self.end == End::Open
    }

    /// MAX_STREAM_DATA. An older one can come later, and says nothing then.
    pub fn allow(&mut self, limit: u64) {
        self.limit = self.limit.max(limit);
    }

    /// Everything below has left at least once. It is the final size when the stream is given up.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// How much more can be written before the client holds us up. What it does not want yet would only take the memory of others.
    pub fn room(&self) -> u64 {
        self.limit.saturating_sub(self.written)
    }

    /// Where the next part starts, if there is one.
    pub fn next_start(&self) -> u64 {
        self.lost.0.first().map_or(self.sent, |span| span.0)
    }

    /// Whether something can leave. `fresh` is what the window of the connection has left.
    pub fn is_ready(&self, fresh: u64) -> bool {
        !self.lost.0.is_empty()
            || self.sent < self.written.min(self.limit) && fresh > 0
            || self.end == End::Due && self.sent == self.written
    }

    /// What leaves next, at most `most` bytes and not beyond the piece in which it starts. What was lost comes first, and only what is new
    /// counts in the window of the connection. It has to go into a packet, because it counts as sent from here on.
    pub fn next(&mut self, most: usize, fresh: u64) -> Option<(Part, &[u8])> {
        if let Some(&(start, end)) = self.lost.0.first() {
            let (at, from) = self.find(start);
            let end = end.min(start + most as u64).min(from + self.pieces[at].len() as u64);
            if start == end {
                return None;
            }
            self.lost.remove(start, end);
            return Some((self.part(start, end), &self.pieces[at][(start - from) as usize..(end - from) as usize]));
        }
        let start = self.sent;
        let until = self.written.min(self.limit).min(start.saturating_add(fresh)).min(start + most as u64);
        if start >= until {
            // The end alone, when the last byte left before anybody knew that it was the last one.
            return (self.end == End::Due && start == self.written).then(|| (self.part(start, start), &[][..]));
        }
        if start == self.current.1 + self.pieces[self.current.0].len() as u64 {
            self.current = (self.current.0 + 1, start);
        }
        let (at, from) = self.current;
        let end = until.min(from + self.pieces[at].len() as u64);
        self.sent = end;
        Some((self.part(start, end), &self.pieces[at][(start - from) as usize..(end - from) as usize]))
    }

    fn part(&mut self, start: u64, end: u64) -> Part {
        let fin = end == self.written && self.end != End::Open;
        if fin && self.end == End::Due {
            self.end = End::Sent;
        }
        Part { start, end, fin }
    }

    /// The piece with this byte. Lost ones are mostly near the beginning.
    fn find(&self, offset: u64) -> (usize, u64) {
        let mut from = self.start;
        for (at, piece) in self.pieces.iter().enumerate() {
            let next = from + piece.len() as u64;
            if offset < next {
                return (at, from);
            }
            from = next;
        }
        unreachable!("nothing is lost that is not there any more")
    }

    /// The client has it. Returns how much room that gives back.
    pub fn arrived(&mut self, part: Part) -> usize {
        if part.fin {
            self.end = End::Arrived;
        }
        if part.start == part.end {
            return 0;
        }
        self.arrived.add(part.start, part.end);
        self.lost.remove(part.start, part.end);
        let (first, known) = self.arrived.0[0];
        if first > 0 {
            return 0;
        }
        let mut freed = 0;
        while let Some(piece) = self.pieces.front()
            && self.start + piece.len() as u64 <= known
        {
            freed += cost(piece);
            self.start += piece.len() as u64;
            // `sent` lies at the end of the last piece that left, and the next one may not be there yet.
            self.current = if self.current.0 == 0 { (0, self.start) } else { (self.current.0 - 1, self.current.1) };
            self.pieces.pop_front();
        }
        freed
    }

    /// It has to leave again, but for what has arrived in the meantime with another packet.
    pub fn lost(&mut self, part: Part) {
        if part.fin && self.end == End::Sent {
            self.end = End::Due;
        }
        if part.start < part.end {
            self.lost.add(part.start, part.end);
            for &(start, end) in &self.arrived.0 {
                self.lost.remove(start, end);
            }
        }
    }

    /// Whether the client has everything, and the end.
    pub fn is_done(&self) -> bool {
        self.end == End::Arrived && self.pieces.is_empty()
    }

    /// What all pieces take, against the window for what waits for the client.
    pub fn held(&self) -> usize {
        self.pieces.iter().map(cost).sum()
    }
}

/// How much of the window for waiting answers a piece takes.
pub fn cost(piece: &Bytes) -> usize {
    piece.len() + OVERHEAD
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varint::random::Random;

    fn sending(pieces: &[&'static str], limit: u64) -> Sending {
        let mut sending = Sending::new(limit);
        pieces.iter().for_each(|piece| sending.write(Bytes::from_static(piece.as_bytes())));
        sending
    }

    fn take(sending: &mut Sending, most: usize, fresh: u64) -> Option<(u64, String, bool)> {
        sending.next(most, fresh).map(|(part, data)| {
            assert_eq!(part.end - part.start, data.len() as u64);
            (part.start, String::from_utf8(data.to_vec()).unwrap(), part.fin)
        })
    }

    #[test]
    fn pieces_leave_one_by_one_and_the_last_one_brings_the_end() {
        let mut it = sending(&["head", "the body"], 100);
        it.finish();
        assert_eq!(take(&mut it, 50, 100), Some((0, "head".into(), false)));
        assert_eq!(take(&mut it, 5, 100), Some((4, "the b".into(), false)));
        assert_eq!(take(&mut it, 5, 100), Some((9, "ody".into(), true)));
        assert!(!it.is_ready(100) && take(&mut it, 5, 100).is_none());
    }

    #[test]
    fn an_end_that_comes_later_leaves_alone_and_again_when_it_is_lost() {
        let mut it = sending(&["all"], 100);
        assert_eq!(take(&mut it, 50, 100), Some((0, "all".into(), false)));
        assert!(!it.is_ready(100));
        it.finish();
        let end = Part { start: 3, end: 3, fin: true };
        assert!(it.is_ready(0));
        assert_eq!(it.next(0, 0), Some((end, &[][..])));
        assert!(!it.is_ready(100));
        it.lost(end);
        assert_eq!(it.next(0, 0), Some((end, &[][..])));
        assert_eq!(it.arrived(end), 0);
        assert!(!it.is_done());
        assert_eq!(it.arrived(Part { start: 0, end: 3, fin: false }), 3 + OVERHEAD);
        assert!(it.is_done());
        // The copy that was thought to be lost.
        it.lost(end);
        assert!(it.is_done() && !it.is_ready(100));
    }

    #[test]
    fn both_windows_hold_back_what_is_new_but_not_what_was_lost() {
        let mut it = sending(&["0123456789"], 4);
        assert_eq!(take(&mut it, 50, 3), Some((0, "012".into(), false)));
        assert!(!it.is_ready(0));
        assert_eq!(take(&mut it, 50, 3), Some((3, "3".into(), false)));
        assert!(it.room() == 0 && !it.is_ready(9));
        it.lost(Part { start: 1, end: 3, fin: false });
        assert!(it.is_ready(0));
        assert_eq!(take(&mut it, 50, 0), Some((1, "12".into(), false)));
        it.allow(6);
        it.allow(5);
        assert_eq!(take(&mut it, 50, 9), Some((4, "45".into(), false)));
    }

    #[test]
    fn what_arrived_in_the_meantime_does_not_leave_again() {
        let mut it = sending(&["0123456789"], 100);
        take(&mut it, 50, 100);
        assert_eq!(it.arrived(Part { start: 3, end: 5, fin: false }), 0);
        it.lost(Part { start: 0, end: 10, fin: false });
        assert_eq!(it.arrived(Part { start: 8, end: 9, fin: false }), 0);
        let mut left = Vec::new();
        while let Some((start, text, _)) = take(&mut it, 50, 0) {
            left.push((start, text));
        }
        assert_eq!(left, [(0, "012".to_owned()), (5, "567".to_owned()), (9, "9".to_owned())]);
    }

    /// A line that loses, doubles and delays: the client gets the whole text, and all room comes back.
    #[test]
    fn any_line_brings_everything() {
        for seed in 1..400 {
            let mut random = Random(seed * 0x9e37_79b9);
            let text: Vec<u8> = (0..random.below(5000)).map(|_| random.next() as u8).collect();
            let (mut it, mut given, mut room) = (Sending::new(random.below(300)), 0, 0i64);
            let (mut got, mut has, mut ended) = (vec![0; text.len()], vec![false; text.len()], false);
            let mut under_way: Vec<(Part, Vec<u8>)> = Vec::new();
            for _ in 0..200_000 {
                match random.below(6) {
                    0 if it.is_open() => {
                        let end = text.len().min(given + random.below(700) as usize);
                        let piece = Bytes::copy_from_slice(&text[given..end]);
                        room -= if piece.is_empty() { 0 } else { cost(&piece) as i64 };
                        it.write(piece);
                        given = end;
                        if given == text.len() && random.chance() {
                            it.finish();
                        }
                    }
                    1 => it.allow(it.sent() + random.below(900)),
                    2 | 3 => {
                        let (most, fresh) = (random.below(1200) as usize, random.below(1500));
                        let is_ready = it.is_ready(fresh);
                        let next = it.next(most, fresh).map(|(part, data)| (part, data.to_vec()));
                        assert!(is_ready || next.is_none(), "seed {seed}");
                        assert!(!is_ready || next.is_some() || most == 0, "seed {seed}");
                        under_way.extend(next);
                    }
                    _ if !under_way.is_empty() => {
                        let at = random.below(under_way.len() as u64) as usize;
                        let (part, data) = if random.below(8) == 0 { under_way[at].clone() } else { under_way.swap_remove(at) };
                        if random.below(3) == 0 {
                            it.lost(part);
                            continue;
                        }
                        for (offset, &byte) in (part.start as usize..).zip(&data) {
                            (got[offset], has[offset]) = (byte, true);
                        }
                        ended |= part.fin;
                        room += it.arrived(part) as i64;
                        assert_eq!(-room, it.held() as i64, "seed {seed}");
                    }
                    _ => {}
                }
                if it.is_done() {
                    break;
                }
            }
            assert!(it.is_done() && ended && has.iter().all(|&has| has) && got == text, "seed {seed}");
            assert!(room == 0 && !it.is_ready(100), "seed {seed}");
        }
    }

    #[test]
    fn spans_are_what_a_list_of_bytes_says() {
        let mut random = Random(7);
        let (mut spans, mut bytes) = (Spans::default(), [false; 64]);
        for _ in 0..20_000 {
            let start = random.below(64);
            let (end, adds) = (start + 1 + random.below(64 - start), random.chance());
            if adds {
                spans.add(start, end)
            } else {
                spans.remove(start, end)
            }
            bytes[start as usize..end as usize].fill(adds);
            let mut said = [false; 64];
            for pair in spans.0.windows(2) {
                assert!(pair[0].1 < pair[1].0);
            }
            spans.0.iter().for_each(|&(start, end)| said[start as usize..end as usize].fill(true));
            assert_eq!(said, bytes);
        }
    }
}
