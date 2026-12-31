//! How a segment looks: records one after the other, each with a fixed start, its label and its body.
//!
//! | bytes | start of a record                        |
//! |-------|------------------------------------------|
//! | 4     | `jgd1`                                   |
//! | 4     | kind: 1 record, 2 note, 3 table          |
//! | 4     | length of the label                      |
//! | 4     | length of the body                       |
//! | 8     | checksum of the body                     |
//! | 8     | checksum of all this and of the label    |
//!
//! The text of a note is its label. The table is the last record of a full segment. Its body repeats the starts
//! and labels of all others, in their order, and ends with the position of the table and the checksum of these
//! eight bytes. Numbers are little endian.

use crate::sum::Sum;
use crate::{Place, Seen};
use std::fs::File;
use std::io::{self, ErrorKind, IoSlice, Write};
use std::os::unix::fs::FileExt;
use std::sync::Arc;

/// The last sign is the number of the format. What has another one counts as lost.
const MAGIC: &[u8; 4] = b"jgd2";
pub const RECORD: u32 = 1;
pub const NOTE: u32 = 2;
const TABLE: u32 = 3;

const START: usize = 32;
const TAIL: usize = 16;

/// So much is read at once. Short bodies come along with it, which costs a disk less than many jumps.
const WINDOW: u64 = 256 * 1024;

/// How large a segment has to be for this record alone, with the table.
pub const fn needs(label: &[u8], body: u64) -> u64 {
    (START + TAIL + 2 * (START + label.len())) as u64 + body
}

struct Head {
    kind: u32,
    label: u32,
    body: u32,
    sum: u64,
}

impl Head {
    fn read(start: &[u8; START]) -> Self {
        let (words, _) = start.as_chunks::<4>();
        let number = |at: usize| u32::from_le_bytes(words[at]);
        let sum = u64::from(number(4)) | (u64::from(number(5)) << 32);
        Self { kind: number(1), label: number(2), body: number(3), sum }
    }

    fn bytes(&self, label: &[u8]) -> [u8; START] {
        let mut bytes = [0; START];
        bytes[..4].copy_from_slice(MAGIC);
        bytes[4..8].copy_from_slice(&self.kind.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.label.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.body.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.sum.to_le_bytes());
        let mut sum = Sum::default();
        sum.add(&bytes[..24]);
        sum.add(label);
        bytes[24..].copy_from_slice(&sum.end().to_le_bytes());
        bytes
    }
}

/// A record on its way to the disk.
pub struct Fresh<'a> {
    start: [u8; START],
    label: &'a [u8],
    body: &'a [&'a [u8]],
    length: u64,
    sum: u64,
}

impl<'a> Fresh<'a> {
    /// `length` is that of the whole body. Label and body fit into a segment, so 32 bits hold their lengths.
    pub fn new(kind: u32, label: &'a [u8], body: &'a [&'a [u8]], length: u64) -> Self {
        let mut sum = Sum::default();
        body.iter().for_each(|piece| sum.add(piece));
        let sum = sum.end();
        let head = Head { kind, label: label.len() as u32, body: length as u32, sum };
        Self { start: head.bytes(label), label, body, length, sum }
    }

    fn write(&self, mut file: &File) -> io::Result<()> {
        let mut pieces = Vec::with_capacity(2 + self.body.len());
        pieces.extend([IoSlice::new(&self.start), IoSlice::new(self.label)]);
        pieces.extend(self.body.iter().map(|piece| IoSlice::new(piece)));
        let mut left = pieces.as_mut_slice();
        while !left.is_empty() {
            match file.write_vectored(left) {
                Ok(0) => return Err(ErrorKind::WriteZero.into()),
                Ok(written) => IoSlice::advance_slices(&mut left, written),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// The segment that takes the records.
pub struct Growing {
    pub id: u32,
    pub file: Arc<File>,
    /// Up to here all is well.
    pub length: u64,
    /// The starts and labels of all that is in it.
    table: Vec<u8>,
}

impl Growing {
    pub const fn new(id: u32, file: Arc<File>) -> Self {
        Self { id, file, length: 0, table: Vec::new() }
    }

    pub fn fits(&self, record: &Fresh<'_>, full: u64) -> bool {
        self.length + self.table.len() as u64 + needs(record.label, record.length) <= full
    }

    pub fn add(&mut self, record: &Fresh<'_>) -> io::Result<Place> {
        record.write(&self.file)?;
        let start = self.length + (START + record.label.len()) as u64;
        self.length = start + record.length;
        self.table.extend_from_slice(&record.start);
        self.table.extend_from_slice(record.label);
        Ok(Place { segment: self.id, start: start as u32, length: record.length as u32, sum: record.sum })
    }

    /// Takes away what an error has left behind the last record.
    pub fn cut(&self) -> io::Result<()> {
        self.file.set_len(self.length)
    }

    /// Adds the table.
    pub fn end(&mut self) -> io::Result<()> {
        let position = self.length.to_le_bytes();
        let tail = [position, Sum::of(&position).to_le_bytes()];
        let body = [self.table.as_slice(), tail.as_flattened()];
        let length = (self.table.len() + TAIL) as u64;
        Fresh::new(TABLE, &[], &body, length).write(&self.file)?;
        self.length += START as u64 + length;
        Ok(())
    }
}

/// A part of a file in memory.
struct Window<'a> {
    file: &'a File,
    size: u64,
    from: u64,
    bytes: &'a mut Vec<u8>,
}

impl Window<'_> {
    /// None: the file ends before, or it cannot be read.
    fn at(&mut self, position: u64, length: u64) -> Option<&[u8]> {
        let end = position.checked_add(length).filter(|end| *end <= self.size)?;
        if position < self.from || end > self.from + self.bytes.len() as u64 {
            self.from = position;
            self.bytes.resize(length.max(WINDOW).min(self.size - position) as usize, 0);
            if self.file.read_exact_at(self.bytes, position).is_err() {
                self.bytes.clear();
                return None;
            }
        }
        let start = (position - self.from) as usize;
        self.bytes.get(start..start + length as usize)
    }

    /// The start and the label at this position. None: there are none, or they are damaged.
    fn entry(&mut self, position: u64) -> Option<(Head, &[u8])> {
        let start: [u8; START] = self.at(position, START as u64)?.try_into().ok()?;
        let head = Head::read(&start);
        let label = &self.at(position, START as u64 + u64::from(head.label))?[START..];
        (head.bytes(label) == start).then_some((head, label))
    }

    /// Where the table has its first entry. None: there is no table, or its ends are damaged.
    fn table(&mut self) -> Option<u64> {
        let tail: [u8; TAIL] = self.at(self.size.checked_sub(TAIL as u64)?, TAIL as u64)?.try_into().ok()?;
        let (position, sum) = tail.split_at(8);
        if Sum::of(position).to_le_bytes() != sum {
            return None;
        }
        let position = u64::from_le_bytes(position.try_into().ok()?);
        let (head, _) = self.entry(position)?;
        let first = position + START as u64;
        (head.kind == TABLE && first + u64::from(head.body) == self.size).then_some(first)
    }
}

/// Tells what is in a segment. The table says it. Where that is missing or damaged, the records themselves say
/// it, up to the first damage. `bytes` is only memory to work with.
pub fn tell(file: &File, id: u32, size: u64, bytes: &mut Vec<u8>, seen: &mut dyn FnMut(Seen<'_>)) {
    bytes.clear();
    let mut window = Window { file, size, from: 0, bytes };
    let mut table = window.table();
    // Where the record is, also while its label is read from the table.
    let mut record = 0;
    while !table.is_some_and(|entry| entry + TAIL as u64 == size) {
        let Some((head, label)) = window.entry(table.unwrap_or(record)) else {
            if table.take().is_none() {
                return;
            }
            continue;
        };
        let before = (START + label.len()) as u64;
        let start = record + before;
        record = start + u64::from(head.body);
        match head.kind {
            RECORD if record <= size => {
                let place = Place { segment: id, start: start as u32, length: head.body, sum: head.sum };
                seen(Seen::Record { place, label, bytes: u64::from(head.body) });
            }
            NOTE => seen(Seen::Note(label)),
            _ => return,
        }
        table = table.map(|entry| entry + before);
    }
}
