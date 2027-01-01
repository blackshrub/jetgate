//! One event as bytes: checksum (4), length of the text (4), number (8), time (8), kind (1), text. All numbers are little endian.
use crate::Event;
use zlib_rs::crc32::crc32;

pub const HEAD: usize = 25;
/// The longest text of one event.
pub const LONGEST: usize = 64 << 10;

pub struct Head {
    pub number: u64,
    pub time: u64,
    pub size: usize,
}

pub fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("these are eight"))
}

pub fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("these are four"))
}

/// Adds an event. The checksum stays empty until `seal`, so that whoever reports an event does not compute it.
pub fn push(to: &mut Vec<u8>, number: u64, time: u64, kind: u8, text: &[u8]) {
    to.extend([0; 4]);
    to.extend((text.len() as u32).to_le_bytes());
    to.extend(number.to_le_bytes());
    to.extend(time.to_le_bytes());
    to.push(kind);
    to.extend(text);
}

/// What the head of an entry says, without a look at the checksum.
pub fn head(bytes: &[u8]) -> Option<Head> {
    let head = bytes.get(..HEAD)?;
    let text = u32_at(head, 4) as usize;
    (text <= LONGEST).then(|| Head { number: u64_at(head, 8), time: u64_at(head, 16), size: HEAD + text })
}

pub fn seal(entry: &mut [u8]) {
    let sum = crc32(0, &entry[4..]);
    entry[..4].copy_from_slice(&sum.to_le_bytes());
}

/// The head of a complete entry with the right checksum.
pub fn sound(bytes: &[u8]) -> Option<Head> {
    let head = head(bytes)?;
    (crc32(0, bytes.get(4..head.size)?) == u32_at(bytes, 0)).then_some(head)
}

pub fn event(bytes: &[u8]) -> Option<Event> {
    let Head { number, time, size } = sound(bytes)?;
    Some(Event { number, time, kind: bytes[HEAD - 1], text: bytes[HEAD..size].to_vec() })
}
