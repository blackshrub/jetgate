//! Numbers and frames, and the streams on which a client only sends, RFC 9114 sections 6 and 7.
use super::Code;
use crate::Priority;

pub const DATA: u64 = 0;
pub const HEADERS: u64 = 1;
const CANCEL_PUSH: u64 = 3;
pub const SETTINGS: u64 = 4;
const PUSH_PROMISE: u64 = 5;
pub const GOAWAY: u64 = 7;
const MAX_PUSH_ID: u64 = 13;
/// For a request. The one for a push has the next number.
const PRIORITY_UPDATE: u64 = 0xf0700;
/// More than any client has to say in one frame of its control stream.
const MOST: u64 = 1024;

pub fn varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let size = 1 << (bytes.first()? >> 6);
    let value = bytes.get(..size)?.iter().fold(0, |value, &byte| value << 8 | u64::from(byte));
    Some((value & ((1 << (8 * size - 2)) - 1), size))
}

pub fn write_varint(value: u64, out: &mut Vec<u8>) {
    match value {
        0..0x40 => out.push(value as u8),
        0x40..0x4000 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// The kind and the size of a frame, and the bytes they took.
pub fn header(bytes: &[u8]) -> Option<(u64, u64, usize)> {
    let (kind, first) = varint(bytes)?;
    let (size, second) = varint(&bytes[first..])?;
    Some((kind, size, first + second))
}

/// Frames that never belong on the stream of a request: those of the control stream, of pushes, and of HTTP/2.
pub fn is_misplaced(kind: u64) -> bool {
    matches!(kind, 2..=9 | MAX_PUSH_ID | PRIORITY_UPDATE | 0xf0701)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Control = 0,
    Encoder = 2,
    Decoder = 3,
}

/// The streams on which this client only sends. Of each kind there is one.
#[derive(Default)]
pub struct Incoming {
    seen: [bool; 4],
    settings: bool,
    push: u64,
    goaway: Option<u64>,
    /// Requests whose answers are wanted sooner or later than the client said first.
    pub changed: Vec<(u64, Priority)>,
}

/// One of those streams.
#[derive(Default)]
pub struct Reader {
    kind: Option<Kind>,
    /// The start of a frame whose rest has not come.
    buffer: Vec<u8>,
    skip: u64,
    /// Length of a number on the decoder stream that goes on.
    number: u8,
}

impl Incoming {
    /// Whether the client may not end this stream.
    pub fn is_critical(reader: &Reader) -> bool {
        reader.kind.is_some()
    }

    /// Takes all bytes. False for a stream of an unknown kind, which nobody has to read.
    pub fn read(&mut self, reader: &mut Reader, mut bytes: &[u8]) -> Result<bool, Code> {
        let kind = match reader.kind {
            Some(kind) => kind,
            None => {
                let before = reader.buffer.len();
                reader.buffer.extend_from_slice(&bytes[..bytes.len().min(8)]);
                let Some((number, size)) = varint(&reader.buffer) else { return Ok(true) };
                let kind = match number {
                    0 => Kind::Control,
                    1 => return Err(Code::StreamCreation),
                    2 => Kind::Encoder,
                    3 => Kind::Decoder,
                    _ => return Ok(false),
                };
                if std::mem::replace(&mut self.seen[kind as usize], true) {
                    return Err(Code::StreamCreation);
                }
                bytes = &bytes[size - before..];
                reader.buffer.clear();
                *reader.kind.insert(kind)
            }
        };
        match kind {
            Kind::Control => self.control(reader, bytes)?,
            // The table has no room, so a client can only say once more that it has size 0.
            Kind::Encoder if bytes.iter().any(|&byte| byte != 0x20) => return Err(Code::EncoderStream),
            Kind::Encoder => {}
            Kind::Decoder => {
                for &byte in bytes {
                    // Only a cancelled stream makes sense when no field was ever sent from the table.
                    reader.number = match (reader.number, byte) {
                        (0, 0x40..0x7f) => 0,
                        (0, 0x7f) => 1,
                        (0, _) | (10, _) => return Err(Code::DecoderStream),
                        (_, 0..0x80) => 0,
                        (length, _) => length + 1,
                    };
                }
            }
        }
        Ok(true)
    }

    fn control(&mut self, reader: &mut Reader, mut bytes: &[u8]) -> Result<(), Code> {
        while !bytes.is_empty() {
            if reader.skip > 0 {
                let skipped = reader.skip.min(bytes.len() as u64);
                reader.skip -= skipped;
                bytes = &bytes[skipped as usize..];
                continue;
            }
            // Up to the end of the header, then up to the end of the frame, so that nothing is taken that belongs to the next one.
            let wanted = match header(&reader.buffer) {
                Some((_, size, used)) => used + size as usize - reader.buffer.len(),
                None => 1,
            };
            let (part, rest) = bytes.split_at(wanted.min(bytes.len()));
            reader.buffer.extend_from_slice(part);
            bytes = rest;
            let Some((kind, size, used)) = header(&reader.buffer) else { continue };
            if !self.settings && kind != SETTINGS {
                return Err(Code::MissingSettings);
            }
            match kind {
                SETTINGS if self.settings => return Err(Code::FrameUnexpected),
                SETTINGS | GOAWAY | CANCEL_PUSH | MAX_PUSH_ID if size > MOST => return Err(Code::ExcessiveLoad),
                SETTINGS | GOAWAY | CANCEL_PUSH | MAX_PUSH_ID => {
                    if reader.buffer.len() as u64 == used as u64 + size {
                        self.frame(kind, &reader.buffer[used..])?;
                        reader.buffer.clear();
                    }
                }
                // It only matters for an answer that is on the way, so one that is too long can be left out.
                PRIORITY_UPDATE if size <= MOST => {
                    if reader.buffer.len() as u64 == used as u64 + size {
                        let (id, start) = varint(&reader.buffer[used..]).ok_or(Code::Frame)?;
                        // The two lowest bits tell who has opened a stream, and that it goes both ways.
                        if id % 4 != 0 {
                            return Err(Code::Id);
                        }
                        self.changed.push((id, Priority::default().read(&reader.buffer[used + start..])));
                        reader.buffer.clear();
                    }
                }
                DATA | HEADERS | PUSH_PROMISE | 2 | 6 | 8 | 9 => return Err(Code::FrameUnexpected),
                _ => {
                    reader.skip = size;
                    reader.buffer.clear();
                }
            }
        }
        Ok(())
    }

    fn frame(&mut self, kind: u64, mut payload: &[u8]) -> Result<(), Code> {
        if kind == SETTINGS {
            self.settings = true;
            let mut seen = Vec::new();
            while !payload.is_empty() {
                let (id, value, used) = header(payload).ok_or(Code::Frame)?;
                payload = &payload[used..];
                // Those of HTTP/2 are forbidden, and two have only the values 0 and 1.
                if matches!(id, 2..=5) || matches!(id, 0x08 | 0x33) && value > 1 || seen.contains(&id) || seen.len() == 64 {
                    return Err(Code::Settings);
                }
                seen.push(id);
            }
            return Ok(());
        }
        let id = varint(payload).filter(|&(_, used)| used == payload.len()).ok_or(Code::Frame)?.0;
        match kind {
            MAX_PUSH_ID if id >= self.push => self.push = id,
            GOAWAY if self.goaway.is_none_or(|last| id <= last) => self.goaway = Some(id),
            // Nothing was ever pushed that could be cancelled.
            _ => return Err(Code::Id),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a stream leads to when it comes in pieces of this size.
    fn read(incoming: &mut Incoming, bytes: &[u8], size: usize) -> Result<bool, Code> {
        let mut reader = Reader::default();
        let mut known = true;
        for piece in bytes.chunks(size) {
            known = incoming.read(&mut reader, piece)?;
        }
        assert_eq!(known && Incoming::is_critical(&reader), known);
        Ok(known)
    }

    #[test]
    fn numbers() {
        // RFC 9000 appendix A.1.
        let examples: [(&[u8], u64); 4] = [
            (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 151_288_809_941_952_652),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
        ];
        for (bytes, value) in examples {
            assert_eq!(varint(bytes), Some((value, bytes.len())));
            assert_eq!(varint(&bytes[..bytes.len() - 1]), None);
            let mut out = Vec::new();
            write_varint(value, &mut out);
            assert_eq!(out, bytes);
        }
        assert_eq!(varint(&[0x40, 0x25]), Some((37, 2)));
        assert_eq!(varint(&[0xff; 8]), Some(((1 << 62) - 1, 8)));
    }

    #[test]
    fn one_way_streams() {
        let cases: [(&[u8], Result<bool, Code>); 29] = [
            // SETTINGS with a field size and a reserved one, an unknown frame, MAX_PUSH_ID, GOAWAY.
            (&[0, 4, 5, 6, 0x40, 0x64, 0x21, 1, 0x21, 3, 9, 9, 9, 13, 1, 4, 7, 1, 0], Ok(true)),
            (&[0, 4, 0], Ok(true)),
            (&[0, 0x21, 0], Err(Code::MissingSettings)),
            (&[0, 4, 0, 4, 0], Err(Code::FrameUnexpected)),
            (&[0, 4, 0, 0, 0], Err(Code::FrameUnexpected)),
            (&[0, 4, 0, 1, 0], Err(Code::FrameUnexpected)),
            (&[0, 4, 0, 5, 0], Err(Code::FrameUnexpected)),
            (&[0, 4, 0, 6, 0], Err(Code::FrameUnexpected)),
            (&[0, 4, 2, 2, 0], Err(Code::Settings)),
            (&[0, 4, 2, 8, 2], Err(Code::Settings)),
            (&[0, 4, 4, 6, 1, 6, 1], Err(Code::Settings)),
            (&[0, 4, 1, 6], Err(Code::Frame)),
            (&[0, 4, 0x80, 1, 0, 0], Err(Code::ExcessiveLoad)),
            (&[0, 4, 0, 13, 1, 4, 13, 1, 3], Err(Code::Id)),
            (&[0, 4, 0, 7, 1, 4, 7, 1, 8], Err(Code::Id)),
            (&[0, 4, 0, 3, 1, 0], Err(Code::Id)),
            (&[0, 4, 0, 7, 2, 0, 0], Err(Code::Frame)),
            // PRIORITY_UPDATE for a request, for one of the server, without a number, for a push, and one that nobody reads.
            (&[0, 4, 0, 0x80, 0x0f, 7, 0, 4, 8, b'u', b'=', b'1'], Ok(true)),
            (&[0, 4, 0, 0x80, 0x0f, 7, 0, 4, 9, b'u', b'=', b'1'], Err(Code::Id)),
            (&[0, 4, 0, 0x80, 0x0f, 7, 0, 0], Err(Code::Frame)),
            (&[0, 4, 0, 0x80, 0x0f, 7, 1, 4, 8, b'u', b'=', b'1'], Ok(true)),
            (&[0, 4, 0, 0x80, 0x0f, 7, 0, 0x80, 1, 0, 0, 0], Ok(true)),
            (&[1, 0], Err(Code::StreamCreation)),
            (&[0x21, 1, 2, 3], Ok(false)),
            (&[2, 0x20, 0x20], Ok(true)),
            (&[2, 0x3f, 1], Err(Code::EncoderStream)),
            (&[3, 0x44, 0x7f, 0x80, 1, 0x40], Ok(true)),
            (&[3, 0x84], Err(Code::DecoderStream)),
            (&[3, 0x01], Err(Code::DecoderStream)),
        ];
        for (bytes, result) in cases {
            // A stream of an unknown kind is not read on, so only its first piece counts.
            let most = if result == Ok(false) { 1 } else { bytes.len() };
            for size in 1..=most {
                assert_eq!(read(&mut Incoming::default(), bytes, size), result, "{bytes:?} in pieces of {size}");
            }
        }
    }

    #[test]
    fn one_of_each_kind() {
        for bytes in [&[0, 4, 0][..], &[2], &[3]] {
            let mut incoming = Incoming::default();
            assert_eq!(read(&mut incoming, bytes, 9), Ok(true));
            assert_eq!(read(&mut incoming, bytes, 9), Err(Code::StreamCreation));
        }
    }

    #[test]
    fn static_table() {
        let table = super::super::table::STATIC;
        assert_eq!(table[0], (&b":authority"[..], &b""[..]));
        assert_eq!(table[17], (&b":method"[..], &b"GET"[..]));
        assert_eq!(table[25], (&b":status"[..], &b"200"[..]));
        assert_eq!(table[52], (&b"content-type"[..], &b"text/html; charset=utf-8"[..]));
        assert_eq!(table[98], (&b"x-frame-options"[..], &b"sameorigin"[..]));
    }
}
