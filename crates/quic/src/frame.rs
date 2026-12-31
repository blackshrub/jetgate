//! The frames in a packet, RFC 9000 sections 12.4 and 19.
use crate::Error;
use crate::packet::{ConnectionId, Kind};
use crate::varint;
use std::ops::RangeInclusive;

const PADDING: u8 = 0x00;
const PING: u8 = 0x01;
const ACK: u8 = 0x02;
const ACK_WITH_ECN: u8 = 0x03;
const RESET_STREAM: u8 = 0x04;
const STOP_SENDING: u8 = 0x05;
const CRYPTO: u8 = 0x06;
const NEW_TOKEN: u8 = 0x07;
/// The lowest of eight: the last three bits say what the frame has.
const STREAM: u8 = 0x08;
const STREAM_LAST: u8 = 0x0f;
const WITH_OFFSET: u8 = 0x04;
const WITH_LENGTH: u8 = 0x02;
const WITH_FIN: u8 = 0x01;
const MAX_DATA: u8 = 0x10;
const MAX_STREAM_DATA: u8 = 0x11;
/// This and STREAMS_BLOCKED are for streams in both directions, the next number for those in one.
const MAX_STREAMS: u8 = 0x12;
const MAX_STREAMS_ONE_WAY: u8 = 0x13;
const DATA_BLOCKED: u8 = 0x14;
const STREAM_DATA_BLOCKED: u8 = 0x15;
const STREAMS_BLOCKED: u8 = 0x16;
const STREAMS_BLOCKED_ONE_WAY: u8 = 0x17;
const NEW_CONNECTION_ID: u8 = 0x18;
const RETIRE_CONNECTION_ID: u8 = 0x19;
const PATH_CHALLENGE: u8 = 0x1a;
const PATH_RESPONSE: u8 = 0x1b;
const CONNECTION_CLOSE: u8 = 0x1c;
const CONNECTION_CLOSE_BY_APPLICATION: u8 = 0x1d;
const HANDSHAKE_DONE: u8 = 0x1e;

/// With more streams than this their ids would not fit into a number.
pub const MOST_STREAMS: u64 = 1 << 60;
/// So many ranges of an ACK are written. Their count then takes one byte, and older ones went out in earlier frames.
const MOST_RANGES: usize = 64;
/// As a varint, RFC 9000 section 16.
pub const MOST_IN_TWO_BYTES: usize = (1 << 14) - 1;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Frame<'a> {
    /// A whole run of them.
    Padding,
    Ping,
    Ack(Ack<'a>),
    ResetStream {
        stream: u64,
        error: u64,
        final_size: u64,
    },
    StopSending {
        stream: u64,
        error: u64,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    /// Only a server sends it.
    NewToken {
        token: &'a [u8],
    },
    Stream {
        stream: u64,
        offset: u64,
        data: &'a [u8],
        fin: bool,
    },
    MaxData {
        limit: u64,
    },
    MaxStreamData {
        stream: u64,
        limit: u64,
    },
    MaxStreams {
        one_way: bool,
        limit: u64,
    },
    DataBlocked {
        limit: u64,
    },
    StreamDataBlocked {
        stream: u64,
        limit: u64,
    },
    StreamsBlocked {
        one_way: bool,
        limit: u64,
    },
    NewConnectionId {
        sequence: u64,
        retire_prior_to: u64,
        id: ConnectionId,
        reset_token: [u8; 16],
    },
    RetireConnectionId {
        sequence: u64,
    },
    PathChallenge {
        data: [u8; 8],
    },
    PathResponse {
        data: [u8; 8],
    },
    /// `frame` is the type of the frame that was wrong, 0 when that is not known. None: the application has closed.
    Close {
        error: u64,
        frame: Option<u64>,
        reason: &'a [u8],
    },
    /// Only a server sends it.
    HandshakeDone,
}

/// Its ranges have been checked: none goes below zero.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ack<'a> {
    pub largest: u64,
    /// As sent, still to be multiplied with the exponent of the client.
    pub delay: u64,
    pub ecn: Option<Ecn>,
    lowest_of_first: u64,
    others: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Ecn {
    pub ect0: u64,
    pub ect1: u64,
    pub ce: u64,
}

impl<'a> Ack<'a> {
    /// From the highest packet numbers down.
    pub fn ranges(&self) -> AckRanges<'a> {
        AckRanges { next: Some(self.lowest_of_first..=self.largest), others: self.others }
    }
}

#[derive(Clone, Debug)]
pub struct AckRanges<'a> {
    next: Option<RangeInclusive<u64>>,
    others: &'a [u8],
}

impl Iterator for AckRanges<'_> {
    type Item = RangeInclusive<u64>;

    fn next(&mut self) -> Option<Self::Item> {
        let range = self.next.take()?;
        self.next = range_below(*range.start(), &mut self.others);
        Some(range)
    }
}

/// The next range of an ACK, RFC 9000 section 19.3.1. None also when it would go below zero.
fn range_below(lowest: u64, bytes: &mut &[u8]) -> Option<RangeInclusive<u64>> {
    let highest = lowest.checked_sub(varint::read(bytes)?)?.checked_sub(2)?;
    Some(highest.checked_sub(varint::read(bytes)?)?..=highest)
}

/// The frames of a decrypted packet from a client. After an error there are no more.
pub fn frames(packet: Kind, payload: &[u8]) -> Result<Frames<'_>, Error> {
    if payload.is_empty() { Err(Error::ProtocolViolation) } else { Ok(Frames { packet, rest: payload }) }
}

#[derive(Clone, Debug)]
pub struct Frames<'a> {
    packet: Kind,
    rest: &'a [u8],
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let frame = read_kind(self.packet, &mut self.rest).and_then(|kind| read_body(kind, &mut self.rest).ok_or(Error::FrameEncoding));
        if frame.is_err() {
            self.rest = &[];
        }
        Some(frame)
    }
}

fn read_kind(packet: Kind, bytes: &mut &[u8]) -> Result<u8, Error> {
    let before = bytes.len();
    let kind = varint::read(bytes).ok_or(Error::FrameEncoding)?;
    if before - bytes.len() != varint::size(kind) {
        return Err(Error::ProtocolViolation);
    }
    let kind = u8::try_from(kind).ok().filter(|kind| *kind <= HANDSHAKE_DONE).ok_or(Error::FrameEncoding)?;
    if may_stand_in(kind, packet) { Ok(kind) } else { Err(Error::ProtocolViolation) }
}

/// RFC 9000 table 3. RETIRE_CONNECTION_ID is refused in 0-RTT as section 12.5 allows: the client has no id of ours yet.
fn may_stand_in(kind: u8, packet: Kind) -> bool {
    match kind {
        PADDING | PING | CONNECTION_CLOSE => true,
        ACK | ACK_WITH_ECN | CRYPTO => packet != Kind::ZeroRtt,
        PATH_RESPONSE | RETIRE_CONNECTION_ID => packet == Kind::Short,
        NEW_TOKEN | HANDSHAKE_DONE => false,
        _ => matches!(packet, Kind::ZeroRtt | Kind::Short),
    }
}

fn read_body<'a>(kind: u8, bytes: &mut &'a [u8]) -> Option<Frame<'a>> {
    Some(match kind {
        PADDING => {
            *bytes = bytes.get(zeros(bytes)..)?;
            Frame::Padding
        }
        PING => Frame::Ping,
        ACK | ACK_WITH_ECN => Frame::Ack(read_ack(kind, bytes)?),
        RESET_STREAM => Frame::ResetStream { stream: varint::read(bytes)?, error: varint::read(bytes)?, final_size: varint::read(bytes)? },
        STOP_SENDING => Frame::StopSending { stream: varint::read(bytes)?, error: varint::read(bytes)? },
        CRYPTO => {
            let offset = varint::read(bytes)?;
            Frame::Crypto { offset, data: ending_in_range(offset, varint::read_bytes(bytes)?)? }
        }
        NEW_TOKEN => Frame::NewToken { token: varint::read_bytes(bytes)? },
        STREAM..=STREAM_LAST => read_stream(kind, bytes)?,
        MAX_DATA => Frame::MaxData { limit: varint::read(bytes)? },
        MAX_STREAM_DATA => Frame::MaxStreamData { stream: varint::read(bytes)?, limit: varint::read(bytes)? },
        MAX_STREAMS | MAX_STREAMS_ONE_WAY => Frame::MaxStreams { one_way: kind == MAX_STREAMS_ONE_WAY, limit: read_stream_count(bytes)? },
        DATA_BLOCKED => Frame::DataBlocked { limit: varint::read(bytes)? },
        STREAM_DATA_BLOCKED => Frame::StreamDataBlocked { stream: varint::read(bytes)?, limit: varint::read(bytes)? },
        STREAMS_BLOCKED | STREAMS_BLOCKED_ONE_WAY => {
            Frame::StreamsBlocked { one_way: kind == STREAMS_BLOCKED_ONE_WAY, limit: read_stream_count(bytes)? }
        }
        NEW_CONNECTION_ID => read_new_connection_id(bytes)?,
        RETIRE_CONNECTION_ID => Frame::RetireConnectionId { sequence: varint::read(bytes)? },
        PATH_CHALLENGE => Frame::PathChallenge { data: read_array(bytes)? },
        PATH_RESPONSE => Frame::PathResponse { data: read_array(bytes)? },
        CONNECTION_CLOSE => {
            Frame::Close { error: varint::read(bytes)?, frame: Some(varint::read(bytes)?), reason: varint::read_bytes(bytes)? }
        }
        CONNECTION_CLOSE_BY_APPLICATION => Frame::Close { error: varint::read(bytes)?, frame: None, reason: varint::read_bytes(bytes)? },
        HANDSHAKE_DONE => Frame::HandshakeDone,
        _ => return None,
    })
}

/// How many zeros come first. Clients fill whole packets with them.
fn zeros(bytes: &[u8]) -> usize {
    let blocks = bytes.as_chunks::<32>().0.iter().take_while(|block| **block == [0; 32]).count() * 32;
    blocks + bytes.iter().skip(blocks).take_while(|byte| **byte == 0).count()
}

fn read_ack<'a>(kind: u8, bytes: &mut &'a [u8]) -> Option<Ack<'a>> {
    let (largest, delay) = (varint::read(bytes)?, varint::read(bytes)?);
    let count = varint::read(bytes)?;
    let lowest_of_first = largest.checked_sub(varint::read(bytes)?)?;
    let (all, mut lowest) = (*bytes, lowest_of_first);
    // Every range takes at least two bytes, so a count that is too high ends with the packet.
    for _ in 0..count {
        lowest = *range_below(lowest, bytes)?.start();
    }
    let others = all.get(..all.len() - bytes.len())?;
    let ecn = match kind {
        ACK_WITH_ECN => Some(Ecn { ect0: varint::read(bytes)?, ect1: varint::read(bytes)?, ce: varint::read(bytes)? }),
        _ => None,
    };
    Some(Ack { largest, delay, ecn, lowest_of_first, others })
}

fn read_stream<'a>(kind: u8, bytes: &mut &'a [u8]) -> Option<Frame<'a>> {
    let stream = varint::read(bytes)?;
    let offset = if kind & WITH_OFFSET != 0 { varint::read(bytes)? } else { 0 };
    let data = if kind & WITH_LENGTH != 0 { varint::read_bytes(bytes)? } else { std::mem::take(bytes) };
    Some(Frame::Stream { stream, offset, data: ending_in_range(offset, data)?, fin: kind & WITH_FIN != 0 })
}

/// No stream goes beyond the highest number that can be written.
fn ending_in_range(offset: u64, data: &[u8]) -> Option<&[u8]> {
    (offset + data.len() as u64 <= varint::MAX).then_some(data)
}

fn read_stream_count(bytes: &mut &[u8]) -> Option<u64> {
    varint::read(bytes).filter(|count| *count <= MOST_STREAMS)
}

fn read_new_connection_id<'a>(bytes: &mut &'a [u8]) -> Option<Frame<'a>> {
    let sequence = varint::read(bytes)?;
    let retire_prior_to = varint::read(bytes).filter(|first| *first <= sequence)?;
    let size = *bytes.split_off_first()?;
    let id = ConnectionId::new(bytes.split_off(..usize::from(size))?).filter(|id| !id.is_empty())?;
    Some(Frame::NewConnectionId { sequence, retire_prior_to, id, reset_token: read_array(bytes)? })
}

fn read_array<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (array, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(*array)
}

impl Frame<'_> {
    /// RFC 9000 section 13.2: whether the other side has to acknowledge a packet with this frame.
    pub fn asks_for_ack(&self) -> bool {
        !matches!(self, Frame::Padding | Frame::Ack(_) | Frame::Close { .. })
    }

    /// RFC 9000 section 9.1: a packet with only such frames from a new address does not move the connection there.
    pub fn is_probing(&self) -> bool {
        matches!(self, Frame::Padding | Frame::NewConnectionId { .. } | Frame::PathChallenge { .. } | Frame::PathResponse { .. })
    }

    /// STREAM gets a length, so that more can follow. `write_stream`, `write_ack` and `write_close` can do more.
    pub fn write(&self, out: &mut Vec<u8>) {
        match *self {
            Frame::Padding => out.push(PADDING),
            Frame::Ping => out.push(PING),
            Frame::Ack(ack) => {
                write_ack(ack.ranges(), ack.delay, ack.ecn, usize::MAX, out);
            }
            Frame::ResetStream { stream, error, final_size } => write_numbers(RESET_STREAM, &[stream, error, final_size], out),
            Frame::StopSending { stream, error } => write_numbers(STOP_SENDING, &[stream, error], out),
            Frame::Crypto { offset, data } => {
                write_numbers(CRYPTO, &[offset], out);
                varint::write_bytes(data, out);
            }
            Frame::NewToken { token } => {
                out.push(NEW_TOKEN);
                varint::write_bytes(token, out);
            }
            Frame::Stream { stream, offset, data, fin } => write_stream(stream, offset, data, fin, false, out),
            Frame::MaxData { limit } => write_numbers(MAX_DATA, &[limit], out),
            Frame::MaxStreamData { stream, limit } => write_numbers(MAX_STREAM_DATA, &[stream, limit], out),
            Frame::MaxStreams { one_way, limit } => write_numbers(MAX_STREAMS + u8::from(one_way), &[limit], out),
            Frame::DataBlocked { limit } => write_numbers(DATA_BLOCKED, &[limit], out),
            Frame::StreamDataBlocked { stream, limit } => write_numbers(STREAM_DATA_BLOCKED, &[stream, limit], out),
            Frame::StreamsBlocked { one_way, limit } => write_numbers(STREAMS_BLOCKED + u8::from(one_way), &[limit], out),
            Frame::NewConnectionId { sequence, retire_prior_to, id, reset_token } => {
                write_numbers(NEW_CONNECTION_ID, &[sequence, retire_prior_to], out);
                varint::write_bytes(&id, out);
                out.extend_from_slice(&reset_token);
            }
            Frame::RetireConnectionId { sequence } => write_numbers(RETIRE_CONNECTION_ID, &[sequence], out),
            Frame::PathChallenge { data } => {
                out.push(PATH_CHALLENGE);
                out.extend_from_slice(&data);
            }
            Frame::PathResponse { data } => {
                out.push(PATH_RESPONSE);
                out.extend_from_slice(&data);
            }
            Frame::Close { error, frame, reason } => write_close(error, frame, reason, usize::MAX, out),
            Frame::HandshakeDone => out.push(HANDSHAKE_DONE),
        }
    }
}

fn write_numbers(kind: u8, numbers: &[u64], out: &mut Vec<u8>) {
    out.push(kind);
    numbers.iter().for_each(|number| varint::write(*number, out));
}

/// `last` saves the length: the data then goes on to the end of the packet, and nothing may follow, not even PADDING.
pub fn write_stream(stream: u64, offset: u64, data: &[u8], fin: bool, last: bool, out: &mut Vec<u8>) {
    let offset_bit = if offset > 0 { WITH_OFFSET } else { 0 };
    let length_bit = if last { 0 } else { WITH_LENGTH };
    out.push(STREAM | offset_bit | length_bit | u8::from(fin));
    varint::write(stream, out);
    if offset > 0 {
        varint::write(offset, out);
    }
    if last {
        out.extend_from_slice(data);
    } else {
        varint::write_bytes(data, out);
    }
}

/// A STREAM frame whose data comes from several places: `out` takes the data after this, and then `close_stream` says how much it was.
/// Returns where its data starts.
pub fn open_stream(stream: u64, offset: u64, out: &mut Vec<u8>) -> usize {
    out.push(STREAM | WITH_LENGTH | if offset > 0 { WITH_OFFSET } else { 0 });
    varint::write(stream, out);
    if offset > 0 {
        varint::write(offset, out);
    }
    out.extend_from_slice(&[0; 2]);
    out.len()
}

/// `first` is the place of the frame, `data` that of its data. A length of two bytes is enough for every packet.
pub fn close_stream(first: usize, data: usize, fin: bool, out: &mut [u8]) {
    debug_assert!(out.len() - data <= MOST_IN_TWO_BYTES);
    let length = (out.len() - data) as u16;
    out[data - 2..data].copy_from_slice(&(0x4000 | length).to_be_bytes());
    out[first] |= u8::from(fin);
}

/// The ranges come highest first and do not touch each other. As many as fit into `room` bytes are written, the highest ones.
/// False: there was no range, or no room, and nothing is written.
pub fn write_ack(
    ranges: impl IntoIterator<Item = RangeInclusive<u64>>,
    delay: u64,
    ecn: Option<Ecn>,
    room: usize,
    out: &mut Vec<u8>,
) -> bool {
    let mut ranges = ranges.into_iter();
    let Some(first) = ranges.next() else { return false };
    let counts = ecn.map(|ecn| [ecn.ect0, ecn.ect1, ecn.ce]);
    let room = room.saturating_sub(counts.iter().flatten().map(|count| varint::size(*count)).sum());
    let start = out.len();
    write_numbers(if ecn.is_some() { ACK_WITH_ECN } else { ACK }, &[*first.end(), delay], out);
    let count = out.len();
    out.push(0);
    varint::write(first.end().saturating_sub(*first.start()), out);
    if out.len() - start > room {
        out.truncate(start);
        return false;
    }
    let mut lowest = *first.start();
    for range in ranges.take(MOST_RANGES - 1) {
        let Some(gap) = lowest.checked_sub(*range.end()).and_then(|gap| gap.checked_sub(2)) else { break };
        let before = out.len();
        varint::write(gap, out);
        varint::write(range.end().saturating_sub(*range.start()), out);
        if out.len() - start > room {
            out.truncate(before);
            break;
        }
        out[count] += 1;
        lowest = *range.start();
    }
    counts.iter().flatten().for_each(|count| varint::write(*count, out));
    true
}

/// The reason is cut, between two characters, so that the frame fits into `room` bytes. Without a reason it takes up to 18,
/// and those have to be there. `frame` is that of `Frame::Close`.
pub fn write_close(error: u64, frame: Option<u64>, reason: &[u8], room: usize, out: &mut Vec<u8>) {
    let start = out.len();
    out.push(if frame.is_some() { CONNECTION_CLOSE } else { CONNECTION_CLOSE_BY_APPLICATION });
    varint::write(error, out);
    if let Some(frame) = frame {
        varint::write(frame, out);
    }
    let mut size = reason.len().min(room.saturating_sub(out.len() - start + varint::size(reason.len() as u64)));
    while size > 0 && reason.get(size).is_some_and(|byte| byte & 0xc0 == 0x80) {
        size -= 1;
    }
    varint::write_bytes(&reason[..size], out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::varint::random::Random;

    const KINDS: [Kind; 4] = [Kind::Initial, Kind::Handshake, Kind::ZeroRtt, Kind::Short];

    fn read(packet: Kind, bytes: &[u8]) -> Result<Vec<Frame<'_>>, Error> {
        frames(packet, bytes)?.collect()
    }

    fn is_malformed(bytes: &[u8]) -> bool {
        read(Kind::Short, bytes) == Err(Error::FrameEncoding)
    }

    /// Highest first, with at least one number missing between two of them.
    fn random_ranges(random: &mut Random) -> Vec<RangeInclusive<u64>> {
        let mut ranges = Vec::new();
        let mut highest = random.number();
        for _ in 0..=random.below(8) {
            let lowest = highest - random.number().min(highest);
            ranges.push(lowest..=highest);
            let Some(next) = lowest.checked_sub(2 + random.number()) else { break };
            highest = next;
        }
        ranges
    }

    fn random_ecn(random: &mut Random) -> Option<Ecn> {
        random.chance().then(|| Ecn { ect0: random.number(), ect1: random.number(), ce: random.number() })
    }

    /// One that a client may send. ACK is left out: it is built from ranges.
    fn random_frame<'a>(random: &mut Random, data: &'a [u8]) -> Frame<'a> {
        let (stream, limit, error) = (random.number(), random.number(), random.number());
        let offset = random.number().min(varint::MAX - data.len() as u64);
        let (one_way, array) = (random.chance(), random.next().to_be_bytes());
        match random.below(17) {
            0 => Frame::Ping,
            1 => Frame::ResetStream { stream, error, final_size: limit },
            2 => Frame::StopSending { stream, error },
            3 => Frame::Crypto { offset, data },
            4 => Frame::Stream { stream, offset, data, fin: one_way },
            5 => Frame::MaxData { limit },
            6 => Frame::MaxStreamData { stream, limit },
            7 => Frame::MaxStreams { one_way, limit: limit.min(MOST_STREAMS) },
            8 => Frame::DataBlocked { limit },
            9 => Frame::StreamDataBlocked { stream, limit },
            10 => Frame::StreamsBlocked { one_way, limit: limit.min(MOST_STREAMS) },
            11 => {
                let id = ConnectionId::new(&[7; 20][..1 + random.below(20) as usize]).unwrap();
                Frame::NewConnectionId { sequence: limit, retire_prior_to: stream.min(limit), id, reset_token: [9; 16] }
            }
            12 => Frame::RetireConnectionId { sequence: limit },
            13 => Frame::PathChallenge { data: array },
            14 => Frame::PathResponse { data: array },
            15 => Frame::Close { error, frame: random.chance().then_some(limit), reason: data },
            _ => Frame::Stream { stream, offset: 0, data, fin: one_way },
        }
    }

    #[test]
    fn frames_stand_only_where_the_rfc_allows_them() {
        // Table 3 of RFC 9000 with the exceptions of section 12.5, for a client.
        let table = [
            "IH01", "IH01", "IH1", "IH1", "01", "01", "IH1", "", "01", "01", "01", "01", "01", "01", "01", "01", "01", "01", "01", "01",
            "01", "01", "01", "01", "01", "1", "01", "1", "IH01", "01", "",
        ];
        for (kind, allowed) in table.into_iter().enumerate() {
            for (packet, letter) in KINDS.into_iter().zip("IH01".chars()) {
                let mut bytes = vec![0; 40];
                bytes[0] = kind as u8;
                let refused = read(packet, &bytes) == Err(Error::ProtocolViolation);
                assert_eq!(refused, !allowed.contains(letter), "{kind:#x} in {packet:?}");
            }
        }
    }

    #[test]
    fn types_that_are_wrong() {
        assert_eq!(read(Kind::Short, b""), Err(Error::ProtocolViolation));
        // PING in two bytes, an unknown type, one of two bytes, and one that is cut off.
        assert_eq!(read(Kind::Short, &[0x40, 0x01]), Err(Error::ProtocolViolation));
        assert!(is_malformed(&[0x1f]) && is_malformed(&[0x40, 0xaf]) && is_malformed(&[0x40]));
        // Nothing comes after an error.
        let mut frames = frames(Kind::Short, &[0x01, 0x1f, 0x01]).unwrap();
        assert_eq!(frames.next(), Some(Ok(Frame::Ping)));
        assert_eq!(frames.next(), Some(Err(Error::FrameEncoding)));
        assert_eq!(frames.next(), None);
    }

    #[test]
    fn padding_is_one_frame() {
        for size in [1, 31, 32, 33, 64, 1200] {
            let mut bytes = vec![0; size];
            assert_eq!(read(Kind::Initial, &bytes), Ok(vec![Frame::Padding]));
            bytes.push(1);
            assert_eq!(read(Kind::Initial, &bytes), Ok(vec![Frame::Padding, Frame::Ping]));
        }
    }

    #[test]
    fn values_out_of_range() {
        let limits: [(&[u64], &[u64]); 5] = [
            (&[0x12, MOST_STREAMS], &[0x12, MOST_STREAMS + 1]),
            (&[0x13, MOST_STREAMS], &[0x13, MOST_STREAMS + 1]),
            (&[0x16, MOST_STREAMS], &[0x17, MOST_STREAMS + 1]),
            // The largest number is 5, and the first range has 6 or 7 of them.
            (&[0x02, 5, 0, 0, 5], &[0x02, 5, 0, 0, 6]),
            // The second range starts at 3 - 1 - 2 = 0.
            (&[0x02, 5, 0, 1, 2, 1, 0], &[0x02, 5, 0, 1, 2, 1, 1]),
        ];
        let written = |numbers: &[u64]| {
            let mut out = Vec::new();
            numbers.iter().for_each(|number| varint::write(*number, &mut out));
            out
        };
        for (good, bad) in limits {
            assert!(read(Kind::Short, &written(good)).is_ok(), "{good:?}");
            assert!(is_malformed(&written(bad)), "{bad:?}");
        }
        assert!(is_malformed(&written(&[0x02, 5, 0, 1, 2, 2, 0])));
        assert!(is_malformed(&written(&[0x02, 5, 0, varint::MAX, 0])));
        for kind in [0x06, 0x0e] {
            let head = if kind == 0x06 { vec![kind] } else { vec![kind, 0] };
            assert!(read(Kind::Short, &[written(&head), written(&[varint::MAX - 1, 1, 0])].concat()).is_ok());
            assert!(is_malformed(&[written(&head), written(&[varint::MAX, 1, 0])].concat()));
        }
    }

    #[test]
    fn new_connection_ids() {
        let frame = |sequence, retire, size: u8| [&[0x18, sequence, retire, size][..], &vec![1; usize::from(size) + 16]].concat();
        assert!(read(Kind::Short, &frame(3, 3, 1)).is_ok() && read(Kind::Short, &frame(3, 0, 20)).is_ok());
        assert!(is_malformed(&frame(3, 4, 8)) && is_malformed(&frame(3, 0, 0)) && is_malformed(&frame(3, 0, 21)));
        assert!(is_malformed(&frame(3, 0, 8)[..27]));
    }

    #[test]
    fn what_a_frame_asks_for() {
        let mut out = Vec::new();
        write_ack([1..=1], 0, None, 100, &mut out);
        let ack = read(Kind::Short, &out).unwrap()[0];
        let close = Frame::Close { error: 0, frame: None, reason: b"" };
        let new_id = Frame::NewConnectionId { sequence: 0, retire_prior_to: 0, id: ConnectionId::default(), reset_token: [0; 16] };
        let (challenge, response) = (Frame::PathChallenge { data: [0; 8] }, Frame::PathResponse { data: [0; 8] });
        for (frame, asks, probing) in [
            (Frame::Padding, false, true),
            (ack, false, false),
            (close, false, false),
            (Frame::Ping, true, false),
            (Frame::HandshakeDone, true, false),
            (Frame::MaxData { limit: 1 }, true, false),
            (new_id, true, true),
            (challenge, true, true),
            (response, true, true),
        ] {
            assert_eq!((frame.asks_for_ack(), frame.is_probing()), (asks, probing), "{frame:?}");
        }
    }

    #[test]
    fn frames_that_only_a_server_sends() {
        let mut out = Vec::new();
        Frame::HandshakeDone.write(&mut out);
        Frame::NewToken { token: b"abc" }.write(&mut out);
        assert_eq!(out, b"\x1e\x07\x03abc");
    }

    #[test]
    fn written_frames_are_read_again() {
        let mut random = Random(6);
        let data = random.bytes(200);
        for _ in 0..20_000 {
            let mut out = Vec::new();
            let mut expected = Vec::new();
            for _ in 0..=random.below(6) {
                let size = random.below(data.len() as u64 + 1) as usize;
                let frame = random_frame(&mut random, &data[..size]);
                frame.write(&mut out);
                expected.push(frame);
                if random.chance() {
                    out.resize(out.len() + 1 + random.below(70) as usize, 0);
                    expected.push(Frame::Padding);
                }
            }
            let (stream, offset, fin) = (random.number(), random.number() >> 1, random.chance());
            write_stream(stream, offset, &data, fin, true, &mut out);
            expected.push(Frame::Stream { stream, offset, data: &data, fin });
            assert_eq!(read(Kind::Short, &out), Ok(expected));
        }
    }

    #[test]
    fn ranges_of_an_ack() {
        let mut random = Random(7);
        for _ in 0..20_000 {
            let (ranges, delay, ecn) = (random_ranges(&mut random), random.number(), random_ecn(&mut random));
            let mut out = Vec::new();
            assert!(write_ack(ranges.iter().cloned(), delay, ecn, usize::MAX, &mut out));
            let whole = out.len();
            Frame::Ping.write(&mut out);
            let read = read(Kind::Handshake, &out).unwrap();
            let [Frame::Ack(ack), Frame::Ping] = read[..] else { panic!("{read:?}") };
            assert_eq!((ack.largest, ack.delay, ack.ecn), (*ranges[0].end(), delay, ecn));
            assert!(ack.ranges().eq(ranges.iter().cloned()));

            // With less room the lowest ranges are missing, and nothing else.
            let room = random.below(whole as u64 + 1) as usize;
            let mut short = Vec::new();
            if write_ack(ranges.iter().cloned(), delay, ecn, room, &mut short) {
                assert!(short.len() <= room);
                let Some(Ok(Frame::Ack(ack))) = frames(Kind::Short, &short).unwrap().next() else { panic!() };
                assert!(ack.ecn == ecn && ranges.starts_with(&ack.ranges().collect::<Vec<_>>()));
            } else {
                assert!(short.is_empty() && room < 57);
            }
        }
    }

    #[test]
    fn an_ack_has_a_limit() {
        let mut out = Vec::new();
        assert!(!write_ack([], 0, None, 100, &mut out));
        assert!(write_ack((0..1000).rev().map(|n| 3 * n..=3 * n), 0, None, usize::MAX, &mut out));
        let read = read(Kind::Short, &out).unwrap();
        let [Frame::Ack(ack)] = read[..] else { panic!() };
        assert_eq!((ack.ranges().count(), ack.ranges().last()), (MOST_RANGES, Some(3 * 936..=3 * 936)));
    }

    #[test]
    fn the_reason_is_cut_to_fit() {
        let reason = "größer".repeat(20);
        for room in 18..200 {
            for frame in [None, Some(0x1000)] {
                let mut out = Vec::new();
                write_close(0x100, frame, reason.as_bytes(), room, &mut out);
                assert!(out.len() <= room);
                let read = read(Kind::Short, &out).unwrap();
                let [Frame::Close { error: 0x100, frame: at, reason: cut }] = read[..] else { panic!() };
                assert!(at == frame && reason.starts_with(std::str::from_utf8(cut).unwrap()));
                assert!(cut.len() == reason.len() || out.len() + 3 >= room);
            }
        }
    }

    #[test]
    fn foreign_bytes_do_no_harm() {
        let mut random = Random(8);
        let data = random.bytes(50);
        for _ in 0..50_000 {
            let mut bytes = random.bytes(60);
            if random.chance() {
                bytes.clear();
                write_ack(random_ranges(&mut random), 0, random_ecn(&mut random), 200, &mut bytes);
                random_frame(&mut random, &data).write(&mut bytes);
                let at = random.below(bytes.len() as u64) as usize;
                bytes[at] = random.next() as u8;
                bytes.truncate(bytes.len() - random.below(3) as usize);
            }
            for packet in KINDS {
                let mut count = 0;
                for frame in frames(packet, &bytes).into_iter().flatten().flatten() {
                    count += 1;
                    if let Frame::Ack(ack) = frame {
                        let ranges: Vec<_> = ack.ranges().collect();
                        assert!(ranges.iter().all(|range| range.start() <= range.end()));
                        assert!(ranges.windows(2).all(|two| two[1].end() + 1 < *two[0].start()));
                    }
                    let mut out = Vec::new();
                    frame.write(&mut out);
                    assert_eq!(read(packet, &out).unwrap().len(), 1);
                }
                assert!(count <= bytes.len());
            }
        }
    }
}
