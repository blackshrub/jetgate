//! Follows what one side of a WebSocket connection sends (RFC 6455), packed messages included (RFC 7692).
//!
//! It says what the messages are and up to which byte everything may go on. It changes no byte and never
//! waits.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod extensions;
mod frames;
mod unpack;

pub use extensions::{Packed, agreed};
pub use frames::Frames;
use std::ops::Range;
use unpack::{Content, Unpacker};

/// The longest head of a frame: two bytes, eight for the length and four for the mask.
const HEAD: usize = 14;
/// Packed bytes are unmasked in pieces of this size, a multiple of the four bytes of the mask.
const PIECE: usize = 4096;

// The types of frames.
const CONTINUATION: u8 = 0;
const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Text,
    Binary,
}

/// A message, unmasked and unpacked, all its parts together.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Message<'a> {
    pub kind: Kind,
    /// A text is always valid UTF-8.
    pub content: &'a [u8],
    /// This is only the beginning: it was longer than `most`, or a close frame came before its end.
    pub is_cut: bool,
}

/// Why the connection has to end: the number for the close frame and a short reason.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Wrong {
    pub code: u16,
    pub reason: &'static str,
}

/// What becomes of the bytes. After a refusal or a mistake nothing more goes on, however much is read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
pub struct Next {
    /// So many of the bytes were read: all of them, unless `is_enough` said so.
    pub read: usize,
    /// So many bytes may go on, counted from the first one that has not gone on yet. They stand before
    /// the message that was refused, and before the mistake.
    pub may_go: usize,
    /// So many of those belong to what has ended last: a message with all that came between its parts, or a control frame.
    pub last: usize,
    /// `judge` has refused a message.
    pub is_refused: bool,
    /// The sender has broken the rules.
    pub wrong: Option<Wrong>,
}

/// The frame whose content comes now.
struct Frame {
    opcode: u8,
    is_last: bool,
    /// Turned so that it begins with the part for the next byte.
    mask: [u8; 4],
    /// So many bytes have not come yet.
    left: u64,
}

/// Follows what one side sends.
pub struct Messages {
    is_client: bool,
    may_pack: bool,
    /// Every packed message stands for itself.
    forgets: bool,
    /// The head of the next frame, as far as it has come.
    head: [u8; HEAD],
    head_length: usize,
    frame: Option<Frame>,
    /// The content of the close frame.
    close: Vec<u8>,
    /// The message that is not complete yet.
    kind: Option<Kind>,
    is_packed: bool,
    content: Content,
    unpacker: Option<Box<Unpacker>>,
    /// So many bytes have been read and have not gone on.
    waiting: usize,
    is_closed: bool,
    is_refused: bool,
    wrong: Option<Wrong>,
}

impl Messages {
    /// `packed`: what [`agreed`] has said. `most`: so many bytes of a message are kept for `judge`. A longer
    /// one is followed to its end all the same.
    #[must_use]
    pub fn of_client(packed: Option<Packed>, most: usize) -> Self {
        Self::new(true, packed.map(|packed| packed.client_forgets), most)
    }

    /// The same for the server.
    #[must_use]
    pub fn of_server(packed: Option<Packed>, most: usize) -> Self {
        Self::new(false, packed.map(|packed| packed.server_forgets), most)
    }

    fn new(is_client: bool, forgets: Option<bool>, most: usize) -> Self {
        Self {
            is_client,
            may_pack: forgets.is_some(),
            forgets: forgets.unwrap_or_default(),
            head: [0; HEAD],
            head_length: 0,
            frame: None,
            close: Vec::new(),
            kind: None,
            is_packed: false,
            content: Content::new(most),
            unpacker: None,
            waiting: 0,
            is_closed: false,
            is_refused: false,
            wrong: None,
        }
    }

    /// So many bytes of a message that is not complete yet are kept for `judge`. A few packed ones can become many.
    #[must_use]
    pub fn kept(&self) -> usize {
        self.content.bytes.len()
    }

    /// Takes the next bytes. `judge` gets every message that is complete with them, in order, and refuses it
    /// with false.
    ///
    /// Messages that were let through may go on, and control frames between two messages. The bytes of a
    /// message that is not complete yet wait, together with the control frames inside it. A close frame
    /// completes the message that it interrupts: `judge` gets what has come of it, marked as cut.
    pub fn read(&mut self, bytes: &[u8], judge: &mut dyn FnMut(Message<'_>) -> bool) -> Next {
        self.read_with_controls(bytes, judge, None, &mut || false)
    }

    /// Like `read`, but a caller with a queue may forward a complete Ping or Pong immediately.
    /// The ranges in `controls` follow the prefix of `may_go` bytes and use the same origin. Remove
    /// both the prefix and those ranges from the queue before the next call.
    /// Between two messages `is_enough` is asked whether to stop there. What comes behind is not read
    /// then, and the next call has to begin with it.
    pub fn read_with_controls(
        &mut self,
        bytes: &[u8],
        judge: &mut dyn FnMut(Message<'_>) -> bool,
        mut controls: Option<&mut Vec<Range<usize>>>,
        is_enough: &mut dyn FnMut() -> bool,
    ) -> Next {
        let (mut may_go, mut last, mut unread) = (0, 0, 0);
        if let Some(list) = &mut controls {
            list.clear();
        }
        if !self.is_refused && self.wrong.is_none() {
            match self.follow(bytes, judge, (&mut may_go, &mut last), &mut controls, is_enough) {
                Ok(Some(left)) => unread = left,
                Ok(None) => self.is_refused = true,
                Err(wrong) => self.wrong = Some(wrong),
            }
        }
        let read = bytes.len() - unread;
        self.waiting = self.waiting + read - may_go;
        if let Some(list) = controls {
            self.waiting -= list.iter().map(Range::len).sum::<usize>();
        }
        Next { read, may_go, last, is_refused: self.is_refused, wrong: self.wrong }
    }

    /// Goes from frame to frame and returns how many bytes are left unread. None: a message was refused.
    fn follow(
        &mut self,
        bytes: &[u8],
        judge: &mut dyn FnMut(Message<'_>) -> bool,
        (may_go, last): (&mut usize, &mut usize),
        controls: &mut Option<&mut Vec<Range<usize>>>,
        is_enough: &mut dyn FnMut() -> bool,
    ) -> Result<Option<usize>, Wrong> {
        let mut rest = bytes;
        while !rest.is_empty() {
            if self.is_closed {
                return Err(against_the_rules("data after the close frame"));
            }
            if self.frame.is_none() {
                rest = self.read_head(rest)?;
            }
            let Some(mut frame) = self.frame.take() else { break };
            let some = usize::try_from(frame.left).map_or(rest.len(), |left| left.min(rest.len()));
            let (piece, after) = rest.split_at(some);
            rest = after;
            self.take(&frame, piece)?;
            frame.left -= some as u64;
            if frame.left > 0 {
                frame.mask.rotate_left(some % 4);
                self.frame = Some(frame);
                break;
            }
            if !self.end(&frame, judge)? {
                return Ok(None);
            }
            let end = self.waiting + bytes.len() - rest.len();
            if self.kind.is_none() {
                (*last, *may_go) = (end - *may_go, end);
                // These frames now belong to the contiguous prefix.
                if let Some(list) = controls {
                    list.clear();
                }
                if !rest.is_empty() && is_enough() {
                    return Ok(Some(rest.len()));
                }
            } else if matches!(frame.opcode, PING | PONG)
                && let Some(list) = controls
            {
                let length = 2 + usize::from(self.head[1] & 0x7f) + if self.is_client { 4 } else { 0 };
                list.push(end - length..end);
            }
        }
        Ok(Some(0))
    }

    /// Reads the head of a frame as far as it has come, and gives what stands behind it.
    fn read_head<'a>(&mut self, bytes: &'a [u8]) -> Result<&'a [u8], Wrong> {
        let mut rest = bytes;
        if self.head_length < 2 {
            rest = self.fill_head(2, rest);
            if self.head_length < 2 {
                return Ok(rest);
            }
            self.check_head()?;
        }
        let wanted = 2 + length_bytes(self.head[1]) + if self.is_client { 4 } else { 0 };
        rest = self.fill_head(wanted, rest);
        if self.head_length == wanted {
            self.head_length = 0;
            self.frame = Some(self.begin()?);
        }
        Ok(rest)
    }

    fn fill_head<'a>(&mut self, wanted: usize, bytes: &'a [u8]) -> &'a [u8] {
        let (some, rest) = bytes.split_at(bytes.len().min(wanted - self.head_length));
        self.head[self.head_length..][..some.len()].copy_from_slice(some);
        self.head_length += some.len();
        rest
    }

    /// Whether the first two bytes of a head may stand here.
    fn check_head(&self) -> Result<(), Wrong> {
        let [first, second, ..] = self.head;
        let opcode = first & 0x0f;
        let is_control = opcode >= CLOSE;
        let begins = opcode == TEXT || opcode == BINARY;
        let reason = if opcode > PONG || (opcode > BINARY && !is_control) {
            "unknown type of frame"
        } else if first & 0x30 != 0 {
            "reserved bit set in a frame"
        } else if first & 0x40 != 0 && !(self.may_pack && begins) {
            "compressed frame where none is allowed"
        } else if self.is_client && second & 0x80 == 0 {
            "unmasked frame from the client"
        } else if !self.is_client && second & 0x80 != 0 {
            "masked frame from the server"
        } else if is_control && first & 0x80 == 0 {
            "fragmented control frame"
        } else if is_control && second & 0x7f > 125 {
            "control frame longer than 125 bytes"
        } else if opcode == CONTINUATION && self.kind.is_none() {
            "continuation frame without a message"
        } else if begins && self.kind.is_some() {
            "new message inside an unfinished one"
        } else {
            return Ok(());
        };
        Err(against_the_rules(reason))
    }

    /// The head is complete: a frame begins, and perhaps a message with it.
    fn begin(&mut self) -> Result<Frame, Wrong> {
        let [first, second, ..] = self.head;
        let (length, mask) = self.head[2..].split_at(length_bytes(second));
        let (left, least) = match length.len() {
            0 => (u64::from(second & 0x7f), 0),
            size => {
                let left = length.iter().fold(0, |sum, byte| (sum << 8) | u64::from(*byte));
                (left, if size == 2 { 126 } else { 1 << 16 })
            }
        };
        if left < least {
            return Err(against_the_rules("length of a frame not in its shortest form"));
        }
        if left > i64::MAX as u64 {
            return Err(against_the_rules("length of a frame out of range"));
        }
        let mask = if self.is_client { [mask[0], mask[1], mask[2], mask[3]] } else { [0; 4] };
        let opcode = first & 0x0f;
        if opcode == TEXT || opcode == BINARY {
            self.kind = Some(if opcode == TEXT { Kind::Text } else { Kind::Binary });
            self.is_packed = first & 0x40 != 0;
        }
        Ok(Frame { opcode, is_last: first & 0x80 != 0, mask, left })
    }

    /// Takes the next bytes of the content of a frame.
    fn take(&mut self, frame: &Frame, piece: &[u8]) -> Result<(), Wrong> {
        match frame.opcode {
            PING | PONG => {}
            CLOSE => {
                let start = self.close.len();
                self.close.extend_from_slice(piece);
                unmask(&mut self.close[start..], frame.mask);
            }
            _ if !self.is_packed => {
                let start = self.content.bytes.len();
                self.content.keep(piece);
                unmask(&mut self.content.bytes[start..], frame.mask);
            }
            _ => {
                for piece in piece.chunks(PIECE) {
                    if self.has_enough() {
                        break;
                    }
                    let mut clear = [0; PIECE];
                    let clear = &mut clear[..piece.len()];
                    clear.copy_from_slice(piece);
                    unmask(clear, frame.mask);
                    self.unpacker.get_or_insert_with(Unpacker::new).unpack(clear, &mut self.content)?;
                }
            }
        }
        Ok(())
    }

    /// Nobody needs the rest of a packed message: it is not kept, and no later one refers to it.
    fn has_enough(&self) -> bool {
        self.forgets && self.content.is_cut
    }

    /// The frame is complete. False: with it a message was refused.
    fn end(&mut self, frame: &Frame, judge: &mut dyn FnMut(Message<'_>) -> bool) -> Result<bool, Wrong> {
        match frame.opcode {
            PING | PONG => return Ok(true),
            CLOSE => {
                match self.close[..] {
                    [] => {}
                    [high, low, ..] if may_be_sent(u16::from_be_bytes([high, low])) => {}
                    _ => return Err(against_the_rules("close frame without a valid status code")),
                }
                self.is_closed = true;
                self.content.is_cut = true;
            }
            _ if !frame.is_last => return Ok(true),
            _ if self.is_packed => {
                if !self.has_enough() {
                    self.unpacker.get_or_insert_with(Unpacker::new).finish(&mut self.content)?;
                }
                if self.forgets {
                    self.unpacker = None;
                }
            }
            _ => {}
        }
        let Some(kind) = self.kind.take() else { return Ok(true) };
        let is_cut = self.content.is_cut;
        let content: &[u8] = match kind {
            Kind::Text => text(&self.content.bytes, is_cut)?,
            Kind::Binary => &self.content.bytes,
        };
        let is_fine = judge(Message { kind, content, is_cut });
        self.content.clear();
        Ok(is_fine)
    }
}

/// Writes a close frame as a server sends it, or, with `mask`, as a client does.
pub fn close(wrong: Wrong, mask: Option<[u8; 4]>, out: &mut Vec<u8>) {
    // A control frame has room for 125 bytes, and the number takes two.
    let mut end = wrong.reason.len().min(123);
    while !wrong.reason.is_char_boundary(end) {
        end -= 1;
    }
    let masked = if mask.is_some() { 0x80 } else { 0 };
    out.extend([0x80 | CLOSE, masked | (2 + end) as u8]);
    out.extend(mask.iter().flatten());
    let start = out.len();
    out.extend(wrong.code.to_be_bytes());
    out.extend_from_slice(&wrong.reason.as_bytes()[..end]);
    unmask(&mut out[start..], mask.unwrap_or_default());
}

fn against_the_rules(reason: &'static str) -> Wrong {
    Wrong { code: 1002, reason }
}

/// So many bytes hold the length of the content when the second byte of the head cannot.
fn length_bytes(second: u8) -> usize {
    match second & 0x7f {
        126 => 2,
        127 => 8,
        _ => 0,
    }
}

/// Whether a close frame may carry this number (RFC 6455, section 7.4, with what IANA has added).
fn may_be_sent(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// A text has to be UTF-8. Where it was cut, a character that is not complete is left out.
fn text(content: &[u8], is_cut: bool) -> Result<&[u8], Wrong> {
    match std::str::from_utf8(content) {
        Ok(_) => Ok(content),
        Err(mistake) if is_cut && mistake.error_len().is_none() => Ok(&content[..mistake.valid_up_to()]),
        Err(_) => Err(Wrong { code: 1007, reason: "text message is not valid UTF-8" }),
    }
}

/// Takes the mask off, or puts it on. Every byte of every visitor goes through here, so it takes eight at a
/// time, which the compiler makes into still more.
fn unmask(bytes: &mut [u8], mask: [u8; 4]) {
    if mask == [0; 4] {
        return;
    }
    let [a, b, c, d] = mask;
    let eight = [a, b, c, d, a, b, c, d];
    let mut chunks = bytes.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let mut clear = [0; 8];
        clear.copy_from_slice(chunk);
        let clear = u64::from_ne_bytes(clear) ^ u64::from_ne_bytes(eight);
        chunk.copy_from_slice(&clear.to_ne_bytes());
    }
    for (byte, key) in chunks.into_remainder().iter_mut().zip(eight) {
        *byte ^= key;
    }
}
