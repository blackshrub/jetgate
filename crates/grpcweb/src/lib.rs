//! The translation between gRPC-Web, which browsers speak, and gRPC.
//!
//! gRPC-Web carries the messages of gRPC over an ordinary POST. Two things differ: the trailers are
//! the last frame of the body, and the body may be base64 text. This crate knows the types and the
//! bodies, and nothing of connections. Specification: PROTOCOL-WEB.md of the project grpc/grpc.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::fmt;

/// How a body travels between the browser and the server.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Form {
    /// The frames as they are, `application/grpc-web`.
    Binary,
    /// The frames as base64, `application/grpc-web-text`.
    Text,
}

/// None: it is not gRPC-Web. The second is the type for the application: `application/grpc`,
/// `application/grpc+proto` and so on. Parameters stay behind, they describe the text of the browser.
pub fn form(content_type: &[u8]) -> Option<(Form, Vec<u8>)> {
    let (form, format) = parts(content_type)?;
    let format = format.to_ascii_lowercase();
    Some((form, [b"application/grpc", format.as_slice()].concat()))
}

/// The type of the answer for the visitor, from the one that the application has sent. A type
/// without a format gets `+proto`: that is what it means, and a sender should always name it.
///
/// None: the application has not answered in gRPC, for example with an error page. Such an answer
/// goes to the visitor as it is.
pub fn answer_type(form: Form, of_application: &[u8]) -> Option<Vec<u8>> {
    let format = format_of(behind(of_application.trim_ascii(), b"application/grpc")?)?;
    let format = if format.is_empty() { b"+proto".as_slice() } else { format };
    let name = match form {
        Form::Binary => b"application/grpc-web".as_slice(),
        Form::Text => b"application/grpc-web-text".as_slice(),
    };
    Some([name, format.to_ascii_lowercase().as_slice()].concat())
}

/// Prefer the highest weight over all Accept fields, then an explicit choice, then text.
/// Without a preference the answer has the form of the request.
pub fn wanted<'a>(form: Form, accept: impl IntoIterator<Item = &'a [u8]>) -> Form {
    let (mut binary, mut text, mut application, mut any) = (None, None, None, None);
    for item in accept.into_iter().flat_map(|list| list.split(|&c| c == b',')) {
        let mut fields = item.split(|&c| c == b';');
        let name = fields.next().unwrap_or_default().trim_ascii();
        let slot = match name {
            b"*/*" => &mut any,
            name if name.eq_ignore_ascii_case(b"application/*") => &mut application,
            _ => match parts(name) {
                Some((Form::Binary, _)) => &mut binary,
                Some((Form::Text, _)) => &mut text,
                None => continue,
            },
        };
        let weight = fields.find_map(|part| quality(part.trim_ascii())).unwrap_or(1000);
        *slot = (*slot).max(Some(weight));
    }
    if binary.is_none() && text.is_none() {
        return form;
    }
    let other = application.or(any).unwrap_or(0);
    let weight = |choice: Option<u16>| (choice.unwrap_or(other), choice.is_some());
    match (weight(binary), weight(text)) {
        ((0, _), (0, _)) => form,
        (b, t) if b > t => Form::Binary,
        _ => Form::Text,
    }
}

/// A quality value in thousandths, as in RFC 9110 section 12.4.2.
fn quality(part: &[u8]) -> Option<u16> {
    let rest = behind(part, b"q")?.trim_ascii_start().strip_prefix(b"=")?.trim_ascii_start();
    Some(match rest {
        b"1" | b"1." | b"1.0" | b"1.00" | b"1.000" => 1000,
        [b'0', b'.', digits @ ..] if digits.len() <= 3 && digits.iter().all(u8::is_ascii_digit) => {
            digits.iter().zip([100, 10, 1]).map(|(c, place)| u16::from(c - b'0') * place).sum()
        }
        _ => 0,
    })
}

/// The form and the format of a type of gRPC-Web.
fn parts(content_type: &[u8]) -> Option<(Form, &[u8])> {
    let rest = behind(content_type.trim_ascii(), b"application/grpc-web")?;
    match behind(rest, b"-text") {
        Some(rest) => Some((Form::Text, format_of(rest)?)),
        None => Some((Form::Binary, format_of(rest)?)),
    }
}

/// What stands behind `start`, which may be written in small or capital letters.
fn behind<'a>(text: &'a [u8], start: &[u8]) -> Option<&'a [u8]> {
    let (head, rest) = text.split_at_checked(start.len())?;
    head.eq_ignore_ascii_case(start).then_some(rest)
}

/// The format of the messages, such as `+proto`, or nothing if the type names none.
/// None: the name of the type goes on, so it is another type.
fn format_of(rest: &[u8]) -> Option<&[u8]> {
    let end = rest.iter().position(|&byte| byte == b';').unwrap_or(rest.len());
    match rest[..end].trim_ascii_end() {
        [] => Some(&[]),
        format @ [b'+', name @ ..] if is_token(name) => Some(format),
        _ => None,
    }
}

fn is_token(name: &[u8]) -> bool {
    let fits = |byte: &u8| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte);
    !name.is_empty() && name.iter().all(fits)
}

/// Why the body of a request is no base64 text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wrong {
    /// This byte cannot stand where it stands.
    Sign(u8),
    /// The text ends in the middle of a group of four signs.
    Unfinished,
}

impl fmt::Display for Wrong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Wrong::Sign(byte) => write!(f, "the body is not base64: the byte 0x{byte:02x} is out of place"),
            Wrong::Unfinished => f.write_str("the body is not base64: it ends in the middle of a group"),
        }
    }
}

impl std::error::Error for Wrong {}

const SIGNS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Stands in `VALUES` for every byte outside of the alphabet. No value has this bit.
const FOREIGN: u8 = 0x80;

static VALUES: [u8; 256] = {
    let mut values = [FOREIGN; 256];
    let mut at = 0;
    while at < SIGNS.len() {
        values[SIGNS[at] as usize] = at as u8;
        at += 1;
    }
    values
};

/// So many signs are unpacked at once.
const BLOCK: usize = 64;

/// One `=` is there and a second has to follow.
const PADDING: u8 = 4;
/// There was a wrong sign, and nothing can follow.
const BROKEN: u8 = 5;

/// Unpacks the body of a request while it comes in.
#[derive(Debug)]
pub struct Request {
    form: Form,
    /// How many signs of the group are there, 0 to 3, or `PADDING` or `BROKEN`.
    place: u8,
    /// The value of the sign before.
    last: u8,
}

impl Request {
    pub fn new(form: Form) -> Self {
        Request { form, place: 0, last: 0 }
    }

    /// Puts what goes to the application behind `out`. Err: this is no base64 text. Then `out` ends
    /// before the wrong sign, and every further sign is an error as well.
    pub fn read(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> Result<(), Wrong> {
        if self.form == Form::Binary {
            out.extend_from_slice(bytes);
            return Ok(());
        }
        out.reserve(bytes.len() / 4 * 3 + 3);
        // First the rest of a group that began in an earlier piece.
        let mut bytes = bytes;
        while self.place != 0 {
            let Some((&sign, rest)) = bytes.split_first() else { return Ok(()) };
            self.sign(sign, out)?;
            bytes = rest;
        }
        let (blocks, rest) = bytes.as_chunks::<BLOCK>();
        for block in blocks {
            match unpack(block) {
                Some(unpacked) => out.extend_from_slice(&unpacked),
                // A group with its padding has four signs too, so the next block begins with a group.
                None => block.iter().try_for_each(|&sign| self.sign(sign, out))?,
            }
        }
        rest.iter().try_for_each(|&sign| self.sign(sign, out))
    }

    /// Err: the text ends in the middle of a group. The last group may come without its padding.
    pub fn end(self) -> Result<(), Wrong> {
        match self.place {
            0 | 2 | 3 => Ok(()),
            _ => Err(Wrong::Unfinished),
        }
    }

    /// Takes one sign. A byte goes out with the sign that completes it, so none is left at the end.
    fn sign(&mut self, sign: u8, out: &mut Vec<u8>) -> Result<(), Wrong> {
        let value = VALUES[usize::from(sign)];
        self.place = match (self.place, sign) {
            (2, b'=') => PADDING,
            (3 | PADDING, b'=') => 0,
            (place @ 0..=3, _) if value != FOREIGN => {
                if place > 0 {
                    out.push(self.last << (2 * place) | value >> (6 - 2 * place));
                }
                self.last = value;
                (place + 1) % 4
            }
            _ => {
                self.place = BROKEN;
                return Err(Wrong::Sign(sign));
            }
        };
        Ok(())
    }
}

/// None: the block holds padding or a wrong sign.
fn unpack(block: &[u8; BLOCK]) -> Option<[u8; BLOCK / 4 * 3]> {
    let mut bytes = [0; BLOCK / 4 * 3];
    let mut seen = 0;
    for (place, group) in bytes.as_chunks_mut::<3>().0.iter_mut().zip(block.as_chunks::<4>().0) {
        let [a, b, c, d] = group.map(|sign| VALUES[usize::from(sign)]);
        seen |= a | b | c | d;
        *place = [a << 2 | b >> 4, b << 4 | c >> 2, c << 6 | d];
    }
    (seen & FOREIGN == 0).then_some(bytes)
}

/// The flag of the frame that holds the trailers.
const TRAILERS: u8 = 0x80;

/// Packs the body of an answer.
#[derive(Debug)]
pub struct Answer {
    form: Form,
}

impl Answer {
    pub fn new(form: Form) -> Self {
        Answer { form }
    }

    /// Every call gives something that the visitor can read at once: in the text form a group that is
    /// not full is filled with padding, because the next message may take minutes.
    pub fn write(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        match self.form {
            Form::Binary => out.extend_from_slice(bytes),
            Form::Text => pack(bytes, out),
        }
    }

    /// The last frame, with the trailers of the application. Names are written in small letters. Left
    /// out is what could pose as another trailer: a value with a line break, a name that is no name.
    pub fn end<'a>(mut self, trailers: impl Iterator<Item = (&'a [u8], &'a [u8])>, out: &mut Vec<u8>) {
        let mut frame = vec![TRAILERS, 0, 0, 0, 0];
        for (name, value) in trailers {
            if is_token(name) && !value.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
                frame.extend(name.iter().map(u8::to_ascii_lowercase));
                frame.extend_from_slice(b": ");
                frame.extend_from_slice(value);
                frame.extend_from_slice(b"\r\n");
            }
        }
        let length = (frame.len() - 5) as u32;
        frame[1..5].copy_from_slice(&length.to_be_bytes());
        self.write(&frame, out);
    }
}

/// Puts `bytes` as base64 behind `out`, with padding at the end.
fn pack(bytes: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + bytes.len().div_ceil(3) * 4, b'=');
    let (groups, rest) = bytes.as_chunks::<3>();
    let (full, last) = out[start..].as_chunks_mut::<4>().0.split_at_mut(groups.len());
    for (place, group) in full.iter_mut().zip(groups) {
        *place = signs(*group);
    }
    if let [place] = last {
        let mut group = [0; 3];
        group[..rest.len()].copy_from_slice(rest);
        // One byte needs two signs, two bytes need three. The others stay padding.
        place[..=rest.len()].copy_from_slice(&signs(group)[..=rest.len()]);
    }
}

fn signs([a, b, c]: [u8; 3]) -> [u8; 4] {
    [a >> 2, (a << 4 | b >> 4) & 63, (b << 2 | c >> 6) & 63, c & 63].map(|value| SIGNS[usize::from(value)])
}
