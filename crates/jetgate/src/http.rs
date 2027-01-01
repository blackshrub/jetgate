//! HTTP/1.1 head parsing and rewriting. Strict by default: anything ambiguous is refused.
use std::borrow::Cow;
use std::{mem::MaybeUninit, slice};

const MAX_HEADERS: usize = 100;

#[derive(Debug, PartialEq)]
pub enum Head<T> {
    Partial,
    Bad,
    Ok(T),
}

/// The name and the value of a header.
pub type Field<'a> = (&'a [u8], &'a [u8]);

/// Room for the headers of a message.
pub struct Fields<'a> {
    items: [MaybeUninit<Field<'a>>; MAX_HEADERS],
    count: usize,
}

impl<'a> Fields<'a> {
    pub fn new() -> Self {
        Self { items: [const { MaybeUninit::uninit() }; MAX_HEADERS], count: 0 }
    }

    /// The same beside the stack, where it would take 3 KB of whoever can need it, whether it does or not.
    #[inline(never)]
    pub fn aside() -> Box<Self> {
        Box::new(Self::new())
    }

    fn push(&mut self, field: Field<'a>) -> Option<()> {
        self.items.get_mut(self.count)?.write(field);
        self.count += 1;
        Some(())
    }

    fn all(&self) -> &[Field<'a>] {
        // SAFETY: this many have been written.
        unsafe { slice::from_raw_parts(self.items.as_ptr().cast(), self.count) }
    }
}

/// A request head. Its parts lie in the read buffer.
pub struct Request<'a> {
    pub method: &'a [u8],
    pub target: &'a [u8],
    pub version: &'a [u8],
    pub headers: &'a [Field<'a>],
    /// Bytes of the read buffer this request used.
    pub used: usize,
    pub keep_alive: bool,
    pub body: Body,
    /// The client waits for permission before it sends the body.
    pub expects: bool,
    /// What the client wants to speak instead of HTTP.
    pub upgrade: Option<&'a [u8]>,
    lines: Lines<'a>,
}

/// How the end of a body is found.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Body {
    Length(u64),
    Chunked,
    UntilClose,
}

impl Body {
    pub const NONE: Self = Self::Length(0);
}

/// A response head. Its parts lie in the read buffer.
pub struct Response<'a> {
    pub status: u16,
    pub headers: &'a [Field<'a>],
    pub head_len: usize,
    pub body: Body,
    pub reusable: bool,
    /// What is spoken from now on instead of HTTP.
    pub upgrade: Option<&'a [u8]>,
    lines: Lines<'a>,
}

static TOKEN: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let c = i as u8;
        t[i] = c.is_ascii_alphanumeric()
            || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
        i += 1;
    }
    t
};

fn is_control(c: u8) -> bool {
    c < 0x20 && c != b'\t' || c == 0x7f
}

pub fn is_value(v: &[u8]) -> bool {
    !v.iter().any(|&c| is_control(c))
}

/// Whether it is a letter, a digit or a hyphen.
fn is_plain(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-'
}

/// The bytes at the start that may be part of a name, and whether some of them are not plain.
fn token(b: &[u8]) -> (&[u8], bool) {
    let (mut n, mut is_odd) = (0, false);
    while let Some(part) = b[n..].first_chunk() {
        let plain = letters_digits_hyphens(part).trailing_ones() as usize;
        n += plain;
        if plain < 16 {
            break;
        }
    }
    // Nearly always this only sees the colon.
    while let Some(&c) = b.get(n).filter(|&&c| c != b':' && TOKEN[usize::from(c)]) {
        is_odd |= !is_plain(c);
        n += 1;
    }
    (&b[..n], is_odd)
}

/// Whether a name is this one, which has only small letters and hyphens.
fn is<const N: usize>(name: &[u8], small: &[u8; N]) -> bool {
    // No other character of a name becomes one of these.
    name.len() == N && name.iter().zip(small).fold(0, |differs, (&c, &s)| differs | (c | 0x20) ^ s) == 0
}

/// Whoever calls it has checked the value: what a visitor or an application has sent must not begin a header line of its own.
pub fn write_field(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    debug_assert!(is_value(value), "{}", value.escape_ascii());
    [name, b": ", value, b"\r\n"].iter().for_each(|part| out.extend_from_slice(part));
}

/// Some names of headers.
#[derive(Debug, Default, Clone)]
pub struct Names {
    names: Vec<Vec<u8>>,
    marks: u64,
    /// The same by other letters. Few of the headers that are often there share both.
    others: u64,
}

impl Names {
    pub fn add(&mut self, name: &str) {
        if !self.has(name.as_bytes()) {
            self.marks |= mark(name.as_bytes());
            self.others |= other_mark(name.as_bytes());
            self.names.push(name.to_ascii_lowercase().into());
        }
    }

    pub fn has(&self, name: &[u8]) -> bool {
        self.marks & mark(name) != 0 && self.others & other_mark(name) != 0 && self.names.iter().any(|own| own.eq_ignore_ascii_case(name))
    }
}

/// What an application says and its visitors do not get.
#[derive(Debug, Default, Clone)]
pub struct Dropped {
    lines: Vec<DroppedLine>,
    marks: u64,
}

#[derive(Debug, Clone)]
struct DroppedLine {
    name: Cow<'static, str>,
    /// Only with this value, because the same line is added here.
    value: Option<Box<[u8]>>,
    from_errors: bool,
}

impl Dropped {
    /// All lines with this name, or only those of answers that are no error.
    pub fn add(&mut self, name: impl Into<Cow<'static, str>>, from_errors: bool) {
        self.add_line(name.into(), None, from_errors);
    }

    /// Only the same line, which nobody needs twice.
    pub fn add_same(&mut self, name: &str, value: &str, from_errors: bool) {
        self.add_line(name.to_owned().into(), Some(value.trim_ascii().as_bytes().into()), from_errors);
    }

    fn add_line(&mut self, name: Cow<'static, str>, value: Option<Box<[u8]>>, from_errors: bool) {
        self.marks |= mark(name.as_bytes());
        self.lines.push(DroppedLine { name, value, from_errors });
    }

    fn all(&self, name: &[u8]) -> impl Iterator<Item = &DroppedLine> {
        let lines = if self.marks & mark(name) == 0 { &[] } else { &self.lines[..] };
        lines.iter().filter(move |line| line.name.as_bytes().eq_ignore_ascii_case(name))
    }

    /// Whether good answers never have a line with this name of their own.
    pub fn has(&self, name: &[u8]) -> bool {
        self.all(name).any(|line| line.value.is_none())
    }

    pub fn takes(&self, name: &[u8], value: &[u8], is_good: bool) -> bool {
        self.all(name).any(|line| (is_good || line.from_errors) && line.value.as_ref().is_none_or(|only| **only == *value))
    }
}

/// One bit out of 64 for a name. Two names may have the same one, but those that are looked for hardly ever share it with those that
/// are often there.
pub const fn mark(name: &[u8]) -> u64 {
    let (first, last) = if name.is_empty() { (0, 0) } else { (name[0] | 0x20, name[name.len() - 1]) };
    // Of the last one only the lowest bits count, which are the same in large and small letters.
    1 << (((name.len() * 11) ^ first as usize ^ ((last as usize) << 3)) & 63)
}

/// Another one, by the letter in the middle.
const fn other_mark(name: &[u8]) -> u64 {
    let middle = if name.is_empty() { 0 } else { name[name.len() / 2] | 0x20 };
    1 << (((name.len() * 9) ^ middle as usize) & 63)
}

/// The marks of these names.
pub const fn marks(names: &[&[u8]]) -> u64 {
    let (mut all, mut n) = (0, 0);
    while n < names.len() {
        all |= mark(names[n]);
        n += 1;
    }
    all
}

/// The headers that say something about the message itself, or that end here.
const OWN: [&[u8]; 10] = [
    b"host",
    b"content-length",
    b"connection",
    b"keep-alive",
    b"transfer-encoding",
    b"te",
    b"trailer",
    b"upgrade",
    // It is answered here.
    b"expect",
    b"proxy-connection",
];

const OWN_MARKS: u64 = marks(&OWN);

/// A line may become this much longer when it is written again: `a:b` becomes `a: b`.
const _: () = assert!(config::model::REQUEST_HEAD + 4 * (MAX_HEADERS + 1) < u16::MAX as usize);

/// Where the header lines of a head start, and where the last one ends. No head is longer than such a number can say.
#[derive(Debug, Clone, Copy)]
pub struct Places {
    at: [u16; MAX_HEADERS + 1],
    count: usize,
}

impl Places {
    /// Those of a head without a header, whose empty line lies there.
    pub fn nothing(at: u16) -> Self {
        Self { at: [at; MAX_HEADERS + 1], count: 0 }
    }

    /// Where the first one starts.
    pub fn first(&self) -> usize {
        self.at[0].into()
    }

    /// The lines of this head without their ends.
    pub fn lines<'a>(&'a self, head: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        self.at[..=self.count].windows(2).filter_map(|pair| head.get(pair[0].into()..usize::from(pair[1]) - 2))
    }
}

/// The value of a line if it has this name.
pub fn value<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let (start, rest) = line.split_at_checked(name.len())?;
    let value = rest.strip_prefix(b":")?;
    start.eq_ignore_ascii_case(name).then(|| value.trim_ascii())
}

/// The same, where an underscore in the line is as good as a hyphen in the name.
pub fn value_of_either<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let (start, rest) = line.split_at_checked(name.len())?;
    let value = rest.strip_prefix(b":")?;
    let is_same = |(c, n): (&u8, &u8)| c.eq_ignore_ascii_case(n) || (*c, *n) == (b'_', b'-');
    start.iter().zip(name).all(is_same).then(|| value.trim_ascii())
}

/// A name with hyphens in place of its underscores, if an application may get such a header. `None`: it has no underscore or other
/// strange characters too, or it is another way to write one of these names or of a header about the message.
pub fn with_hyphens(name: &[u8], without: &Names) -> Option<Vec<u8>> {
    let hyphens: Vec<u8> = name.iter().map(|&c| if c == b'_' { b'-' } else { c }).collect();
    let is_taken = without.has(&hyphens) || OWN.iter().any(|own| own.eq_ignore_ascii_case(&hyphens));
    (hyphens != name && hyphens.iter().all(|&c| is_plain(c)) && !is_taken).then_some(hyphens)
}

/// The values of a header in some lines.
pub fn values<'a>(lines: &'a [u8], name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    lines.split(|&c| c == b'\n').filter_map(move |line| value(line, name))
}

/// Commas and semicolons inside a quoted parameter belong to its value.
pub fn separate(value: &[u8], delimiter: u8) -> impl Iterator<Item = &[u8]> {
    let (mut quoted, mut escaped) = (false, false);
    value.split(move |&c| {
        if escaped {
            escaped = false;
        } else if c == b'"' {
            quoted = !quoted;
        } else if quoted {
            escaped = c == b'\\';
        } else {
            return c == delimiter;
        }
        false
    })
}

/// The headers of an answer, wherever they are.
pub trait Headers {
    /// All values of this one.
    fn all<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]>;

    /// The first value of this one, whose name has only small letters.
    fn first<const N: usize>(&self, name: &[u8; N]) -> Option<&[u8]>;

    /// Whether one of the names with these marks may be there.
    fn may_have(&self, _marks: u64) -> bool {
        true
    }
}

/// The lines of a head as they are.
impl Headers for [u8] {
    fn all<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        values(self, name)
    }

    fn first<const N: usize>(&self, name: &[u8; N]) -> Option<&[u8]> {
        self.split(|&c| c == b'\n').find_map(|line| value(line, name))
    }
}

impl Headers for Response<'_> {
    #[inline]
    fn all<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        // Most of the names that are asked for are not there.
        let headers = if self.may_have(mark(name)) { self.headers } else { &[] };
        headers.iter().filter(|header| header.0.eq_ignore_ascii_case(name)).map(|header| header.1)
    }

    #[inline]
    fn first<const N: usize>(&self, name: &[u8; N]) -> Option<&[u8]> {
        let headers = if self.may_have(mark(name)) { self.headers } else { &[] };
        headers.iter().find(|header| is(header.0, name)).map(|header| header.1)
    }

    #[inline]
    fn may_have(&self, marks: u64) -> bool {
        self.lines.names & marks != 0
    }
}

/// Finds where lines end. Nowhere else may a head have a control character.
struct Ends<'a> {
    bytes: &'a [u8],
    /// Where the block starts that was looked at last, and the control characters in it that are still to come, one bit for each byte.
    block: usize,
    found: u64,
    next: usize,
}

impl<'a> Ends<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, block: 0, found: 0, next: 0 }
    }

    /// Where the line ends that starts here.
    #[inline(always)]
    fn after(&mut self, start: usize) -> Head<usize> {
        while self.found == 0 {
            let Some(rest) = self.bytes.get(self.next..).filter(|rest| !rest.is_empty()) else { return Head::Partial };
            self.found = if let Some(block) = rest.first_chunk() {
                controls(block)
            } else {
                let mut block = [b' '; 64];
                block[..rest.len()].copy_from_slice(rest);
                controls(&block)
            };
            self.block = self.next;
            self.next += 64;
            // The first byte may be the second half of the end before.
            self.found &= !u64::from(start > self.block);
        }
        let place = self.found.trailing_zeros();
        let end = self.block + place as usize;
        match self.bytes[end..].first_chunk() {
            Some(b"\r\n") => {
                self.found &= !(3 << place);
                Head::Ok(end)
            }
            None if self.bytes[end] == b'\r' => Head::Partial,
            _ => Head::Bad,
        }
    }
}

/// One bit for each byte.
#[cfg(target_arch = "x86_64")]
fn letters_digits_hyphens(part: &[u8; 16]) -> u16 {
    use std::arch::x86_64::*;
    // SAFETY: there are 16 bytes to load, and every processor of this kind has these instructions.
    unsafe {
        let c = _mm_loadu_si128(part.as_ptr().cast());
        let up_to = |c, most| _mm_cmpeq_epi8(_mm_min_epu8(c, _mm_set1_epi8(most)), c);
        let letter = up_to(_mm_sub_epi8(_mm_or_si128(c, _mm_set1_epi8(0x20)), _mm_set1_epi8(b'a' as i8)), 25);
        let digit = up_to(_mm_sub_epi8(c, _mm_set1_epi8(b'0' as i8)), 9);
        let hyphen = _mm_cmpeq_epi8(c, _mm_set1_epi8(b'-' as i8));
        _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(letter, digit), hyphen)) as u16
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn letters_digits_hyphens(part: &[u8; 16]) -> u16 {
    part.iter().rev().fold(0, |found, &c| found << 1 | u16::from(c.is_ascii_alphanumeric() || c == b'-'))
}

/// One bit for each byte.
#[cfg(target_arch = "x86_64")]
fn controls(block: &[u8; 64]) -> u64 {
    use std::arch::x86_64::*;
    let mut found = 0;
    for (i, part) in block.chunks_exact(16).enumerate() {
        // SAFETY: there are 16 bytes to load, and every processor of this kind has these instructions.
        let mask = unsafe {
            let c = _mm_loadu_si128(part.as_ptr().cast());
            let low = _mm_cmpeq_epi8(_mm_min_epu8(c, _mm_set1_epi8(0x1f)), c);
            let tab = _mm_cmpeq_epi8(c, _mm_set1_epi8(0x09));
            let delete = _mm_cmpeq_epi8(c, _mm_set1_epi8(0x7f));
            _mm_movemask_epi8(_mm_or_si128(_mm_andnot_si128(tab, low), delete))
        };
        found |= u64::from(mask as u32) << (16 * i);
    }
    found
}

#[cfg(not(target_arch = "x86_64"))]
fn controls(block: &[u8; 64]) -> u64 {
    block.iter().rev().fold(0, |found, &c| found << 1 | u64::from(is_control(c)))
}

fn tokens(v: &[u8]) -> impl Iterator<Item = &[u8]> {
    v.split(|&c| c == b',').map(|t| t.trim_ascii()).filter(|t| !t.is_empty())
}

/// What `Connection` cannot take away. Without the first one the body would be read as the start of the next request, which is somebody
/// else's.
const NEEDED: [&[u8]; 2] = [b"content-length", b"host"];
/// So many further headers may end here. Nobody names more than two or three.
const MOST_NOMINATED: u8 = 10;

/// Whether `Connection` says that this header ends here.
fn is_nominated(name: &[u8], headers: &[Field]) -> bool {
    let mut connection = headers.iter().filter(|h| is(h.0, b"connection"));
    connection.any(|h| tokens(h.1).any(|t| t.eq_ignore_ascii_case(name)))
}

/// Whether a header says something about the connection, so it ends here.
pub fn hop_by_hop(name: &[u8]) -> bool {
    mark(name) & OWN_MARKS != 0 && OWN[2..].iter().any(|own| own.eq_ignore_ascii_case(name))
}

pub fn number(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 18 {
        return None;
    }
    let mut are_digits = true;
    let number = v.iter().fold(0u64, |number, c| {
        let digit = c.wrapping_sub(b'0');
        are_digits &= digit < 10;
        number.wrapping_mul(10).wrapping_add(digit.into())
    });
    are_digits.then_some(number)
}

/// The lines of a head, and what the headers say about the message.
#[derive(Default)]
struct Lines<'a> {
    first: &'a [u8],
    /// The header lines as they came, without the empty one at the end.
    raw: &'a [u8],
    /// The headers that end here, one bit for each.
    ends: u128,
    /// The headers whose names are not only letters, digits and hyphens, one bit for each.
    odd: u128,
    /// The marks of all names.
    names: u64,
    /// Not every line has the form in which headers are passed on.
    unusual: bool,
    /// The length of the head.
    used: usize,
    /// The name that is asked for, as it came.
    host: &'a [u8],
    length: Option<u64>,
    lengths: usize,
    chunked: bool,
    close: bool,
    keep: bool,
    hosts: usize,
    expects: bool,
    /// `Connection` asks for another protocol, and `Upgrade` names it.
    wants_upgrade: bool,
    upgrade: Option<&'a [u8]>,
    /// How many further headers `Connection` names, which end here too.
    nominated: u8,
}

impl<'a> Lines<'a> {
    fn read(b: &'a [u8], fields: &mut Fields<'a>) -> Head<Self> {
        let mut lines = Self::default();
        let mut ends = Ends::new(b);
        let mut start = 0;
        loop {
            let end = match ends.after(start) {
                Head::Ok(end) => end,
                Head::Partial => return Head::Partial,
                Head::Bad => return Head::Bad,
            };
            if start == 0 {
                (lines.first, lines.used) = (&b[..end], end + 2);
            } else if start == end {
                lines.raw = &b[lines.used..start];
                lines.used = end + 2;
                // Both framings at once is how requests are smuggled.
                return if lines.chunked && lines.length.is_some() { Head::Bad } else { Head::Ok(lines) };
            } else if lines.header(&b[start..end], token(&b[start..]), fields).is_none() {
                return Head::Bad;
            }
            start = end + 2;
        }
    }

    /// Reads a header line, which starts with this name.
    #[inline(always)]
    fn header(&mut self, line: &'a [u8], (name, is_odd): (&'a [u8], bool), fields: &mut Fields<'a>) -> Option<()> {
        let rest = line[name.len()..].strip_prefix(b":").filter(|_| !name.is_empty())?;
        // All that comes before a space here is a tab.
        let is_blank = |c: Option<&u8>| c.is_some_and(|&c| c <= b' ');
        let value = match rest {
            [b' ', value @ ..] if !is_blank(value.first()) && !is_blank(value.last()) => value,
            _ => {
                self.unusual = true;
                rest.trim_ascii()
            }
        };
        let mark = mark(name);
        self.names |= mark;
        fields.push((name, value))?;
        if is_odd {
            self.odd |= 1 << (fields.count - 1);
        }
        if mark & OWN_MARKS == 0 { Some(()) } else { self.own(name, value, fields.count - 1) }
    }

    /// Looks closer at the header with this number, which may be one of ours.
    fn own(&mut self, name: &'a [u8], value: &'a [u8], number_of_it: usize) -> Option<()> {
        match name.len() {
            4 if is(name, b"host") => {
                (self.hosts, self.host) = (self.hosts + 1, value);
                return Some(());
            }
            14 if is(name, b"content-length") => {
                let length = number(value)?;
                if self.length.is_some_and(|old| old != length) {
                    return None;
                }
                (self.lengths, self.length) = (self.lengths + 1, Some(length));
                // An application may say it twice, and the visitor gets it once.
                if self.lengths == 1 {
                    return Some(());
                }
            }
            6 if is(name, b"expect") => self.expects |= value.eq_ignore_ascii_case(b"100-continue"),
            7 if is(name, b"upgrade") => self.upgrade = Some(value),
            10 if is(name, b"connection") => match value.len() {
                5 if is(value, b"close") => self.close = true,
                10 if is(value, b"keep-alive") => self.keep = true,
                _ => {
                    for t in tokens(value) {
                        if t.eq_ignore_ascii_case(b"close") {
                            self.close = true;
                        } else if t.eq_ignore_ascii_case(b"keep-alive") {
                            self.keep = true;
                        } else if t.eq_ignore_ascii_case(b"upgrade") {
                            self.wants_upgrade = true;
                        } else if self.nominated == MOST_NOMINATED || NEEDED.iter().any(|name| t.eq_ignore_ascii_case(name)) {
                            return None;
                        } else {
                            self.nominated += 1;
                        }
                    }
                }
            },
            17 if is(name, b"transfer-encoding") => {
                // Nothing else is needed, and what others read differently is how requests are smuggled.
                if self.chunked || !value.eq_ignore_ascii_case(b"chunked") {
                    return None;
                }
                self.chunked = true;
            }
            _ if hop_by_hop(name) => {}
            _ => return Some(()),
        }
        self.ends |= 1 << number_of_it;
        Some(())
    }

    /// Writes the headers that are for the other side too, without the odd ones here and some whose names have these marks.
    fn write(&self, headers: &[Field], odd: u128, marks: u64, is_out: impl Fn(&[u8], &[u8]) -> bool, out: &mut Vec<u8>) {
        if !self.unusual && self.nominated == 0 {
            let mut ends = self.ends | odd;
            if marks & self.names != 0 {
                ends |= headers.iter().enumerate().fold(0, |ends, (n, (name, value))| ends | u128::from(is_out(name, value)) << n);
            }
            let place = |n: usize| headers.get(n).map_or(self.raw.len(), |(name, _)| name.as_ptr() as usize - self.raw.as_ptr() as usize);
            let mut from = 0;
            while ends != 0 {
                let first = ends.trailing_zeros() as usize;
                let after = first + (ends >> first).trailing_ones() as usize;
                out.extend_from_slice(&self.raw[from..place(first)]);
                from = place(after);
                ends = ends.checked_shr(after as u32).unwrap_or(0).checked_shl(after as u32).unwrap_or(0);
            }
            return out.extend_from_slice(&self.raw[from..]);
        }
        for (n, (name, value)) in headers.iter().enumerate() {
            let is_over = |name| self.nominated > 0 && is_nominated(name, headers);
            if (self.ends | odd) >> n & 1 == 0 && !is_over(name) && !is_out(name, value) {
                write_field(name, value, out);
            }
        }
    }
}

/// Whether this is a name or an address, perhaps with a port. An application may write it into a link as it is, so nothing else may
/// stand there, also not behind the colon.
fn is_host(host: &[u8]) -> bool {
    let is_of_name = |&c: &u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_');
    let (is_fine, rest) = if let Some(inside) = host.strip_prefix(b"[") {
        let end = inside.iter().position(|&c| c == b']').unwrap_or(0);
        let is_of_address = |&c: &u8| c.is_ascii_hexdigit() || matches!(c, b':' | b'.');
        (end > 0 && inside[..end].iter().all(is_of_address), inside.get(end + 1..).unwrap_or_default())
    } else {
        let (name, rest) = host.split_at(host.iter().position(|&c| c == b':').unwrap_or(host.len()));
        // No part of a name is empty. As a folder, "." and ".." would be the one around those of all sites, and ".git" a hidden one.
        let mut before = b'.';
        let is_fine = name.iter().all(|c| is_of_name(c) && !(std::mem::replace(&mut before, *c) == b'.' && *c == b'.'));
        (is_fine, rest)
    };
    let is_port = |digits: &[u8]| digits.is_empty() || number(digits).is_some_and(|port| port <= 65_535);
    is_fine && (rest.is_empty() || rest.strip_prefix(b":").is_some_and(is_port))
}

/// Reads one request head.
pub fn request<'a>(b: &'a [u8], fields: &'a mut Fields<'a>) -> Head<Request<'a>> {
    let lines = match Lines::read(b, fields) {
        Head::Ok(lines) => lines,
        Head::Partial => return Head::Partial,
        Head::Bad => return Head::Bad,
    };
    let method = token(lines.first).0;
    let Some((rest, version)) = lines.first[method.len()..].split_last_chunk::<8>() else { return Head::Bad };
    let [b' ', target @ .., b' '] = rest else { return Head::Bad };
    let http11 = version == b"HTTP/1.1";
    let headers = fields.all();
    let Some(target) = path(method, target, headers) else { return Head::Bad };
    if !(http11 || version == b"HTTP/1.0" && !lines.chunked)
        || method.is_empty()
        // The firewall does not look behind a #.
        || !target.iter().fold(true, |are_fine, &c| are_fine & (c > 0x20) & (c < 0x7f) & (c != b'#'))
        || lines.hosts > 1
        || lines.lengths > 1
        || (http11 && lines.hosts == 0)
        || !is_host(lines.host)
    {
        return Head::Bad;
    }
    let keep_alive = !lines.close && (http11 || lines.keep);
    let body = if lines.chunked { Body::Chunked } else { Body::Length(lines.length.unwrap_or(0)) };
    let upgrade = lines.upgrade.filter(|_| lines.wants_upgrade && http11);
    let expects = lines.expects && http11;
    Head::Ok(Request { method, target, version, headers, used: lines.used, keep_alive, body, expects, upgrade, lines })
}

/// Reads a head again that `Request::copy` has written, whatever protocol it came with.
pub fn request_again<'a>(b: &'a [u8], fields: &'a mut Fields<'a>) -> Option<Request<'a>> {
    let Head::Ok(lines) = Lines::read(b, fields) else { return None };
    let mut words = lines.first.split(|&c| c == b' ');
    let (method, target, version) = (words.next()?, words.next()?, words.next()?);
    let body = if lines.chunked { Body::Chunked } else { Body::Length(lines.length.unwrap_or(0)) };
    let (used, headers) = (lines.used, fields.all());
    Some(Request { method, target, version, headers, used, keep_alive: true, body, expects: false, upgrade: None, lines })
}

/// A request whose fields came one by one, as in HTTP/2 and HTTP/3, or the status to refuse it with. The protocol has checked them.
/// WebSocket is asked for as in HTTP/1.1 then, for which this key is used. `has_odd`: some names are not only letters, digits and hyphens.
pub fn request_of<'a>(
    all: impl Iterator<Item = Field<'a>>,
    has_odd: bool,
    version: &'a [u8],
    body: Body,
    key: impl FnOnce() -> &'a [u8; 24],
    fields: &'a mut Fields<'a>,
) -> Result<Request<'a>, u16> {
    let mut lines = Lines { unusual: true, ..Lines::default() };
    let (mut method, mut target, mut upgrade) = (&b""[..], &b""[..], None);
    for (name, value) in all {
        match name {
            b":method" => method = value,
            b":path" => target = value,
            b":protocol" if value.eq_ignore_ascii_case(b"websocket") => upgrade = Some(value),
            // Nothing else can be spoken here instead of HTTP, and an application would answer a question that nobody has asked.
            b":protocol" => return Err(501),
            // It is the same as this one.
            b"host" if lines.hosts > 0 => {}
            b":authority" | b"host" => {
                (lines.host, lines.hosts) = (value, 1);
                lines.names |= mark(b"host");
                fields.push((b"host", value)).ok_or(431u16)?;
            }
            [b':', ..] => {}
            // An application would wait for a body, which a WebSocket does not have, and take the start of the next request for it.
            b"content-length" if upgrade.is_some() => {}
            _ => {
                lines.names |= mark(name);
                lines.expects |= name == b"expect" && value.eq_ignore_ascii_case(b"100-continue");
                fields.push((name, value)).ok_or(431u16)?;
                if has_odd && !name.iter().all(|&c| is_plain(c)) {
                    lines.odd |= 1 << (fields.count - 1);
                }
                // They end here, as over HTTP/1.1. An application that refuses without "100 Continue" may expect no body, and would take
                // the one that it gets for the next request.
                if matches!(name, b"expect" | b"trailer") {
                    lines.ends |= 1 << (fields.count - 1);
                }
            }
        }
    }
    if upgrade.is_some() {
        method = b"GET";
        lines.names |= mark(b"sec-websocket-key");
        fields.push((b"sec-websocket-key", key())).ok_or(431u16)?;
    }
    // What follows belongs to the WebSocket, not to the request.
    let body = if upgrade.is_some() { Body::NONE } else { body };
    let is_fine = target.first() == Some(&b'/') || target == b"*" && method == b"OPTIONS";
    if !is_fine
        || !is_host(lines.host)
        || !target.iter().all(|&c| c > 0x20 && c < 0x7f && c != b'#')
        || !method.iter().all(|&c| TOKEN[usize::from(c)])
    {
        return Err(400);
    }
    let expects = lines.expects;
    Ok(Request { method, target, version, headers: fields.all(), used: 0, keep_alive: true, body, expects, upgrade, lines })
}

/// The number of an answer, out of its head.
pub fn status_of(head: &[u8]) -> u16 {
    head.get(9..12).and_then(number).unwrap_or(0) as u16
}

/// The header lines of a head, with or without the first line.
pub fn lines(head: &[u8]) -> impl Iterator<Item = Field<'_>> {
    let lines = head.split(|&c| c == b'\n').filter(|line| !line.starts_with(b"HTTP/"));
    lines.filter_map(|line| {
        let (name, value) = line.split_at(line.iter().position(|&c| c == b':')?);
        Some((name, value[1..].trim_ascii()))
    })
}

/// The path and the query of a target. A proxy can be asked with a whole address, whose host has to be the one in `Host`.
fn path<'a>(method: &[u8], target: &'a [u8], headers: &[Field]) -> Option<&'a [u8]> {
    if target.first() == Some(&b'/') || (target == b"*" && method == b"OPTIONS") {
        return Some(target);
    }
    let after = [&b"http://"[..], b"https://"].iter().find_map(|&start| {
        let (scheme, rest) = target.split_at_checked(start.len())?;
        scheme.eq_ignore_ascii_case(start).then_some(rest)
    })?;
    let (host, path) = after.split_at(after.iter().position(|&c| c == b'/')?);
    headers.iter().any(|h| is(h.0, b"host") && h.1.eq_ignore_ascii_case(host)).then_some(path)
}

impl Request<'_> {
    /// The name that is asked for, perhaps with a port.
    pub fn host(&self) -> &[u8] {
        self.lines.host
    }

    /// The marks of the names of its headers.
    pub fn names(&self) -> u64 {
        self.lines.names
    }

    /// Writes the head as it came, with the empty line at its end, and notes where its lines are. What `Connection` names is left out:
    /// the application does not get it, so nothing here may count on it, such as the form of a page in the cache.
    pub fn copy(&self, out: &mut Vec<u8>, places: &mut Places) {
        out.clear();
        [self.method, b" ", self.target, b" ", self.version, b"\r\n"].iter().for_each(|part| out.extend_from_slice(part));
        if self.lines.unusual || self.lines.nominated > 0 {
            places.count = 0;
            for (name, value) in self.headers {
                if self.lines.nominated == 0 || !is_nominated(name, self.headers) {
                    places.at[places.count] = out.len() as u16;
                    places.count += 1;
                    write_field(name, value, out);
                }
            }
        } else {
            places.count = self.headers.len();
            let from = out.len().wrapping_sub(self.lines.raw.as_ptr() as usize);
            for ((name, _), at) in self.headers.iter().zip(&mut places.at) {
                *at = from.wrapping_add(name.as_ptr() as usize) as u16;
            }
            out.extend_from_slice(self.lines.raw);
        }
        places.at[places.count] = out.len() as u16;
        out.extend_from_slice(b"\r\n");
    }

    /// Writes the headers for the application but these, and but those whose names are not only letters, digits and hyphens: for
    /// many programs `X_Forwarded_For` is `X-Forwarded-For`, and a visitor could forge an address with it. The configuration can
    /// let names with an underscore through.
    pub fn write(&self, without: &Names, underscores: bool, out: &mut Vec<u8>) {
        let mut odd = self.lines.odd;
        if odd != 0 && underscores {
            let stays = |n: &usize| odd >> n & 1 != 0 && with_hyphens(self.headers[*n].0, without).is_none();
            odd = (0..self.headers.len()).filter(stays).fold(0, |all, n| all | 1 << n);
        }
        if self.body != Body::NONE {
            // A number with zeros in front is not the same for everybody. The application gets the length without them.
            let has_zeros = |(name, value): &Field| is(name, b"content-length") && value.len() > 1 && value.starts_with(b"0");
            odd = self.headers.iter().enumerate().fold(odd, |odd, (n, header)| odd | u128::from(has_zeros(header)) << n);
        }
        let start = out.len();
        self.lines.write(self.headers, odd, without.marks, |name, _| without.has(name), out);
        crate::signin::clean(out, start);
    }
}

/// A health check or site comparison needs the final status, even when several answers arrive together.
pub fn final_status(bytes: &mut Vec<u8>) -> Head<u16> {
    loop {
        match response(bytes, false, &mut Fields::new()) {
            Head::Ok(answer) if answer.status >= 200 || answer.status == 101 => return Head::Ok(answer.status),
            Head::Ok(answer) => {
                let used = answer.head_len;
                bytes.drain(..used);
            }
            Head::Partial if bytes.len() < 64 * 1024 => return Head::Partial,
            _ => return Head::Bad,
        }
    }
}

/// Reads one response head.
pub fn response<'a>(b: &'a [u8], to_head: bool, fields: &'a mut Fields<'a>) -> Head<Response<'a>> {
    let lines = match Lines::read(b, fields) {
        Head::Ok(lines) => lines,
        Head::Partial => return Head::Partial,
        Head::Bad => return Head::Bad,
    };
    let [b'H', b'T', b'T', b'P', b'/', b'1', b'.', minor, b' ', digits @ ..] = lines.first else { return Head::Bad };
    // IIS may say 403.1.
    let Some((digits, [] | [b' ' | b'.', ..])) = digits.split_first_chunk::<3>() else { return Head::Bad };
    let Some(status) = number(digits) else { return Head::Bad };
    let body = match lines.length {
        _ if to_head || status < 200 || status == 204 || status == 304 => Body::NONE,
        _ if lines.chunked && *minor == b'1' => Body::Chunked,
        _ if lines.chunked => return Head::Bad,
        Some(n) => Body::Length(n),
        None => Body::UntilClose,
    };
    // Nothing may follow here. An application that sends the promised body all the same would answer the next request with it.
    let is_promised = body == Body::NONE && (lines.chunked || lines.length.is_some_and(|length| length > 0));
    let reusable = !lines.close && *minor == b'1' && body != Body::UntilClose && !is_promised;
    let upgrade = lines.upgrade.filter(|_| status == 101);
    Head::Ok(Response { status: status as u16, headers: fields.all(), head_len: lines.used, body, reusable, upgrade, lines })
}

impl Response<'_> {
    /// The first value of a header, whose name has only small letters.
    #[inline]
    pub fn header<const N: usize>(&self, name: &[u8; N]) -> Option<&[u8]> {
        self.first(name)
    }

    /// Writes the head that goes to the client, up to the lines about the connection and the empty one at the end.
    pub fn write(&self, without: &Dropped, is_good: bool, out: &mut Vec<u8>) {
        out.clear();
        [b"HTTP/1.1 ", &self.lines.first[9..], b"\r\n"].iter().for_each(|part| out.extend_from_slice(part));
        self.lines.write(self.headers, 0, without.marks, |name, value| without.takes(name, value, is_good), out);
    }
}

pub fn reason(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        423 => "Locked",
        424 => "Failed Dependency",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        _ => "",
    }
}

/// Whether one of the words between the commas of a list is this one.
pub fn has_word(list: &[u8], word: &str) -> bool {
    list.split(|&c| c == b',').any(|item| item.trim_ascii().eq_ignore_ascii_case(word.as_bytes()))
}

/// Writes the first line of an answer.
pub fn write_status(status: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(b"HTTP/1.1 ");
    write_number::<10>(status.into(), out);
    out.push(b' ');
    out.extend_from_slice(reason(status).as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// Writes the start of an answer whose body has this length.
pub fn write_start(status: u16, length: usize, out: &mut Vec<u8>) {
    write_status(status, out);
    // Whoever gets one of these knows that there is no body.
    if !matches!(status, 204 | 304) {
        write_count(b"content-length", length as u64, out);
    }
}

/// Writes a header line whose value is a number.
pub fn write_count(name: &[u8], number: u64, out: &mut Vec<u8>) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    write_number::<10>(number, out);
    out.extend_from_slice(b"\r\n");
}

/// Writes a number in digits, 10 or 16 different ones. `write!` needs a text for that in a part of the program that nothing else on the
/// usual way needs, and that costs more memory than the number.
pub fn write_number<const DIGITS: u64>(number: u64, out: &mut Vec<u8>) {
    let (mut digits, mut start, mut left) = ([0; 20], 20, number);
    loop {
        start -= 1;
        digits[start] = b"0123456789abcdef"[(left % DIGITS) as usize];
        left /= DIGITS;
        if left == 0 {
            return out.extend_from_slice(&digits[start..]);
        }
    }
}

/// Reads a body that comes in chunks.
#[derive(Default)]
pub struct Chunks {
    at: At,
    /// How much of the chunk is still to come.
    left: u64,
    digits: u8,
    /// How long the lines were that say nothing of use.
    extra: u16,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum At {
    #[default]
    Size,
    Extension,
    SizeEnd,
    Content,
    ContentReturn,
    ContentEnd,
    /// The start of a line after the last chunk.
    Line,
    TrailerName,
    Trailer,
    TrailerEnd,
    LastEnd,
    Done,
}

impl Chunks {
    pub fn is_done(&self) -> bool {
        self.at == At::Done
    }

    /// Moves what these bytes hold of the content to their front. Returns how much that is, and how many of the bytes belong to the
    /// body, or nothing if they break the rules.
    pub fn read(&mut self, bytes: &mut [u8]) -> Option<(usize, usize)> {
        let (mut read, mut kept) = (0, 0);
        while read < bytes.len() && self.at != At::Done {
            if self.at == At::Content {
                let take = self.left.min((bytes.len() - read) as u64) as usize;
                if read > kept {
                    bytes.copy_within(read..read + take, kept);
                }
                (read, kept, self.left) = (read + take, kept + take, self.left - take as u64);
                if self.left == 0 {
                    self.at = At::ContentReturn;
                }
                continue;
            }
            let c = bytes[read];
            read += 1;
            self.at = match (self.at, c) {
                (At::Size, b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F') if self.digits < 15 => {
                    self.left = self.left * 16 + u64::from((c as char).to_digit(16)?);
                    self.digits += 1;
                    At::Size
                }
                (At::Size | At::Extension, b'\r') if self.digits > 0 => At::SizeEnd,
                (At::Size, b';' | b' ' | b'\t') if self.digits > 0 => At::Extension,
                (At::Extension, c) if !is_control(c) => self.waste(At::Extension)?,
                (At::SizeEnd, b'\n') => {
                    self.digits = 0;
                    if self.left == 0 { At::Line } else { At::Content }
                }
                (At::ContentReturn, b'\r') => At::ContentEnd,
                (At::ContentEnd, b'\n') => At::Size,
                (At::Line, b'\r') => At::LastEnd,
                (At::Trailer, b'\r') => At::TrailerEnd,
                (At::Line | At::TrailerName, c) if TOKEN[usize::from(c)] => self.waste(At::TrailerName)?,
                (At::TrailerName, b':') => At::Trailer,
                (At::Trailer, c) if !is_control(c) => self.waste(At::Trailer)?,
                (At::TrailerEnd, b'\n') => At::Line,
                (At::LastEnd, b'\n') => At::Done,
                _ => return None,
            };
        }
        Some((kept, read))
    }

    fn waste(&mut self, at: At) -> Option<At> {
        self.extra += 1;
        (self.extra <= 8192).then_some(at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(s: &str) -> Option<String> {
        let (mut out, mut fields) = (Vec::new(), Fields::new());
        let Head::Ok(r) = request(s.as_bytes(), &mut fields) else { return None };
        r.write(&Names::default(), false, &mut out);
        let line = [r.method, r.target].map(|part| String::from_utf8_lossy(part).into_owned()).join(" ");
        Some(format!("{line} HTTP/1.1\r\n{}\r\n", String::from_utf8(out).unwrap()))
    }

    #[test]
    fn numbers_come_out_whole() {
        for number in [0, 7, 10, 1024, 65_536, u64::MAX] {
            let mut out = Vec::new();
            write_count(b"age", number, &mut out);
            assert_eq!(out, format!("age: {number}\r\n").into_bytes());
        }
        let mut out = Vec::new();
        write_start(404, 12, &mut out);
        assert_eq!(out, b"HTTP/1.1 404 Not Found\r\ncontent-length: 12\r\n");
        out.clear();
        write_start(304, 12, &mut out);
        assert_eq!(out, b"HTTP/1.1 304 Not Modified\r\n");
    }

    #[test]
    fn a_host_is_a_name_and_a_port() {
        for host in ["", ":80", "a", "a.example", "a_b.example.", "a.example:80", "192.0.2.1:65535", "[2001:db8::1]", "[::1]:8080"] {
            assert!(is_host(host.as_bytes()), "{host}");
        }
        for host in [".", "..", "...", ".:80", ".git", "..x", "x..", "a..example", ".a.example", "a.example..:80"] {
            assert!(!is_host(host.as_bytes()), "{host}: a part of this name is empty");
        }
        let wrong =
            ["a:80@evil.com", "a:80/evil", "a:80 evil.com", "a:80, evil.com", "a:99999", "a:+80", "evil.com@a", "a/b", "a\\b", "a,b"];
        for host in
            wrong.into_iter().chain(["a\"b", "a<b", "[::1", "[]", "[::1]x", "[::1]:80@evil.com", "[a@b]", "a:80:80", "\u{e9}.example"])
        {
            assert!(!is_host(host.as_bytes()), "{host}");
            assert_eq!(req(&format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")), None, "{host}");
            let all: [Field; 3] = [(b":method", b"GET"), (b":path", b"/"), (b":authority", host.as_bytes())];
            let mut fields = Fields::new();
            let answer = request_of(all.into_iter(), false, b"HTTP/2", Body::NONE, || panic!("no upgrade"), &mut fields);
            assert_eq!(answer.err(), Some(400), "{host}");
        }
    }

    #[test]
    fn ordinary_streams_need_no_websocket_key() {
        let headers: [Field; 2] = [(b":method", b"GET"), (b":path", b"/")];
        let mut fields = Fields::new();
        let request = request_of(headers.into_iter(), false, b"HTTP/2", Body::NONE, || panic!("no upgrade"), &mut fields).unwrap();
        assert!(request.upgrade.is_none());
    }

    #[test]
    fn no_application_waits_for_the_body_of_a_websocket() {
        let all: [Field; 5] =
            [(b":method", b"CONNECT"), (b":path", b"/"), (b":protocol", b"websocket"), (b":authority", b"a"), (b"content-length", b"28")];
        let (mut fields, mut out) = (Fields::new(), Vec::new());
        let request = request_of(all.into_iter(), false, b"HTTP/2", Body::Length(28), || &[b'A'; 24], &mut fields).unwrap();
        request.write(&Names::default(), false, &mut out);
        assert_eq!((request.body, out.as_slice()), (Body::NONE, &b"host: a\r\nsec-websocket-key: AAAAAAAAAAAAAAAAAAAAAAAA\r\n"[..]));
    }

    #[test]
    fn names_that_programs_mix_up_stay_here() {
        let written = |more: &str, without: &[&str], underscores: bool| {
            let head = format!(
                "GET / HTTP/1.1\r\nHost: x\r\nX_Real_IP: 1\r\nX-Real-IP: 2\r\nB.C: 3\r\n{more}Api_Key: 4\r\nContent_Length: 5\r\nD: 6\r\n\r\n"
            );
            let (mut fields, mut out, mut names) = (Fields::new(), Vec::new(), Names::default());
            without.iter().for_each(|name| names.add(name));
            let Head::Ok(r) = request(head.as_bytes(), &mut fields) else { panic!("{head}") };
            // The firewall looks at these.
            assert!(["X_Real_IP", "B.C", "Api_Key"].iter().all(|name| r.headers.iter().any(|header| header.0 == name.as_bytes())));
            r.write(&names, underscores, &mut out);
            String::from_utf8(out).unwrap()
        };
        // The lines are passed on in one piece, or one by one.
        for (more, one) in [("", ""), ("A:  1\r\n", "A: 1\r\n")] {
            assert_eq!(written(more, &[], false), format!("Host: x\r\nX-Real-IP: 2\r\n{one}D: 6\r\n"));
            let all = format!("Host: x\r\nX_Real_IP: 1\r\nX-Real-IP: 2\r\n{one}Api_Key: 4\r\nD: 6\r\n");
            assert_eq!(written(more, &[], true), all);
            // What is said here cannot be said by a visitor in another spelling.
            assert_eq!(written(more, &["x-real-ip"], true), format!("Host: x\r\n{one}Api_Key: 4\r\nD: 6\r\n"));
        }
    }

    #[test]
    fn strips_hop_by_hop_and_nominated_headers() {
        let out = req("GET /a?b=1 HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, X-Secret\r\nX-Secret: 1\r\nAccept: */*\r\n\r\n");
        assert_eq!(out.unwrap(), "GET /a?b=1 HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n");
        // Nobody takes away what says where the request ends and for whom it is, or names more than anybody needs.
        let names = |names: &str| req(&format!("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: {names}\r\n\r\n"));
        assert!(names("close, X-A").is_some() && names(&"a,".repeat(10)).is_some());
        for wrong in ["Content-Length", "close,CONTENT-length", "host", "X-A , Host,", &"a,".repeat(11)] {
            assert_eq!(names(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_copy_has_only_what_goes_on() {
        let whole = "GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\nConnection: a, b\r\nC: 2\r\nB: 3\r\na: 4\r\nD: 5\r\n\r\n";
        let (mut out, mut places, mut fields) = (Vec::new(), Places::nothing(0), Fields::new());
        let Head::Ok(r) = request(whole.as_bytes(), &mut fields) else { panic!("{whole}") };
        r.copy(&mut out, &mut places);
        assert_eq!(out, b"GET / HTTP/1.1\r\nHost: x\r\nConnection: a, b\r\nC: 2\r\nD: 5\r\n\r\n");
        let lines: Vec<_> = places.lines(&out).collect();
        assert_eq!(lines, [&b"Host: x"[..], b"Connection: a, b", b"C: 2", b"D: 5"]);
    }

    #[test]
    fn writes_headers_in_one_form() {
        let out = req("GET / HTTP/1.1\r\nHost:x\r\nA:  1 \r\nTE: trailers\r\nB:\t2\r\nC:\r\nKeep-Alive: 5\r\nD: 3 4\r\n\r\n");
        assert_eq!(out.unwrap(), "GET / HTTP/1.1\r\nHost: x\r\nA: 1\r\nB: 2\r\nC: \r\nD: 3 4\r\n\r\n");
        // More headers that end here than places are remembered for.
        let out = req(&format!("GET / HTTP/1.1\r\nHost: x\r\n{}A: 1\r\n\r\n", "Keep-Alive: 5\r\nB: 2\r\n".repeat(5)));
        assert_eq!(out.unwrap(), format!("GET / HTTP/1.1\r\nHost: x\r\n{}A: 1\r\n\r\n", "B: 2\r\n".repeat(5)));
    }

    #[test]
    fn waits_for_the_whole_head() {
        let whole = format!("GET /{} HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n", "a".repeat(70));
        for length in 0..whole.len() {
            assert!(matches!(request(&whole.as_bytes()[..length], &mut Fields::new()), Head::Partial), "{length}");
        }
        assert!(matches!(request(whole.as_bytes(), &mut Fields::new()), Head::Ok(Request { used, .. }) if used == whole.len()));
    }

    #[test]
    fn reads_names_of_any_length() {
        for c in 0..=255 {
            for length in [0, 1, 7, 15, 16, 17, 31, 32, 40] {
                let mut bytes = [b'a'; 60];
                (bytes[length], bytes[length + 1]) = (c, b':');
                let is_in = TOKEN[usize::from(c)];
                let (name, is_odd) = token(&bytes);
                assert_eq!((name.len(), is_odd), (length + usize::from(is_in), is_in && !is_plain(c)), "{c} after {length}");
            }
        }
        assert!(is(b"Transfer-ENCODING", b"transfer-encoding") && !is(b"Transfer-Encodinh", b"transfer-encoding") && !is(b"te", b"tea"));
    }

    #[test]
    fn finds_every_control_character() {
        for c in 0..=255 {
            for at in [0, 1, 15, 16, 62, 63, 64, 99] {
                let mut bytes = [b'x'; 100];
                bytes[at] = c;
                let expected = if !is_control(c) || c == b'\r' && at == 99 { Head::Partial } else { Head::Bad };
                assert_eq!(Ends::new(&bytes).after(0), expected, "{c} at {at}");
                if at < 99 {
                    (bytes[at], bytes[at + 1]) = (b'\r', b'\n');
                    let mut ends = Ends::new(&bytes);
                    assert_eq!((ends.after(0), ends.after(at + 2)), (Head::Ok(at), Head::Partial), "at {at}");
                    // A second one right behind it is another end, and not the rest of this one.
                    bytes[at + 1] = b'\r';
                    assert_eq!(Ends::new(&bytes).after(0), Head::Bad);
                }
            }
        }
    }

    #[test]
    fn refuses_ambiguous_requests() {
        for bad in [
            "GET / HTTP/1.1\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nContent-Length: +0\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n",
            "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /a#?b HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\n folded: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX: b\0c\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX: b\rc\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX: b\r\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\n: b\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: a\r\nX\r\n\r\n",
            "GET / HTTP/1.1 \r\nHost: a\r\n\r\n",
            "GET / a HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /\u{e4} HTTP/1.1\r\nHost: a\r\n\r\n",
            "\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
            " / HTTP/1.1\r\nHost: a\r\n\r\n",
        ] {
            assert!(req(bad).is_none(), "accepted {bad:?}");
        }
    }

    #[test]
    fn the_final_status_survives_any_split_after_interim_responses() {
        let all = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        for split in 0..all.len() {
            let mut came = all[..split].to_vec();
            assert_eq!(final_status(&mut came), Head::Partial, "split at {split}");
            came.extend_from_slice(&all[split..]);
            assert_eq!(final_status(&mut came), Head::Ok(204), "split at {split}");
        }
        assert_eq!(final_status(&mut b"HTTP/1.1 101 Switching Protocols\r\n\r\n".to_vec()), Head::Ok(101));
    }

    #[test]
    fn reads_response_framing() {
        let mut fields = Fields::new();
        let r = response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false, &mut fields);
        assert!(matches!(r, Head::Ok(Response { status: 200, head_len: 38, body: Body::Length(5), reusable: true, .. })));
        for (line, status) in
            [("200", Some(200)), ("200 ", Some(200)), ("403.1 No", Some(403)), ("2000 OK", None), ("20 OK", None), ("200OK", None)]
        {
            let (text, mut fields) = (format!("HTTP/1.1 {line}\r\n\r\n"), Fields::new());
            let r = if let Head::Ok(r) = response(text.as_bytes(), false, &mut fields) { Some(r.status) } else { None };
            assert_eq!(r, status, "{line}");
        }
    }

    #[test]
    fn hands_on_a_length_once() {
        for (more, kept) in [("", ""), ("B:  2\r\n", "B: 2\r\n")] {
            let text = format!("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nA: 1\r\ncontent-length: 5\r\n{more}C: 3\r\n\r\n");
            let (mut fields, mut out) = (Fields::new(), Vec::new());
            let Head::Ok(r) = response(text.as_bytes(), false, &mut fields) else { panic!("{text}") };
            r.write(&Dropped::default(), true, &mut out);
            assert_eq!(String::from_utf8(out).unwrap(), format!("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nA: 1\r\n{kept}C: 3\r\n"));
        }
    }

    #[test]
    fn reads_what_belongs_to_a_body() {
        let framing = |more: &str| {
            let (text, mut fields) = (format!("POST / HTTP/1.1\r\nHost: a\r\n{more}\r\n"), Fields::new());
            if let Head::Ok(r) = request(text.as_bytes(), &mut fields) { Some((r.body, r.expects, r.upgrade.is_some())) } else { None }
        };
        assert_eq!(framing(""), Some((Body::NONE, false, false)));
        assert_eq!(framing("Content-Length: 7\r\nExpect: 100-Continue\r\n"), Some((Body::Length(7), true, false)));
        assert_eq!(framing("Transfer-Encoding: Chunked\r\n"), Some((Body::Chunked, false, false)));
        assert_eq!(framing("Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n"), Some((Body::NONE, false, true)));
        assert_eq!(framing("Upgrade: websocket\r\n"), Some((Body::NONE, false, false)));
        for bad in ["gzip, chunked", "chunked, chunked", "identity", "", "chunked\r\nTransfer-Encoding: chunked", " chunked;x"] {
            assert_eq!(framing(&format!("Transfer-Encoding: {bad}\r\n")), None, "{bad}");
        }
        assert!(req("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n").is_none());
    }

    #[test]
    fn reads_whole_addresses() {
        let out = req("GET http://a.example/x?y HTTP/1.1\r\nHost: A.example\r\n\r\n");
        assert_eq!(out.unwrap(), "GET /x?y HTTP/1.1\r\nHost: A.example\r\n\r\n");
        assert!(req("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n").is_some());
        for bad in ["GET *", "GET http://b/x", "GET ftp://a/x", "GET http://a", "GET a", "CONNECT a:443", "GET //a/x#"] {
            assert!(req(&format!("{bad} HTTP/1.1\r\nHost: a\r\n\r\n")).is_none(), "{bad}");
        }
    }

    #[test]
    fn reads_chunks_cut_anywhere() {
        let whole = b"5\r\nhello\r\n1;name=\"value\"\r\n \r\n00a\r\n0123456789\r\n000\r\nX-Sum: 1\r\nEmpty:\r\n\r\nNEXT";
        for first in 0..whole.len() {
            for second in first..whole.len() {
                let (mut chunks, mut content, mut used) = (Chunks::default(), Vec::new(), 0);
                for piece in [&whole[..first], &whole[first..second], &whole[second..]] {
                    let mut piece = piece.to_vec();
                    let (kept, read) = chunks.read(&mut piece).unwrap();
                    content.extend_from_slice(&piece[..kept]);
                    used += read;
                }
                assert!(chunks.is_done() && content == b"hello 0123456789" && used == whole.len() - 4, "{first} {second}");
            }
        }
        for bad in [
            &b"\r\n"[..],
            b"g\r\n",
            b"5\nhello",
            b"5\r\nhelloX",
            b"5\r\nhello\n",
            b"-1\r\n",
            b"0x5\r\n",
            b" 5\r\n",
            b"1111111111111111\r\n",
            b"5;a\x00\r\n",
            b"0\r\n\n",
            b"0\r\na\n",
            b"0\r\na: 1\n",
            // The start of a request, or of an answer, is no field.
            b"0\r\nGET / HTTP/1.1\r\n",
            b"0\r\nHTTP/1.1 200 OK\r\n",
            b"0\r\na\r\n",
            b"0\r\n: 1\r\n",
            b"0\r\na : 1\r\n",
            b";a\r\n",
        ] {
            assert!(Chunks::default().read(&mut bad.to_vec()).is_none(), "{:?}", String::from_utf8_lossy(bad));
        }
    }
}
