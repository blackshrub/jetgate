//! Keeps the pages in a cache apart that are made for other values: those whose texts would be the same one behind the other, and those
//! that an application could read in another way than this server.
use super::Known;
use config::{
    model::Asked,
    value::{Piece, Text, Value},
};

/// A text, and how long each of the values in it is.
struct Parts<'t> {
    text: &'t mut Vec<u8>,
    lengths: Vec<u8>,
}

impl Known<'_> {
    /// Fills in the key of a page. If the text does not show itself where each of its values ends, a line follows that says how long they are.
    pub fn fill_key(&self, text: &Text, out: &mut Vec<u8>) {
        if text.is_clear() {
            let from = out.len();
            self.fill(text, out);
            // A path may hold the end of a line, and what follows it there would look like a line that this server adds to a key.
            if !out[from..].contains(&b'\n') {
                return;
            }
            out.truncate(from);
        }
        let mut parts = Parts { text: out, lengths: Vec::with_capacity(32) };
        self.fill_parts(text, &mut parts);
        let lengths = parts.lengths;
        if !lengths.is_empty() {
            out.push(b'\n');
            out.extend_from_slice(&lengths);
        }
    }

    /// How long the values in a text are that a name gets, if it does not show that itself. Only the keys of a cache ask for it.
    pub(super) fn lengths_in(&self, text: &Text) -> Vec<u8> {
        if text.is_clear() || self.setup.config().caches.is_empty() {
            return Vec::new();
        }
        let mut parts = Parts { text: &mut Vec::new(), lengths: Vec::new() };
        self.fill_parts(text, &mut parts);
        parts.lengths
    }

    fn fill_parts(&self, text: &Text, out: &mut Parts) {
        for piece in &text.0 {
            let value = match piece {
                Piece::Fixed(text) => {
                    out.text.extend_from_slice(text.as_bytes());
                    continue;
                }
                Piece::Value(value) => value,
            };
            let from = out.text.len();
            match value {
                Value::Map(number) => self.map(*number, out, Self::fill_parts),
                value => self.value(value, out.text),
            }
            let length = out.text.len() - from;
            write_length(length, &mut out.lengths);
            // To an application, a cookie with nothing in it may be something else than none.
            if length == 0 && self.present(value) {
                out.lengths.extend_from_slice(b"= ");
            }
            match value {
                Value::Slot(number) => {
                    let slot = self.slots.get(*number).and_then(Option::as_ref);
                    out.lengths.extend(slot.iter().flat_map(|slot| &slot.lengths));
                }
                // This server takes capitals for the same as small letters, and many applications do not.
                Value::Field(name) => {
                    let written = self.query().and_then(|query| written(query, name)).filter(|written| *written != name.as_bytes());
                    out.lengths.extend(written.into_iter().flatten().chain(written.map(|_| &b' ')));
                }
                _ => {}
            }
        }
    }

    /// How an application may read the cookies and the fields of the query that decide here what is kept.
    pub fn reading(&self) -> Reading {
        let asked = &self.area.settings.cache.asked;
        if asked.is_empty() {
            return Reading::Same;
        }
        // The cookies stay the same for all of the request, and this is asked more often than once.
        let cookies = match self.cookies_read.get() {
            (place, cookies) if place == asked.as_ptr() => cookies,
            _ => self.cookies_as_read(asked),
        };
        self.cookies_read.set((asked.as_ptr(), cookies));
        cookies.max(self.query().map_or(Reading::Same, |query| fields_as_read(query, asked)))
    }

    fn cookies_as_read(&self, asked: &[Asked]) -> Reading {
        let mut reading = Reading::Same;
        for Asked { value, like, is_apart } in asked {
            let Value::Cookie(name) = value else { continue };
            let (start, any) = name.strip_suffix('*').map_or((&**name, false), |start| (start, true));
            // One request may hold thousands of them, so each is compared with the first one only.
            let mut taken = None;
            for line in self.header(b"cookie") {
                let (has_quotes, has_commas) = (line.contains(&b'"'), line.contains(&b','));
                for pair in line.split(|&c| c == b';') {
                    let pair = pair.trim_ascii_start();
                    if may_be_like(pair, like) {
                        let (written, text) = parted(pair);
                        if !any && written == name.as_bytes() || is_like(written, like, any) {
                            let rest = written.trim_ascii_end().strip_prefix(start.as_bytes());
                            let is_seen = rest.is_some_and(|rest| any || rest.is_empty());
                            // This server leaves out the blanks behind a value.
                            let is_plain = text.is_none_or(|text| text.trim_ascii_end() == text);
                            // Two are fine if they say the same.
                            if !is_seen || !is_plain || *taken.get_or_insert(text) != text {
                                return Reading::Other;
                            }
                            // This server finds none without the sign in front of its value.
                            if text.is_none_or(|text| text.is_empty() && !is_apart) {
                                reading = Reading::Empty;
                            }
                        }
                    }
                    // In quotes, some go on behind the semicolon.
                    let is_more = has_quotes && parted(pair).1.is_some_and(|text| is_open(text.trim_ascii_end()));
                    if is_more || has_commas && has_more(pair, b',', like, any) {
                        return Reading::Other;
                    }
                }
            }
        }
        reading
    }
}

/// How an application may read what decides about a page in the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reading {
    /// As this server does.
    Same,
    /// One of them is there with nothing in it. This server takes it for none, and an application may not: this visitor gets the page of those
    /// who have none, and nobody gets the one that is made for this visitor.
    Empty,
    /// With another value: one of them is there twice, or under a name that only some take for the same.
    Other,
}

/// The same for the fields of the query. This server takes the first one, whatever its capitals are.
fn fields_as_read(query: &[u8], asked: &[Asked]) -> Reading {
    let (has_more_signs, mut reading) = (query.contains(&b';'), Reading::Same);
    for Asked { value, like, is_apart } in asked {
        let Value::Field(name) = value else { continue };
        let mut taken = None;
        for pair in query.split(|&c| c == b'&') {
            if may_be_like(pair, like) {
                let (written, text) = parted(pair);
                let text = text.unwrap_or_default();
                if is_like(written, like, false) {
                    if !written.eq_ignore_ascii_case(name.as_bytes()) || *taken.get_or_insert(text) != text {
                        return Reading::Other;
                    }
                    if text.is_empty() && !is_apart {
                        reading = Reading::Empty;
                    }
                }
            }
            if has_more_signs && has_more(pair, b';', like, false) {
                return Reading::Other;
            }
        }
    }
    reading
}

/// Whether this begins a text in quotes and does not end it.
fn is_open(text: &[u8]) -> bool {
    text.starts_with(b"\"") && (text.len() == 1 || !text.ends_with(b"\""))
}

/// Writes a number and a blank. Every page of some sites needs a few, so this does without the signs and widths of a format.
fn write_length(mut length: usize, out: &mut Vec<u8>) {
    let (mut digits, mut at) = ([b' '; 21], 20);
    loop {
        at -= 1;
        digits[at] = b'0' + (length % 10) as u8;
        length /= 10;
        if length == 0 {
            return out.extend_from_slice(&digits[at..]);
        }
    }
}

/// The name in the query that this server takes for this one, as the visitor has written it.
fn written<'q>(query: &'q [u8], name: &str) -> Option<&'q [u8]> {
    query.split(|&c| c == b'&').map(|pair| parted(pair).0).find(|written| written.eq_ignore_ascii_case(name.as_bytes()))
}

fn parted(pair: &[u8]) -> (&[u8], Option<&[u8]>) {
    pair.iter().position(|&c| c == b'=').map_or((pair, None), |at| (&pair[..at], Some(&pair[at + 1..])))
}

/// Whether there is another pair with this name behind a sign that some take for the end of a pair as well.
fn has_more(pair: &[u8], sign: u8, like: &str, any: bool) -> bool {
    pair.split(|&c| c == sign).skip(1).any(|pair| matches!(parted(pair), (written, Some(_)) if is_like(written, like, any)))
}

/// Whether a pair may have such a name at all. Most of them begin with another letter, and nothing has to be read for those.
fn may_be_like(pair: &[u8], like: &str) -> bool {
    let Some((first, wanted)) = pair.first().zip(like.as_bytes().first()) else { return false };
    first.eq_ignore_ascii_case(wanted) || matches!(first, b'%' | b'+' | b'.' | b'[' | b' ' | b'\t')
}

/// Whether an application may read this name as `like`, or with `any` as one that begins so.
fn is_like(written: &[u8], like: &str, any: bool) -> bool {
    let like = like.as_bytes();
    // Nearly every name is made of these alone, which all applications read as they are, but for the capitals.
    if written.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
        return written.get(..like.len()).is_some_and(|start| start.eq_ignore_ascii_case(like)) && (any || written.len() == like.len());
    }
    let read = as_read(written);
    if any { read.starts_with(like) } else { read == like }
}

/// A name as the most generous application reads it. PHP writes `_` for a dot, a blank and a bracket, ends a name at a zero and takes
/// `name[0]` for a part of `name`. ASP.NET makes no difference between small and capital letters.
pub fn as_read(written: &[u8]) -> Vec<u8> {
    let name = unescaped(written);
    let name = name.split(|&c| c == 0).next().unwrap_or_default().trim_ascii();
    let list = name.iter().position(|&c| c == b'[').filter(|&at| at > 0 && name[at..].contains(&b']'));
    let plain = |&c: &u8| if b". [".contains(&c) { b'_' } else { c.to_ascii_lowercase() };
    name[..list.unwrap_or(name.len())].iter().map(plain).collect()
}

pub fn unescaped(written: &[u8]) -> Vec<u8> {
    let mut plain = Vec::with_capacity(written.len());
    firewall::transform::url_decode(written, &mut plain);
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_compared_as_an_application_reads_them() {
        for name in ["user_id", "USER_ID", "user.id", "user id", "user[id", "user%5fid", "user_id[0]", "user_id ", "%75ser_id"] {
            assert!(is_like(name.as_bytes(), "user_id", false) && is_like(name.as_bytes(), "user_", true), "{name}");
        }
        for name in ["", "user", "user_i", "user_id2", "user-id", "a_user_id"] {
            assert!(!is_like(name.as_bytes(), "user_id", false), "{name}");
        }
        assert!(is_like(b"user_id2", "user_id", true) && !is_like(b"user_i", "user_id", true) && is_like(b"any", "", true));
    }

    #[test]
    fn a_length_ends_with_a_blank() {
        let mut out = Vec::new();
        [0, 7, 10, 4096, usize::MAX].into_iter().for_each(|length| write_length(length, &mut out));
        assert_eq!(out, format!("0 7 10 4096 {} ", usize::MAX).as_bytes());
    }
}
