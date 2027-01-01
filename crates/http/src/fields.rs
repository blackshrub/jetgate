//! Header fields, and the rules that the requests of HTTP/2 and HTTP/3 have in common.
use crate::Priority;

/// Header fields in one piece of memory, in the order they came. Whoever fills it limits the size.
#[derive(Clone, Debug, Default)]
pub struct Fields {
    /// Names and values, one field after the other.
    pub(crate) text: Vec<u8>,
    pub(crate) sizes: Vec<Size>,
    /// How soon the client wants the answer, if it says so. `check_request` finds it.
    pub priority: Option<Priority>,
    /// Some name is not only letters, digits and hyphens. `check_request` finds it.
    pub has_odd: bool,
}

/// How long a field is. It starts where the one before it ends, so a row of fields can be copied as it is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Size {
    pub name: u32,
    pub value: u32,
    /// The entry in the tables of a decoder that the field came from, or 0.
    pub entry: u32,
    pub kind: Kind,
}

/// What `check_field` found. The table of a decoder remembers it, so the text of a field that comes again is not read again.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) enum Kind {
    /// Not checked yet, or wrong.
    #[default]
    Unchecked,
    Method,
    Scheme,
    Authority,
    Path,
    Protocol,
    Host,
    Length,
    Cookie,
    Priority,
    /// It is good, and the rest of the request does not matter for it.
    Other,
    /// The same, and its name is not only letters, digits and hyphens.
    Odd,
}

impl Size {
    pub fn both(&self) -> usize {
        self.name as usize + self.value as usize
    }
}

impl PartialEq for Fields {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Fields {
    /// With room for a head, which would otherwise be copied each time it grows.
    pub(crate) fn with_capacity(text: usize, fields: usize) -> Self {
        Self { text: Vec::with_capacity(text), sizes: Vec::with_capacity(fields), priority: None, has_odd: false }
    }

    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.add(name, value, 0, Kind::Unchecked);
    }

    pub(crate) fn add(&mut self, name: &[u8], value: &[u8], entry: u32, kind: Kind) {
        self.text.extend_from_slice(name);
        self.text.extend_from_slice(value);
        self.sizes.push(Size { name: name.len() as u32, value: value.len() as u32, entry, kind });
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&[u8], &[u8])> + Clone {
        let mut rest = &self.text[..];
        self.sizes.iter().map(move |size| {
            let (field, others) = rest.split_at(size.both());
            rest = others;
            field.split_at(size.name as usize)
        })
    }

    /// The value of the first field with this name.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter().find(|field| field.0 == name).map(|field| field.1)
    }

    pub fn len(&self) -> usize {
        self.sizes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sizes.is_empty()
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.sizes.clear();
    }

    /// The size as the limits of the protocols count it (RFC 9113, 6.5.2).
    pub fn size(&self) -> usize {
        self.text.len() + 32 * self.sizes.len()
    }

    /// Makes one field of all that have this name, at the end of the list. The first of them has the number `first`.
    fn join(&mut self, first: usize, name: &[u8], between: &[u8]) {
        let joined = self.text.len();
        self.text.extend_from_slice(name);
        let mut start = self.sizes[..first].iter().map(Size::both).sum();
        let (mut kept, mut kept_end) = (first, start);
        for i in first..self.sizes.len() {
            let size = self.sizes[i];
            let (name_end, end) = (start + size.name as usize, start + size.both());
            if &self.text[start..name_end] == name {
                if self.text.len() > joined + name.len() {
                    self.text.extend_from_slice(between);
                }
                self.text.extend_from_within(name_end..end);
            } else {
                self.text.copy_within(start..end, kept_end);
                self.sizes[kept] = size;
                (kept, kept_end) = (kept + 1, kept_end + size.both());
            }
            start = end;
        }
        let both = self.text.len() - joined;
        self.text.copy_within(joined.., kept_end);
        self.text.truncate(kept_end + both);
        self.sizes.truncate(kept);
        self.sizes.push(Size { name: name.len() as u32, value: (both - name.len()) as u32, entry: 0, kind: Kind::Unchecked });
    }

    /// Takes away the spaces around values. They are not allowed, but gRPC applications send them at the end of `grpc-message`.
    pub(crate) fn trim(&mut self) {
        if self.iter().any(|(_, value)| value.trim_ascii().len() < value.len()) {
            let mut trimmed = Self::with_capacity(self.text.len(), self.len());
            self.iter().for_each(|(name, value)| trimmed.push(name, value.trim_ascii()));
            *self = trimmed;
        }
    }
}

/// What is wrong, for the log.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Invalid(pub &'static str);

/// The characters of a token without the capital letters, which these protocols do not allow in names.
static NAME: [bool; 256] = {
    let mut t = [false; 256];
    let mut i = 0;
    while i < 256 {
        let c = i as u8;
        t[i] = c.is_ascii_lowercase()
            || c.is_ascii_digit()
            || matches!(c, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~');
        i += 1;
    }
    t
};

/// Checks a request and returns the length of its body if the client gave one. Several `cookie` fields become one at the end of
/// the list. What passes can go to an application that speaks HTTP/1.1: no part of it can be taken for the end of a line.
pub fn check_request(fields: &mut Fields, extended_connect: bool) -> Result<Option<u64>, Invalid> {
    let [mut method, mut scheme, mut authority, mut path, mut protocol, mut host] = [None; 6];
    let (mut length, mut cookies, mut first_cookie, mut regular, mut end) = (None, 0, 0, false, 0);
    let (mut priority, mut has_odd): (Option<Priority>, _) = (None, false);
    for (i, size) in fields.sizes.iter().enumerate() {
        let start = end;
        end += size.both();
        // Most fields are of this kind, so their text is not even touched.
        if size.kind == Kind::Other {
            regular = true;
            continue;
        }
        let (name, value) = fields.text[start..end].split_at(size.name as usize);
        let kind = if size.kind == Kind::Unchecked { check_field(name, value)? } else { size.kind };
        let place = match kind {
            Kind::Method => &mut method,
            Kind::Scheme => &mut scheme,
            Kind::Authority => &mut authority,
            Kind::Path => &mut path,
            Kind::Protocol if extended_connect => &mut protocol,
            Kind::Protocol => return Err(Invalid("unknown pseudo field")),
            _ => {
                regular = true;
                let twice = match kind {
                    Kind::Host => host.replace(value).is_some(),
                    Kind::Length => length.replace(number(value).ok_or(Invalid("wrong content-length"))?).is_some(),
                    Kind::Cookie => {
                        first_cookie = if cookies == 0 { i } else { first_cookie };
                        cookies += 1;
                        false
                    }
                    Kind::Priority => {
                        priority = Some(priority.unwrap_or_default().read(value));
                        false
                    }
                    Kind::Odd => {
                        has_odd = true;
                        false
                    }
                    _ => false,
                };
                if twice {
                    return Err(Invalid("host or content-length twice"));
                }
                continue;
            }
        };
        if regular {
            return Err(Invalid("pseudo field after other fields"));
        }
        if place.replace(value).is_some() {
            return Err(Invalid("pseudo field twice"));
        }
    }

    let method: &[u8] = method.ok_or(Invalid("no :method"))?;
    if method == b"CONNECT" && protocol.is_none() {
        if scheme.is_some() || path.is_some() || authority.is_none() {
            return Err(Invalid("CONNECT goes with :authority only"));
        }
    } else {
        let (Some(_), Some(path)) = (scheme, path) else { return Err(Invalid("no :scheme or no :path")) };
        if method != b"CONNECT" && protocol.is_some() {
            return Err(Invalid(":protocol without CONNECT"));
        }
        // What follows is no body, and an application would take the start of the next request for it.
        if protocol.is_some() && length.is_some() {
            return Err(Invalid("content-length with :protocol"));
        }
        // It stands for the whole server, and there is nothing else to ask about that.
        if path == b"*" && method != b"OPTIONS" {
            return Err(Invalid("wrong :path"));
        }
    }
    if let (Some(authority), Some(host)) = (authority, host)
        && !authority.eq_ignore_ascii_case(host)
    {
        return Err(Invalid("host is not :authority"));
    }
    if authority.or(host).is_none() {
        return Err(Invalid("no :authority"));
    }

    // Browsers send every cookie on its own, because that is shorter with HPACK. Applications expect one field.
    if cookies > 1 {
        fields.join(first_cookie, b"cookie", b"; ");
    }
    (fields.priority, fields.has_odd) = (priority, has_odd);
    Ok(length)
}

/// Checks the head of an answer, takes `:status` out of it and returns it, with the length of the body if there is one.
pub fn check_answer(fields: &mut Fields) -> Result<(u16, Option<u64>), Invalid> {
    let Some((b":status", &[a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9'])) = fields.iter().next() else {
        return Err(Invalid("wrong :status"));
    };
    let status = [a, b, c].iter().fold(0, |status, digit| status * 10 + u16::from(digit - b'0'));
    let taken = fields.sizes.remove(0).both();
    fields.text.drain(..taken);
    let (mut length, mut end) = (None, 0);
    for size in &fields.sizes {
        let start = end;
        end += size.both();
        let (name, value) = fields.text[start..end].split_at(size.name as usize);
        match if size.kind == Kind::Unchecked { check_field(name, value)? } else { size.kind } {
            Kind::Method | Kind::Scheme | Kind::Authority | Kind::Path | Kind::Protocol => {
                return Err(Invalid("pseudo field of a request"));
            }
            Kind::Length if length.replace(number(value).ok_or(Invalid("wrong content-length"))?).is_some() => {
                return Err(Invalid("content-length twice"));
            }
            _ => {}
        }
    }
    Ok((status, length))
}

/// Checks the fields after a body.
pub fn check_trailers(fields: &Fields) -> Result<(), Invalid> {
    fields.iter().try_for_each(|(name, value)| match name {
        [b':', ..] => Err(Invalid("pseudo field after the body")),
        // An application that takes them for headers would see another request.
        b"content-length" | b"host" => Err(Invalid("host or content-length after the body")),
        _ => check_field(name, value).map(drop),
    })
}

/// The rules for a field on its own. The same field always gets the same answer, so a table can remember it.
pub(crate) fn check_field(name: &[u8], value: &[u8]) -> Result<Kind, Invalid> {
    // Neither in names nor in values, except for the tab.
    let control = |found, &c: &u8| found | ((c < 0x20) & (c != b'\t')) | (c == 0x7f);
    if value.iter().fold(name.iter().fold(false, control), control) {
        return Err(Invalid("control character"));
    }
    let is_authority = || !value.is_empty() && value.iter().all(|&c| c.is_ascii_graphic() && c != b'@');
    if let [b':', pseudo @ ..] = name {
        if value.is_empty() || !value.iter().all(u8::is_ascii_graphic) {
            return Err(Invalid("wrong value of a pseudo field"));
        }
        let (kind, good, reason) = match pseudo {
            b"method" => (Kind::Method, value.iter().all(|&c| NAME[usize::from(c)] || c.is_ascii_uppercase()), "wrong :method"),
            b"scheme" => (Kind::Scheme, value.iter().all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c)), "wrong :scheme"),
            b"authority" => (Kind::Authority, is_authority(), "wrong :authority"),
            b"path" => (Kind::Path, value == b"*" || value[0] == b'/' && !value.contains(&b'#'), "wrong :path"),
            b"protocol" => (Kind::Protocol, true, ""),
            _ => (Kind::Unchecked, false, "unknown pseudo field"),
        };
        return if good { Ok(kind) } else { Err(Invalid(reason)) };
    }
    let (mut is_name, mut is_odd) = (!name.is_empty(), false);
    for &c in name {
        is_name &= NAME[usize::from(c)];
        is_odd |= !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    }
    if !is_name {
        return Err(Invalid("wrong field name"));
    }
    if matches!(value, [b' ' | b'\t', ..] | [.., b' ' | b'\t']) {
        return Err(Invalid("space around a value"));
    }
    match name {
        _ if is_about_connection(name) => Err(Invalid("field of HTTP/1.1")),
        b"te" if value != b"trailers" => Err(Invalid("te other than trailers")),
        b"host" if !is_authority() => Err(Invalid("wrong :authority")),
        b"host" => Ok(Kind::Host),
        b"content-length" => Ok(Kind::Length),
        b"cookie" => Ok(Kind::Cookie),
        b"priority" => Ok(Kind::Priority),
        _ if is_odd => Ok(Kind::Odd),
        _ => Ok(Kind::Other),
    }
}

/// Fields that only make sense between two neighbours that speak HTTP/1.1. The name may have capital letters.
pub(crate) fn is_about_connection(name: &[u8]) -> bool {
    let known: &[&[u8]] = match name.len() {
        7 => &[b"upgrade"],
        10 => &[b"connection", b"keep-alive"],
        16 => &[b"proxy-connection"],
        17 => &[b"transfer-encoding"],
        _ => return false,
    };
    known.iter().any(|known| known.eq_ignore_ascii_case(name))
}

/// Secrets stay out of every table, so that nobody can guess them from the size of a block. The name is in lower case.
pub(crate) fn is_secret(name: &[u8]) -> bool {
    matches!(name, b"set-cookie" | b"cookie" | b"authorization" | b"proxy-authorization")
}

/// Only digits: others read a sign or a space in their own way.
/// As many digits as in HTTP/1.1. The head is written and read again in that form, which would fail with more of them.
fn number(text: &[u8]) -> Option<u64> {
    let digit = |c: &u8| c.is_ascii_digit().then(|| u64::from(c - b'0'));
    if !(1..=18).contains(&text.len()) {
        return None;
    }
    text.iter().try_fold(0, |number, c| Some(number * 10 + digit(c)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    type Pairs<'a> = &'a [(&'a str, &'a str)];

    const GET: Pairs = &[(":method", "GET"), (":scheme", "https"), (":authority", "a.example"), (":path", "/a?b=1")];
    const CHAT: Pairs =
        &[(":method", "CONNECT"), (":protocol", "websocket"), (":scheme", "https"), (":authority", "a.example"), (":path", "/")];

    fn fields(parts: &[Pairs]) -> Fields {
        let mut fields = Fields::default();
        parts.iter().copied().flatten().for_each(|(name, value)| fields.push(name.as_bytes(), value.as_bytes()));
        fields
    }

    fn check(parts: &[Pairs]) -> Result<Option<u64>, Invalid> {
        check_request(&mut fields(parts), true)
    }

    #[test]
    fn says_whether_programs_may_mix_up_names() {
        for (name, is_odd) in [("x-real-ip", false), ("x2", false), ("x_real_ip", true), ("x.real.ip", true), ("_", true)] {
            let mut fields = Fields::default();
            let usual = [(":method", "GET"), (":scheme", "https"), (":path", "/"), (":authority", "x"), (name, "1"), ("accept", "a")];
            usual.iter().for_each(|(name, value)| fields.push(name.as_bytes(), value.as_bytes()));
            assert_eq!(check_request(&mut fields, false), Ok(None));
            assert_eq!(fields.has_odd, is_odd, "{name}");
        }
    }

    #[test]
    fn keeps_fields() {
        let mut f = fields(&[&[("a", "1"), ("b", ""), ("a", "2")]]);
        assert_eq!((f.len(), f.size(), f.is_empty()), (3, 5 + 96, false));
        assert_eq!(f.iter().collect::<Vec<_>>(), [(&b"a"[..], &b"1"[..]), (b"b", b""), (b"a", b"2")]);
        assert_eq!((f.get(b"a"), f.get(b"b"), f.get(b"c")), (Some(&b"1"[..]), Some(&b""[..]), None));
        f.clear();
        assert_eq!((f.len(), f.size(), f == Fields::default()), (0, 0, true));
    }

    #[test]
    fn joins_cookies() {
        let mut f = fields(&[GET, &[("cookie", "a=1"), ("x", "y"), ("cookie", ""), ("cookie", "b=2"), ("z", "")]]);
        assert_eq!(check_request(&mut f, false), Ok(None));
        assert_eq!(f, fields(&[GET, &[("x", "y"), ("z", ""), ("cookie", "a=1; ; b=2")]]));
        let mut one = fields(&[GET, &[("cookie", "a=1"), ("x", "y")]]);
        let before = one.clone();
        assert_eq!((check_request(&mut one, false), one), (Ok(None), before));
    }

    #[test]
    fn takes_good_requests() {
        assert_eq!(check(&[GET]), Ok(None));
        assert_eq!(check(&[GET, &[("content-length", "999999999999999999"), ("te", "trailers")]]), Ok(Some(999_999_999_999_999_999)));
        assert_eq!(check(&[GET, &[("host", "A.example"), ("x", "a\tb \u{e4}"), ("y", "")]]), Ok(None));
        assert_eq!(check(&[&[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("host", "a.example")]]), Ok(None));
        assert_eq!(check(&[&[(":method", "OPTIONS"), (":scheme", "https"), (":path", "*"), (":authority", "a")]]), Ok(None));
        assert_eq!(check(&[&[(":method", "CONNECT"), (":authority", "a.example:443")]]), Ok(None));
        assert_eq!(check(&[CHAT]), Ok(None));
    }

    #[test]
    fn refuses_bad_requests() {
        assert!(check_request(&mut fields(&[CHAT]), false).is_err());
        for length in ["0", "28"] {
            assert!(check(&[CHAT, &[("content-length", length)]]).is_err(), "a WebSocket with a body of {length}");
        }
        for i in 0..GET.len() {
            let rest = [&GET[..i], &GET[i + 1..]].concat();
            assert!(check(&[&rest]).is_err(), "without {}", GET[i].0);
            assert!(check(&[GET, &GET[i..=i]]).is_err(), "twice {}", GET[i].0);
            for value in ["", "a b", "/\u{e4}", " /", "/\n", "/\0"] {
                assert!(check(&[&[&rest[..], &[(GET[i].0, value)]].concat()]).is_err(), "{} {value:?}", GET[i].0);
            }
        }
        let instead = |name, value| [&GET.iter().copied().filter(|f| f.0 != name).collect::<Vec<_>>()[..], &[(name, value)]].concat();
        for (name, value) in [
            (":method", "G(T"),
            (":method", "CONNECT"),
            (":scheme", "http://b/"),
            (":authority", "a@b"),
            (":path", "*"),
            (":path", "a"),
            (":path", "/#a"),
            (":protocol", "websocket"),
            (":status", "200"),
            (":", "a"),
            ("", "a"),
            ("Accept", "a"),
            ("a b", "a"),
            ("a:", "a"),
            ("a\u{e4}", "a"),
            ("a", " b"),
            ("a", "b\t"),
            ("a", " "),
            ("a", "b\r\nc: d"),
            ("a", "b\rc"),
            ("a", "b\nc"),
            ("a", "b\0c"),
            ("a", "b\u{7f}c"),
            ("connection", "close"),
            ("keep-alive", "5"),
            ("proxy-connection", "close"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "h2c"),
            ("te", "trailers, gzip"),
            ("host", "b.example"),
            ("host", ""),
            ("content-length", ""),
            ("content-length", "+1"),
            ("content-length", "1,1"),
            ("content-length", "18446744073709551616"),
            ("content-length", "1000000000000000000"),
            ("content-length", "0000000000000000001"),
        ] {
            assert!(check(&[&instead(name, value)]).is_err(), "{name:?} {value:?}");
        }
        assert!(check(&[GET, &[("content-length", "1"), ("content-length", "1")]]).is_err());
        assert!(check(&[GET, &[("host", "a.example"), ("host", "a.example")]]).is_err());
        assert!(check(&[&GET[..3], &[("a", "b")], &GET[3..]]).is_err());
        assert!(check(&[&[(":method", "CONNECT"), (":authority", "a:1"), (":path", "/")]]).is_err());
        assert!(check(&[&[(":method", "CONNECT"), ("host", "a:1")]]).is_err());
    }

    #[test]
    fn checks_trailers() {
        assert_eq!(check_trailers(&fields(&[&[("grpc-status", "0"), ("a", "")]])), Ok(()));
        for field in [(":path", "/"), ("A", "b"), ("a", "b\n"), ("content-length", "1"), ("host", "a"), ("transfer-encoding", "chunked")] {
            assert!(check_trailers(&fields(&[&[field]])).is_err(), "{field:?}");
        }
    }

    #[test]
    fn no_pseudo_fields_after_the_body() {
        assert_eq!(check_trailers(&fields(&[&[(":path", "/")]])), Err(Invalid("pseudo field after the body")));
    }
}
