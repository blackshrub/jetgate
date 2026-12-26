//! Header fields, and the rules that the requests of HTTP/2 and HTTP/3 have in common.

/// Header fields in one piece of memory, in the order they came. Whoever fills it limits the size.
#[derive(Clone, Debug, Default)]
pub struct Fields {
    /// Names and values, one field after the other.
    pub(crate) text: Vec<u8>,
    pub(crate) sizes: Vec<Size>,
}

/// How long a field is. It starts where the one before it ends, so a row of fields can be copied as it is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Size {
    pub name: u32,
    pub value: u32,
    /// The entry in the tables of a decoder that the field came from, or 0.
    pub entry: u32,
    /// The field passed `check_field` before.
    pub checked: bool,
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
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        self.add(name, value, 0, false);
    }

    /// `checked` spares a field that passed `check_field` before from the same check in `check_request`.
    pub(crate) fn add(&mut self, name: &[u8], value: &[u8], entry: u32, checked: bool) {
        self.text.extend_from_slice(name);
        self.text.extend_from_slice(value);
        self.sizes.push(Size { name: name.len() as u32, value: value.len() as u32, entry, checked });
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
        self.sizes.push(Size { name: name.len() as u32, value: (both - name.len()) as u32, entry: 0, checked: false });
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
    let (mut length, mut cookies, mut first_cookie, mut regular) = (None, 0, 0, false);
    for (i, ((name, value), size)) in fields.iter().zip(&fields.sizes).enumerate() {
        if !size.checked {
            check_field(name, value)?;
        }
        if let [b':', pseudo @ ..] = name {
            let place = match pseudo {
                b"method" => &mut method,
                b"scheme" => &mut scheme,
                b"authority" => &mut authority,
                b"path" => &mut path,
                b"protocol" if extended_connect => &mut protocol,
                _ => return Err(Invalid("unknown pseudo field")),
            };
            if regular {
                return Err(Invalid("pseudo field after other fields"));
            }
            if place.replace(value).is_some() {
                return Err(Invalid("pseudo field twice"));
            }
            continue;
        }
        regular = true;
        let twice = match name {
            b"host" => host.replace(value).is_some(),
            b"content-length" => length.replace(number(value).ok_or(Invalid("wrong content-length"))?).is_some(),
            b"cookie" => {
                first_cookie = if cookies == 0 { i } else { first_cookie };
                cookies += 1;
                false
            }
            _ => false,
        };
        if twice {
            return Err(Invalid("host or content-length twice"));
        }
    }

    let method: &[u8] = method.ok_or(Invalid("no :method"))?;
    if !method.iter().all(|&c| NAME[usize::from(c)] || c.is_ascii_uppercase()) {
        return Err(Invalid("wrong :method"));
    }
    if method == b"CONNECT" && protocol.is_none() {
        if scheme.is_some() || path.is_some() || authority.is_none() {
            return Err(Invalid("CONNECT goes with :authority only"));
        }
    } else {
        let (Some(scheme), Some(path)) = (scheme, path) else { return Err(Invalid("no :scheme or no :path")) };
        if method != b"CONNECT" && protocol.is_some() {
            return Err(Invalid(":protocol without CONNECT"));
        }
        if !scheme.iter().all(|c| c.is_ascii_alphanumeric() || b"+-.".contains(c)) {
            return Err(Invalid("wrong :scheme"));
        }
        let of_server = method == b"OPTIONS" && path == b"*";
        if !(path[0] == b'/' || of_server) || path.contains(&b'#') {
            return Err(Invalid("wrong :path"));
        }
    }
    if let (Some(authority), Some(host)) = (authority, host)
        && !authority.eq_ignore_ascii_case(host)
    {
        return Err(Invalid("host is not :authority"));
    }
    let authority = authority.or(host).ok_or(Invalid("no :authority"))?;
    if authority.is_empty() || !authority.iter().all(|&c| c.is_ascii_graphic() && c != b'@') {
        return Err(Invalid("wrong :authority"));
    }

    // Browsers send every cookie on its own, because that is shorter with HPACK. Applications expect one field.
    if cookies > 1 {
        fields.join(first_cookie, b"cookie", b"; ");
    }
    Ok(length)
}

/// Checks the fields after a body.
pub fn check_trailers(fields: &Fields) -> Result<(), Invalid> {
    fields.iter().try_for_each(|(name, value)| match name {
        [b':', ..] => Err(Invalid("pseudo field after the body")),
        // An application that takes them for headers would see another request.
        b"content-length" | b"host" => Err(Invalid("host or content-length after the body")),
        _ => check_field(name, value),
    })
}

/// The rules for a field on its own. What passes once always passes, so a table can remember it.
pub(crate) fn check_field(name: &[u8], value: &[u8]) -> Result<(), Invalid> {
    // Neither in names nor in values, except for the tab.
    let control = |found, &c: &u8| found | ((c < 0x20) & (c != b'\t')) | (c == 0x7f);
    if value.iter().fold(name.iter().fold(false, control), control) {
        return Err(Invalid("control character"));
    }
    if name.starts_with(b":") {
        let good = !value.is_empty() && value.iter().all(u8::is_ascii_graphic);
        return if good { Ok(()) } else { Err(Invalid("wrong value of a pseudo field")) };
    }
    if name.is_empty() || !name.iter().all(|&c| NAME[usize::from(c)]) {
        return Err(Invalid("wrong field name"));
    }
    if matches!(value, [b' ' | b'\t', ..] | [.., b' ' | b'\t']) {
        return Err(Invalid("space around a value"));
    }
    match name {
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => Err(Invalid("field of HTTP/1.1")),
        b"te" if value != b"trailers" => Err(Invalid("te other than trailers")),
        _ => Ok(()),
    }
}

/// Only digits: others read a sign or a space in their own way.
fn number(text: &[u8]) -> Option<u64> {
    let digit = |c: &u8| c.is_ascii_digit().then(|| u64::from(c - b'0'));
    text.iter().try_fold(0u64, |number, c| number.checked_mul(10)?.checked_add(digit(c)?)).filter(|_| !text.is_empty())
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
        assert_eq!(check(&[GET, &[("content-length", "18446744073709551615"), ("te", "trailers")]]), Ok(Some(u64::MAX)));
        assert_eq!(check(&[GET, &[("host", "A.example"), ("x", "a\tb \u{e4}"), ("y", "")]]), Ok(None));
        assert_eq!(check(&[&[(":method", "GET"), (":scheme", "https"), (":path", "/"), ("host", "a.example")]]), Ok(None));
        assert_eq!(check(&[&[(":method", "OPTIONS"), (":scheme", "https"), (":path", "*"), (":authority", "a")]]), Ok(None));
        assert_eq!(check(&[&[(":method", "CONNECT"), (":authority", "a.example:443")]]), Ok(None));
        assert_eq!(check(&[CHAT]), Ok(None));
    }

    #[test]
    fn refuses_bad_requests() {
        assert!(check_request(&mut fields(&[CHAT]), false).is_err());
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
