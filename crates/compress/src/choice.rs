//! Which coding a visitor gets.
use crate::Coding;

/// Some of the codings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Codings(u8);

impl Codings {
    pub const NONE: Self = Self(0);

    pub fn with(self, coding: Coding) -> Self {
        Self(self.0 | 1 << coding as u8)
    }

    pub fn has(self, coding: Coding) -> bool {
        self.0 & 1 << coding as u8 != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The one that takes the least time.
    pub fn quickest(self) -> Option<Coding> {
        Coding::ALL.into_iter().find(|&coding| self.has(coding))
    }

    /// Below eight.
    pub fn number(self) -> usize {
        self.0.into()
    }
}

/// Those of the offered codings that a visitor wants most, by what `Accept-Encoding` says. None if a text should stay as it is.
pub fn wanted<'a>(accept: impl Iterator<Item = &'a [u8]>, offered: Codings) -> Codings {
    let mut accept = accept.peekable();
    if accept.peek().is_none() {
        return Codings::NONE;
    }
    let (mut named, mut any, mut plain) = ([None; Coding::ALL.len()], None, None);
    for item in accept.flat_map(|list| list.split(|&c| c == b',')) {
        let mut parts = item.split(|&c| c == b';');
        let name = parts.next().unwrap_or_default().trim_ascii();
        let quality = parts.find_map(|part| quality(part.trim_ascii())).unwrap_or(1000);
        let place = match name {
            b"*" => &mut any,
            name if name.eq_ignore_ascii_case(b"identity") => &mut plain,
            name => match Coding::ALL.into_iter().find(|coding| coding.is_called(name)) {
                Some(coding) => &mut named[coding as usize],
                None => continue,
            },
        };
        *place = (*place).max(Some(quality));
    }
    // Whoever names a coding can read it, and wants it unless the plain text is said to be better.
    let (mut best, mut codings) = (plain.unwrap_or(0).max(1), Codings::NONE);
    for coding in Coding::ALL.into_iter().filter(|&coding| offered.has(coding)) {
        let quality = named[coding as usize].or(any).unwrap_or(0);
        if quality > best {
            (best, codings) = (quality, Codings::NONE);
        }
        if quality == best {
            codings = codings.with(coding);
        }
    }
    codings
}

/// Reads `q=0.8` in thousandths. What cannot be read is not wanted.
pub fn quality(part: &[u8]) -> Option<u16> {
    let [b'q' | b'Q', rest @ ..] = part else { return None };
    let value = rest.trim_ascii_start().strip_prefix(b"=")?.trim_ascii_start();
    let digit = |at: usize| value.get(at).map_or(Some(0), |c| c.is_ascii_digit().then(|| u16::from(c - b'0')));
    let is_split = value.get(1).is_none_or(|&c| c == b'.');
    let read = || Some(digit(0)? * 1000 + digit(2)? * 100 + digit(3)? * 10 + digit(4)?);
    Some(read().filter(|&quality| is_split && (1..=5).contains(&value.len()) && quality <= 1000).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: Codings = Codings(7);

    fn names(accept: &[&str], offered: Codings) -> String {
        let wanted = wanted(accept.iter().map(|list| list.as_bytes()), offered);
        Coding::ALL.into_iter().filter(|&coding| wanted.has(coding)).map(Coding::name).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn visitors_get_what_they_want_most() {
        for (accept, expected) in [
            ("gzip, deflate, br, zstd", "zstd br gzip"),
            ("gzip, deflate, br", "br gzip"),
            ("gzip", "gzip"),
            ("GZIP ; Q=0.5 , Br;q=0.4", "gzip"),
            ("zstd;q=0.9, gzip;q=1.0", "gzip"),
            ("x-gzip", "gzip"),
            ("*", "zstd br gzip"),
            ("*;q=0.1, br", "br"),
            ("zstd;q=0, *", "br gzip"),
            ("identity;q=1, *;q=0", ""),
            ("identity;q=0.5, gzip;q=0.5", "gzip"),
            ("identity, gzip;q=0.5", ""),
            ("identity;q=0, gzip;q=0.1", "gzip"),
            ("identity", ""),
            ("", ""),
            ("gzip;q=0", ""),
            ("gzip;q=0.000", ""),
            ("gzip;q=0.001", "gzip"),
            ("gzip;q=2, br;q=0.1", "br"),
            ("gzip;q=1.0001, br;q=0.1", "br"),
            ("gzip;q=0.999x, br;q=0.1", "br"),
            ("gzip;q=, br;q=x", ""),
            ("gzipp, brr", ""),
            ("deflate, gzip;level=1;q=0.3", "gzip"),
        ] {
            assert_eq!(names(&[accept], ALL), expected, "{accept}");
        }
        assert_eq!(names(&[], ALL), "");
        assert_eq!(names(&["gzip", "br"], ALL), "br gzip");
        assert_eq!(names(&["gzip, br, zstd"], Codings::NONE.with(Coding::Gzip)), "gzip");
        assert_eq!(names(&["gzip, br, zstd"], Codings::NONE), "");
        assert_eq!(ALL.quickest(), Some(Coding::Zstd));
        assert_eq!(Codings::NONE.quickest(), None);
    }
}
