//! The name of an account as a form sends it. Applications take many spellings for the same account, and a limit must count all of them as
//! one: whoever guesses passwords would write the name in another way each time.
use std::borrow::Cow;
use unicode_normalization::UnicodeNormalization;

/// What is left of a name once all that an application may pass over is gone: capital letters, accents, spaces, signs that nobody sees, and
/// what WordPress takes out (tags, `%41`, `&amp;`). Two accounts that look the same afterwards share their count.
pub fn same(name: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(name);
    let text = without(&text, '<', |rest| Some(rest.find('>').map_or(rest.len(), |end| end + 1)));
    let text = without(&text, '%', |rest| rest.as_bytes().get(1..3).filter(|two| two.iter().all(u8::is_ascii_hexdigit)).map(|_| 3));
    // After the last `;` no `&` begins an entity. Looking for its end there would take each of them through all of the rest.
    let (closed, open) = text.split_at(text.rfind(';').map_or(0, |at| at + 1));
    let text = without(closed, '&', |rest| rest[1..].char_indices().skip(1).find(|(_, c)| *c == ';').map(|(at, _)| at + 2)) + open;
    let kept = text.nfkd().flat_map(char::to_lowercase).nfkd().filter(|c| c.is_alphanumeric() || c.is_ascii_graphic());
    let kept: String = kept.collect();
    // Of a name that has nothing else, all counts.
    if kept.is_empty() { name.trim_ascii().to_vec() } else { kept.into_bytes() }
}

/// Takes out what begins with this sign, as often as `length` says how much of it that is.
fn without(text: &str, sign: char, length: impl Fn(&str) -> Option<usize>) -> Cow<'_, str> {
    if !text.contains(sign) {
        return text.into();
    }
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some(at) = rest.find(sign) {
        out.push_str(&rest[..at]);
        let gone = length(&rest[at..]);
        if gone.is_none() {
            out.push(sign);
        }
        rest = &rest[at + gone.unwrap_or(sign.len_utf8())..];
    }
    out.push_str(rest);
    out.into()
}

/// Every value that an application may read from this field as the one that somebody means. Some take `;` for the end of a field.
pub fn meant<'a>(name: &[u8], value: &'a [u8], wanted: &str) -> Vec<&'a [u8]> {
    let mut all = Vec::new();
    let mut pieces = value.split(|&byte| byte == b';');
    let first = pieces.next().unwrap_or_default();
    if is_field(name, wanted) || name.rsplit(|&byte| byte == b';').next().is_some_and(|last| is_field(last, wanted)) {
        all.push(value);
        if first.len() < value.len() {
            all.push(first);
        }
    }
    let others = pieces.filter_map(|piece| piece.iter().position(|&byte| byte == b'=').map(|end| (&piece[..end], &piece[end + 1..])));
    all.extend(others.filter(|(name, _)| is_field(name, wanted)).map(|(_, value)| value));
    all
}

/// Whether a field of a request is the one that somebody means. PHP writes `user.name` and `user[name` as `user_name` and passes over spaces
/// before it and all after a zero. Others take `Name` for `name`, and a list with one name for the name.
fn is_field(name: &[u8], wanted: &str) -> bool {
    fn letters(name: &[u8]) -> impl Iterator<Item = u8> {
        let name = name.trim_ascii_start().split(|&byte| byte == 0).next().unwrap_or_default();
        name.iter().filter(|&&byte| byte != b']').map(|byte| match byte {
            b'.' | b'[' | b' ' => b'_',
            other => other.to_ascii_lowercase(),
        })
    }
    let is = |name: &[u8]| letters(name).eq(letters(wanted.as_bytes()));
    let is = |name: &[u8]| is(name) || is(without_places(name));
    is(name) || name.strip_prefix(b"json.").is_some_and(is)
}

/// The name of a list, without the places in it: `log` for `log[]`, `log[0]` and `log.array_0`.
fn without_places(mut name: &[u8]) -> &[u8] {
    fn end(name: &[u8]) -> Option<&[u8]> {
        let digits = |name: &[u8]| name.iter().rev().take_while(|byte| byte.is_ascii_digit()).count();
        if let Some(name) = name.strip_suffix(b"]") {
            return name[..name.len() - digits(name)].strip_suffix(b"[");
        }
        name[..name.len() - digits(name)].strip_suffix(b".array_")
    }
    while let Some(shorter) = end(name) {
        name = shorter;
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_of_one_account_count_as_one() {
        let all = [
            "admin",
            "ADMIN",
            " admin ",
            "ádmin",
            "a\u{301}dmin",
            "ad\u{200b}min",
            "ａｄｍｉｎ",
            "ad min",
            "<x1>admin",
            "ad<br>min",
            "admin<x",
            "%00admin",
            "ad&nbsp;min",
            "admin\0",
            "𝐚dmin",
            "ⓐdmin",
            "ADMİN",
        ];
        for name in all {
            assert_eq!(String::from_utf8_lossy(&same(name.as_bytes())), "admin", "{name:?}");
        }
    }

    #[test]
    fn other_accounts_keep_a_count_of_their_own() {
        let all = ["admin", "admin2", "anna@example.org", "anna@example.com", "李雷", "王芳", "a%b", "a&b", "<x>", "100%"];
        let keys: std::collections::HashSet<_> = all.iter().map(|name| same(name.as_bytes())).collect();
        assert_eq!(keys.len(), all.len());
        assert_eq!((same(b"  "), same(b"")), (vec![], vec![]));
    }

    #[test]
    fn a_long_name_takes_no_longer_for_its_length() {
        const LENGTH: usize = 1 << 20;
        // If each sign led through all of the rest, one of these names would take minutes.
        for piece in ["&", "&;", "&a;", ";&", "<", "%", "%4", "\u{301}", ";log="] {
            let name = piece.repeat(LENGTH / piece.len());
            assert!(same(name.as_bytes()).len() <= LENGTH && !meant(b"log", name.as_bytes(), "log").is_empty(), "{piece:?}");
        }
        assert_eq!(same(b"ad&nbsp;min&&x"), b"admin&&x");
    }

    #[test]
    fn a_field_is_found_in_every_spelling() {
        for name in ["user.name", "User_Name", "user[name]", "user[name", " user name", "user_name\0x", "json.user.name"] {
            assert!(is_field(name.as_bytes(), "user.name") && is_field(name.as_bytes(), "user_name"), "{name:?}");
        }
        for name in ["log[]", "log[0]", "Log[12][3]", "json.log.array_0", "json.log.array_1.array_0", "log"] {
            assert!(is_field(name.as_bytes(), "log"), "{name:?}");
        }
        for name in ["log_0", "log0", "log[a]", "json.array_0", "[0]", "]"] {
            assert!(!is_field(name.as_bytes(), "log"), "{name:?}");
        }
        assert!(!is_field(b"username", "user.name") && !is_field(b"json", "user") && !is_field(b"user.name.first", "user.name"));
    }

    #[test]
    fn a_field_may_end_at_a_semicolon() {
        let all = |name: &str, value: &'static str| -> Vec<_> {
            meant(name.as_bytes(), value.as_bytes(), "log").into_iter().map(|value| std::str::from_utf8(value).unwrap()).collect()
        };
        assert_eq!(all("log", "admin"), ["admin"]);
        assert_eq!(all("log", "admin;x=1"), ["admin;x=1", "admin"]);
        assert_eq!(all("x", "1;log=admin;y=2;log[]=anna"), ["admin", "anna"]);
        assert_eq!(all("x;log", "admin"), ["admin"]);
        assert!(all("x", "1;blog=admin;log").is_empty() && all("x", "log=admin").is_empty());
    }
}
