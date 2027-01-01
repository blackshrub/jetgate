//! Turns texts in another encoding into UTF-8.
use super::fault;
use crate::{
    http,
    known::Known,
    part::{Part, Text},
    route,
};
use encoding_rs::{Decoder, Encoding, UTF_8};
use std::ops::Range;

/// What makes UTF-8 out of a text of this type. Nothing if it stays as it is.
pub fn decoder(known: &Known, kind: &[u8]) -> Option<Decoder> {
    let recode = known.area.settings.recode.as_ref().filter(|_| route::has_charset(kind))?;
    let stated = stated(kind).filter(|_| !recode.is_always).map(|place| &kind[place]);
    let name = stated.unwrap_or(recode.from.as_bytes());
    let Some(encoding) = Encoding::for_label_no_replacement(name) else {
        let line = format!(
            "A text states the encoding \"{}\", which jetgate does not know, and stays as it is. Correct that in the application, or write \
             \"charset utf-8 from {} always\"",
            String::from_utf8_lossy(name),
            recode.from
        );
        fault::say(line, known);
        return None;
    };
    (encoding != UTF_8).then(|| encoding.new_decoder())
}

/// The next part of a text in UTF-8. What it leaves unfinished waits in the decoder.
pub fn decode(decoder: &mut Decoder, part: Part, is_last: bool) -> Part {
    if part.is_ascii() && decoder.latin1_byte_compatible_up_to(&part) == Some(part.len()) {
        return part;
    }
    let most = decoder.max_utf8_buffer_length(part.len()).expect("a part is far smaller than the memory");
    let mut text = String::with_capacity(most);
    let _ = decoder.decode_to_string(&part, &mut text, is_last);
    Text::from(text.into_bytes()).into()
}

/// Where a type says how its text is written.
pub fn stated(kind: &[u8]) -> Option<Range<usize>> {
    let value = http::separate(kind, b';').skip(1).find_map(|part| {
        let at = part.iter().position(|&c| c == b'=')?;
        part[..at].trim_ascii().eq_ignore_ascii_case(b"charset").then(|| part[at + 1..].trim_ascii())
    })?;
    let value = value.strip_prefix(b"\"").and_then(|quoted| quoted.strip_suffix(b"\"")).unwrap_or(value);
    let start = value.as_ptr() as usize - kind.as_ptr() as usize;
    Some(start..start + value.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_is_the_same_wherever_it_is_cut() {
        let texts = [
            ("windows-1251", "Съешь ещё <b>этих</b> мягких булок"),
            ("koi8-r", "Съешь ещё <b>этих</b> мягких булок"),
            ("iso-8859-1", "Être à l'été, garçon"),
            ("shift_jis", "日本語のページ、ｱｲｳ and plain text"),
            ("euc-jp", "日本語のページ and plain text"),
            ("iso-2022-jp", "日本語 and plain 日本"),
            ("gbk", "简体中文网页 and plain text"),
            ("gb18030", "简体中文 𠀀 and plain text €"),
            ("big5", "繁體中文網頁 and plain text"),
            ("euc-kr", "한국어 페이지 and plain text"),
        ];
        let mut seed = 21u64;
        let mut below = |most: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % (most + 1)
        };
        for (name, text) in texts {
            let encoding = Encoding::for_label_no_replacement(name.as_bytes()).unwrap();
            let (bytes, _, is_wrong) = encoding.encode(text);
            assert!(!is_wrong, "{name}");
            for _ in 0..500 {
                let (mut decoder, mut left, mut out) = (encoding.new_decoder(), &bytes[..], Vec::new());
                while !left.is_empty() {
                    let (part, rest) = left.split_at(below(left.len().min(9)));
                    left = rest;
                    out.extend_from_slice(&decode(&mut decoder, Text::from(part.to_vec()).into(), left.is_empty()));
                }
                assert_eq!(String::from_utf8(out).unwrap(), text, "{name}");
            }
        }
    }

    #[test]
    fn half_a_letter_at_the_end_is_not_lost_in_silence() {
        let mut decoder = Encoding::for_label(b"shift_jis").unwrap().new_decoder();
        assert_eq!(&decode(&mut decoder, Text::from(b"a\x93".to_vec()).into(), false)[..], b"a");
        assert_eq!(&decode(&mut decoder, Text::new().into(), true)[..], "\u{fffd}".as_bytes());
    }

    #[test]
    fn every_name_that_a_configuration_may_have_is_known() {
        for name in config::encodings::NAMES.split(' ') {
            assert!(Encoding::for_label_no_replacement(name.as_bytes()).is_some(), "{name}");
        }
    }

    #[test]
    fn a_type_says_the_encoding_in_several_ways() {
        for kind in ["text/html; charset=koi8-r", "text/html;Charset=\"koi8-r\"; a=b", "text/html; charset=koi8-r ;a=b"] {
            assert_eq!(stated(kind.as_bytes()).map(|place| &kind[place]), Some("koi8-r"), "{kind}");
        }
        assert_eq!(stated(b"text/html"), None);
    }
}
