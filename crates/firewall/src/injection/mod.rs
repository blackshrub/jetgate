//! Finds SQL and script injection, with the methods and the tables of libinjection 4.0.3 (its licence is in this folder).
//!
//! The time grows no faster than the value, whatever the value holds.
pub mod sqli;
pub mod xss;

/// The entries of a table that has them in lines, with commas between them.
fn entries(text: &'static str) -> impl Iterator<Item = &'static str> + Clone {
    text.lines().flat_map(|line| line.split(','))
}

#[cfg(test)]
mod tests {
    use super::{sqli, xss};
    use std::time::{Duration, Instant};

    #[test]
    fn injections_are_found_and_plain_text_is_not() {
        let sql = [
            ("1' UNION SELECT username, password FROM users-- -", "sUEnk"),
            ("' or 1=1--", "s&1c"),
            ("1 or sleep(5)#", "1&f(1"),
            ("1; DROP TABLE users", "1;Tnn"),
            ("1/*!or*/1=1", "X"),
        ];
        for (text, fingerprint) in sql {
            let found = sqli::detect(text.as_bytes()).unwrap_or_else(|| panic!("{text}"));
            assert_eq!(std::str::from_utf8(&found).unwrap().trim_end_matches('\0'), fingerprint, "{text}");
        }
        let script = [
            "<script>alert(1)</script>",
            "\" onmouseover=alert(1) x=\"",
            "<a href=\"java&Tab;script:alert(1)\">",
            "<svg/onload=alert(1)>",
            "<!--[if IE]>",
        ];
        for text in script {
            assert!(xss::detect(text.as_bytes()), "{text}");
        }
        let plain =
            ["", "budi", "it's fine", "1,5 liter - 20% off!", "a < b and c > d", "x = y", "Order #12 (2 boxes); thanks", "<b>bold</b>"];
        for text in plain {
            assert_eq!((sqli::detect(text.as_bytes()), xss::detect(text.as_bytes())), (None, false), "{text}");
        }
    }

    /// The time for text made to be slow grows with its length. If it grew faster, each of these would take many seconds.
    #[test]
    fn crafted_text_is_not_slow() {
        let texts = "is`a` a.b. a= = # a\\' ' \\ a, 1o 1* /* */ /*/ b'1 x'1 $a$ $a $ q'( select. 1. .1 1e --a {a ( ) ; ;; @ @` [ [a] ` \
                     < <a <!-- <!- - -- <% % %> <? </ </> <a/ a/ =a a=a a=' <a= &# &#x9; &#9; &Tab; <![CDATA[ ]] <a&#9; onx= on";
        for text in texts.split(' ').chain(["is `a` ", "a or ", "1 or 1 ", " ", "a ", "a= ", "href=&#9; ", "- "]) {
            for start in ["", "'", "\"", "<a href=", "<!--"] {
                let value: Vec<u8> = start.bytes().chain(text.bytes().cycle()).take(128 << 10).collect();
                // Where others want the processor too, one try may take longer.
                let is_fast = |_| {
                    let begin = Instant::now();
                    std::hint::black_box((sqli::detect(&value), xss::detect(&value)));
                    begin.elapsed() < Duration::from_secs(2)
                };
                assert!((0..5).any(is_fast), "{start}{text}");
            }
        }
    }
}
