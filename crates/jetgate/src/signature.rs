//! Links that are only good with the right signature.
use aws_lc_rs::{constant_time::verify_slices_are_equal, digest};
use firewall::transform::md5;

/// Whether this is the signature of a text, in base64 of both kinds or in hexadecimal digits.
pub fn is_right(signature: &[u8], text: &[u8], is_md5: bool) -> bool {
    let is = |right: &[u8]| read(signature, right.len()).is_some_and(|given| verify_slices_are_equal(&given, right).is_ok());
    if is_md5 { is(&md5(text)) } else { is(digest::digest(&digest::SHA256, text).as_ref()) }
}

/// The bytes of a signature that has to be this long.
fn read(signature: &[u8], length: usize) -> Option<Vec<u8>> {
    // Links have other signs in place of some of base64.
    let text = std::str::from_utf8(signature).ok()?.replace("%2B", "+").replace("%2F", "/").replace("%3D", "=");
    if text.len() != 2 * length {
        return certificates::from_base64(&text.replace("%2b", "+").replace("%2f", "/").replace("%3d", "="));
    }
    let digit = |c: u8| char::from(c).to_digit(16);
    text.as_bytes().chunks(2).map(|pair| Some((digit(pair[0])? * 16 + digit(pair[1])?) as u8)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made with: printf '1700000000/a.pdf my-secret' | openssl md5 -binary | base64
    const MD5: [&str; 5] = [
        "6ARYfhndi7Ji5SaK8/jyDw==",
        "6ARYfhndi7Ji5SaK8_jyDw",
        "6ARYfhndi7Ji5SaK8%2FjyDw%3D%3D",
        "e804587e19dd8bb262e5268af3f8f20f",
        "E804587E19DD8BB262E5268AF3F8F20F",
    ];
    const SHA256: [&str; 4] = [
        "rgg2YFfIMO1DJaBj9ufRHXtBCF7BcAkes/I7iMpm0DI=",
        "rgg2YFfIMO1DJaBj9ufRHXtBCF7BcAkes_I7iMpm0DI",
        "rgg2YFfIMO1DJaBj9ufRHXtBCF7BcAkes%2fI7iMpm0DI%3d",
        "ae08366057c830ed4325a063f6e7d11d7b41085ec170091eb3f23b88ca66d032",
    ];

    #[test]
    fn a_signature_may_come_in_every_usual_form() {
        let text = b"1700000000/a.pdf my-secret";
        for (signature, is_md5) in MD5.iter().map(|one| (one, true)).chain(SHA256.iter().map(|one| (one, false))) {
            assert!(is_right(signature.as_bytes(), text, is_md5), "{signature}");
            assert!(!is_right(signature.as_bytes(), b"1700000001/a.pdf my-secret", is_md5), "{signature}");
            assert!(!is_right(signature.as_bytes(), text, !is_md5), "{signature}");
            assert!(!is_right(&signature.as_bytes()[1..], text, is_md5), "{signature}");
        }
        for wrong in ["", "=", "x", "é", "%", "%2", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"] {
            assert!(!is_right(wrong.as_bytes(), text, true) && !is_right(wrong.as_bytes(), text, false), "{wrong}");
        }
    }
}
