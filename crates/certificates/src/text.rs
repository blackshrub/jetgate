//! The small formats around certificates: base64, PEM and dates.

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for part in bytes.chunks(3) {
        let bits = part.iter().fold(0u32, |bits, byte| bits << 8 | u32::from(*byte)) << (8 * (3 - part.len()));
        for at in 0..=part.len() {
            out.push(char::from(LETTERS[(bits >> (18 - 6 * at)) as usize & 63]));
        }
    }
    out
}

/// The base64 that addresses and signed requests use, without `=` at the end.
pub fn base64url(bytes: &[u8]) -> String {
    encode(bytes).replace('+', "-").replace('/', "_")
}

/// The base64 of mails and passwords, filled up with `=`.
pub fn base64(bytes: &[u8]) -> String {
    let mut out = encode(bytes);
    out.extend(std::iter::repeat_n('=', (4 - out.len() % 4) % 4));
    out
}

/// Reads both kinds of base64. White space and `=` do not count.
pub fn from_base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut bits, mut count) = (0u32, 0);
    for byte in text.bytes().filter(|byte| !byte.is_ascii_whitespace() && *byte != b'=') {
        let byte = match byte {
            b'-' => b'+',
            b'_' => b'/',
            other => other,
        };
        bits = bits << 6 | LETTERS.iter().position(|letter| *letter == byte)? as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    (count < 6).then_some(out)
}

pub fn to_pem(label: &str, der: &[u8]) -> String {
    let mut text = encode(der);
    text.push_str(["", "", "==", "="][text.len() % 4]);
    let lines: Vec<_> = text.as_bytes().chunks(64).map(String::from_utf8_lossy).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// Every block of the text with this label, in order. `None` if one of them is broken or not finished.
pub fn from_pem(label: &str, text: &str) -> Option<Vec<Vec<u8>>> {
    let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
    text.split(&begin).skip(1).map(|block| from_base64(block.split_once(&end)?.0)).collect()
}

/// Seconds since 1970 of a date and a time of day.
fn seconds([year, month, day, hour, minute, second]: [i64; 6]) -> Option<u64> {
    let last = match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return None,
    };
    if year > 9999 || !(1..=last).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Years that begin in March have the leap day at their end.
    let (year, month) = if month < 3 { (year - 1, month + 9) } else { (year, month - 3) };
    let days = year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day - 719_469;
    u64::try_from(days * 86400 + hour * 3600 + minute * 60 + second).ok()
}

fn number(digits: &str) -> Option<i64> {
    if digits.bytes().all(|byte| byte.is_ascii_digit()) { digits.parse().ok() } else { None }
}

/// Reads `20261226143000Z`, the time of a certificate.
pub fn from_digits(text: &str) -> Option<u64> {
    let text = text.strip_suffix('Z').filter(|text| text.len() == 14)?;
    let part = |from: usize, to: usize| number(text.get(from..to)?);
    seconds([part(0, 4)?, part(4, 6)?, part(6, 8)?, part(8, 10)?, part(10, 12)?, part(12, 14)?])
}

/// Writes the time of a certificate.
pub fn to_digits(at: u64) -> String {
    let (days, rest) = ((at / 86400).min(2_932_896) + 719_468, at % 86400);
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next) = if month < 10 { (month + 3, 0) } else { (month - 9, 1) };
    let year = era * 400 + year + next;
    format!("{year:04}{month:02}{day:02}{:02}{:02}{:02}Z", rest / 3600, rest / 60 % 60, rest % 60)
}

/// Writes the day of a certificate for people, such as `2026-12-26`.
pub fn day(at: u64) -> String {
    let digits = to_digits(at);
    format!("{}-{}-{}", &digits[..4], &digits[4..6], &digits[6..8])
}

/// Reads `2026-12-26T14:30:00Z`, also with a fraction of a second or another time zone.
pub fn from_date(text: &str) -> Option<u64> {
    let (time, mut zone) = text.split_at_checked(19)?;
    let bytes = time.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || !matches!(bytes[10], b'T' | b't') || bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }
    let part = |from: usize, to: usize| number(time.get(from..to)?);
    let at = seconds([part(0, 4)?, part(5, 7)?, part(8, 10)?, part(11, 13)?, part(14, 16)?, part(17, 19)?])?;
    if let Some(fraction) = zone.strip_prefix('.') {
        zone = fraction.trim_start_matches(|letter: char| letter.is_ascii_digit());
        if zone.len() == fraction.len() {
            return None;
        }
    }
    if zone.eq_ignore_ascii_case("Z") {
        return Some(at);
    }
    let [sign @ (b'+' | b'-'), _, _, b':', _, _] = zone.as_bytes() else { return None };
    let hours = number(zone.get(1..3)?)?;
    let minutes = number(zone.get(4..)?)?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    let away = u64::try_from(hours * 3600 + minutes * 60).ok()?;
    if *sign == b'-' { at.checked_add(away) } else { at.checked_sub(away) }
}

/// Reads `Sun, 06 Nov 1994 08:49:37 GMT`, the date of an HTTP header. Its two old forms are not read.
pub fn from_http_date(text: &str) -> Option<u64> {
    let parts: Vec<&str> = text.split([' ', ':']).collect();
    let [_, day, month, year, hour, minute, second, "GMT"] = parts[..] else { return None };
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = months.iter().position(|name| *name == month)? as i64 + 1;
    seconds([number(year)?, month, number(day)?, number(hour)?, number(minute)?, number(second)?])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_goes_both_ways() {
        for (bytes, text) in [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"), ("~~?~", "fn4_fg")] {
            assert_eq!(base64url(bytes.as_bytes()), text);
            assert_eq!(from_base64(text).unwrap(), bytes.as_bytes());
        }
        assert_eq!(from_base64("fn4/\nfg==").unwrap(), b"~~?~");
        assert_eq!(from_base64("Zg!"), None);
        assert_eq!(from_base64("Zm9vY"), None);
    }

    #[test]
    fn pem_goes_both_ways() {
        for length in [0, 1, 47, 48, 49, 200] {
            let (one, two) = (vec![7; length], vec![9; length + 1]);
            let text = format!("# note\n{}{}", to_pem("CERTIFICATE", &one), to_pem("CERTIFICATE", &two));
            assert_eq!(from_pem("CERTIFICATE", &text).unwrap(), [one, two]);
            assert_eq!(from_pem("PRIVATE KEY", &text).unwrap(), Vec::<Vec<u8>>::new());
            assert_eq!(from_pem("CERTIFICATE", &text[..text.len() - 5]), None);
        }
    }

    #[test]
    fn dates_go_both_ways() {
        for (at, text) in [
            (0, "19700101000000Z"),
            (951_782_400, "20000229000000Z"),
            (1_798_295_400, "20261226143000Z"),
            (4_107_542_399, "21000228235959Z"),
        ] {
            assert_eq!(to_digits(at), text);
            assert_eq!(from_digits(text), Some(at));
        }
        for day in 0..60_000 {
            assert_eq!(from_digits(&to_digits(day * 86400 + 5)), Some(day * 86400 + 5));
        }
        assert_eq!(from_date("2000-02-29t00:00:00z"), Some(951_782_400));
        for date in ["2026-12-26T14:30:00Z", "2026-12-26T14:30:00.123456789Z", "2026-12-26T16:30:00+02:00", "2026-12-26T09:00:00-05:30"] {
            assert_eq!(from_date(date), Some(1_798_295_400), "{date}");
        }
        for wrong in [
            "",
            "2026-12-26",
            "2026-13-26T14:30:00Z",
            "2100-02-29T00:00:00Z",
            "2026-12-26T14:30:00+01:60",
            "2026-12-26T14:30:00-24:00",
            "2026-12-26T14:30:00?01:00",
            "2026-12-26T14:30:00.Z",
            "2026-12-26T14:30:00.1.2Z",
            "2026-12-26-14:30:00Z",
            "2026-12-26T14:30:00",
            "2026-12-26T14:30:00+",
            "2026-12-26T14:30:00é",
            "+026-12-26T14:30:00Z",
        ] {
            assert_eq!(from_date(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn dates_of_headers_are_read() {
        for (text, at) in [
            ("Thu, 01 Jan 1970 00:00:00 GMT", 0),
            ("Sun, 06 Nov 1994 08:49:37 GMT", 784_111_777),
            ("Sat, 26 Dec 2026 14:30:00 GMT", 1_798_295_400),
            ("Fri, 31 Dec 9999 23:59:59 GMT", 253_402_300_799),
        ] {
            assert_eq!(from_http_date(text), Some(at), "{text}");
        }
        for wrong in [
            "",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37",
            "Sun, 06 Nov 1994 08:49:37 WIB",
            "Sun, 06 nov 1994 08:49:37 GMT",
            "Sun, 06 Nov 1994 24:49:37 GMT",
            "Thu, 31 Nov 1994 08:49:37 GMT",
            "Sun, 06 Nov -994 08:49:37 GMT",
            "Sun, 06 Nov 1994 08::37 GMT",
            "Sun, 06 Nov 9223372036854775807 08:49:37 GMT",
        ] {
            assert_eq!(from_http_date(wrong), None, "{wrong}");
        }
    }
}
