/// Seconds since 1970, from the three forms of RFC 9110, section 5.6.7.
/// Only the obsolete two-digit year depends on the time of receipt (also in seconds).
pub fn parse(text: &[u8], now: u64) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?;
    let (day, month, year, time) = if let Some((weekday, rest)) = text.split_once(", ") {
        let (date, time) = rest.strip_suffix(" GMT")?.rsplit_once(' ')?;
        let (separator, width) = if DAYS.contains(&weekday) {
            (' ', 4)
        } else if LONG_DAYS.contains(&weekday) {
            ('-', 2)
        } else {
            return None;
        };
        let (day, rest) = date.split_once(separator)?;
        let (month, year) = rest.split_once(separator)?;
        if day.len() != 2 || year.len() != width {
            return None;
        }
        (day, month, year, time)
    } else {
        let (weekday, rest) = text.split_once(' ')?;
        let (month, rest) = rest.split_once(' ')?;
        let (day, rest) = rest.split_at_checked(2)?;
        let (time, year) = rest.strip_prefix(' ')?.split_once(' ')?;
        if !DAYS.contains(&weekday) || year.len() != 4 {
            return None;
        }
        (day.trim_start_matches(' '), month, year, time)
    };
    let month = MONTHS.iter().position(|name| *name == month)? as u64 + 1;
    let day = number(day, 31)?;
    let mut parts = time.split(':');
    let mut next = |most| number(parts.next().filter(|s| s.len() == 2)?, most);
    let (hour, minute, second) = (next(23)?, next(59)?, next(60)?);
    let seconds = hour * 3600 + minute * 60 + second;
    let short = year.len() == 2;
    let mut year = number(year, 9999)?;
    if short {
        // Use the latest such year at most 50 years ahead of receipt.
        year += 1900;
        while year < 9900 && days_since_1970(year + 50, month, day) * 86_400 + seconds <= now {
            year += 100;
        }
    }
    let last = match month {
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if day == 0 || day > last || parts.next().is_some() {
        return None;
    }
    if year < 1970 {
        return Some(0);
    }
    Some(days_since_1970(year, month, day) * 86_400 + seconds)
}

const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const LONG_DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn number(text: &str, most: u64) -> Option<u64> {
    if !text.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    text.parse().ok().filter(|number| *number <= most)
}

/// Years start in March here, so that the day a leap year adds is the last one. Before 1970: zero.
fn days_since_1970(year: u64, month: u64, day: u64) -> u64 {
    let year = if month > 2 { year } else { year.saturating_sub(1) };
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day;
    (365 * year + year / 4 - year / 100 + year / 400 + day_of_year).saturating_sub(719_469)
}

#[test]
fn reads_the_three_forms() {
    let parse = |text: &[u8]| parse(text, 1_800_000_000);
    let expected = Some(784_111_777);
    for text in ["Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
        assert_eq!(parse(text.as_bytes()), expected, "{text}");
    }
    assert_eq!(parse(b"Sunday, 06-Nov-72 08:49:37 GMT"), parse(b"Sun, 06 Nov 2072 08:49:37 GMT"));
    assert_eq!(parse(b"Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
    assert_eq!(parse(b"Tue, 29 Feb 2028 00:00:00 GMT"), Some(1_835_395_200));
    assert_eq!(parse(b"Fri, 01 Jan 1960 00:00:00 GMT"), Some(0));
    for text in [
        "Wed, 31 Apr 2030 00:00:00 GMT",
        "Sun,  6 Nov 1994 08:49:37 GMT",
        "Fri, 29 Feb 2030 00:00:00 GMT",
        "Sun, 00 Apr 2030 00:00:00 GMT",
        "Sun, 06 Nov 1994 08:49:37:01 GMT",
    ] {
        assert_eq!(parse(text.as_bytes()), None, "{text}");
    }
    for text in ["", "0", "-1", "Sun, 06 Nov 1994 24:49:37 GMT", "Sun, 06 Nov 1994 08:49 GMT", "Sun, 06 Now 1994 08:49:37 GMT"] {
        assert_eq!(parse(text.as_bytes()), None, "{text}");
    }
}
