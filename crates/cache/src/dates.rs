/// Seconds since 1970, from the three forms of RFC 9110, section 5.6.7.
pub fn parse(text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?;
    let parts: Vec<&str> = text.split([' ', ',', '-']).filter(|part| !part.is_empty()).take(7).collect();
    let (day, month, year, time) = match parts[..] {
        [_, day, month, year, time, "GMT"] => (day, month, year, time),
        [_, month, day, time, year] => (day, month, year, time),
        _ => return None,
    };
    let month = MONTHS.iter().position(|name| *name == month)? as u64 + 1;
    let year = match number(year, 9999)? {
        short @ 0..70 => short + 2000,
        short @ 70..100 => short + 1900,
        year => year,
    };
    let mut time = time.split(':');
    let mut next = |most| number(time.next()?, most);
    let (hour, minute, second) = (next(23)?, next(59)?, next(60)?);
    let days = days_since_1970(year, month, number(day, 31)?);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

fn number(text: &str, most: u64) -> Option<u64> {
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
    let expected = Some(784_111_777);
    for text in ["Sun, 06 Nov 1994 08:49:37 GMT", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun Nov  6 08:49:37 1994"] {
        assert_eq!(parse(text.as_bytes()), expected, "{text}");
    }
    assert_eq!(parse(b"Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
    assert_eq!(parse(b"Tue, 29 Feb 2028 00:00:00 GMT"), Some(1_835_395_200));
    assert_eq!(parse(b"Fri, 01 Jan 1960 00:00:00 GMT"), Some(0));
    for text in ["", "0", "-1", "Sun, 06 Nov 1994 24:49:37 GMT", "Sun, 06 Nov 1994 08:49 GMT", "Sun, 06 Now 1994 08:49:37 GMT"] {
        assert_eq!(parse(text.as_bytes()), None, "{text}");
    }
}
