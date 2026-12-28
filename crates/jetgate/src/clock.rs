//! What time it is, and how dates are written.
use crate::runtime::here;
use std::{
    cell::RefCell,
    io::Write,
    mem,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Thousandths of a second from some moment on.
pub fn now() -> u64 {
    let now = read(libc::CLOCK_MONOTONIC_COARSE);
    now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
}

/// Thousandths of a second since 1970.
pub fn since_1970() -> u64 {
    let now = read(libc::CLOCK_REALTIME);
    now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
}

/// How long the machine has been running, without the time that it was asleep.
pub fn uptime() -> Duration {
    let now = read(libc::CLOCK_MONOTONIC);
    Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

fn read(which: libc::clockid_t) -> libc::timespec {
    // SAFETY: all zeros is a time, and the kernel writes into nothing else.
    unsafe {
        let mut time = mem::zeroed();
        libc::clock_gettime(which, &mut time);
        time
    }
}

/// The year, the month from 0, and the day from 1, of a day since 1970.
fn civil(days: i64) -> (i64, usize, i64) {
    // Counted from March on, the leap day is the last of the year.
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day = days.rem_euclid(146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let month_from_january = (month + 2) % 12;
    (year + era * 400 + i64::from(month_from_january < 2), month_from_january as usize, day - (153 * month + 2) / 5 + 1)
}

/// The date as HTTP writes it, from the seconds since 1970.
pub fn date(seconds: u64) -> String {
    let (day, second) = ((seconds / 86_400) as i64, seconds % 86_400);
    let (year, month, date) = civil(day);
    let weekday = DAYS[(day % 7) as usize];
    format!("{weekday}, {date:02} {} {year} {:02}:{:02}:{:02} GMT", MONTHS[month], second / 3600, second / 60 % 60, second % 60)
}

/// A moment in thousandths of a second since 1970, as programs read it: 2026-12-28T03:00:00.123Z
pub fn iso(time: u64) -> String {
    let (seconds, rest) = (time / 1000, time % 1000);
    let ((year, month, date), second) = (civil((seconds / 86_400) as i64), seconds % 86_400);
    format!("{year}-{:02}-{date:02}T{:02}:{:02}:{:02}.{rest:03}Z", month + 1, second / 3600, second / 60 % 60, second % 60)
}

/// Reads a date in the form that `date` writes.
pub fn read_date(text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?;
    let mut words = text.split_once(", ")?.1.split(' ');
    let day: i64 = words.next()?.parse().ok()?;
    let month = words.next()?;
    let month = MONTHS.iter().position(|name| *name == month)? as i64;
    let year: i64 = words.next()?.parse().ok()?;
    let mut time = words.next()?.split(':').map(|part| part.parse::<i64>().ok());
    let (hour, minute, second) = (time.next()??, time.next()??, time.next()??);
    let is_real = (1970..=9999).contains(&year) && (1..=31).contains(&day) && hour < 24 && minute < 60 && second < 61;
    if !is_real || words.next() != Some("GMT") {
        return None;
    }
    let (year, month) = if month < 2 { (year - 1, month + 10) } else { (year, month - 2) };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let days = era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + (153 * month + 2) / 5 + day - 1 - 719_468;
    u64::try_from(days * 86_400 + hour * 3600 + minute * 60 + second).ok()
}

fn local_time(second: u64) -> libc::tm {
    // SAFETY: both are kept until the call is over, and all zeros is a time.
    unsafe {
        let mut time: libc::tm = mem::zeroed();
        libc::localtime_r(&(second as _), &mut time);
        time
    }
}

/// Writes a time as a page wants it, with signs such as `%d` that stand for its parts. What nobody knows stays as it is.
pub fn written(format: &str, second: u64, is_local: bool) -> Vec<u8> {
    const LONG_DAYS: [&str; 7] = ["Thursday", "Friday", "Saturday", "Sunday", "Monday", "Tuesday", "Wednesday"];
    const LONG_MONTHS: [&str; 12] =
        ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    let offset = if is_local { local_offset(second) } else { 0 };
    let here = second.saturating_add_signed(offset);
    let (days, rest) = ((here / 86_400) as i64, here % 86_400);
    let ((year, month, date), long_day) = (civil(days), LONG_DAYS[(days % 7) as usize]);
    let (hour, minute, rest, short) = (rest / 3600, rest / 60 % 60, rest % 60, year % 100);
    let (twelve, half) = ((hour + 11) % 12 + 1, if hour < 12 { "AM" } else { "PM" });
    // January and February come before the leap day.
    let is_leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let of_year = (367 * (month as i64 + 1) - 362) / 12 + date - if month < 2 { 0 } else { 2 - i64::from(is_leap) };
    let zone = format!("{}{:02}{:02}", if offset < 0 { '-' } else { '+' }, offset.abs() / 3600, offset.abs() / 60 % 60);
    let number = month + 1;
    let (mut out, mut parts) = (Vec::new(), format.split('%'));
    out.extend_from_slice(parts.next().unwrap_or_default().as_bytes());
    while let Some(part) = parts.next() {
        let mut signs = part.chars();
        let _ = match signs.next() {
            Some('a') => write!(out, "{}", &long_day[..3]),
            Some('A') => write!(out, "{long_day}"),
            Some('b' | 'h') => write!(out, "{}", MONTHS[month]),
            Some('B') => write!(out, "{}", LONG_MONTHS[month]),
            Some('d') => write!(out, "{date:02}"),
            Some('D') => write!(out, "{number:02}/{date:02}/{short:02}"),
            Some('e') => write!(out, "{date:2}"),
            Some('F') => write!(out, "{year}-{number:02}-{date:02}"),
            Some('H') => write!(out, "{hour:02}"),
            Some('I') => write!(out, "{twelve:02}"),
            Some('j') => write!(out, "{of_year:03}"),
            Some('m') => write!(out, "{number:02}"),
            Some('M') => write!(out, "{minute:02}"),
            Some('n') => writeln!(out),
            Some('p') => write!(out, "{half}"),
            Some('r') => write!(out, "{twelve:02}:{minute:02}:{rest:02} {half}"),
            Some('R') => write!(out, "{hour:02}:{minute:02}"),
            Some('s') => write!(out, "{second}"),
            Some('S') => write!(out, "{rest:02}"),
            Some('t') => write!(out, "\t"),
            Some('T') => write!(out, "{hour:02}:{minute:02}:{rest:02}"),
            Some('u') => write!(out, "{}", (days + 3) % 7 + 1),
            Some('w') => write!(out, "{}", (days + 4) % 7),
            Some('y') => write!(out, "{short:02}"),
            Some('Y') => write!(out, "{year}"),
            Some('z') => write!(out, "{zone}"),
            Some('Z') => write!(out, "{}", if is_local { &zone } else { "GMT" }),
            Some(other) => write!(out, "%{other}"),
            // Two of them stand for one, and the text between them and the next one follows.
            None => write!(out, "%{}", parts.next().unwrap_or_default()),
        };
        out.extend_from_slice(signs.as_str().as_bytes());
    }
    out
}

/// The seconds that local time is ahead of UTC, which change with summer time.
pub fn local_offset(second: u64) -> i64 {
    local_time(second).tm_gmtoff
}

/// Writes the time of this place as logs have it, `26/Dec/2026:17:00:00 +0700`, or as `2026-12-26T17:00:00+07:00`.
pub fn local(iso: bool, out: &mut Vec<u8>) {
    thread_local!(static LAST: RefCell<[(u64, Vec<u8>); 2]> = RefCell::default());
    let second = here().second();
    LAST.with_borrow_mut(|last| {
        let (written, text) = &mut last[usize::from(iso)];
        if *written != second {
            *written = second;
            text.clear();
            let time = local_time(second);
            let (year, month, minutes) = (time.tm_year + 1900, time.tm_mon as usize % 12, time.tm_gmtoff.abs() / 60);
            let sign = if time.tm_gmtoff < 0 { '-' } else { '+' };
            let (hours, minutes) = (minutes / 60, minutes % 60);
            let (day, hour, minute, second) = (time.tm_mday, time.tm_hour, time.tm_min, time.tm_sec);
            let _ = if iso {
                write!(text, "{year}-{:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{sign}{hours:02}:{minutes:02}", month + 1)
            } else {
                write!(text, "{day:02}/{}/{year}:{hour:02}:{minute:02}:{second:02} {sign}{hours:02}{minutes:02}", MONTHS[month])
            };
        }
        out.extend_from_slice(text);
    });
}

/// Whether nobody has asked with this mark in the current minute, for what need not be said more often.
pub fn is_first_in_minute(mark: &AtomicU64) -> bool {
    let (now, last) = (now() / 60_000 + 1, mark.load(Relaxed));
    now != last && mark.compare_exchange(last, now, Relaxed, Relaxed).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_written_as_a_page_wants_them() {
        // 29 February 2028, 13:05:09
        let second = 1_835_442_309;
        for (format, expected) in [
            ("%A, %d-%b-%Y %H:%M:%S %Z", "Tuesday, 29-Feb-2028 13:05:09 GMT"),
            ("%a %e %B %y, %I:%M %p", "Tue 29 February 28, 01:05 PM"),
            ("%F %T %z %j %u %w %s", "2028-02-29 13:05:09 +0000 060 2 2 1835442309"),
            ("100%% %q %", "100% %q %"),
            ("%%d%d", "%d29"),
            ("", ""),
        ] {
            assert_eq!(String::from_utf8_lossy(&written(format, second, false)), expected, "{format}");
        }
        assert_eq!(written("%j", 1_798_675_200, false), b"365", "31 December 2026");
        assert_eq!(written("%j", 1_861_833_600, false), b"366", "31 December 2028");
    }

    #[test]
    fn writes_and_reads_dates() {
        for (seconds, text) in [
            (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (951_782_400, "Tue, 29 Feb 2000 00:00:00 GMT"),
            (1_798_286_399, "Sat, 26 Dec 2026 11:59:59 GMT"),
            (4_102_444_800, "Fri, 01 Jan 2100 00:00:00 GMT"),
        ] {
            assert_eq!((date(seconds).as_str(), read_date(text.as_bytes())), (text, Some(seconds)));
        }
        for text in
            ["", "Sat, 26 Dec 2026", "Sat, 26 Foo 2026 12:39:59 GMT", "Sat, 99 Dec 2026 12:39:59 GMT", "Sat, 26 Dec 2026 12:39:59 WIB"]
        {
            assert_eq!(read_date(text.as_bytes()), None, "{text}");
        }
    }
}
