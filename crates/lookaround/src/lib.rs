//! Patterns that look around themselves or repeat what they have found. They run with PCRE2, and every search ends in time.
//!
//! PCRE2 counts its steps anew for each place at which a match may begin, and does not count the signs that a step goes over. So a limit on
//! steps alone lets one value take minutes. Here a search goes over the beginnings in groups and looks at the time after each.
#![deny(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
use pcre2_sys::{
    PCRE2_ANCHORED, PCRE2_CASELESS, PCRE2_DOTALL, PCRE2_ERROR_DEPTHLIMIT, PCRE2_ERROR_HEAPLIMIT, PCRE2_ERROR_MATCHLIMIT,
    PCRE2_ERROR_NOMATCH, PCRE2_INFO_ALLOPTIONS, PCRE2_INFO_FIRSTBITMAP, PCRE2_INFO_FIRSTCODETYPE, PCRE2_INFO_FIRSTCODEUNIT,
    PCRE2_NO_UTF_CHECK, PCRE2_NOTEMPTY_ATSTART, PCRE2_UNSET, PCRE2_USE_OFFSET_LIMIT, pcre2_code_8, pcre2_code_free_8, pcre2_compile_8,
    pcre2_get_error_message_8, pcre2_get_ovector_count_8, pcre2_get_ovector_pointer_8, pcre2_match_8, pcre2_match_context_8,
    pcre2_match_context_create_8, pcre2_match_context_free_8, pcre2_match_data_8, pcre2_match_data_create_from_pattern_8,
    pcre2_match_data_free_8, pcre2_pattern_info_8, pcre2_set_depth_limit_8, pcre2_set_heap_limit_8, pcre2_set_match_limit_8,
    pcre2_set_offset_limit_8,
};
use std::{
    ops::Range,
    ptr::{self, NonNull},
    time::{Duration, Instant},
};

/// What one search may take.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Steps from one place at which a match may begin.
    pub steps: u32,
    /// How deep the steps stand in each other.
    pub depth: u32,
    /// Memory in KB.
    pub heap: u32,
}

/// Why a search has no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// It needs more steps, depth or memory than the pattern may have.
    Limit,
    /// It takes too long, so nobody knows whether it would match.
    Time,
    /// The value is no text that this pattern can read, such as one that is not UTF-8.
    Unfit,
}

/// How long a search takes that nobody has to watch.
const SHORT: Duration = Duration::from_millis(1);
/// A group of beginnings grows while it takes less than this, and shrinks when it takes more.
const GROUP: Duration = Duration::from_micros(500);
/// Each step can go over the whole value. In one of up to this length it does not matter. In longer ones a search begins with fewer steps, and
/// gets the others while there is time.
const PLAIN: usize = 10_000;
/// Values of this length are searched as a whole if a pattern does not allow groups.
const LONGEST_WHOLE: usize = 16 << 10;

/// Where a match can begin. PCRE2 looks for such a place up to the end of the value, also when it may only begin in a small part of it. So
/// the next group starts at one, or a long value would be read again for every group.
enum Begins {
    Anywhere,
    /// At the start of a line.
    Line,
    /// With one of these bytes.
    With(Box<[bool; 256]>),
}

pub struct Regex {
    code: NonNull<pcre2_code_8>,
    limits: Limits,
    begins: Begins,
    /// It matches at the first place or nowhere.
    is_anchored: bool,
    /// It says where a search has to begin, or ends it early. Then it cannot be taken up again at another place.
    is_whole: bool,
    /// It reads characters and not bytes.
    is_utf: bool,
}

// SAFETY: a compiled pattern is never changed again, and PCRE2 lets several threads use it at the same time.
unsafe impl Send for Regex {}
// SAFETY: the same.
unsafe impl Sync for Regex {}

impl Drop for Regex {
    fn drop(&mut self) {
        // SAFETY: nobody else has it, and it was made by `pcre2_compile_8`.
        unsafe { pcre2_code_free_8(self.code.as_ptr()) }
    }
}

/// What a search needs while it runs, and the places it has found. Good for many searches with the same pattern.
pub struct Found {
    data: NonNull<pcre2_match_data_8>,
    context: NonNull<pcre2_match_context_8>,
    is_match: bool,
}

impl Drop for Found {
    fn drop(&mut self) {
        // SAFETY: both were made in `Regex::room`, and nobody else has them.
        unsafe {
            pcre2_match_data_free_8(self.data.as_ptr());
            pcre2_match_context_free_8(self.context.as_ptr());
        }
    }
}

impl Found {
    /// How many groups the pattern has, with the whole match.
    pub fn len(&self) -> usize {
        // SAFETY: the data is there as long as this.
        unsafe { pcre2_get_ovector_count_8(self.data.as_ptr()) as usize }
    }

    pub fn is_empty(&self) -> bool {
        !self.is_match
    }

    /// Where a group stands that took part in the last match. Group 0 is all of it. With `\K` its end can come before its start.
    pub fn get(&self, group: usize) -> Option<Range<usize>> {
        if !self.is_match || group >= self.len() {
            return None;
        }
        // SAFETY: there are two numbers for every group, and PCRE2 sets those of all groups with each match.
        let [start, end] = unsafe {
            let all = pcre2_get_ovector_pointer_8(self.data.as_ptr());
            [*all.add(2 * group), *all.add(2 * group + 1)]
        };
        (start != PCRE2_UNSET && end != PCRE2_UNSET).then_some(start..end)
    }
}

impl Regex {
    /// Reads a pattern. `.` matches the end of a line too.
    pub fn new(pattern: &str, any_case: bool, limits: Limits) -> Result<Self, String> {
        let options = PCRE2_DOTALL | PCRE2_USE_OFFSET_LIMIT | if any_case { PCRE2_CASELESS } else { 0 };
        let (mut error, mut at) = (0, 0);
        // SAFETY: the pattern is there with this length, and both numbers can be written.
        let code = unsafe { pcre2_compile_8(pattern.as_ptr(), pattern.len(), options, &mut error, &mut at, ptr::null_mut()) };
        let Some(code) = NonNull::new(code) else { return Err(format!("{} at offset {at}", message(error))) };
        let has = |word: &str| pattern.contains(word);
        let is_whole = [r"\G", "(*COMMIT", "(*SKIP", "(*F"].into_iter().any(has);
        let options: u32 = about(code, PCRE2_INFO_ALLOPTIONS);
        let is_anchored = options & PCRE2_ANCHORED != 0;
        Ok(Self { code, limits, begins: begins(code), is_anchored, is_whole, is_utf: has("(*UTF") })
    }

    /// The next place from `from` on at which a match can begin, or the end.
    fn next(&self, text: &[u8], from: usize) -> usize {
        let rest = text.get(from..).unwrap_or_default();
        let place = match &self.begins {
            Begins::Anywhere => Some(0),
            // A pattern can say itself what ends a line. These are all the bytes with which an end can end.
            Begins::Line => {
                let ends = |byte: &u8| matches!(byte, 0 | b'\n'..=b'\r' | 0x85 | 0xa8 | 0xa9);
                if from == 0 { Some(0) } else { text.get(from - 1..).unwrap_or_default().iter().position(ends) }
            }
            Begins::With(bytes) => rest.iter().position(|&byte| bytes[usize::from(byte)]),
        };
        place.map_or(text.len(), |place| (from + place).min(text.len()))
    }

    /// Room for searches with this pattern.
    pub fn room(&self) -> Found {
        // SAFETY: the pattern is there. Nothing keeps a pointer to it.
        let (data, context) = unsafe {
            (pcre2_match_data_create_from_pattern_8(self.code.as_ptr(), ptr::null_mut()), pcre2_match_context_create_8(ptr::null_mut()))
        };
        let (data, context) = (NonNull::new(data).expect("there is memory"), NonNull::new(context).expect("there is memory"));
        // SAFETY: the context was just made.
        unsafe {
            pcre2_set_depth_limit_8(context.as_ptr(), self.limits.depth);
            pcre2_set_heap_limit_8(context.as_ptr(), self.limits.heap);
        }
        Found { data, context, is_match: false }
    }

    /// Looks for the first match that begins at `from` or later, and takes little more time of the processor than `most`. With `not_empty` an
    /// empty match does not count right at `from`.
    pub fn find(&self, found: &mut Found, text: &[u8], mut from: usize, not_empty: bool, most: Duration) -> Result<bool, Stop> {
        found.is_match = false;
        if from > text.len() || self.is_whole && text.len() > LONGEST_WHOLE {
            return if from > text.len() { Ok(false) } else { Err(Stop::Time) };
        }
        let most_steps = self.limits.steps;
        let mut steps = (u64::from(most_steps) * PLAIN as u64 / text.len().max(PLAIN) as u64).max(100).min(u64::from(most_steps)) as u32;
        let mut options = if not_empty { PCRE2_NOTEMPTY_ATSTART } else { 0 };
        let (begin, mut slow_since) = (Instant::now(), None);
        let (mut before, mut many) = (begin, if self.is_whole || self.is_anchored { usize::MAX } else { 1 });
        loop {
            let last = from.saturating_add(many - 1);
            let is_last = last >= text.len();
            let used_before = if steps < most_steps { used() } else { Duration::ZERO };
            // SAFETY: the pattern, the text and the room are there until it comes back. `from` is at most the length of the text. An empty
            // slice has a pointer that is not null, and nothing is read from it.
            let result = unsafe {
                pcre2_set_match_limit_8(found.context.as_ptr(), steps);
                pcre2_set_offset_limit_8(found.context.as_ptr(), if is_last { PCRE2_UNSET } else { last });
                let (data, context) = (found.data.as_ptr(), found.context.as_ptr());
                pcre2_match_8(self.code.as_ptr(), text.as_ptr(), text.len(), from, options, data, context)
            };
            let needs_more = result == PCRE2_ERROR_MATCHLIMIT && steps < most_steps;
            match result {
                _ if needs_more => {}
                1.. => {
                    found.is_match = true;
                    return Ok(true);
                }
                PCRE2_ERROR_NOMATCH if is_last => return Ok(false),
                PCRE2_ERROR_NOMATCH => {}
                PCRE2_ERROR_MATCHLIMIT | PCRE2_ERROR_DEPTHLIMIT | PCRE2_ERROR_HEAPLIMIT => return Err(Stop::Limit),
                _ => return Err(Stop::Unfit),
            }
            if !needs_more {
                // All that comes is UTF-8, and reading it again for every group would take longer than the search.
                (from, options) = (self.next(text, last + 1), PCRE2_NO_UTF_CHECK);
            }
            // A character of several bytes has only one place to begin.
            while self.is_utf && text.get(from).is_some_and(|byte| byte & 0xc0 == 0x80) {
                from += 1;
            }
            let now = Instant::now();
            if needs_more {
                // Four times the steps can take four times as long.
                if (used() - used_before) * 4 >= most {
                    return Err(Stop::Time);
                }
                (steps, many) = (steps.saturating_mul(4).min(most_steps), if self.is_whole || self.is_anchored { usize::MAX } else { 1 });
            } else {
                many = if now - before < GROUP { many * 8 } else { many / 2 };
                // Cheap places can come before others from which each match goes over all that is left, at about a byte in a nanosecond.
                many = many.min(usize::try_from(most.as_nanos()).unwrap_or(usize::MAX) / (text.len() - from).max(1)).max(1);
            }
            before = now;
            if now - begin > SHORT {
                // The thread may only have waited for a processor.
                let used = used();
                if used.saturating_sub(*slow_since.get_or_insert(used)) >= most {
                    return Err(Stop::Time);
                }
            }
        }
    }

    /// Whether the pattern matches anywhere.
    pub fn is_match(&self, text: &[u8], most: Duration) -> Result<bool, Stop> {
        self.find(&mut self.room(), text, 0, false, most)
    }
}

/// Something that PCRE2 knows about a pattern. `T` has to be the type that its manual names for `what`.
fn about<T: Default>(code: NonNull<pcre2_code_8>, what: u32) -> T {
    let mut answer = T::default();
    // SAFETY: the pattern is there, and the answer has the type that belongs to the question. If there is none, nothing is written.
    unsafe { pcre2_pattern_info_8(code.as_ptr(), what, ptr::from_mut(&mut answer).cast()) };
    answer
}

fn begins(code: NonNull<pcre2_code_8>) -> Begins {
    let kind: u32 = about(code, PCRE2_INFO_FIRSTCODETYPE);
    if kind == 2 {
        return Begins::Line;
    }
    let mut bytes = Box::new([false; 256]);
    if kind == 1 {
        let first: u32 = about(code, PCRE2_INFO_FIRSTCODEUNIT);
        let Ok(first) = u8::try_from(first) else { return Begins::Anywhere };
        // It does not say whether capitals matter.
        for byte in 0..=u8::MAX {
            bytes[usize::from(byte)] = byte.eq_ignore_ascii_case(&first) || first > 127 && byte > 127;
        }
        return Begins::With(bytes);
    }
    let bits: Option<NonNull<[u8; 32]>> = about(code, PCRE2_INFO_FIRSTBITMAP);
    let Some(bits) = bits else { return Begins::Anywhere };
    // SAFETY: the table is a part of the pattern, 32 bytes long, and never changed.
    let bits = unsafe { bits.as_ref() };
    for (byte, can) in bytes.iter_mut().enumerate() {
        *can = bits[byte / 8] & 1 << (byte % 8) != 0;
    }
    Begins::With(bytes)
}

/// The time of a processor that this thread has used.
fn used() -> Duration {
    let mut time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: it writes the time there and nothing else.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) };
    Duration::new(time.tv_sec.unsigned_abs(), u32::try_from(time.tv_nsec).unwrap_or(0))
}

/// What PCRE2 says about a mistake in a pattern.
fn message(error: i32) -> String {
    let mut text = [0; 256];
    // SAFETY: it writes at most as much as there is room for, and says how much that was.
    let length = unsafe { pcre2_get_error_message_8(error, text.as_mut_ptr(), text.len()) };
    String::from_utf8_lossy(&text[..usize::try_from(length).unwrap_or(0).min(text.len())]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{Limits, Regex, Stop, used};
    use std::time::{Duration, Instant};

    const LIMITS: Limits = Limits { steps: 10_000, depth: 256, heap: 1024 };
    const MOST: Duration = Duration::from_millis(20);

    fn first(pattern: &str, text: &[u8]) -> Result<Option<(usize, usize)>, Stop> {
        let regex = Regex::new(pattern, false, LIMITS).unwrap();
        let mut found = regex.room();
        Ok(regex.find(&mut found, text, 0, false, MOST)?.then(|| found.get(0).map(|all| (all.start, all.end)).unwrap()))
    }

    /// Groups of beginnings never change what is found.
    #[test]
    fn a_match_is_found_wherever_it_begins() {
        for at in (0..300).chain([511, 512, 513, 4096, 4680, 4681, 4682, 37448, 37449, 37450, 60_000]) {
            let text = [&vec![b'-'; at][..], b"ab!", &[b'-'; 50]].concat();
            assert_eq!(first(r"(?<!x)a(?=b)\w+", &text), Ok(Some((at, at + 2))), "at {at}");
            assert_eq!(first(r"(?<=-)$", &text), Ok(Some((text.len(), text.len()))), "at {at}");
            assert_eq!(first(r"^(?=-)-+ab!", &text), Ok((at > 0).then_some((0, at + 3))), "at {at}");
            assert_eq!(first(r"(?!-)[^-ab!]", &text), Ok(None));
            assert_eq!(first("(*UTF)(?<=ä)b", &["ä".repeat(at / 2).as_bytes(), b"b"].concat()).unwrap().is_some(), at > 1);
        }
        assert_eq!(first("(?!x)", b""), Ok(Some((0, 0))));
        assert_eq!(first(r"(?!x)\d", b""), Ok(None));
    }

    #[test]
    fn groups_and_empty_matches() {
        let regex = Regex::new(r"(a)|(?=b)(b*?)", true, LIMITS).unwrap();
        let mut found = regex.room();
        assert!(found.is_empty() && found.get(0).is_none());
        assert_eq!(regex.find(&mut found, b"--A", 0, false, MOST), Ok(true));
        assert_eq!((found.len(), found.get(0), found.get(1), found.get(2), found.get(3)), (3, Some(2..3), Some(2..3), None, None));
        // The empty match counts at every place but the first one.
        assert_eq!(regex.find(&mut found, b"-bb", 1, false, MOST).map(|_| found.get(0)), Ok(Some(1..1)));
        assert_eq!(regex.find(&mut found, b"-b-b", 1, true, MOST).map(|_| found.get(0)), Ok(Some(1..2)));
        assert_eq!(regex.find(&mut found, b"-b", 3, false, MOST), Ok(false));
        assert!(Regex::new("(?<", false, LIMITS).is_err_and(|why| why.contains(" at offset 3")));
    }

    /// Both kinds of long work: many steps, and few steps that each go over a long run.
    #[test]
    fn a_search_ends_in_time() {
        let run = [&vec![b'a'; 1 << 20][..], b"!="].concat();
        let runs = [vec![b'a'; 4000], vec![b'!']].concat().repeat(50);
        for (pattern, text) in
            [(r"(?!x)\w+=", &run), (r"\w+(?!x)=", &[&runs[..], b"="].concat()), (r"(?:\w+ ?)+(?!x)=", &run), (r".*?\w+=(?!x)", &run)]
        {
            let begin = Instant::now();
            assert!(matches!(first(pattern, text), Err(Stop::Time | Stop::Limit)), "{pattern}");
            assert!(begin.elapsed() < Duration::from_secs(2), "{pattern} took {:?}", begin.elapsed());
        }
        // What is no UTF-8 is another matter.
        assert_eq!(first("(*UTF)(?!x).", b"\xff"), Err(Stop::Unfit));
    }

    /// PCRE2 reads on to the next place at which a match can begin, or to a byte that it needs, for every group.
    #[test]
    fn a_long_value_is_not_read_again_for_every_group() {
        let long = 1 << 20;
        let words = b"word and, ".repeat(long / 10);
        for (pattern, text) in [
            (r"(?!x)\w+=", &vec![b'!'; long]),
            (r"(?!x)a+=", &vec![b'b'; long]),
            (r"(?m)^(?!x)a", &vec![b'b'; long]),
            (r"(?!x)\w+=", &words),
            (r"(*UTF)(?!x)\w+=", &words),
            (r"(?!x)[^=]{3}=", &words),
        ] {
            let regex = Regex::new(pattern, false, LIMITS).unwrap();
            let more = [&text[..], b"\naaa="].concat();
            let begin = used();
            // A test is not optimized, and PCRE2 is not either then.
            assert_eq!(regex.is_match(text, MOST * 20), Ok(false), "{pattern}");
            assert_eq!(regex.is_match(&more, MOST * 20), Ok(true), "{pattern}");
            assert!(used() - begin < Duration::from_millis(600), "{pattern} took {:?}", used() - begin);
        }
    }

    /// Cheap places do not let a group grow so large that it takes minutes for what comes behind them.
    #[test]
    fn what_is_cheap_at_first_ends_in_time_too() {
        for cheap in *b"!b" {
            let text = [&vec![cheap; 1 << 19][..], &vec![b'a'; 1 << 19], b"!="].concat();
            let begin = used();
            assert_eq!(first(r"(?!x)[ab]a*=", &text), Err(Stop::Time));
            assert!(used() - begin < Duration::from_millis(500), "{:?}", used() - begin);
        }
    }

    #[test]
    fn a_match_can_begin_with_any_byte_that_the_pattern_allows() {
        let away = [&[b'-'; 3000][..], b"\n"].concat();
        for (pattern, any_case, end) in [
            ("(?=k)k", true, "K"),
            ("(?i)(?=k)k", false, "K"),
            ("(*UTF)(?i)(?=k)k", false, "\u{212a}"),
            ("(*UTF)(?i)(?=\u{e4})\u{e4}", false, "\u{c4}"),
            ("(*UTF)(*UCP)(?i)(?=\u{44f})\u{44f}b", false, "\u{42f}B"),
            ("(?m)^(?=a)a", false, "a"),
            ("(*CR)(?m)^(?=a)a", false, "-\ra"),
            ("(*ANY)(?m)^(?=a)a", false, "-\x0ba"),
            ("(?<=-\n)\\b(?=a|b)", false, "b"),
        ] {
            let text = [&away[..], end.as_bytes()].concat();
            let regex = Regex::new(pattern, any_case, LIMITS).unwrap();
            assert_eq!(regex.is_match(&text, MOST), Ok(true), "{pattern}");
            assert_eq!(regex.is_match(&away, MOST), Ok(false), "{pattern}");
        }
    }

    /// Nobody can hide something behind a long word: a rule gets all its steps, also in a long value.
    #[test]
    fn a_long_value_gets_all_steps() {
        let limits = Limits { steps: 100_000, depth: 50_000, heap: 20_000 };
        for length in [9_000, 30_000, 48_000] {
            let text = [&vec![b'a'; length][..], b".", &vec![b'.'; 60_000], b"evil="].concat();
            let regex = Regex::new(r"\w+(?!x)=$", false, limits).unwrap();
            let mut found = regex.room();
            assert_eq!(regex.find(&mut found, &text, length - 50, false, MOST * 20), Ok(true), "{length}");
            assert_eq!(found.get(0), Some(text.len() - 5..text.len()));
            let one = Regex::new(r"^(?!x)\w+-|(?<=\.)evil=", false, limits).unwrap();
            assert_eq!(one.is_match(&text, MOST * 20), Ok(true), "{length}");
        }
    }

    /// Where a pattern itself says how a search goes on, it gets the whole value or nothing.
    #[test]
    fn a_pattern_that_steers_the_search_is_not_taken_up_again() {
        let text = [&[b'-'; 5000][..], b"ab"].concat();
        for (pattern, found) in
            [(r"\Gab", None), ("-(*COMMIT)a", None), (r"(?:\G-)ab|ab", Some((5000, 5002))), ("-+(*SKIP)(*F)|ab", Some((5000, 5002)))]
        {
            let big = Regex::new(pattern, false, Limits { steps: 100_000, depth: 50_000, heap: 20_000 }).unwrap();
            let mut room = big.room();
            let is_found = big.find(&mut room, &text, 0, false, MOST).unwrap();
            assert_eq!(is_found.then(|| room.get(0).map(|all| (all.start, all.end)).unwrap()), found, "{pattern}");
            assert_eq!(big.is_match(&[b'-'; 20_000], MOST), Err(Stop::Time), "{pattern}");
        }
    }
}
