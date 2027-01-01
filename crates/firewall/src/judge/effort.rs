//! How much work one text may cause.
//!
//! The readers begin at several places of a text, and look ahead from there. In what people and programs write, that adds up to a few times its
//! length. Somebody who only wants to keep a server busy writes a text in which it adds up to far more. So each text has a limit, and one that
//! needs more counts as an attack, unread. All texts of a request together have a limit too, and a request that needs more is refused.
use memchr::memmem;
use std::cell::Cell;

/// So many signs may be gone over for each sign of a text. Of half a million ordinary requests five need more than 64, and none needs as many as
/// this: they tell how somebody moved the mouse over a page.
const EACH: usize = 96;
/// So many more for every text, because a short one is read in as many ways as a long one.
const ANY: usize = 4096;
/// So many at the most, for one text and for all texts of a request.
pub const MOST: usize = 32 << 20;
/// What it takes to ask all readers about a text, however short it is: about 10 microseconds.
pub const ASKING: usize = 2048;

thread_local! {
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

/// The work that a text of this length may cause.
pub const fn limit(length: usize) -> usize {
    let limit = ANY + EACH * length;
    if limit < MOST { limit } else { MOST }
}

/// Does something with a text of this length, with no more work than it may cause. Returns also how much it was.
pub fn limited<T>(length: usize, job: impl FnOnce() -> T) -> (T, usize) {
    LEFT.set(limit(length));
    let result = job();
    (result, limit(length) - LEFT.replace(usize::MAX))
}

/// The work that something takes, in signs that are gone over.
pub fn of<T>(job: impl FnOnce() -> T) -> usize {
    LEFT.set(usize::MAX - 1);
    job();
    usize::MAX - 1 - LEFT.replace(usize::MAX)
}

/// Whether nothing more is allowed. Then every reader comes back at once.
pub fn is_over() -> bool {
    LEFT.get() == 0
}

/// Counts signs that a reader goes over. Returns whether nothing more is allowed.
pub fn spend(signs: usize) -> bool {
    let left = LEFT.get();
    // Without a limit nothing is counted.
    let left = if left == usize::MAX { left } else { left.saturating_sub(signs) };
    LEFT.set(left);
    left == 0
}

/// The places at which a reader may begin, for as long as it may work at all. Without this a loop over them would go on behind the limit.
pub fn tries<I: Iterator<Item = usize>>(places: I) -> impl Iterator<Item = usize> {
    places.take_while(|_| !is_over())
}

/// Where `what` stands in `s`, for searches that may begin at many places of a text.
pub fn find(s: &[u8], what: &[u8]) -> Option<usize> {
    let at = if is_over() { None } else { memmem::find(s, what) };
    // Such a search goes over many signs at once.
    spend(4 + at.unwrap_or(s.len()) / 8);
    at
}

#[cfg(test)]
mod tests {
    use super::{MOST, find, is_over, limit, limited, of, spend};

    #[test]
    fn the_work_for_a_text_ends_at_its_limit() {
        assert_eq!(limited(10, || spend(limit(10) - 1)), (false, limit(10) - 1));
        assert_eq!(limited(10, || spend(limit(10))), (true, limit(10)));
        // Then nobody searches any further.
        assert!(limited(10, || spend(limit(10)) && find(b"abc", b"b").is_none()).0);
        // The next text has a limit of its own, and without one nothing is counted.
        assert!(!is_over() && !spend(usize::MAX - 1) && !limited(10, is_over).0);
        assert_eq!(limit(1 << 30), MOST);
        assert_eq!(of(|| assert!(find(b"0123456789abcdef", b"x").is_none() && !spend(5))), 11);
    }
}
