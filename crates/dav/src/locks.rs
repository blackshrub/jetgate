//! The locks, in memory. Paths are given without %XX, and a slash at their end does not count.

use crate::Tokens;
use crate::condition::bare;
use std::collections::BTreeMap;
use std::ops::Bound;

/// So many locks at most.
const MOST: usize = 10_000;
/// So many of them for one user, so that some are left for the others.
const SHARE: usize = 1_000;

/// Who may change what. A lock that is over does not count any more, and goes with the next one that is taken.
#[derive(Debug, Default)]
pub struct Locks {
    /// By path. More than one lock on a path: all of them are shared.
    held: BTreeMap<Vec<u8>, Vec<Held>>,
}

/// A lock.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Held {
    /// A UUID, from `token`.
    pub token: [u8; 36],
    /// Whoever took it. Nobody else can use its token (RFC 4918, section 6.4).
    pub user: Vec<u8>,
    /// Without a slash at the end, so that of the root is empty.
    pub path: Vec<u8>,
    /// Its address with %XX, as the user sees it.
    pub href: Vec<u8>,
    /// It also covers all below the path.
    pub is_deep: bool,
    pub is_shared: bool,
    /// As in `Wish`.
    pub owner: Vec<u8>,
    /// The second in which it ends.
    pub until: u64,
}

impl Held {
    /// The value of the header `Lock-Token`.
    pub fn header(&self) -> Vec<u8> {
        [b"<opaquelocktoken:", &self.token[..], b">"].concat()
    }

    /// For how many seconds it still lasts.
    pub fn left(&self, now: u64) -> u32 {
        u32::try_from(self.until.saturating_sub(now)).unwrap_or(u32::MAX)
    }
}

/// Who wants to change something, and which tokens came along.
#[derive(Clone, Copy, Debug)]
pub struct Caller<'a> {
    pub user: &'a [u8],
    pub tokens: &'a Tokens,
}

impl Caller<'_> {
    fn holds(&self, held: &Held) -> bool {
        held.user == self.user && self.tokens.has(&held.token)
    }
}

/// Why a lock is not given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Blocked {
    /// Another lock is in the way.
    Held,
    /// There are as many locks as there can be.
    Full,
}

impl Blocked {
    pub const fn status(self) -> u16 {
        match self {
            Self::Held => 423,
            Self::Full => 507,
        }
    }
}

impl Locks {
    pub const fn new() -> Self {
        Self { held: BTreeMap::new() }
    }

    /// Locks a path, unless another lock is in the way.
    pub fn take(&mut self, mut new: Held, now: u64) -> Result<&Held, Blocked> {
        self.held.retain(|_, list| {
            list.retain(|held| held.until > now);
            !list.is_empty()
        });
        new.path.truncate(trimmed(&new.path).len());
        let is_no_hindrance = |held: &Held| held.is_shared && new.is_shared;
        let is_free = self.over(&new.path, now).all(is_no_hindrance);
        if !is_free || (new.is_deep && !self.below(&new.path).flat_map(|(_, list)| list).all(is_no_hindrance)) {
            return Err(Blocked::Held);
        }
        let has_share = || !new.user.is_empty() && self.held.values().flatten().filter(|held| held.user == new.user).count() >= SHARE;
        if self.held.values().map(Vec::len).sum::<usize>() >= MOST || has_share() {
            return Err(Blocked::Full);
        }
        let list = self.held.entry(new.path.clone()).or_default();
        list.push(new);
        Ok(&list[list.len() - 1])
    }

    /// Lets a lock on the path, whose token came along, last for `seconds` from now. `None`: there is none (412).
    pub fn renew(&mut self, path: &[u8], caller: Caller, seconds: u32, now: u64) -> Option<&Held> {
        let (path, token) = self.over(path, now).find(|held| caller.holds(held)).map(|held| (held.path.clone(), held.token))?;
        let held = self.held.get_mut(&path)?.iter_mut().find(|held| held.token == token)?;
        held.until = now.saturating_add(u64::from(seconds));
        Some(held)
    }

    /// Ends the lock on the path with this token, as it stands in the header `Lock-Token`. `false`: there is none (409).
    pub fn leave(&mut self, path: &[u8], user: &[u8], token: &[u8]) -> bool {
        let token = bare(token);
        let own = self.over(path, 0).find(|held| held.token == *token && held.user == user);
        let Some(path) = own.map(|held| held.path.clone()) else { return false };
        if let Some(list) = self.held.get_mut(&path) {
            list.retain(|held| held.token != *token);
            if list.is_empty() {
                self.held.remove(&path);
            }
        }
        true
    }

    /// Whether a path may be changed with the tokens that came along, `is_deep`: with all below it. If not, the answer is 423.
    /// A member that is new or goes away changes its folder too: ask for that as well, not deep.
    pub fn allows(&self, path: &[u8], is_deep: bool, caller: Caller, now: u64) -> bool {
        // Locks that cover the same path are all shared, or there is only one. So one token is enough.
        let is_open = |path: &[u8]| {
            let mut locks = self.over(path, now).peekable();
            locks.peek().is_none() || locks.any(|held| caller.holds(held))
        };
        let path = trimmed(path);
        is_open(path) && (!is_deep || self.below(path).all(|(path, _)| is_open(path)))
    }

    /// A lock that covers the path: its own, or a deep one above it.
    pub fn at(&self, path: &[u8], now: u64) -> Option<&Held> {
        self.over(path, now).next()
    }

    /// All that count now.
    pub fn all(&self, now: u64) -> impl Iterator<Item = &Held> {
        self.held.values().flatten().filter(move |held| held.until > now)
    }

    /// Whether a lock with this token covers the path.
    pub fn knows(&self, path: &[u8], token: &[u8], now: u64) -> bool {
        let token = bare(token);
        self.over(path, now).any(|held| held.token == *token)
    }

    /// Ends the locks on a path and below it, after it was moved or deleted: locks do not go with a file.
    pub fn moved(&mut self, from: &[u8]) {
        let from = trimmed(from);
        let below: Vec<_> = self.below(from).map(|(path, _)| path.clone()).collect();
        self.held.remove(from);
        for path in below {
            self.held.remove(&path);
        }
    }

    /// All locks that cover a path.
    pub(crate) fn over<'a>(&'a self, path: &[u8], now: u64) -> impl Iterator<Item = &'a Held> {
        let path = trimmed(path);
        let folders = (0..path.len()).rev().filter(|at| path[*at] == b'/').map(|at| &path[..at]);
        let above = folders.filter_map(|folder| self.held.get(folder)).flatten().filter(|held| held.is_deep);
        self.held.get(path).into_iter().flatten().chain(above).filter(move |held| held.until > now)
    }

    /// All paths below one, with their locks.
    fn below<'a>(&'a self, path: &[u8]) -> impl Iterator<Item = (&'a Vec<u8>, &'a Vec<Held>)> + use<'a> {
        let start = [path, b"/"].concat();
        let after = self.held.range::<[u8], _>((Bound::Included(start.as_slice()), Bound::Unbounded));
        after.take_while(move |(path, _)| path.starts_with(&start))
    }
}

fn trimmed(path: &[u8]) -> &[u8] {
    &path[..path.iter().rposition(|byte| *byte != b'/').map_or(0, |last| last + 1)]
}

/// The token of a new lock, a UUID of version 4. The random numbers have to be hard to guess.
pub fn token(mut random: [u8; 16]) -> [u8; 36] {
    random[6] = random[6] & 0x0f | 0x40;
    random[8] = random[8] & 0x3f | 0x80;
    let mut text = [b'-'; 36];
    let mut at = 0;
    for (index, byte) in random.into_iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            at += 1;
        }
        for digit in [byte >> 4, byte & 15] {
            text[at] = b"0123456789abcdef"[usize::from(digit)];
            at += 1;
        }
    }
    text
}
