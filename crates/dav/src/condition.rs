//! The header `If` (RFC 4918, 10.4).

use crate::Wrong;
use crate::header::without;

/// Conditions in one header.
const MOST: usize = 256;

/// What a request says about the locks and the state of files: lists of conditions, of which one has to hold as a whole.
#[derive(Clone, Debug, Default)]
pub struct Tokens {
    groups: Vec<Group>,
}

#[derive(Clone, Debug)]
struct Group {
    /// The address of the file that the lists are about. `None`: that of the request.
    about: Option<Vec<u8>>,
    lists: Vec<Vec<Condition>>,
}

#[derive(Clone, Debug)]
struct Condition {
    is_not: bool,
    state: State,
}

#[derive(Clone, Debug)]
enum State {
    Token(Vec<u8>),
    /// An entity tag without its `W/`.
    Tag(Vec<u8>),
}

/// Reads the header `If`.
pub fn conditions(value: Option<&[u8]>) -> Result<Tokens, Wrong> {
    let mut groups: Vec<Group> = Vec::new();
    let Some(value) = value else { return Ok(Tokens::default()) };
    let mut count = 0;
    let mut rest = value.trim_ascii();
    while let Some((first, after)) = rest.split_first() {
        rest = match first {
            b'<' => {
                // Either each list has an address before it, or none has.
                if groups.last().is_some_and(|group| group.about.is_none() || group.lists.is_empty()) {
                    return Err(Wrong::Request);
                }
                let (address, after) = until(after, b'>')?;
                groups.push(Group { about: Some(address.to_vec()), lists: Vec::new() });
                after
            }
            b'(' => {
                let (list, after) = list(after)?;
                count += list.len();
                if groups.is_empty() {
                    groups.push(Group { about: None, lists: Vec::new() });
                }
                groups.last_mut().ok_or(Wrong::Request)?.lists.push(list);
                after
            }
            _ => return Err(Wrong::Request),
        }
        .trim_ascii_start();
    }
    if count > MOST || groups.last().is_none_or(|group| group.lists.is_empty()) {
        return Err(Wrong::Request);
    }
    Ok(Tokens { groups })
}

impl Tokens {
    /// Whether the request may go on; if not, the answer is 412. Both functions get the address of the file that is meant,
    /// as it stands in the header (for `destination`), or `None` for that of the request.
    /// `etag` gives its entity tag, `is_known` says whether a lock with this token covers it (`Locks::knows`).
    pub fn holds(&self, etag: impl Fn(Option<&[u8]>) -> Option<Vec<u8>>, is_known: impl Fn(Option<&[u8]>, &[u8]) -> bool) -> bool {
        let is_so = |about: Option<&[u8]>, condition: &Condition| {
            condition.is_not
                != match &condition.state {
                    State::Token(token) => is_known(about, token),
                    State::Tag(tag) => etag(about).is_some_and(|own| strong(&own) == tag),
                }
        };
        let holds = |group: &Group| group.lists.iter().any(|list| list.iter().all(|one| is_so(group.about.as_deref(), one)));
        self.groups.is_empty() || self.groups.iter().any(holds)
    }

    /// Whether this token came along, no matter where.
    pub fn has(&self, token: &[u8]) -> bool {
        let token = bare(token);
        let is_it = |condition: &Condition| matches!(&condition.state, State::Token(own) if own == token);
        self.groups.iter().flat_map(|group| &group.lists).flatten().any(is_it)
    }
}

/// The token without what may stand around it: `<opaquelocktoken:…>`.
pub(crate) fn bare(token: &[u8]) -> &[u8] {
    let token = token.trim_ascii();
    let token = token.strip_prefix(b"<").and_then(|token| token.strip_suffix(b">")).unwrap_or(token);
    without(token, b"opaquelocktoken:").unwrap_or(token)
}

/// An entity tag without its `W/`. A tag that became weak by compression still means the same file.
fn strong(tag: &[u8]) -> &[u8] {
    tag.strip_prefix(b"W/").unwrap_or(tag)
}

/// The conditions up to `)`, and what follows it.
fn list(mut rest: &[u8]) -> Result<(Vec<Condition>, &[u8]), Wrong> {
    let mut list = Vec::new();
    loop {
        rest = rest.trim_ascii_start();
        if let Some(after) = rest.strip_prefix(b")") {
            return if list.is_empty() { Err(Wrong::Request) } else { Ok((list, after)) };
        }
        let not = without(rest, b"not");
        let state;
        (state, rest) = match not.unwrap_or(rest).trim_ascii_start().split_first() {
            Some((b'<', after)) => until(after, b'>').map(|(token, after)| (State::Token(bare(token).to_vec()), after))?,
            Some((b'[', after)) => {
                let (tag, after) = until(strong(after).strip_prefix(b"\"").ok_or(Wrong::Request)?, b'"')?;
                (State::Tag([b"\"", tag, b"\""].concat()), after.strip_prefix(b"]").ok_or(Wrong::Request)?)
            }
            _ => return Err(Wrong::Request),
        };
        list.push(Condition { is_not: not.is_some(), state });
    }
}

/// What stands before `end`, which is not nothing for an address or a token, and what follows it.
fn until(text: &[u8], end: u8) -> Result<(&[u8], &[u8]), Wrong> {
    let at = text.iter().position(|byte| *byte == end).filter(|at| *at > 0 || end == b'"').ok_or(Wrong::Request)?;
    Ok((&text[..at], &text[at + 1..]))
}
