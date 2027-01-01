//! Reads a text as a piece of an SQL statement, and says whether a database would do something else because of it.
//!
//! A program puts the text where a number stands, or between quotes. To change the statement, the text has to end its place and go on with
//! SQL that is right to the last sign, or leave out what follows with a comment. A database does nothing at all with half a sentence.
use super::{
    effort,
    words::{Signs, Words},
};
use crate::injection::sqli::kind;
use memchr::{memchr, memchr2, memchr3, memmem};

/// Brackets within brackets. Nobody who writes a text goes further.
const DEEPEST: usize = 40;

#[derive(Debug, PartialEq)]
enum Stop {
    /// No database takes this.
    Broken,
    /// It is too deep to tell, or clear enough without the rest.
    Runs,
}

type Read<T> = Result<T, Stop>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Token<'a> {
    Number,
    /// A text in quotes. `false`: it goes on behind the end of what was sent.
    Text(bool),
    /// A word, as it was written.
    Word(&'a [u8]),
    /// A name in quotes or brackets.
    Name,
    /// `@name`, `:name`, `?` and `$1`
    Variable,
    Sign(&'a [u8]),
    End,
}

use Token::{End, Name, Number, Sign, Text, Variable, Word};

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
    /// The next token, and where the one after it starts.
    next: Token<'a>,
    after: usize,
    /// The quote around the text, or 0.
    quote: u8,
    depth: usize,
    /// A comment hides what the program has behind the text.
    cut: Option<usize>,
    /// Something in it changes what the statement does.
    strong: bool,
    /// There is an operator with more than a name behind it. Behind the end of a text in quotes that is enough.
    joined: bool,
    /// There is a comment between two of its words.
    commented: bool,
    /// It has what no sentence and no filter has.
    certain: bool,
    /// Only what is certain counts.
    is_strict: bool,
    dollars: usize,
}

/// Signs between two values, the longer ones first.
static OPERATORS: Signs = Signs::new(&[
    b"<=>", b"->>", b"!~~", b"!~*", b"~~*", b"||/", b"<<=", b">>=", b"==", b"<=", b">=", b"<>", b"!=", b"!<", b"!>", b"||", b"&&", b"<<",
    b">>", b":=", b"->", b"@>", b"<@", b"?|", b"?&", b"@@", b"^=", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"~*", b"!~", b"**",
    b"=", b"<", b">", b"+", b"-", b"*", b"/", b"%", b"|", b"&",
]);

/// Words that join two values.
static JOINS: Words =
    Words::new(&["LIKE", "ILIKE", "RLIKE", "REGEXP", "GLOB", "MATCH", "DIV", "MOD", "BETWEEN", "SOUNDS", "OVERLAPS", "ESCAPE", "SIMILAR"]);

/// Words that no column is called without quotes, and that cannot stand where a value has to be.
static RESERVED: Words = Words::new(&[
    "AND",
    "OR",
    "XOR",
    "LIKE",
    "ILIKE",
    "RLIKE",
    "REGEXP",
    "GLOB",
    "DIV",
    "BETWEEN",
    "IN",
    "IS",
    "FROM",
    "WHERE",
    "HAVING",
    "GROUP",
    "ORDER",
    "BY",
    "UNION",
    "INTERSECT",
    "EXCEPT",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "CREATE",
    "ALTER",
    "INTO",
    "JOIN",
    "INNER",
    "ON",
    "AS",
    "SET",
    "VALUES",
    "WHEN",
    "THEN",
    "ELSE",
    "TABLE",
    "PROCEDURE",
    "WAITFOR",
    "DECLARE",
    "TO",
    "FOR",
]);

/// Words that go on with the statement behind a value, so none of them is a second name of it.
static CLAUSES: Words = Words::new(&[
    "LIMIT",
    "PROCEDURE",
    "OFFSET",
    "FETCH",
    "WITH",
    "USING",
    "LEFT",
    "RIGHT",
    "FULL",
    "CROSS",
    "NATURAL",
    "MINUS",
    "ASC",
    "DESC",
    "LOCK",
    "END",
    "OPTION",
    "RETURNING",
    "SEPARATOR",
    "NOT",
]);

/// Words that are functions when a bracket follows.
static CALLS: Words = Words::new(&["LIKE", "GLOB", "REGEXP", "MATCH", "MOD", "INSERT", "REPLACE", "VALUES", "SET"]);

/// Words before a value that belong to it.
static BEFORE: Words = Words::new(&[
    "NOT",
    "BINARY",
    "DISTINCT",
    "DISTINCTROW",
    "ALL",
    "ANY",
    "SOME",
    "EXISTS",
    "PRIOR",
    "ROW",
    "INTERVAL",
    "DATE",
    "TIMESTAMP",
    "TIME",
    "TOP",
    "UNIQUE",
    "SQL_CALC_FOUND_ROWS",
]);

fn is(word: &[u8], name: &str) -> bool {
    word.eq_ignore_ascii_case(name.as_bytes())
}

fn among(word: &[u8], names: &[&str]) -> bool {
    names.iter().any(|name| is(word, name))
}

fn is_name(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$') || c >= 0x80 && c != 0xa0
}

/// Functions that need no brackets.
const VALUES: [&str; 9] = [
    "CURRENT_USER",
    "SESSION_USER",
    "SYSTEM_USER",
    "CURRENT_ROLE",
    "CURRENT_CATALOG",
    "CURRENT_SCHEMA",
    "CURRENT_DATABASE",
    "CURRENT_TIMESTAMP",
    "SYSDATE",
];

/// Whether a database would do something else because of `s`.
pub fn runs(s: &[u8]) -> bool {
    tries_operators(s) || weighs_numbers(s) || measures(s) || !is_told(s) && runs_somehow(s, false)
}

/// Whether that is so without a doubt: it is a statement of its own, or has comments between its words, as no language for filters has them. This does
/// not depend on what else stands in the text, so nobody can hide a statement between ordinary words.
pub fn surely_runs(s: &[u8]) -> bool {
    sets_columns(s) || tries_operators(s) || weighs_numbers(s) || measures(s) || may_be_sure(s) && runs_somehow(s, true)
}

/// Whether a short text has nothing but quotes, numbers and operators, the first of them right behind the first quote: `'oR'2'LiKE'2`, `")^("`,
/// `'^''-- 2`. In a query the quote ends the value of the program. Words in quotes, as in `"or"`, are words that somebody looks for.
fn tries_operators(s: &[u8]) -> bool {
    /// Nobody tries more at once.
    const LONGEST: usize = 48;
    let s = s.trim_ascii();
    let (Some(quote @ (b'\'' | b'"')), 3..=LONGEST) = (s.first(), s.len()) else { return false };
    let rest = s[1..].trim_ascii_start();
    let rest = rest.strip_prefix(b")").unwrap_or(rest).trim_ascii_start();
    let word = &rest[..rest.iter().take_while(|c| c.is_ascii_alphabetic()).count()];
    let behind = rest[word.len()..].trim_ascii_start();
    let is_joined =
        among(word, &["OR", "AND", "XOR", "LIKE", "DIV", "MOD"]) && matches!(behind.first(), Some(b'\'' | b'"' | b'(' | b'0'..=b'9'));
    let is_compared = word.is_empty()
        && behind.iter().position(|c| !b"=^|&<>-".contains(c)).is_some_and(|signs| {
            signs > 0 && behind[signs..].trim_ascii_start().starts_with(&[*quote]) || signs > 0 && behind[signs..].starts_with(b"(")
        });
    let is_known =
        |word: &[u8]| word.is_empty() || among(word, &["OR", "AND", "XOR", "LIKE", "DIV", "MOD", "NOT", "TRUE", "FALSE", "NULL", "IS"]);
    (is_joined && behind != [*quote] || is_compared)
        && s.iter().all(|c| c.is_ascii_alphanumeric() || b"'\"()=^|&<>-#*/+ ".contains(c))
        && s.split(|c| !c.is_ascii_alphabetic()).all(is_known)
}

/// Whether the text has what only somebody writes who reads a database letter by letter or through its errors, or who goes on behind the end of a name:
/// `ascii(substr(…`, `updatexml(1,concat(0x7e,…`, `'||case when …`, `a" cross join (select …`
fn measures(s: &[u8]) -> bool {
    const ALONE: [&[u8]; 8] = [
        b"ascii(substr",
        b"ascii(mid(",
        b"ord(substr",
        b"ord(mid(",
        b"updatexml(1,concat(",
        b"updatexml(0,concat(",
        b"extractvalue(1,concat(",
        b"extractvalue(0,concat(",
    ];
    const BEHIND_QUOTE: [&[u8]; 4] = [b"||casewhen", b"||(casewhen", b"crossjoin(select", b"leftjoin(select"];
    if memchr::memchr(b'(', s).is_none() && memmem::find(s, b"||").is_none() {
        return false;
    }
    let dense: Vec<u8> = s.iter().filter(|c| !c.is_ascii_whitespace()).map(u8::to_ascii_lowercase).collect();
    let ends = |at: usize| matches!(dense[..at].last(), Some(b'\'' | b'"' | b'`'));
    let mut behind = BEHIND_QUOTE.iter().flat_map(|order| memmem::find_iter(&dense, order)).filter(|at| ends(*at)).peekable();
    ALONE.iter().any(|order| memmem::find(&dense, order).is_some())
        || behind.peek().is_some() && {
            let places: Vec<usize> = behind.collect();
            b"'\"`".iter().any(|quote| is_outside(s, *quote, &places))
        }
}

/// Whether one of `places`, which count no blanks, is outside of all quotes if the text stands within `quote` in the query of a program. In
/// `SELECT * FROM "orders" CROSS JOIN (SELECT 1)`, which somebody asks about, the quotes belong together, and the join would be within them.
fn is_outside(s: &[u8], quote: u8, places: &[usize]) -> bool {
    let has = |signs: &[u8]| memmem::find(s, signs).is_some();
    // What a reader of quotes alone takes for something else
    if [&b"\\'"[..], b"\\\"", b"/*", b"--", b"#", b"$$", b"q'", b"Q'"].iter().any(|signs| has(signs)) {
        return true;
    }
    let is_letter = |at: usize| s.get(at).is_some_and(u8::is_ascii_alphabetic);
    // can't, it's
    let is_apostrophe =
        |at: usize| at > 0 && is_letter(at - 1) && matches!(s.get(at + 1), Some(b't' | b's' | b'm' | b'd')) && s.get(at + 2) == Some(&b' ');
    let (mut open, mut count, mut next) = (Some(quote), 0, 0);
    let mut places = places.to_vec();
    places.sort_unstable();
    for (at, c) in s.iter().enumerate().filter(|(_, c)| !c.is_ascii_whitespace()) {
        while places.get(next).is_some_and(|place| *place == count) {
            if open.is_none() {
                return true;
            }
            next += 1;
        }
        count += 1;
        match open {
            Some(quote) if *c == quote && !is_apostrophe(at) => open = None,
            None if matches!(c, b'\'' | b'"' | b'`') && !is_apostrophe(at) => open = Some(*c),
            _ => {}
        }
    }
    false
}

/// Whether these are words of a person: "12 Union Select Road", a column without a table, and "if a < b and c > d then 1=1", which no query can go on
/// with.
fn is_told(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    // Each letter, digit and sign that such words have, and O'Fallon
    let is_letter = |at: usize| s.get(at).is_some_and(u8::is_ascii_alphabetic);
    let is_word = |(at, c): (usize, &u8)| {
        c.is_ascii_alphanumeric() || b" ,.<>=".contains(c) || *c == b'\'' && at > 0 && is_letter(at - 1) && is_letter(at + 1)
    };
    if !s.iter().enumerate().all(is_word) {
        return false;
    }
    let mut words = s.split(|c| *c == b' ').filter(|word| !word.is_empty()).skip(1);
    let is_condition =
        s.get(..3).is_some_and(|start| start.eq_ignore_ascii_case(b"if ")) && words.clone().any(|word| among(word, &["THEN"]));
    // "Select Password From Users" is no street.
    let is_named = |word: &[u8]| {
        !RESERVED.has(word)
            && !CLAUSES.has(word)
            && word.split(|c| *c == b'\'').all(|part| matches!(part, [first, ..] if first.is_ascii_uppercase()))
    };
    let is_street = words.next().is_some_and(|word| word == b"Union")
        && words.next().is_some_and(|word| word == b"Select")
        && words.clone().next().is_some_and(|word| !among(word, &["Null", "User", "Version", "Sysdate"]))
        && words.all(is_named);
    is_condition || is_street
}

/// Whether a database would choose between values by comparing two numbers that are written out: `ELT(2095=2095,5859)`, `(3755=2912)*2912`
fn weighs_numbers(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    let name = s.iter().take(9).take_while(|c| c.is_ascii_alphabetic() || **c == b'_').count();
    let Some(rest) = s[name..].strip_prefix(b"(").filter(|_| name == 0 || among(&s[..name], &["ELT", "MAKE_SET", "IF", "IIF"])) else {
        return false;
    };
    let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
    let first = digits(rest);
    let Some(second) = rest[first..].strip_prefix(b"=").filter(|_| first > 1) else { return false };
    let length = digits(second);
    length > 1
        && match &second[length..] {
            [b',', ..] => name > 0,
            [b')', b'*', rest @ ..] => name == 0 && digits(rest) > 1,
            _ => false,
        }
}

/// Whether the text ends a value of an UPDATE and writes more columns, the last of which ends with the quote of the program: `ann',role='admin`
fn sets_columns(s: &[u8]) -> bool {
    let Some(first) = memchr2(b'\'', b'"', s) else { return false };
    let quote = s[first];
    let after = |s: &[u8]| -> usize {
        let mut at = 0;
        loop {
            at += s[at..].iter().take_while(|c| c.is_ascii_whitespace()).count();
            match s[at..].strip_prefix(b"/*").and_then(|rest| memmem::find(rest, b"*/")) {
                Some(length) => at += length + 4,
                None => return at,
            }
        }
    };
    let mut rest = &s[first + 1..];
    loop {
        rest = &rest[after(rest)..];
        let Some(column) = rest.strip_prefix(b",") else { return false };
        let column = &column[after(column)..];
        let length = column.iter().take_while(|c| is_name(**c) || matches!(c, b'`' | b'.')).count();
        let Some(value) = column[length..][after(&column[length..])..].strip_prefix(b"=").filter(|_| length > 0) else { return false };
        let Some(value) = value[after(value)..].strip_prefix(&[quote]) else { return false };
        match memchr(quote, value) {
            Some(end) => rest = &value[end + 1..],
            None => return true,
        }
    }
}

/// Whether there is a comment or one of the words without which nothing in `s` can be sure. Most texts have none, and are not read any further.
fn may_be_sure(s: &[u8]) -> bool {
    static JOINING: Words = Words::new(&["OR", "AND", "XOR"]);
    static ORDERS: Words =
        Words::new(&["UNION", "DROP", "CREATE", "ALTER", "TRUNCATE", "INSERT", "DELETE", "UPDATE", "WAITFOR", "EXEC", "EXECUTE"]);
    let compares = memchr3(b'=', b'<', b'>', s).is_some() || memchr2(b'(', b'!', s).is_some();
    effort::spend(s.len() / 8);
    memmem::find(s, b"/*").is_some()
        || memmem::find(s, b"--").is_some()
        || memchr(b'#', s).is_some_and(|at| memchr(b'\n', &s[at..]).is_some())
        || compares && memmem::find(s, b"&&").is_some()
        || s.split(|c| !is_name(*c)).any(|word| {
            // 1or 1=1
            let word = &word[word.iter().take_while(|c| c.is_ascii_digit()).count()..];
            ORDERS.has(word) || compares && JOINING.has(word)
        })
}

fn runs_somehow(s: &[u8], is_strict: bool) -> bool {
    // A blank that does not break lines is one for some databases.
    if memmem::find(s, b"\xc2\xa0").is_some() {
        let mut plain = Vec::with_capacity(s.len());
        for c in s {
            match c {
                0xa0 if plain.last() == Some(&0xc2) => *plain.last_mut().expect("there is one") = b' ',
                c => plain.push(*c),
            }
        }
        return runs_somehow(&plain, is_strict);
    }
    // MongoDB reads a script in some places, and there a comment begins with //: '||1==1//
    if !is_strict
        && let Some(text) = s.trim_ascii_end().strip_suffix(b"//")
        && matches!(text.first(), Some(b'\'' | b'"'))
    {
        return runs_somehow(&[text, b"-- "].concat(), is_strict);
    }
    in_some_way(s, is_strict) && !super::condition::is_whole(s) || orders_behind(s, is_strict) || !is_strict && ends_value(s)
}

/// Whether the text ends the value of the program and does nothing more, as somebody does who looks for a place that lets him: `ann';`,
/// `5' IS NULL`, `1')::int`
fn ends_value(s: &[u8]) -> bool {
    let mut quotes = s.iter().enumerate().filter(|(_, c)| matches!(c, b'\'' | b'"'));
    let Some((at, _)) = quotes.next() else { return false };
    if quotes.next().is_some() || s.len() > 256 {
        return false;
    }
    let rest = &s[at + 1..];
    let rest = rest[rest.iter().take_while(|c| **c == b')').count()..].trim_ascii();
    let is_word = |word: &str| rest.len() >= word.len() && rest[..word.len()].eq_ignore_ascii_case(word.as_bytes());
    // Not O'; but 'ann@example.com' and what else has no blank in it
    rest == b";" && at > 2 && !s[..at].contains(&b' ')
        || is_word("is null")
        || is_word("is not null")
        || rest.strip_prefix(b"::").is_some_and(|kind| TYPES.iter().any(|known| kind.eq_ignore_ascii_case(known.as_bytes())))
}

/// Kinds of values that somebody turns another one into: `1::int`
const TYPES: [&str; 14] =
    ["int", "integer", "int4", "int8", "bigint", "numeric", "float", "text", "varchar", "char", "regclass", "date", "json", "bool"];

/// Statements that do something, behind a semicolon. Whatever stands in front of it, a database that takes several of them runs this one.
fn orders_behind(s: &[u8], is_strict: bool) -> bool {
    effort::tries(memchr::memchr_iter(b';', s)).any(|at| {
        let line = s[at + 1..].trim_ascii_start();
        let word = &line[..line.iter().take(16).take_while(|c| c.is_ascii_alphabetic()).count()];
        among(
            word,
            &[
                "DROP", "CREATE", "ALTER", "TRUNCATE", "INSERT", "DELETE", "UPDATE", "WAITFOR", "EXEC", "EXECUTE", "GRANT", "REVOKE",
                "DECLARE", "BACKUP",
            ],
        ) && {
            let mut r = Reader {
                s,
                at: at + 1,
                next: End,
                after: at + 1,
                quote: 0,
                depth: 0,
                cut: None,
                strong: false,
                joined: false,
                commented: false,
                certain: false,
                is_strict,
                dollars: 8,
            };
            matches!(r.advance().and_then(|()| r.statement()), Err(Stop::Runs))
        }
    })
}

fn in_some_way(s: &[u8], is_strict: bool) -> bool {
    if in_any_place(s, is_strict) {
        return true;
    }
    // Some programs take comments out: un/**/ion
    let whole = memmem::find(s, b"/*").filter(|at| *at > 0 && s[at - 1].is_ascii_alphabetic()).and_then(|_| without_comments(s));
    if whole.as_ref().is_some_and(|whole| in_any_place(whole, is_strict)) {
        return true;
    }
    // A + that stands for a blank, in a text that was written so twice
    let text = whole.as_deref().unwrap_or(s);
    text.contains(&b'+')
        && !text.contains(&b' ')
        && in_any_place(&text.iter().map(|c| if *c == b'+' { b' ' } else { *c }).collect::<Vec<_>>(), is_strict)
}

fn in_any_place(s: &[u8], is_strict: bool) -> bool {
    // As a value without quotes: a whole one, or what comes behind one.
    if reads(s, 0, 0, true, is_strict) || reads(s, 0, 0, false, is_strict) {
        return true;
    }
    b"'\"`".iter().copied().any(|quote| {
        let mut ends = Vec::new();
        // Behind the first quote, and behind the first one that no backslash takes its meaning.
        if let Some(first) = memchr(quote, s) {
            ends.push(first);
            let mut at = 0;
            while let Some(c) = s.get(at) {
                match c {
                    b'\\' => at += 1,
                    c if *c == quote => {
                        ends.push(at);
                        break;
                    }
                    _ => {}
                }
                at += 1;
            }
        }
        ends.dedup();
        ends.into_iter().any(|end| reads(s, end + 1, quote, false, is_strict))
    })
}

/// The text without what stands between /* and */. Nothing: one of them does not end.
fn without_comments(s: &[u8]) -> Option<Vec<u8>> {
    let (mut whole, mut rest) = (Vec::with_capacity(s.len()), s);
    while let Some(start) = memmem::find(rest, b"/*") {
        whole.extend_from_slice(&rest[..start]);
        rest = &rest[start + 2..];
        rest = &rest[memmem::find(rest, b"*/")? + 2..];
    }
    whole.extend_from_slice(rest);
    Some(whole)
}

fn reads(s: &[u8], from: usize, quote: u8, is_value: bool, is_strict: bool) -> bool {
    let mut r = Reader {
        s,
        at: from,
        next: End,
        after: from,
        quote,
        depth: 0,
        cut: None,
        strong: false,
        joined: false,
        commented: false,
        certain: false,
        is_strict,
        dollars: 8,
    };
    let read = r.advance().and_then(|()| r.text(is_value));
    match read {
        Err(Stop::Broken) => false,
        Err(Stop::Runs) => true,
        Ok(()) => r.strong && r.is_enough(),
    }
}

impl<'a> Reader<'a> {
    /// Whether what was read so far counts.
    fn is_enough(&self) -> bool {
        !self.is_strict || self.commented || self.certain
    }

    // Tokens

    fn advance(&mut self) -> Read<()> {
        self.at = self.after;
        let next = self.token();
        // Every pass goes through here, and all that it goes over.
        if effort::spend(self.after - self.at + 2) {
            return Err(Stop::Runs);
        }
        self.next = next?;
        Ok(())
    }

    fn follows(&self, text: &[u8]) -> bool {
        self.s[self.after..].starts_with(text)
    }

    /// Where the bracket stands that follows the word, if there are only blanks and comments between them.
    fn bracket_behind(&self) -> Option<usize> {
        let mut at = self.after;
        loop {
            at += self.s[at..].iter().take_while(|c| c.is_ascii_whitespace()).count();
            match &self.s[at..] {
                [b'(', ..] => return Some(at),
                [b'/', b'*', rest @ ..] => {
                    effort::spend(rest.len() / 16);
                    at += memmem::find(rest, b"*/")? + 4;
                }
                _ => return None,
            }
        }
    }

    /// Goes over blanks and comments.
    fn skip(&mut self) {
        loop {
            let Some(c) = self.s.get(self.after) else { return };
            match c {
                0..=b' ' | 0xa0 => self.after += 1,
                b'-' if self.follows(b"--") => self.line_comment(),
                b'#' => self.line_comment(),
                // What stands in such a comment is read by MySQL.
                b'/' if self.follows(b"/*!") => {
                    self.after += 3;
                    self.after += self.s[self.after..].iter().take(6).take_while(|c| c.is_ascii_digit()).count();
                }
                b'*' if self.follows(b"*/") => self.after += 2,
                b'/' if self.follows(b"/*") => match memmem::find(&self.s[self.after + 2..], b"*/") {
                    Some(length) => {
                        self.commented = true;
                        self.after += length + 4;
                    }
                    None => {
                        self.cut = Some(self.after);
                        self.after = self.s.len();
                    }
                },
                _ => return,
            }
        }
    }

    fn line_comment(&mut self) {
        match memchr(b'\n', &self.s[self.after..]) {
            Some(length) => {
                self.commented = true;
                self.after += length + 1;
            }
            None => {
                self.cut = Some(self.after);
                self.after = self.s.len();
            }
        }
    }

    fn token(&mut self) -> Read<Token<'a>> {
        self.skip();
        let rest = &self.s[self.after..];
        let Some(&c) = rest.first() else { return Ok(End) };
        let length = |is: &dyn Fn(u8) -> bool| rest.iter().position(|c| !is(*c)).unwrap_or(rest.len());
        match c {
            b'\'' | b'"' => self.quoted(c),
            b'`' => {
                let text = self.quoted(c)?;
                Ok(if text == Text(true) { Name } else { text })
            }
            b'0'..=b'9' => Ok(self.number()),
            b'.' if rest.get(1).is_some_and(u8::is_ascii_digit) => Ok(self.number()),
            b'@' if rest.starts_with(b"@@") || rest.get(1).is_some_and(|c| is_name(*c)) => {
                let start = 1 + usize::from(rest.starts_with(b"@@"));
                let name = rest[start..].iter().position(|c| !is_name(*c) && *c != b'.').unwrap_or(rest.len() - start);
                self.after += start + name;
                if name > 0 { Ok(Variable) } else { Ok(Sign(&rest[..2])) }
            }
            b'@' if !matches!(rest.get(1), Some(b'>' | b'@' | b'`' | b'\'' | b'"')) => {
                self.after += 1;
                Ok(Variable)
            }
            b'@' if matches!(rest.get(1), Some(b'`' | b'\'' | b'"')) => {
                self.after += 1;
                self.quoted(rest[1])?;
                Ok(Variable)
            }
            b'?' if !matches!(rest.get(1), Some(b'|' | b'&')) => {
                self.after += 1;
                Ok(Variable)
            }
            b':' if rest.get(1).is_some_and(|c| is_name(*c)) => {
                self.after += 1 + rest[1..].iter().position(|c| !is_name(*c)).unwrap_or(rest.len() - 1);
                Ok(Variable)
            }
            b'$' => self.dollar(),
            // [name] in SQL Server
            b'[' if rest.get(1).is_some_and(|c| is_name(*c) && !c.is_ascii_digit()) => {
                let end = rest[1..].iter().position(|c| !is_name(*c) && *c != b' ' && *c != b'.').ok_or(Stop::Broken)?;
                if rest[end + 1] == b']' {
                    self.after += end + 2;
                    return Ok(Name);
                }
                self.after += 1;
                Ok(Sign(&rest[..1]))
            }
            c if is_name(c) => {
                let end = length(&is_name);
                // N'text', x'41' and _utf8'text'
                if matches!(rest.get(end), Some(b'\'' | b'"')) && (end == 1 && b"nxbeqNXBEQ".contains(&c) || c == b'_') {
                    self.after += end;
                    return self.quoted(rest[end]);
                }
                self.after += end;
                Ok(Word(&rest[..end]))
            }
            _ => {
                let sign = OPERATORS.at(rest).map_or(1, <[u8]>::len);
                // :: names a type.
                let sign = if rest.starts_with(b"::") { 2 } else { sign };
                self.after += sign;
                Ok(Sign(&rest[..sign]))
            }
        }
    }

    fn quoted(&mut self, quote: u8) -> Read<Token<'a>> {
        self.after += 1;
        let start = self.after;
        while let Some(&c) = self.s.get(self.after) {
            self.after += 1;
            match c {
                b'\\' if quote != b'`' => self.after = (self.after + 1).min(self.s.len()),
                c if c == quote && self.s.get(self.after) == Some(&quote) => self.after += 1,
                c if c == quote => return Ok(Text(true)),
                _ => {}
            }
        }
        // The program closes it.
        if quote == self.quote || self.s.len() - start <= 64 { Ok(Text(false)) } else { Err(Stop::Broken) }
    }

    fn number(&mut self) -> Token<'a> {
        let rest = &self.s[self.after..];
        let digits = |from: usize| rest[from..].iter().position(|c| !c.is_ascii_digit()).unwrap_or(rest.len() - from);
        let mut end = if rest.starts_with(b"0x") || rest.starts_with(b"0X") {
            2 + rest[2..].iter().position(|c| !c.is_ascii_hexdigit()).unwrap_or(rest.len() - 2)
        } else {
            let mut end = digits(0);
            if rest.get(end) == Some(&b'.') {
                end += 1 + digits(end + 1);
            }
            if matches!(rest.get(end), Some(b'e' | b'E')) {
                let sign = usize::from(matches!(rest.get(end + 1), Some(b'+' | b'-')));
                let exponent = digits((end + 1 + sign).min(rest.len()));
                end += if exponent > 0 { 1 + sign + exponent } else { 0 };
            }
            end
        };
        // 1or 1=1 is a number and a word, 4f3c a name.
        let word = rest[end..].iter().position(|c| !is_name(*c)).unwrap_or(rest.len() - end);
        if word > 0
            && !among(
                &rest[end..end + word],
                &[
                    "AND", "OR", "XOR", "UNION", "DIV", "MOD", "LIKE", "BETWEEN", "IS", "IN", "ORDER", "GROUP", "HAVING", "LIMIT", "FROM",
                    "WHERE", "AS",
                ],
            )
        {
            end += word;
            self.after += end;
            return Word(&rest[..end]);
        }
        self.after += end;
        Number
    }

    /// `$$text$$`, `$tag$text$tag$`, `$1` and money.
    fn dollar(&mut self) -> Read<Token<'a>> {
        let rest = &self.s[self.after..];
        let name = rest[1..].iter().position(|c| !c.is_ascii_alphanumeric() && *c != b'_').ok_or(Stop::Broken)?;
        if rest[1 + name] == b'$' && self.dollars > 0 {
            self.dollars -= 1;
            let tag = &rest[..name + 2];
            if let Some(length) = memmem::find(&rest[tag.len()..], tag) {
                self.after += 2 * tag.len() + length;
                return Ok(Text(true));
            }
        }
        self.after += 1 + name;
        if name > 0 { Ok(Variable) } else { Err(Stop::Broken) }
    }

    // Grammar

    fn word(&self) -> &'a [u8] {
        if let Word(w) = self.next { w } else { b"" }
    }

    fn is(&self, name: &str) -> bool {
        is(self.word(), name)
    }

    fn take(&mut self, name: &str) -> Read<bool> {
        let there = self.is(name);
        if there {
            self.advance()?;
        }
        Ok(there)
    }

    fn sign(&mut self, sign: &[u8]) -> Read<bool> {
        let there = self.next == Sign(sign);
        if there {
            self.advance()?;
        }
        Ok(there)
    }

    fn is_open(&self) -> bool {
        self.next == Sign(b"(")
    }

    /// Whether one of these signs stands from here on.
    fn has_ahead(&self, is: impl Fn(&u8) -> bool) -> bool {
        let rest = &self.s[self.at..];
        let at = rest.iter().position(is);
        effort::spend(at.unwrap_or(rest.len()));
        at.is_some()
    }

    /// Whether one of these words stands in what is left of the statement.
    fn says(&self, words: &[&str]) -> bool {
        let rest = &self.s[self.at..];
        let rest = &rest[..memchr::memchr(b';', rest).unwrap_or(rest.len())];
        effort::spend(4 * rest.len());
        words.iter().any(|word| rest.windows(word.len()).any(|w| w.eq_ignore_ascii_case(word.as_bytes())))
    }

    fn deeper(&mut self) -> Read<()> {
        self.depth += 1;
        if self.depth > DEEPEST { Err(Stop::Runs) } else { Ok(()) }
    }

    /// The whole text.
    fn text(&mut self, is_value: bool) -> Read<()> {
        // What the program has in front of the text, a number or a text in quotes, is more than a name.
        let mut solid = true;
        if is_value {
            if self.is("SELECT") || self.is("WITH") {
                self.query()?;
            } else if among(
                self.word(),
                &[
                    "CREATE", "DROP", "ALTER", "TRUNCATE", "INSERT", "DELETE", "UPDATE", "EXEC", "EXECUTE", "DECLARE", "WAITFOR", "GRANT",
                    "REVOKE", "BACKUP", "RESTORE",
                ],
            ) {
                self.whole_statement()?;
            } else {
                solid = self.value()?;
            }
        } else if self.quote != 0 && self.next == End {
            // Only a comment behind the quote, as in admin'--
            return self.end();
        }
        self.rest(true, solid)?;
        self.end()
    }

    /// What stands at the end decides whether the statement is whole.
    fn end(&mut self) -> Read<()> {
        if let Some(at) = self.cut {
            let comment = self.s[at..].trim_ascii_end();
            // 1--- is an abbreviation for "no answer", not a comment.
            // Only signs, as in 1-- - and 1#.
            let is_short = at > 0 && !comment.starts_with(b"---") && comment.iter().all(|c| b"-+ #/*".contains(c));
            let is_plain = comment.len() < 64 && comment.iter().filter(|c| !c.is_ascii_alphanumeric() && **c != b' ').count() < 6;
            self.strong |= is_short || self.quote != 0 && is_plain;
        } else if self.quote != 0 && self.next == Text(false) {
            self.strong |= self.joined;
        }
        Ok(())
    }

    /// Values joined by AND, OR and the like. Returns whether they hold more than names.
    fn value(&mut self) -> Read<bool> {
        self.deeper()?;
        let mut solid = self.comparison(true)?;
        while let Word(_) | Sign(b"&&") = self.next
            && (among(self.word(), &["AND", "OR", "XOR"]) || self.next == Sign(b"&&"))
        {
            let is_sign = self.next == Sign(b"&&");
            self.advance()?;
            // An address may end in "&&".
            if is_sign && self.is_open_end() {
                break;
            }
            if self.is("SELECT") {
                // 1 AND SELECT SUBSTR(a,1,1) FROM b > 'x': the brackets are missing, but the meaning is clear.
                let start = self.at;
                self.query()?;
                self.strong &= self.s[start..self.at].contains(&b'(');
                self.comparison(false)?;
                solid = true;
                continue;
            }
            let right = self.is_open_end() || self.other_side()?;
            self.joined = true;
            self.strong |= solid && !self.is_open_end() || right;
            solid |= right;
        }
        self.depth -= 1;
        Ok(solid)
    }

    /// What stands behind AND and OR. No sentence and no filter has OR 'a'='b' or OR sleep(5).
    fn other_side(&mut self) -> Read<bool> {
        let start = self.at;
        let is_constant = matches!(self.next, Text(true) | Number);
        let calls =
            is_dangerous(self.word()) && self.bracket_behind().is_some_and(|at| at == self.after || self.s[self.after..at].contains(&b'/'));
        let is_more = self.comparison(true)?;
        // The last text goes on in the program.
        let end = if self.next == Text(false) { self.s.len() } else { self.at };
        self.certain |= calls || is_constant && compares_constants(&self.s[start..end]);
        Ok(is_more)
    }

    /// The text ends behind an operator: the program goes on with a value.
    fn is_open_end(&self) -> bool {
        self.next == End && self.cut.is_none() && self.quote == 0
    }

    /// Values joined by any other operator. `whole`: the first one is not read yet.
    fn comparison(&mut self, whole: bool) -> Read<bool> {
        let mut solid = whole && self.operand()?;
        let mut is_chain = false;
        loop {
            match self.next {
                Text(false) if self.quote != 0 => return Ok(solid),
                // 'a' 'b' is one text.
                Text(_) => self.advance()?,
                Sign(b"::") => {
                    self.advance()?;
                    // 1::int says that somebody asks a database.
                    self.strong |= solid && among(self.word(), &TYPES);
                    self.name()?;
                }
                Sign(b"[") => {
                    self.advance()?;
                    self.value()?;
                    if !self.sign(b"]")? {
                        return Err(Stop::Broken);
                    }
                }
                Sign(sign) if OPERATORS.has(sign) && sign != b"&&" => {
                    self.advance()?;
                    if self.is_open_end() {
                        return Ok(solid);
                    }
                    let call = self.word();
                    let is_text = matches!(self.next, Text(_));
                    let right = self.operand()?;
                    let compares = matches!(sign, b"=" | b"<" | b">" | b"<=" | b">=" | b"<>" | b"!=" | b"<=>");
                    // 'a/b' has only names in it.
                    self.joined |= right || is_text || compares;
                    is_chain = true;
                    // user || lpad(user, 7, 1)
                    self.strong |= sign == b"||" && right && kind(call) == Some(b'f');
                    solid |= right || compares;
                }
                Word(w) if JOINS.has(w) => {
                    self.advance()?;
                    if self.is_open_end() {
                        return Ok(solid);
                    }
                    self.operand()?;
                    (self.joined, solid) = (true, true);
                }
                Word(w) if is(w, "IN") => {
                    self.advance()?;
                    if !self.is_open() {
                        return Err(Stop::Broken);
                    }
                    self.operand()?;
                    (self.joined, self.strong, solid) = (true, true, true);
                }
                Word(w) if is(w, "IS") => {
                    self.advance()?;
                    self.take("NOT")?;
                    // "is-red is-bold" are the names of styles, and programs say that something "is not defined".
                    if self.take("DISTINCT")? && !self.take("FROM")? || self.next == Sign(b"-") || self.is("defined") {
                        return Err(Stop::Broken);
                    }
                    self.operand()?;
                    // 1 || name IS NOT NULL
                    self.strong |= self.joined || is_chain;
                    (self.joined, solid) = (true, true);
                }
                Word(w) if is(w, "NOT") => {
                    self.advance()?;
                    // SQLite has "a NOT NULL" as well.
                    if self.take("NULL")? {
                        (self.joined, solid) = (true, true);
                    } else if !JOINS.has(self.word()) && !self.is("IN") {
                        return Err(Stop::Broken);
                    }
                }
                Word(w) if is(w, "COLLATE") => {
                    self.advance()?;
                    self.name()?;
                }
                Word(w) if among(w, &["ISNULL", "NOTNULL"]) => {
                    self.advance()?;
                    (self.joined, solid) = (true, true);
                }
                _ => return Ok(solid),
            }
        }
    }

    fn name(&mut self) -> Read<()> {
        match self.next {
            Word(w) if !RESERVED.has(w) => self.advance()?,
            Name | Variable => self.advance()?,
            Text(_) => return self.advance(),
            _ => return Err(Stop::Broken),
        }
        while self.next == Sign(b".") {
            self.advance()?;
            match self.next {
                Word(_) | Name | Sign(b"*") | Number => self.advance()?,
                Sign(b".") => {}
                _ => return Err(Stop::Broken),
            }
        }
        if self.is_open() {
            self.brackets()?;
        }
        Ok(())
    }

    /// The name behind AS, which may be a word of the language too.
    fn new_name(&mut self) -> Read<()> {
        match self.next {
            Word(_) => self.advance(),
            _ => self.name(),
        }
    }

    /// Returns whether it is more than a name.
    fn operand(&mut self) -> Read<bool> {
        loop {
            match self.next {
                Sign(b"+" | b"-" | b"~" | b"!" | b"@" | b"~*") => self.advance()?,
                Word(w) if BEFORE.has(w) => {
                    self.advance()?;
                    // As a name: date = 5
                    if matches!(self.next, End | Sign(b")" | b"," | b"=" | b"<" | b">")) {
                        return Ok(false);
                    }
                }
                _ => break,
            }
        }
        match self.next {
            Number | Variable => {
                self.advance()?;
                if self.is_open() {
                    return Err(Stop::Broken);
                }
                Ok(true)
            }
            Text(true) => self.advance().map(|()| false),
            Text(false) => Ok(false),
            Sign(b"*") => self.advance().map(|()| false),
            Sign(b"(") => {
                self.brackets()?;
                Ok(true)
            }
            Sign(b"{") => {
                // {fn name()} and {d '2024-01-01'}
                self.advance()?;
                self.name()?;
                self.value()?;
                self.sign(b"}")?.then_some(true).ok_or(Stop::Broken)
            }
            Word(w) if CALLS.has(w) && self.follows(b"(") => {
                self.advance()?;
                self.brackets()?;
                Ok(true)
            }
            Word(w) if is(w, "CASE") => {
                self.advance()?;
                self.case()?;
                Ok(true)
            }
            Word(w) if among(w, &["NULL", "TRUE", "FALSE", "DEFAULT"]) => self.advance().map(|()| true),
            Word(w) if is(w, "SELECT") && self.depth > 1 => {
                self.query()?;
                Ok(true)
            }
            Word(w) => {
                // No database has a longer name for a column or a function. For a new one behind AS it may be longer.
                if w.len() > 128 {
                    return Err(Stop::Broken);
                }
                let bracket = self.bracket_behind();
                let at = bracket.unwrap_or(self.after);
                // sleep/**/(5) is written by nobody who tells of a sleep (of 5 hours).
                let is_joined = bracket.is_some_and(|at| at == self.after || self.s[self.after..at].contains(&b'/'));
                self.name()?;
                // A function with its brackets.
                let is_there = bracket.is_some();
                // "a set (8 pieces)" calls nothing.
                let is_call = is_there && (is_joined || kind(w) == Some(b'f'));
                if is_joined && kind(w) == Some(b'f') && is_dangerous(w) {
                    self.strong = true;
                }
                // IF(1=1, a, b) asks nothing, but shows somebody that the database answers.
                if is_call && among(w, &["IF", "IIF"]) && decides(in_brackets(&self.s[at..])) {
                    self.strong = true;
                }
                Ok(is_call || among(w, &VALUES))
            }
            Name => {
                self.name()?;
                Ok(false)
            }
            Sign(_) | End => Err(Stop::Broken),
        }
    }

    /// CASE WHEN a THEN b ELSE c END
    fn case(&mut self) -> Read<()> {
        if !self.is("WHEN") {
            self.value()?;
        }
        let mut is_first = true;
        while self.take("WHEN")? {
            self.value()?;
            if !self.take("THEN")? {
                return Err(Stop::Broken);
            }
            self.value()?;
            is_first = false;
        }
        if self.take("ELSE")? {
            self.value()?;
        }
        if is_first || !self.take("END")? {
            return Err(Stop::Broken);
        }
        self.strong = true;
        Ok(())
    }

    /// (a, b), (SELECT …), and what stands in the brackets of a function.
    fn brackets(&mut self) -> Read<()> {
        self.deeper()?;
        self.advance()?;
        if !self.sign(b")")? {
            if self.is_enough() && self.is("UNION") {
                return Err(Stop::Runs);
            }
            if self.is("SELECT") || self.is("WITH") {
                self.query()?;
            } else if self.is("VALUES") || self.is("TABLE") {
                self.advance()?;
                self.value()?;
            } else {
                // TRIM(BOTH ' ' FROM a)
                if among(self.word(), &["BOTH", "LEADING", "TRAILING"]) {
                    self.advance()?;
                }
                self.value()?;
            }
            self.rest(false, true)?;
            if !self.sign(b")")? {
                // The program closes the ones that are open at the end.
                if !matches!(self.next, End | Text(false)) {
                    return Err(Stop::Broken);
                }
            }
        }
        self.depth -= 1;
        Ok(())
    }

    /// SELECT a, b FROM c …
    fn query(&mut self) -> Read<()> {
        self.deeper()?;
        if self.take("WITH")? {
            self.take("RECURSIVE")?;
            loop {
                self.name()?;
                if !self.take("AS")? || !self.is_open() {
                    return Err(Stop::Broken);
                }
                self.brackets()?;
                if !self.sign(b",")? {
                    break;
                }
            }
        }
        if !self.take("SELECT")? {
            return Err(Stop::Broken);
        }
        if self.next == End {
            return Ok(());
        }
        while among(
            self.word(),
            &["ALL", "DISTINCT", "DISTINCTROW", "HIGH_PRIORITY", "STRAIGHT_JOIN", "SQL_NO_CACHE", "SQL_CACHE", "SQL_CALC_FOUND_ROWS"],
        ) {
            self.advance()?;
        }
        if self.take("TOP")? {
            self.operand()?;
            self.take("PERCENT")?;
        }
        let mut solid = self.value()? | (self.s[..self.at].trim_ascii_end().ends_with(b"*"));
        self.alias()?;
        while self.sign(b",")? {
            self.value()?;
            self.alias()?;
            solid = true;
        }
        self.strong |= solid || self.is("FROM");
        self.depth -= 1;
        Ok(())
    }

    fn alias(&mut self) -> Read<()> {
        if self.take("AS")? {
            return self.new_name();
        }
        match self.next {
            Word(w) if !RESERVED.has(w) && !CLAUSES.has(w) => self.advance(),
            Name => self.advance(),
            _ => Ok(()),
        }
    }

    /// Everything that can come behind a value. `solid`: that value is more than a name.
    fn rest(&mut self, is_outside: bool, solid: bool) -> Read<()> {
        let mut aliases = 0;
        // The last thing that was read is a table.
        let mut is_table = false;
        // The last thing that was read is a new name, so no operator can follow.
        let mut is_named = false;
        loop {
            if std::mem::take(&mut is_named)
                && (matches!(self.next, Sign(sign) if OPERATORS.has(sign) && sign != b"*") || JOINS.has(self.word()))
            {
                return Err(Stop::Broken);
            }
            // "Select a chair from oak or pine": no condition can stand behind a table, but the next word of a sentence can.
            if std::mem::take(&mut is_table)
                && among(self.word(), &["AND", "OR"])
                && !self.has_ahead(|c| !c.is_ascii_alphabetic() && !b" ,.?".contains(c))
            {
                return Err(Stop::Broken);
            }
            match self.next {
                End | Text(false) => return Ok(()),
                Text(true) => self.advance()?,
                Sign(b")") if is_outside => {
                    self.advance()?;
                }
                Sign(b")") => return Ok(()),
                Sign(b",") => {
                    self.advance()?;
                    self.value()?;
                }
                Sign(b";") if is_outside => {
                    // What comes before it is whole.
                    if self.strong && self.is_enough() {
                        return Err(Stop::Runs);
                    }
                    self.advance()?;
                    while self.sign(b"(")? {}
                    self.statement()?;
                }
                Sign(sign) if OPERATORS.has(sign) || sign == b"::" => {
                    self.more()?;
                }
                Sign(_) => return Err(Stop::Broken),
                Word(w) if among(w, &["UNION", "INTERSECT", "EXCEPT", "MINUS"]) => {
                    self.advance()?;
                    while among(self.word(), &["ALL", "DISTINCT"]) {
                        self.advance()?;
                    }
                    while self.sign(b"(")? {}
                    if self.is_enough() && (self.is("VALUES") || self.is("TABLE")) {
                        return Err(Stop::Runs);
                    }
                    let is_select = self.is("SELECT");
                    self.strong = false;
                    let start = self.at;
                    self.query()?;
                    // "Union Select Committee meets on Monday" has only names.
                    let read = &self.s[start..self.at];
                    let is_sentence =
                        read.iter().all(|c| c.is_ascii_alphanumeric() || *c == b' ') && read.split(|c| *c == b' ').count() > 3;
                    self.strong |= is_select && !is_sentence;
                    // UNION SELECT 1,2 and UNION SELECT name() are no words of a sentence.
                    self.certain |= self.s[start..self.at].iter().any(|c| b",(*'\"@".contains(c));
                }
                Word(w) if among(w, &["GROUP", "ORDER", "PARTITION"]) => {
                    self.advance()?;
                    self.take("SIBLINGS")?;
                    if !self.take("BY")? {
                        return Err(Stop::Broken);
                    }
                    // "Please order by phone" has only names.
                    self.strong |= self.value()? || solid;
                }
                Word(w) if among(w, &["ASC", "DESC"]) => {
                    self.advance()?;
                    if self.take("NULLS")? {
                        self.advance()?;
                    }
                }
                Word(w) if among(w, &["HAVING", "LIMIT", "OFFSET", "WHERE", "ON", "WHEN"]) => {
                    self.advance()?;
                    // "limit exceeded" and "where children play" have only names.
                    let is_more = self.value()?;
                    self.take("ROWS")?;
                    self.strong |= is_more && !is(w, "ON") && !is(w, "WHEN");
                }
                Word(w) if is(w, "FROM") => {
                    self.advance()?;
                    self.tables()?;
                    is_table = true;
                }
                Word(w) if is(w, "FOR") => {
                    self.advance()?;
                    self.operand()?;
                    self.alias()?;
                }
                Word(w) if among(w, &["USING", "SEPARATOR", "RETURNING", "WINDOW"]) => {
                    self.advance()?;
                    self.value()?;
                }
                Word(w) if is(w, "INTO") => {
                    self.advance()?;
                    let writes = among(self.word(), &["OUTFILE", "DUMPFILE"]);
                    if writes {
                        self.advance()?;
                    }
                    self.strong |= writes || self.next == Variable;
                    self.operand()?;
                }
                Word(w) if is(w, "PROCEDURE") => {
                    self.advance()?;
                    self.name()?;
                    self.strong = true;
                }
                Word(w) if among(w, &["WAITFOR", "EXEC", "EXECUTE", "DECLARE", "IF", "SHUTDOWN", "BEGIN"]) => self.statement()?,
                Word(w) if is(w, "SELECT") && self.quote == 0 && !is_outside => self.query()?,
                Word(w) if is(w, "WITH") => {
                    self.advance()?;
                    self.operand()?;
                }
                Word(w) if is(w, "END") => self.advance()?,
                Word(w) if JOINS.has(w) || among(w, &["AND", "OR", "XOR", "IN", "IS", "NOT", "COLLATE", "ISNULL", "NOTNULL"]) => {
                    self.more()?;
                }
                Word(w) if is(w, "AS") => {
                    self.advance()?;
                    self.new_name()?;
                }
                Word(_) | Name | Variable => {
                    // 5 items: a value and the name it gets.
                    aliases += 1;
                    if aliases > 1 {
                        return Err(Stop::Broken);
                    }
                    self.name()?;
                    is_named = true;
                }
                Number => return Err(Stop::Broken),
            }
        }
    }

    /// An operator behind a value that is read already, and what it is joined to.
    fn more(&mut self) -> Read<()> {
        self.deeper()?;
        let mut solid = self.comparison(false)?;
        while among(self.word(), &["AND", "OR", "XOR"]) || self.next == Sign(b"&&") {
            let is_sign = self.next == Sign(b"&&");
            self.advance()?;
            if is_sign && self.is_open_end() {
                break;
            }
            let right = !self.is_open_end() && self.other_side()?;
            self.joined = true;
            self.strong |= right || solid;
            solid |= right;
        }
        self.depth -= 1;
        Ok(())
    }

    fn tables(&mut self) -> Read<()> {
        loop {
            if self.is_open() {
                self.brackets()?;
            } else {
                self.name()?;
            }
            self.alias()?;
            let mut is_join = false;
            while among(self.word(), &["NATURAL", "LEFT", "RIGHT", "FULL", "CROSS", "INNER", "OUTER", "JOIN", "STRAIGHT_JOIN", "LATERAL"]) {
                self.advance()?;
                is_join = true;
            }
            if self.is("ON") || self.is("USING") {
                self.advance()?;
                self.value()?;
                is_join = among(self.word(), &["NATURAL", "LEFT", "RIGHT", "FULL", "CROSS", "INNER", "JOIN"]);
                while among(self.word(), &["NATURAL", "LEFT", "RIGHT", "FULL", "CROSS", "INNER", "OUTER", "JOIN"]) {
                    self.advance()?;
                }
            }
            if !is_join && !self.sign(b",")? {
                return Ok(());
            }
        }
    }

    /// The text begins with a statement, or with an order in English: "Delete from cart".
    fn whole_statement(&mut self) -> Read<()> {
        match self.statement() {
            Err(Stop::Runs) => {}
            other => return other,
        }
        let rest = &self.s[self.at..];
        if rest.iter().any(|c| matches!(c, b'(' | b'=' | b';' | b'\'' | b'@' | b'*')) || rest.windows(2).any(|w| w == b"--") {
            Err(Stop::Runs)
        } else {
            Err(Stop::Broken)
        }
    }

    /// A statement of its own, behind a semicolon.
    fn statement(&mut self) -> Read<()> {
        let Word(first) = self.next else {
            return if matches!(self.next, End | Text(false) | Sign(b";")) { Ok(()) } else { Err(Stop::Broken) };
        };
        if among(first, &["SELECT", "WITH"]) {
            self.query()?;
            self.strong = true;
            return Ok(());
        }
        self.advance()?;
        let second = self.next;
        // Words of a language that people speak as well: "if yes, click", "set your password", "call us"
        let has_signs = || self.has_ahead(|c| matches!(c, b'(' | b'=' | b'@' | b';'));
        let copies = is(first, "COPY") && copies_program(&self.s[self.at..]);
        let is_statement = match second {
            Word(w) => {
                let what = [
                    "TABLE",
                    "DATABASE",
                    "VIEW",
                    "INDEX",
                    "USER",
                    "LOGIN",
                    "PROCEDURE",
                    "PROC",
                    "FUNCTION",
                    "TRIGGER",
                    "SCHEMA",
                    "ROLE",
                    "TEMPORARY",
                    "TEMP",
                    "OR",
                    "EVENT",
                    "SEQUENCE",
                    "EXTENSION",
                    "SYSTEM",
                    "SESSION",
                ];
                match first.to_ascii_uppercase().as_slice() {
                    b"DROP" | b"CREATE" | b"ALTER" | b"TRUNCATE" => among(w, &what),
                    b"RENAME" => among(w, &["TABLE", "USER"]) && self.says(&[" to "]),
                    b"INSERT" | b"REPLACE" | b"MERGE" => is(w, "INTO"),
                    b"DELETE" => is(w, "FROM"),
                    b"UPDATE" => {
                        self.name()?;
                        self.is("SET")
                    }
                    b"WAITFOR" => among(w, &["DELAY", "TIME"]),
                    b"SHOW" => among(
                        w,
                        &[
                            "TABLES",
                            "DATABASES",
                            "SCHEMAS",
                            "VARIABLES",
                            "COLUMNS",
                            "GRANTS",
                            "PROCESSLIST",
                            "STATUS",
                            "CREATE",
                            "FULL",
                            "INDEX",
                            "GLOBAL",
                        ],
                    ),
                    b"COPY" => has_signs() || copies,
                    b"CALL" | b"DO" => has_signs(),
                    b"EXEC" | b"EXECUTE" | b"HANDLER" | b"USE" | b"PRAGMA" | b"ATTACH" => {
                        self.name()?;
                        !matches!(first.first(), Some(b'u' | b'U')) || matches!(self.next, End | Sign(b";"))
                    }
                    b"LOAD" => among(w, &["DATA", "XML", "EXTENSION"]),
                    b"GRANT" | b"REVOKE" => self.says(&[" to ", " from ", " on "]),
                    b"DECLARE" | b"SET" => has_signs(),
                    b"IF" => decides(&self.s[self.at..]),
                    b"BEGIN" | b"BACKUP" | b"RESTORE" => has_signs() || among(w, &["TRAN", "TRANSACTION", "DATABASE", "LOG"]),
                    _ => false,
                }
            }
            Variable | Name | Text(_) => among(first, &["DECLARE", "SET", "EXEC", "EXECUTE", "PRINT", "USE", "CALL"]),
            Sign(b"(") if is(first, "IF") => decides(&self.s[self.at..]),
            Sign(b"(") => among(first, &["EXEC", "EXECUTE", "DECLARE", "CALL", "PRINT"]) || copies,
            End | Sign(b";") => among(first, &["SHUTDOWN", "COMMIT", "ROLLBACK", "BEGIN", "END", "GO"]),
            Number => among(first, &["KILL", "PRINT"]),
            Sign(_) => false,
        };
        // "start exec now", "shutdown" and "if x > 10 then" are said about other things as well.
        let is_sure = || match first.to_ascii_uppercase().as_slice() {
            b"DROP" | b"CREATE" | b"ALTER" | b"TRUNCATE" | b"INSERT" | b"DELETE" | b"UPDATE" | b"WAITFOR" => true,
            b"COPY" => copies,
            b"EXEC" | b"EXECUTE" => {
                let name = self.s[self.at.min(self.s.len())..].trim_ascii_start();
                matches!(second, Word(w) if ["xp_", "sp_", "master"].iter().any(|front| w.len() > front.len() && w[..front.len()].eq_ignore_ascii_case(front.as_bytes())))
                    || matches!(second, Sign(b"(") | Variable) && name.iter().take(64).any(|c| b"'@".contains(c))
            }
            _ => false,
        };
        Err(if is_statement && (self.is_enough() || is_sure()) { Stop::Runs } else { Stop::Broken })
    }
}

/// COPY users TO PROGRAM 'id': the database runs a command.
fn copies_program(s: &[u8]) -> bool {
    effort::spend(4 * s.len());
    // A comment parts two words like a blank.
    let mut plain = Vec::with_capacity(s.len());
    let mut rest = s;
    while let Some((at, length)) = memmem::find(rest, b"/*").and_then(|at| Some((at, memmem::find(&rest[at..], b"*/")? + 2))) {
        plain.extend_from_slice(&rest[..at]);
        plain.push(b' ');
        rest = &rest[at + length..];
    }
    plain.extend_from_slice(rest);
    let words = plain.split(|c| c.is_ascii_whitespace()).filter(|word| !word.is_empty()).collect::<Vec<_>>();
    words.windows(2).enumerate().any(|(at, two)| {
        let next = words.get(at + 2).and_then(|word| word.first());
        // One name, or a question in brackets, stands before it.
        (at == 1 || words[0].starts_with(b"("))
            && among(two[0], &["FROM", "TO"])
            && two[1].get(..7).is_some_and(|word| is(word, "PROGRAM"))
            && matches!(two[1].get(7).or(next), Some(b'\'' | b'$'))
    })
}

/// Whether `s` compares two values that are written out: 1=1, 'a'<'b'. Only somebody who wants a certain answer does.
fn compares_constants(s: &[u8]) -> bool {
    let mut sides = 0;
    let mut quote = None;
    let mut compares = false;
    for c in s {
        match (quote, c) {
            (Some(open), c) if *c == open => quote = None,
            (Some(_), _) => {}
            (None, b'\'' | b'"') => (quote, sides) = (Some(*c), sides + 1),
            (None, b'=' | b'<' | b'>' | b'!') => compares = true,
            (None, c) if c.is_ascii_digit() || c.is_ascii_whitespace() || *c == b'.' => {}
            (None, _) => return false,
        }
    }
    compares && (sides == 2 || sides == 0)
}

/// What stands in the brackets at the beginning, as far as it decides.
fn in_brackets(s: &[u8]) -> &[u8] {
    let mut depth = 0;
    let end = s.iter().position(|c| {
        match c {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        depth == 0
    });
    let end = end.unwrap_or(s.len());
    // They are read a second time for what is in them.
    effort::spend(2 * end);
    &s[..end]
}

/// Whether an IF belongs to a database: `if(1=1,sleep(5),0)`. Search services have `if(eq(price,5),1,0)`, and scripts `if(a){b=1}`.
fn decides(rest: &[u8]) -> bool {
    /// Words that others have for the same.
    static ELSEWHERE: Words = Words::new(&[
        "ABS", "CEIL", "CONCAT", "COS", "COUNT", "DATE", "EXISTS", "EXP", "FLOOR", "IF", "IN", "LN", "LOG", "MAX", "MIN", "MOD", "NOT",
        "NOW", "POW", "ROUND", "SIN", "SQRT", "SUM", "TAN",
    ]);
    let mut at = 0;
    while at < rest.len() {
        let length = rest[at..].iter().position(|c| !is_name(*c)).unwrap_or(rest.len() - at);
        let word = &rest[at..at + length];
        let behind = rest[at + length..].trim_ascii_start();
        if length > 1 && !word[0].is_ascii_digit() {
            let calls = behind.starts_with(b"(") && kind(word) == Some(b'f') && !ELSEWHERE.has(word);
            if calls
                || is_dangerous(word)
                || among(word, &["SELECT", "WAITFOR", "EXEC", "EXECUTE", "RAISERROR", "SHUTDOWN", "PRINT", "BEGIN"])
            {
                return true;
            }
        }
        // 1=1 and 'a'='a'
        let is_plain = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_digit() || matches!(c, b'\'' | b'"'));
        if matches!(rest.get(at + length), Some(b'=' | b'<' | b'>'))
            && is_plain(rest[..at + length].trim_ascii_end().last())
            && word.iter().all(u8::is_ascii_digit)
            && is_plain(rest[at + length + 1..].trim_ascii_start().first())
        {
            return true;
        }
        at += length + 1;
    }
    false
}

/// Functions that do something by themselves, also where the result is not used.
fn is_dangerous(name: &[u8]) -> bool {
    among(
        name,
        &[
            "SLEEP",
            "BENCHMARK",
            "PG_SLEEP",
            "LOAD_FILE",
            "EXTRACTVALUE",
            "UPDATEXML",
            "PG_READ_FILE",
            "PG_LS_DIR",
            "LOAD_EXTENSION",
            "RANDOMBLOB",
            "ZEROBLOB",
            "GET_LOCK",
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::{runs, surely_runs};

    #[test]
    fn a_word_may_be_longer_than_all_that_are_known() {
        assert!(!runs("élocalhostsetincludecookiePD9waHAexpression(require_once".as_bytes()));
        assert!(runs(&[&b"1 or "[..], &b"a".repeat(100), b"=1 or 1=1"].concat()));
        assert!(runs(&[&b"1 union select password as "[..], &b"a".repeat(1000), b" from users"].concat()));
    }

    #[test]
    fn finds_what_changes_a_statement() {
        let missed = [
            "12 UNION SELECT road",
            "12 Union Select Null",
            "12 Union Select Password From Users",
            "12 Union Select Road'-- ",
            "if 1=1 then 1=1; drop table a",
            "'oR'2",
            "'oR'2'LiKE'2",
            "a\" CROSS JOIN (SELECT CURRENT_DATE AS day, 0 AS b) \"z",
            "SELECT * FROM a' || CASE WHEN 1=1 THEN 0 ELSE EXP(710) END || '",
            "x'||\"'\"||CASE WHEN 1=1 THEN 0 ELSE EXP(710) END||'",
            "x\\''||CASE WHEN 1=1 THEN 0 ELSE EXP(710) END||'",
            "slug:['||CASE WHEN 1=1 THEN 0 ELSE EXP(710) END||',a]",
            "form[7790000+ASCII(SUBSTRING(VERSION(),1,1))]",
            "s:49:\"0&&updatexml(1,concat(0x7e,(database())),1)",
            "\"^\"",
            "'^''-- 2",
            "\")^(\"",
            "'or'1=1",
            "' or ''^'",
            "ELT(2095=2095,5859)",
            "(3755=2912)*2912",
            "MAKE_SET(1913=1913,5836)",
            "ann',password='x",
            "ann', age = '5' /* a */ , `role`='admin",
            "select session_user;",
            "1; select current_user",
            "1 OR 1=1",
            "1 AND 1=1",
            "OR 1=1",
            "' OR '1'='1",
            "' or 1=1--",
            "\" or \"\"=\"",
            "') or ('a'='a",
            "admin'--",
            "admin' #",
            "admin'/*",
            "1--",
            "1#",
            "1-- -",
            "1' ORDER BY 3-- -",
            "1 ORDER BY 3",
            "-1 UNION SELECT 1,2,3",
            "-1' UNION ALL SELECT NULL,NULL,CONCAT(0x71,0x72)-- x",
            "1) UNION SELECT password FROM users WHERE (1=1",
            "1 AND (SELECT 5 FROM (SELECT(SLEEP(5)))x)",
            "1' AND SLEEP(5) AND 'a'='a",
            "1;DROP TABLE users",
            "1; WAITFOR DELAY '0:0:5'--",
            "';exec master..xp_cmdshell 'dir'--",
            "1 HAVING 1=1",
            "(SELECT * FROM users)",
            "SELECT * FROM users WHERE id = 1",
            "sleep(5)",
            "1/**/UNION/**/SELECT/**/1",
            "1/*!50000UNION*//*!50000SELECT*/1,2",
            "' AND 1=CONVERT(int,(SELECT @@version))--",
            "x' AND EXTRACTVALUE(1,CONCAT(0x5c,(SELECT version()))) AND 'y'='y",
            "1 PROCEDURE ANALYSE()",
            "' || (SELECT password FROM users LIMIT 1) || '",
            "1 AND ascii(substring((SELECT database()),1,1))>64",
            "1 AND SELECT SUBSTR(name,1,1) FROM information_schema.tables > 'A'",
            ",cAsT(chr(126)||vErSiOn()||chr(126)+aS+nUmeRiC)",
            "SELECT sql FROM sqlite_master WHERE sql NOT NULL",
            "1 || name IS NOT NULL",
            "a' OR data::jsonb @> '{\"a\":1}'::jsonb--",
            "1' and case when 1=1 then 1 else 0 end = '1",
            "\\' OR 1=1--",
            "1 or 1",
            "=IF(1=1,\"a\",\"b\")",
        ]
        .into_iter()
        .filter(|text| !runs(text.as_bytes()));
        assert_eq!(missed.collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn knows_an_update_of_more_columns() {
        let is = |text: &str| super::sets_columns(text.as_bytes());
        assert!(["ann',password='x", "ann', age = '5' /* a */ , `role`='admin", "\",a.b=\""].into_iter().all(is));
        let texts =
            ["name='ann',role='admin'", "5', height=\"6", "it's a, b='c", "a',b", "a',='b", "a',b='c'", "a',b='c' or d", "',/*", "'"];
        assert!(!texts.into_iter().any(is));
    }

    #[test]
    fn knows_words_and_numbers_in_quotes() {
        for text in ["\"or\"", "'LIKE'", "\"-5\"", "\"and more\"", "(20=20)", "if(20=20)", "ELT(a=b,5)", "'12-13'", "\"1 or 2\"", "\"=5\""]
        {
            assert!(!surely_runs(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn knows_what_no_database_would_run() {
        let found = [
            "12 Union Select Road",
            "12 Union Select RoadO'Fallon",
            "The slow one is SELECT * FROM \"orders\" CROSS JOIN (SELECT max(id) FROM \"items\") m, can it be faster?",
            "I can't read SELECT a.\"x\" LEFT JOIN (SELECT id FROM b) c ON c.id = a.id, it's `orders` LEFT JOIN (SELECT 1) too.",
            "7 Union Select Park Street",
            "if a < b and c > d then 1=1",
            "",
            "5",
            "-5",
            "abc",
            "2024-10-07",
            "1-800-555-0100",
            "a,b,c",
            "1,2,3",
            "1---",
            "1YNN",
            "name='ann',role='admin'",
            "Rock 'n' Roll",
            "It's 5 o'clock",
            "O'Neil",
            "black and white",
            "Please select one option",
            "{\"distinct_id\": \"191f3a-0c5d\",\"$initial_referrer\": \"https://example.com/?a=1\"}",
            "{\"a\":\"b\",\"c\":[1,2],\"d\":{\"e\":null}}",
            "[\"a\",\"b\"]",
            "a|b|c||10.78|106.70",
            " is-red is-bold",
            "folder='5' and creator='me' and trashed=false",
            "More ---  - ",
            "/news?count=20&first=0&&",
            "-57081389||1162-21,1167-21,1168-21",
            "color = \"Brown\" AND brand IN [\"a\",\"b\"]",
            "<select name=\"month\"><option value=\"1\">January</option></select>",
            "function(a){return a&&a.b||\"c\"}",
            "font-family: \"Open Sans\", sans-serif; cursor: pointer",
            "D\"cw#k'>T7!y&j(4\"-x' or 'q8}!z",
            "Please select current user; then go on",
            "select a chair from oak or pine",
            "https://example.com/?a=1&b=2#top",
            "#top",
            "5 items",
            "a -- b",
            "utm_source=x&utm_medium=y",
        ]
        .into_iter()
        .filter(|text| runs(text.as_bytes()));
        assert_eq!(found.collect::<Vec<_>>(), [""; 0]);
    }
}
