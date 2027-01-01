//! Reads a text as a piece of an SQL statement, and says whether a database would do something else because of it.
//!
//! A program puts the text where a number stands, or between quotes. To change the statement, the text has to end its place and go on with
//! SQL that is right to the last sign, or leave out what follows with a comment. A database does nothing at all with half a sentence.
use super::{
    effort,
    words::{Signs, Words},
};
use crate::bytes::ByteSet;
use crate::injection::sqli::kind;
use memchr::{memchr, memchr2, memmem, memrchr};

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
    /// It has more than names and texts in quotes: a number, a comparison, a function or the name of a column that many tables have.
    weighty: bool,
    /// The last name that was read is one that many tables have for a column.
    column: bool,
    /// Where the last value behind AND or OR begins.
    side: usize,
    /// Whether a query has begun that the text brings itself.
    in_query: bool,
    /// The brackets of POSITION have begun, where IN stands between two values.
    finds_place: bool,
    /// Only what is certain counts.
    is_strict: bool,
    /// A number or the end of a value stands in front of the statement, where nobody writes one for people.
    is_behind: bool,
    dollars: usize,
}

/// Signs between two values, the longer ones first.
static OPERATORS: Signs = Signs::new(&[
    b"<=>", b"->>", b"!~~", b"!~*", b"~~*", b"||/", b"<<=", b">>=", b"==", b"<=", b">=", b"<>", b"!=", b"!<", b"!>", b"||", b"&&", b"<<",
    b">>", b":=", b"->", b"@>", b"<@", b"?|", b"?&", b"@@", b"^=", b"+=", b"-=", b"*=", b"/=", b"%=", b"&=", b"|=", b"~*", b"!~", b"**",
    b"^@", b"~~", b"|/", b"=", b"<", b">", b"+", b"-", b"*", b"/", b"%", b"|", b"&", b"^", b"~",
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
    if tells_numbers(s) {
        return false;
    }
    let present = ByteSet::present(s);
    starts_something(s, &present) || QUOTES.meets(&present) && joins_texts(s, false) || !is_told(s) && runs_somehow(s, false)
}

/// Whether that is so without a doubt: it is a statement of its own, or has comments between its words, as no language for filters has them. This does
/// not depend on what else stands in the text, so nobody can hide a statement between ordinary words.
pub fn surely_runs(s: &[u8]) -> bool {
    let present = ByteSet::present(s);
    (QUOTES.meets(&present) && sets_columns(s) || starts_something(s, &present) || may_be_sure(s, &present) && runs_somehow(s, true))
        && !tells_numbers(s)
}

const QUOTES: ByteSet = ByteSet::of(b"'\"");

/// Whether the text is one of the short ones that need no grammar. Most texts lack the sign without which there is none of them.
fn starts_something(s: &[u8], present: &ByteSet) -> bool {
    let is_quoted = QUOTES.meets(present);
    present.has(b';') && shows_table(s)
        || is_quoted && adds_rows(s)
        || tries_operators(s, is_quoted)
        || present.has(b'(') && weighs_numbers(s)
        || (present.has(b'(') || present.has(b'|')) && measures(s)
        || present.has(b' ') && asks_for_column(s, false)
}

/// Whether a second statement behind a number or a closed text shows a whole table: `1;table users`. Not so a line of a list, 2;table lamp;30.
fn shows_table(s: &[u8]) -> bool {
    const MOST: usize = 8;
    let is_end = |s: &[u8]| {
        let rest = s.trim_ascii_start();
        let word = rest.iter().take_while(|c| c.is_ascii_alphabetic()).count();
        let end = rest.strip_prefix(b";").unwrap_or(rest).trim_ascii_start();
        end.is_empty()
            || [&b"--"[..], b"#", b"/*"].iter().any(|comment| end.starts_with(comment))
            || among(&rest[..word], &["LIMIT", "ORDER", "OFFSET", "FETCH", "UNION", "EXCEPT", "INTERSECT", "INTO"])
    };
    memchr::memchr_iter(b';', s).take(MOST).any(|at| {
        let (front, behind) = (s[..at].trim_ascii_end(), s[at + 1..].trim_ascii_start());
        let Some((word, name)) = behind.split_at_checked(5) else { return false };
        let name = if name.first().is_some_and(u8::is_ascii_whitespace) { name.trim_ascii_start() } else { return false };
        let length = name.iter().take_while(|c| is_name(**c) || b".`\"".contains(c)).count();
        is(word, "TABLE")
            && length > 0
            && !name[0].is_ascii_digit()
            && is_end(&name[length..])
            && (matches!(front.last(), Some(b'\'' | b'"'))
                || front.iter().any(u8::is_ascii_digit) && front.iter().all(|c| c.is_ascii_digit() || b"-. ()".contains(c)))
    })
}

/// A word without the signs that stand around it in a sentence
fn inside(word: &[u8]) -> &[u8] {
    let is_around = |c: &u8| b".,?!()$%:'\"".contains(c);
    let from = word.iter().position(|c| !is_around(c)).unwrap_or(word.len());
    &word[from..word.iter().rposition(|c| !is_around(c)).map_or(from, |to| to + 1)]
}

/// Whether the answer to the text tells what stands in a column: `5 and pin & 16`, `5 and pin between 1000 and 2000`. Behind a number each value is
/// joined with the next one, and one of them is a name that is counted or compared with a number. In a sentence two words soon follow each other.
/// `by_any_name`: the first value may be any name as well. Then the question begins with a number, as in `a or 16 - pin`, not as in `Romeo and Juliet - 1996`.
fn asks_for_column(s: &[u8], by_any_name: bool) -> bool {
    let is_number = |word: &[u8]| !word.iter().any(|c| c.is_ascii_alphabetic() || *c >= 0x80);
    let (mut before, mut is_counted, mut is_joined, mut is_sure, mut found) = (None, false, false, false, false);
    let mut words = s.split(|c| *c == b' ').filter(|word| !word.is_empty()).peekable();
    while let Some(raw) = words.next() {
        let word = if raw.len() == 1 { raw } else { inside(raw) };
        let is_open = words.peek().is_some_and(|next| next.starts_with(b"("));
        if among(word, &["AND", "OR"]) {
            if before.take().is_none() {
                return false;
            }
            is_joined = true;
        } else if word.iter().all(|c| b"+-&/%<>=!".contains(c)) || among(word, &["BETWEEN", "LIKE", "IS"]) || is(word, "IN") && is_open {
            // id = 5 and size = 6 is a question that a program may ask itself.
            if before.is_none() && !matches!(word, b"+" | b"-") || before == Some(false) && !is_joined && !by_any_name {
                return false;
            }
            is_counted = before.is_some();
        } else if !is(word, "NOT") {
            // pin-1234 has both.
            for part in word.split(|c| matches!(c, b'-' | b'/')).filter(|part| !part.is_empty()) {
                if !part.iter().all(|c| is_name(*c) || *c == b'.') {
                    return false;
                }
                let this = is_number(part);
                is_sure |= !is_joined && (this || is_number_column(part));
                match before {
                    None if !is_sure && !by_any_name => return false,
                    Some(_) if !is_counted => return false,
                    Some(last) => found |= is_joined && last != this && (is_sure || last),
                    None => {}
                }
                (before, is_counted) = (Some(this), true);
            }
            is_counted = false;
            // in (1, 2), but not in Portland, OR 97201
            if raw.ends_with(b",") {
                before = None;
            }
        }
    }
    found && before.is_some()
}

/// Whether a person tells numbers: `2 or 3 people`, `Portland OR 97201`, `somewhere between 0 and 1`. In the place of a number a database takes `2 or 3`
/// and finds every row, as it does for the word `id`, which nobody can refuse. Nothing else stands in such a text: nothing that asks for a column, no sign
/// that ends anything, no call and no word that only a query has.
fn tells_numbers(s: &[u8]) -> bool {
    const LONGEST: usize = 200;
    /// Words of a query that are ordinary ones as well
    const ORDINARY: [&str; 25] = [
        "AND", "OR", "BETWEEN", "IN", "IS", "FROM", "NOT", "LIKE", "WITH", "ON", "AS", "LEFT", "RIGHT", "TO", "FOR", "WHEN", "THEN", "BY",
        "SET", "TABLE", "GROUP", "ORDER", "END", "FULL", "USING",
    ];
    /// What a database takes for a value or joins two of them with
    const VALUES: [&str; 15] = [
        "TRUE", "FALSE", "NULL", "UNKNOWN", "CASE", "BINARY", "EXISTS", "MOD", "ISNULL", "NOTNULL", "DISTINCT", "INTERVAL", "COLLATE",
        "ESCAPE", "MATCH",
    ];
    let s = s.trim_ascii();
    if s.len() > LONGEST || !s.iter().any(u8::is_ascii_digit) {
        return false;
    }
    let is_letter = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_alphabetic() || *c >= 0x80);
    let is_digit = |c: Option<&u8>| c.is_some_and(u8::is_ascii_digit);
    let is_end = |c: Option<&u8>| c.is_none_or(|c| *c == b' ');
    let is_plain = s.iter().enumerate().all(|(at, c)| {
        let (before, behind) = (at.checked_sub(1).and_then(|at| s.get(at)), s.get(at + 1));
        match c {
            b' ' | b'.' | b',' | b')' => true,
            b'?' | b'!' => !is_end(before),
            b'(' => is_end(before),
            b'%' => is_digit(before) || is_end(before) && is_end(behind),
            b'$' => is_digit(behind),
            b'/' | b':' | b'-' => {
                (is_letter(before) || is_digit(before)) && !is_end(behind)
                    || is_end(before) && is_end(behind)
                    || *c == b':' && is_end(behind)
            }
            b'+' | b'&' => is_end(before) && is_end(behind),
            // It's 1/2" or 5/8"
            b'\'' => is_letter(before) && is_letter(behind) || is_digit(before) && !is_digit(behind),
            b'"' => is_digit(before) && !is_digit(behind),
            c => c.is_ascii_alphanumeric() || *c >= 0x80,
        }
    });
    // Of two brackets the first one opens: 1) or (2 leaves those of a query.
    let depths = s.iter().scan(0i32, |depth, c| {
        *depth += i32::from(*c == b'(') - i32::from(*c == b')');
        Some(*depth)
    });
    if !is_plain || depths.clone().min() < Some(0) || depths.last() != Some(0) {
        return false;
    }
    let words: Vec<&[u8]> = s.split(|c| *c == b' ').map(inside).filter(|word| !word.is_empty()).collect();
    let is_number = |word: &[u8]| word[0].is_ascii_digit() && word.iter().all(|c| !c.is_ascii_alphabetic());
    let joins = |word: &[u8]| among(word, &["AND", "OR"]);
    let is_query = |word: &&[u8]| {
        (RESERVED.has(word) || CLAUSES.has(word)) && !among(word, &ORDINARY)
            || !word[0].is_ascii_digit() && !word.contains(&b'-') && is_number_column(word)
            || is_dangerous(word)
            || among(word, &VALUES)
            // 0x31 and 1e0
            || word[0].is_ascii_digit() && word.iter().filter(|c| matches!(c.to_ascii_lowercase(), b'x' | b'e')).count() == 1
    };
    // Nobody has the choice between 1 and 1, and `or 1` is the end of a query.
    let is_same = |words: &[&[u8]]| joins(words[1]) && words[0] == words[2];
    let sorts = |words: &[&[u8]]| among(words[0], &["ORDER", "GROUP"]) && is(words[1], "BY") || joins(words[0]) && is(words[1], "NOT");
    words.iter().any(|word| joins(word))
        && words.iter().any(|word| is_number(word))
        && !words.iter().any(is_query)
        && !words.windows(3).any(is_same)
        && !words.windows(2).any(sorts)
        && !(words.len() == 2 && joins(words[0]) && matches!(words[1], b"0" | b"1"))
        && !asks_for_column(s, true)
}

/// Whether a short text has nothing but quotes, numbers and operators, the first of them right behind the first quote: `'oR'2'LiKE'2`, `")^("`,
/// `'^''-- 2`. In a query the quote ends the value of the program. Words in quotes, as in `"or"`, are words that somebody looks for.
fn tries_operators(s: &[u8], is_quoted: bool) -> bool {
    /// Nobody tries more at once.
    const LONGEST: usize = 48;
    let s = s.trim_ascii();
    if is_quoted && (joins_texts(s, true) || fits_everything(s)) || s.len() <= LONGEST && (tries_number(s) || counts_with_text(s)) {
        return true;
    }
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

/// Whether the first quote ends the value of the program, and nothing but operators and constants stand between it and the last one: `x'*'y`,
/// `ann' is not '`, `x'-0-'`, `x'*'1'-'y`. Behind the last quote the text of the program goes on, so that it counts with texts, and most rows fit the
/// answer. In a sentence there is a blank before the first quote and one behind the second: the 'like' button. Only a text that the model doubts may look
/// like that and be refused.
fn joins_texts(s: &[u8], is_sure: bool) -> bool {
    /// Nobody writes more there.
    const LONGEST: usize = 64;
    const OPERATORS: [&str; 22] = [
        "OR", "AND", "XOR", "NOT", "LIKE", "RLIKE", "ILIKE", "REGEXP", "GLOB", "MATCH", "DIV", "MOD", "IS", "BETWEEN", "BINARY", "TO",
        "FROM", "SIMILAR", "SOUNDS", "DISTINCT", "ESCAPE", "COLLATE",
    ];
    /// What people set in quotes in a sentence as well
    const WRITTEN: [&str; 9] = ["OR", "AND", "NOT", "LIKE", "IS", "BETWEEN", "TO", "FROM", "MATCH"];
    /// What no database takes for an operator when it stands there alone
    const PARTS: [&str; 11] = ["NOT", "IS", "MATCH", "BINARY", "TO", "FROM", "SIMILAR", "SOUNDS", "DISTINCT", "ESCAPE", "COLLATE"];
    // What PostgreSQL takes for true, and a number that is not 0
    let is_true = |s: &[u8]| {
        let word = s.iter().take_while(|c| c.is_ascii_alphanumeric()).count();
        matches!(s.first(), Some(b'1'..=b'9')) || among(&s[..word], &["T", "TRUE", "Y", "YES", "ON"])
    };
    let is_letter = |c: &u8| is_name(*c) || *c >= 0x80 || *c == b'%';
    b"'\"".iter().any(|quote| {
        let Some(start) = memchr(*quote, s) else { return false };
        let (front, rest) = (&s[..start], &s[start + 1..]);
        let Some(last) = memrchr(*quote, &rest[..rest.len().min(LONGEST)]) else { return false };
        let (between, behind) = (rest[..last].trim_ascii(), &rest[last + 1..]);
        if memchr(*quote, behind).is_some() {
            return false;
        }
        let (mut at, mut count, mut is_operator, mut is_sentence) = (0, 0, false, true);
        while let Some(c) = between.get(at) {
            let len = match c {
                b'a'..=b'z' | b'A'..=b'Z' => between[at..].iter().take_while(|c| c.is_ascii_alphabetic()).count(),
                b'0'..=b'9' => between[at..].iter().take_while(|c| c.is_ascii_digit()).count(),
                b'\'' | b'"' => match memchr(*c, &between[at + 1..]) {
                    Some(end) => end + 2,
                    None => return false,
                },
                _ => 1,
            };
            let token = &between[at..at + len];
            at += len;
            is_sentence &= *c == b' ' || among(token, &WRITTEN);
            is_operator = match c {
                b' ' => continue,
                b'(' | b')' if count > 0 || *c == b')' => true,
                b'0'..=b'9' | b'\'' | b'"' => false,
                _ if among(token, &OPERATORS) => true,
                _ if among(token, &["TRUE", "FALSE", "NULL", "UNKNOWN"]) => false,
                _ if b"=<>!-+*/%^|&~@#".contains(c) => true,
                _ => return false,
            };
            count += 1;
            if count == 1 && !is_operator {
                return false;
            }
        }
        if !is_operator || count == 1 && among(between, &PARTS) || s.len() > 512 && !is_written(s) {
            return false;
        }
        let (before, after) = (front.trim_ascii_end(), behind.trim_ascii_start());
        let is_apart = before.is_empty() || before.len() < front.len();
        // c1+">"+c2+">"c3 is a script.
        let is_glued = front.last().is_some_and(is_letter) || is_apart && behind.first().is_some_and(is_letter);
        // "###-#*##-####" is a number that nobody may see.
        let is_alone = is_apart
            && (after.is_empty() || after.len() < behind.len())
            && !is_sentence
            && s.len() <= 128
            && (between.len() <= 8 || between.iter().any(u8::is_ascii_alphabetic));
        if !is_glued && !is_alone && (is_sure || s.len() > 64) {
            return false;
        }
        match between {
            // Nothing divided by nothing finds nothing.
            b"/" | b"%" => is_true(behind),
            _ if is(between, "AND") => is_true(behind),
            // the Ballon d'Or's winners
            _ if is(between, "OR") => {
                is_true(behind) || !matches!(front, [b'd' | b'D' | b'l' | b'L'] | [.., b' ', b'd' | b'D' | b'l' | b'L'])
            }
            _ => true,
        }
    })
}

/// Whether most of the text is letters, digits and blanks. In data that only programs read two quotes stand around anything.
fn is_written(s: &[u8]) -> bool {
    let start = String::from_utf8_lossy(&s[..s.len().min(4096)]);
    let all = start.chars().count();
    4 * start.chars().filter(|c| c.is_alphanumeric() || *c == ' ').count() > 3 * all
}

/// Whether a number with a quote stands there, as in 5'-7' and 6'-0": a length. No database takes a text right behind a number.
fn is_length(behind: &[u8]) -> bool {
    let Some(number) = behind.iter().take(8).position(u8::is_ascii_digit) else { return false };
    let quote = behind[number..].iter().find(|c| !c.is_ascii_digit() && !b"./, ".contains(c));
    behind[..number].iter().all(|c| b" -+*/=<>&|^%".contains(c)) && matches!(quote, Some(b'\'' | b'"'))
}

/// Whether the quote before `from` and the next one are primes behind a number, as in 3'-phosphoadenosine-5'-phosphosulfate. No database takes a text
/// right behind a number there either.
fn is_prime(s: &[u8], from: usize, quote: u8) -> bool {
    const LONGEST: usize = 128;
    let rest = &s[from..s.len().min(from + LONGEST)];
    let Some(end) = memchr(quote, rest) else { return false };
    let name = rest[..end].trim_ascii_end();
    let front = &name[..name.iter().rposition(|c| !c.is_ascii_digit()).map_or(0, |at| at + 1)];
    from > 1
        && s[from - 2].is_ascii_digit()
        && front.len() < end
        && name.len() == end
        && matches!(name.first(), Some(b'-' | b','))
        && matches!(front.last(), Some(b'-' | b',' | b'(' | b' '))
        && name.iter().all(|c| c.is_ascii_alphanumeric() || *c >= 0x80 || b"-,() ".contains(c))
        && memmem::find(name, b"--").is_none()
}

/// Whether the text ends with a pattern that every value fits, in the quotes of the program: `ann'like'%`, `'rlike'.`, `'~'.`, `'sounds like'`, and
/// `'not like'x`. What stands before it is compared with the column first, and the answer to that, 0 or 1, fits the pattern.
fn fits_everything(s: &[u8]) -> bool {
    const LONGEST: usize = 32;
    // ann'like'%'or'x is as true as ann'like'%
    let is_or = |end: usize| {
        let word = s[..end].trim_ascii_end();
        let front = ["OR", "XOR", "||"].iter().find_map(|or| {
            let at = word.len().checked_sub(or.len())?;
            word[at..].eq_ignore_ascii_case(or.as_bytes()).then(|| word[..at].trim_ascii_end())
        })?;
        front.strip_suffix(b"'").or(front.strip_suffix(b"\""))
    };
    let last = s.iter().rev().take(LONGEST).position(|c| matches!(c, b'\'' | b'"')).map(|at| s.len() - at - 1);
    let s = last.and_then(is_or).unwrap_or(s);
    // 'like'%'#
    let end = s.iter().rev().take_while(|c| b"#- ".contains(c)).count();
    let s = match s[..s.len() - end].split_last() {
        Some((b'\'' | b'"', rest)) if end > 0 => rest,
        _ => s,
    };
    let Some(at) = s.iter().rev().take(LONGEST).position(|c| matches!(c, b'\'' | b'"')) else { return false };
    let (front, pattern) = s.split_at(s.len() - at);
    let Some((quote, front)) = front.split_last() else { return false };
    let ends = |front: &[u8]| front.last() == Some(quote) && memchr(*quote, front) == Some(front.len() - 1);
    let strip = |front: &'_ [u8], word: &str| -> Option<usize> {
        let at = front.len().checked_sub(word.len())?;
        let is_there = front[at..].eq_ignore_ascii_case(word.as_bytes()) && (at == 0 || !is_name(front[at - 1]) || !is_name(front[at]));
        is_there.then(|| front[..at].trim_ascii_end().len())
    };
    let front = front.trim_ascii_end();
    // 'between'a'and'z
    if let Some(at) = strip(front, "AND")
        && let Some((first, value)) = front[..at].strip_suffix(&[*quote]).and_then(|rest| memrchr(*quote, rest).map(|at| rest.split_at(at)))
    {
        return value.len() < 10
            && pattern.iter().all(|c| is_name(*c))
            && strip(first.trim_ascii_end(), "BETWEEN").is_some_and(|at| ends(&first[..at]));
    }
    let fits = pattern.iter().all(|c| b"%_.*^$?+[]|01-9".contains(c));
    let found = [
        "SOUNDS LIKE",
        "SIMILAR TO",
        "ILIKE",
        "RLIKE",
        "LIKE",
        "REGEXP BINARY",
        "REGEXP",
        "GLOB",
        "!~~*",
        "!~~",
        "!~*",
        "!~",
        "~~*",
        "~~",
        "~*",
        "~",
        "^@",
    ]
    .iter()
    .find_map(|word| strip(front, word).map(|at| (*word, &front[..at])));
    let Some((word, front)) = found else { return false };
    match strip(front, "NOT") {
        // It is enough that nothing is called like that.
        Some(at) => !pattern.is_empty() && pattern.iter().all(|c| is_name(*c) || b"%_.*".contains(c)) && ends(&front[..at]),
        None if word.starts_with('!') => !pattern.is_empty() && pattern.iter().all(|c| is_name(*c) || b"%_.*".contains(c)) && ends(front),
        None => fits && (!pattern.is_empty() || matches!(word, "SOUNDS LIKE" | "^@")) && ends(front),
    }
}

/// Whether a number is joined to a value that is always true, or leaves the brackets of the program for that: `1 or '1'`, `1)or(1`, `1)||(1`
fn tries_number(s: &[u8]) -> bool {
    /// What PostgreSQL makes of the text behind it
    const KINDS: [&str; 20] = [
        "BOOL", "BOOLEAN", "INT", "INT2", "INT4", "INT8", "INTEGER", "BIGINT", "SMALLINT", "NUMERIC", "DECIMAL", "FLOAT", "FLOAT4",
        "FLOAT8", "REAL", "TEXT", "VARCHAR", "CHAR", "BIT", "MONEY",
    ];
    let rest = s[s.iter().take_while(|c| c.is_ascii_digit()).count()..].trim_ascii_start();
    let closed = rest.iter().take_while(|c| matches!(c, b')' | b' ')).count();
    let (is_closed, rest) = (rest[..closed].contains(&b')'), &rest[closed..]);
    let word = rest.iter().take_while(|c| c.is_ascii_alphabetic()).count();
    let value = match rest {
        [b'|', b'|', value @ ..] => value,
        _ if among(&rest[..word], &["OR", "XOR"]) => &rest[word..],
        _ => return false,
    };
    let value = value.trim_ascii_start();
    let open = value.iter().take_while(|c| matches!(c, b'(' | b' ')).count();
    let value = &value[open..];
    let digits = value.iter().take_while(|c| c.is_ascii_digit()).count();
    // 1 or id, which is a number in every row
    let name = value.strip_prefix(b"[").and_then(|name| name.strip_suffix(b"]")).unwrap_or(value).to_ascii_uppercase();
    if s.first().is_some_and(u8::is_ascii_digit)
        && word > 0
        && (matches!(name.as_slice(), b"ID" | b"UID" | b"ROWID") || name.ends_with(b"_ID"))
    {
        return name.iter().all(|c| is_name(*c));
    }
    // 1 or array[1]<@array[1]
    let of_list = |s: &[u8]| s.get(..5).is_some_and(|name| is(name, "ARRAY")) && s[5..].trim_ascii_start().starts_with(b"[");
    if s.first().is_some_and(u8::is_ascii_digit) && word > 0 && of_list(value) {
        let behind = memchr(b']', value).map_or(&b""[..], |end| value[end + 1..].trim_ascii_start());
        let signs = behind.iter().take_while(|c| b"<>@&=!".contains(c)).count();
        return signs > 0 && of_list(behind[signs..].trim_ascii_start());
    }
    // 1 or bool 't'
    let kind = value.iter().take_while(|c| c.is_ascii_alphanumeric()).count();
    let value = match value[kind..].trim_ascii_start() {
        text @ [b'\'' | b'"', ..] if among(&value[..kind], &KINDS) => text,
        _ => value,
    };
    s.first().is_some_and(u8::is_ascii_digit)
        && match value {
            // x'31' and b'1'
            [b'x' | b'X' | b'b' | b'B' | b'n' | b'N', rest @ ..] | rest if matches!(rest.first(), Some(b'\'' | b'"')) => {
                let text = &rest[1..];
                let behind = memchr(rest[0], text).map(|end| text[end + 1..].trim_ascii());
                behind.is_some_and(|behind| {
                    // '1'->>'$'
                    let is_part = [&b"::"[..], b"->", b"@@", b"<@", b"@>"].iter().any(|signs| behind.starts_with(signs));
                    behind.is_empty() || is_part || behind.iter().all(|c| b")#-".contains(c))
                })
            }
            _ if word == 0 && is(value, "TRUE") => true,
            // 1||1, but 6801192176||6801192176 are two numbers of something
            _ => {
                (is_closed || word == 0 && digits < 4 && s.starts_with(&value[..digits]))
                    && digits > 0
                    && value[digits..].iter().all(|c| b")# -".contains(c))
            }
        }
}

/// Whether the text ends the value of the program, counts with it and hides the rest, so that every word is as good as 0: `'*0#`, `'^1#`, `'*0*'`
fn counts_with_text(s: &[u8]) -> bool {
    let Some((quote @ (b'\'' | b'"'), rest)) = s.split_first() else { return false };
    let signs = |s: &[u8]| s.iter().take_while(|c| b"*^+-/%|&= ".contains(c)).count();
    let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
    let first = signs(rest);
    let behind = &rest[first..];
    let number = digits(behind);
    let end = behind[number..].trim_ascii_start();
    first > 0
        && number > 0
        && (end == b"#" || end.starts_with(b"--") || end.len() == signs(end) + 1 && end.last() == Some(quote) && end.len() > 1)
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
        || effort::tries(memmem::find_iter(&dense, b"if(")).any(|at| asks_by_choice(in_brackets(&dense[at + 2..])))
        || behind.peek().is_some() && {
            let places: Vec<usize> = behind.collect();
            b"'\"`".iter().any(|quote| is_outside(s, *quote, &places))
        }
}

/// Whether an IF with its three parts asks for a letter or for an answer: `if(ascii(password)>64,0,1)`. Spreadsheets have others for both, and programs
/// write no commas there.
fn asks_by_choice(s: &[u8]) -> bool {
    const ASKS: [&[u8]; 9] = [b"ascii(", b"ord(", b"(select", b"substr(", b"like'", b"like\"", b"regexp'", b"sleep(", b"benchmark("];
    let mut depth = 0;
    let parts = s.iter().filter(|c| {
        match c {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        **c == b',' && depth == 1
    });
    parts.count() == 2 && ASKS.iter().any(|ask| memmem::find(s, ask).is_some())
}

/// Whether the text ends a value of an INSERT and writes more rows than the program wanted, or another value into one that is there:
/// `a','b'),('c','d`, `a')on duplicate key update role=1-- `
fn adds_rows(s: &[u8]) -> bool {
    let Some(first) = memchr2(b'\'', b'"', s).filter(|at| *at < 256) else { return false };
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
    let (mut rest, mut columns) = (&s[first + 1..], 0);
    loop {
        rest = &rest[after(rest)..];
        match rest {
            [b',', value @ ..] => {
                let value = &value[after(value)..];
                let length = match value.first() {
                    Some(c) if *c == quote => memchr(quote, &value[1..]).map(|end| end + 2),
                    Some(b'(') => Some(in_brackets(value).len() + 1),
                    _ => {
                        let word = value.iter().take_while(|c| is_name(**c) || matches!(c, b'.' | b'-' | b'@')).count();
                        let call = if value.get(word) == Some(&b'(') { in_brackets(&value[word..]).len() + 1 } else { 0 };
                        (word > 0).then_some(word + call)
                    }
                };
                let Some(length) = length.filter(|length| *length <= value.len()) else { return false };
                (rest, columns) = (&value[length..], columns + 1);
            }
            [b')', behind @ ..] => {
                let behind = &behind[after(behind)..];
                let starts = |words: &str| {
                    let mut left = behind;
                    words.split(' ').all(|word| {
                        left = &left[after(left)..];
                        let is_there = left.get(..word.len()).is_some_and(|found| is(found, word));
                        left = &left[word.len().min(left.len())..];
                        is_there
                    })
                };
                let Some(row) = behind.strip_prefix(b",").map(|row| &row[after(row)..]).and_then(|row| row.strip_prefix(b"(")) else {
                    return starts("ON DUPLICATE KEY UPDATE") || starts("ON CONFLICT");
                };
                // (24"), (27"): two lengths
                return columns > 0 || row[after(row)..].first() == Some(&quote);
            }
            _ => return false,
        }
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
            [b')', b'*', rest @ ..] => name == 0 && digits(rest) > 0,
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
fn may_be_sure(s: &[u8], present: &ByteSet) -> bool {
    const COMPARING: ByteSet = ByteSet::of(b"=<>(!~^");
    static JOINING: Words = Words::new(&["OR", "AND", "XOR"]);
    static ORDERS: Words = Words::new(&[
        "UNION", "DROP", "CREATE", "ALTER", "TRUNCATE", "INSERT", "DELETE", "UPDATE", "WAITFOR", "EXEC", "EXECUTE", "COLLATE",
    ]);
    let compares = COMPARING.meets(present);
    effort::spend(s.len() / 8);
    present.has(b'*') && memmem::find(s, b"/*").is_some()
        || present.has(b'-') && memmem::find(s, b"--").is_some()
        || present.has(b'#') && memchr(b'#', s).is_some_and(|at| memchr(b'\n', &s[at..]).is_some())
        || compares && present.has(b'&') && memmem::find(s, b"&&").is_some()
        || s.split(|c| !is_name(*c)).any(|word| {
            // 1or 1=1
            let word = &word[word.iter().take_while(|c| c.is_ascii_digit()).count()..];
            ORDERS.has(word) || compares && JOINING.has(word)
        })
        || present.has(b';') && effort::tries(memchr::memchr_iter(b';', s)).any(|at| is_order(s[at + 1..].trim_ascii_start()))
}

/// Statements that do something by themselves
fn is_order(line: &[u8]) -> bool {
    static ORDERS: Words = Words::new(&[
        "DROP", "CREATE", "ALTER", "TRUNCATE", "INSERT", "DELETE", "UPDATE", "WAITFOR", "EXEC", "EXECUTE", "GRANT", "REVOKE", "DECLARE",
        "BACKUP", "COPY", "DO", "PREPARE", "ATTACH", "VACUUM", "LOCK", "FLUSH", "RESET", "SET", "EXPLAIN", "MERGE", "RENAME", "REPLACE",
        "IIF",
    ]);
    let word = &line[..line.iter().take(16).take_while(|c| c.is_ascii_alphabetic()).count()];
    ORDERS.has(word) && (!is(word, "SET") || sets_for_all(&line[word.len()..]))
}

/// Whether the text is a list of settings with a # behind each, as ColdFusion keeps them in a cookie: `gid=0#`, `a=1#b=x#`. In place of a number it would
/// find no more than `gid` does, which is a word like every other one. `1=1#` and `a=a#` are always true.
fn is_settings(s: &[u8]) -> bool {
    let is_setting = |part: &[u8]| {
        let (name, value) = part.split_at(part.iter().take_while(|c| is_name(**c)).count());
        let Some(value) = value.strip_prefix(b"=") else { return false };
        name.first().is_some_and(u8::is_ascii_alphabetic)
            && value.iter().all(|c| is_name(*c) || b".:%".contains(c))
            && !value.eq_ignore_ascii_case(name)
            && is_unknown(name)
            && is_unknown(value)
    };
    s.strip_suffix(b"#").is_some_and(|s| s.split(|c| *c == b'#').all(is_setting))
}

/// Whether the text is a path with places for others, as programs choose files and pages with it: `/wp-content/*`, `config/**/variation/**`. Between two
/// signs of a comment stand only names then, and none that a database knows.
fn is_pattern(s: &[u8]) -> bool {
    s.len() < 256
        && memchr(b'*', s).is_some()
        && s.iter().filter(|c| **c == b'/').count() > 1
        && s.first().is_some_and(|c| c.is_ascii_alphabetic() || *c == b'/')
        && s.iter().all(|c| is_name(*c) || b"-./*:".contains(c))
        && memmem::find(s, b"--").is_none()
        && s.split(|c| b"-./*:".contains(c)).all(|part| part.is_empty() || !part.iter().all(u8::is_ascii_digit) && is_unknown(part))
}

/// Whether the word is none of a statement.
fn is_unknown(word: &[u8]) -> bool {
    const KNOWN: [&str; 6] = ["true", "false", "rownum", "level", "null", "sysdate"];
    !RESERVED.has(word) && !JOINS.has(word) && !CLAUSES.has(word) && !among(word, &KNOWN)
}

/// Whether a path stands in quotes: '/img/2026/a.jpg'. Behind the quote it would divide one unknown name by another, and its last one would touch the
/// text with which the program goes on, which is a mistake for every database.
fn is_path(behind: &[u8], quote: u8) -> bool {
    let length = behind.iter().take_while(|c| is_name(**c) || b"/-.:@~+%".contains(c)).count();
    let path = &behind[..length];
    path.first() == Some(&b'/')
        && path.last().is_some_and(|c| is_name(*c))
        && behind.get(length).is_none_or(|c| *c == quote)
        && path.split(|c| b"/-.:@~+%".contains(c)).all(is_unknown)
}

fn runs_somehow(s: &[u8], is_strict: bool) -> bool {
    if is_settings(s) || is_pattern(s) {
        return false;
    }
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
        // 1;set role a and ann';set role a: nobody writes a statement there for people.
        let is_behind = ends_number_or_text(&s[..at]);
        is_order(s[at + 1..].trim_ascii_start()) && {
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
                weighty: false,
                column: false,
                side: usize::MAX,
                in_query: false,
                finds_place: false,
                is_strict,
                is_behind,
                dollars: 8,
            };
            matches!(r.advance().and_then(|()| r.statement()), Err(Stop::Runs))
        }
    })
}

/// Whether what stands behind SET is a variable of a database or a right: "; Set the table" is for people.
fn sets_for_all(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    let word = s.iter().take_while(|c| c.is_ascii_alphabetic()).count();
    s.starts_with(b"@") || among(&s[..word], &["ROLE", "SESSION", "GLOBAL"])
}

/// Whether the text is a number, or ends the value of a program with the only quote in it: `1`, `1)`, `ann'`, `ann')`
fn ends_number_or_text(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    let s = &s[..s.len() - s.iter().rev().take_while(|c| **c == b')' || **c == b' ').count()];
    match s.last() {
        Some(quote @ (b'\'' | b'"')) => s.len() < 256 && memchr(*quote, s) == Some(s.len() - 1),
        _ => !s.is_empty() && s.len() < 20 && s.iter().all(u8::is_ascii_digit),
    }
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
    if quote != 0 && (is_path(&s[from..], quote) || is_length(&s[from..]) || is_prime(s, from, quote)) {
        return false;
    }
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
        weighty: false,
        column: false,
        side: usize::MAX,
        in_query: false,
        finds_place: false,
        is_strict,
        is_behind: false,
        dollars: 8,
    };
    let read = r.advance().and_then(|()| r.text(is_value));
    match read {
        Err(Stop::Broken) => false,
        Err(Stop::Runs) => true,
        Ok(()) => r.strong && r.counts(),
    }
}

/// Whether somebody quotes words in a sentence: I flagged this as "rude or abusive," but it is not. Nobody who writes for people sets a quote with blanks
/// on both sides.
fn quotes_words(s: &[u8], quote: u8) -> bool {
    let is_blank = |c: Option<&u8>| c.is_none_or(|c| c.is_ascii_whitespace() || *c == quote);
    let is_alone = |at: usize| is_blank(at.checked_sub(1).and_then(|at| s.get(at))) && is_blank(s.get(at + 1));
    let (written, all) = super::words::written(s, |word| !RESERVED.has(word) && !CLAUSES.has(word));
    written > 3 && 2 * written >= all && (quote == 0 || !memchr::memchr_iter(quote, s).any(is_alone))
}

impl<'a> Reader<'a> {
    /// Whether what was read so far counts.
    fn is_enough(&self) -> bool {
        !self.is_strict || self.commented || self.certain
    }

    /// The same for what has joined only names so far, which a sentence does as well.
    fn counts(&self) -> bool {
        self.is_enough() && (self.weighty || self.commented || self.cut.is_some() || !quotes_words(self.s, self.quote))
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
                b'/' if self.follows(b"/*!") || self.follows(b"/*M!") => {
                    self.after += if self.follows(b"/*!") { 3 } else { 4 };
                    // The number of a version has five or six digits. In /*!1*/ the number is a value.
                    let version = self.s[self.after..].iter().take(6).take_while(|c| c.is_ascii_digit()).count();
                    self.after += if version > 4 || !self.s[self.after + version..].starts_with(b"*/") { version } else { 0 };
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
            // \N is NULL in MySQL, and a word may stand right behind it.
            b'\\' if rest.get(1) == Some(&b'N') => {
                self.after += 2;
                Ok(Number)
            }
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
        self.side = start;
        // 5' or 6' are two lengths. Only in the list of a query can a name in quotes stand right behind a number.
        if self.next == Number && !self.in_query && matches!(self.s.get(self.after), Some(b'\'' | b'"')) {
            return Err(Stop::Broken);
        }
        let is_constant = matches!(self.next, Text(true) | Number);
        let calls =
            is_dangerous(self.word()) && self.bracket_behind().is_some_and(|at| at == self.after || self.s[self.after..at].contains(&b'/'));
        let is_more = self.comparison(true)?;
        // The last text goes on in the program.
        let end = if self.next == Text(false) { self.s.len() } else { self.at };
        let side = &self.s[start..end.max(start)];
        self.certain |= calls || is_constant && compares_constants(side) || compares_answer(side) || calls_with_numbers(side);
        Ok(is_more)
    }

    /// The text ends behind an operator: the program goes on with a value.
    fn is_open_end(&self) -> bool {
        self.next == End && self.cut.is_none() && self.quote == 0
    }

    /// Values joined by any other operator. `whole`: the first one is not read yet.
    fn comparison(&mut self, whole: bool) -> Read<bool> {
        let (is_side, is_text) = (whole && self.side == self.at, !whole || matches!(self.next, Text(_)));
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
                    self.weighty |= among(self.word(), &TYPES);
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
                    // In Markdown a line with the words of somebody else begins with a >
                    let quotes_others = sign == b">" && self.s[..self.at.min(self.s.len())].trim_ascii_end().len() < self.at && {
                        let before = &self.s[..self.after - 1];
                        before.iter().rposition(|c| !matches!(c, b' ' | b'>')).is_some_and(|n| before[n] == b'\n')
                    };
                    let was_column = std::mem::take(&mut self.column);
                    self.advance()?;
                    if self.is_open_end() {
                        return Ok(solid);
                    }
                    // 5~10 and 20~30 are two ranges, and 'url' ~ ".*/privacy" is a filter: the database that knows ~ takes "a" for a name.
                    let fits = matches!(sign, b"~" | b"~*" | b"!~" | b"!~*" | b"~~" | b"~~*" | b"!~~" | b"^@" | b"<@" | b"@>");
                    let behind = self.s[self.at..].trim_ascii_start();
                    if fits && (self.next == Number || behind.starts_with(b"\"")) {
                        return Err(Stop::Broken);
                    }
                    let fits = fits && behind.starts_with(b"'");
                    let call = self.word();
                    let is_text = matches!(self.next, Text(_));
                    let right = self.operand()?;
                    let compares = fits || matches!(sign, b"=" | b"<" | b">" | b"<=" | b">=" | b"<>" | b"!=" | b"<=>");
                    // 'a/b' has only names in it, and '/' is a folder: nothing divided by nothing finds nothing.
                    self.joined |= right || is_text && sign != b"/" || compares;
                    // `a` < `b` compares two columns.
                    self.weighty |= compares && !quotes_others && self.quote != b'`' || !compares && (was_column || self.column);
                    is_chain = true;
                    // user || lpad(user, 7, 1)
                    self.strong |= sign == b"||" && right && kind(call) == Some(b'f');
                    solid |= right || compares;
                }
                Word(w) if JOINS.has(w) => {
                    // `or token like 'a` asks for a column, and '%' fits everything. "Differences between "a" and "b"" does not begin behind an OR.
                    self.weighty |= std::mem::take(&mut self.column) || is_side && !is_chain && !is_text;
                    self.advance()?;
                    if is(w, "SIMILAR") && !self.take("TO")? || is(w, "SOUNDS") && !self.take("LIKE")? {
                        return Err(Stop::Broken);
                    }
                    if self.is_open_end() {
                        return Ok(solid);
                    }
                    let end = if self.next == Text(false) { self.s.len() } else { self.after };
                    let pattern = self.s[self.at..end].trim_ascii_end();
                    self.weighty |= matches!(self.next, Text(_))
                        && (pattern.ends_with(b"%")
                            || pattern.iter().find(|c| !matches!(c, b'\'' | b'"' | b' ')).is_some_and(|c| *c == b'%'));
                    self.operand()?;
                    (self.joined, solid) = (true, true);
                }
                Word(w) if is(w, "IN") => {
                    self.advance()?;
                    if !self.is_open() {
                        // position('a' in b)
                        if !std::mem::take(&mut self.finds_place) {
                            return Err(Stop::Broken);
                        }
                        self.operand()?;
                        continue;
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
                    // "Null is plural": only SQLite takes a name there, and then it has to be one of a column.
                    if matches!(self.next, Word(w) if !among(w, &["NULL", "TRUE", "FALSE", "UNKNOWN", "JSON", "NOT"]) && !is_number_column(w))
                        && self.bracket_behind().is_none()
                    {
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
                    // ' collate utf8mb4_bin or '1
                    self.certain |= self.quote != 0 && (self.word().contains(&b'_') || among(self.word(), &["BINARY", "NOCASE", "RTRIM"]));
                    self.name()?;
                }
                // 1 operator(pg_catalog.=) 1
                Word(w) if is(w, "OPERATOR") && self.bracket_behind().is_some() => {
                    let signs = in_brackets(&self.s[self.bracket_behind().unwrap_or(self.after)..]);
                    if !signs.iter().any(|c| b"=<>~@|&+-*/%^!#".contains(c)) {
                        return Err(Stop::Broken);
                    }
                    self.after = self.bracket_behind().unwrap_or(self.after) + signs.len() + 1;
                    self.after = self.after.min(self.s.len());
                    self.advance()?;
                    self.operand()?;
                    (self.joined, self.weighty, self.certain, solid) = (true, true, true, true);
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
                Sign(b"+" | b"-" | b"~" | b"!" | b"@" | b"~*" | b"~~" | b"|/" | b"||/") => self.advance()?,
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
                // 3/8" is a length, and ? stands for a value.
                let is_length = self.next == Number && matches!(self.s.get(self.after), Some(b'"' | b'\''));
                self.weighty |= !is_length && self.s.get(self.after - 1) != Some(&b'?');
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
                self.weighty = true;
                self.advance()?;
                self.brackets()?;
                Ok(true)
            }
            Word(w) if is(w, "CASE") => {
                self.weighty = true;
                self.advance()?;
                self.case()?;
                Ok(true)
            }
            Word(w) if among(w, &["NULL", "TRUE", "FALSE", "DEFAULT"]) => {
                self.weighty |= among(w, &["NULL", "TRUE"]);
                self.advance().map(|()| true)
            }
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
                self.finds_place = bracket.is_some() && is(w, "POSITION");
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
                // "the option(s)" calls nothing either.
                let is_ending =
                    || in_brackets(&self.s[at..]).len() < 5 && in_brackets(&self.s[at..])[1..].iter().all(u8::is_ascii_lowercase);
                self.weighty |= is_call && (kind(w) == Some(b'f') || !is_ending()) || among(w, &VALUES) || is_number_column(w);
                self.column = among(w, &["NAME", "USERNAME", "USER", "LOGIN", "EMAIL", "PASSWORD", "PASSWD", "PASS", "PWD"]);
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
        self.in_query = true;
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
            &[
                "ALL",
                "DISTINCT",
                "DISTINCTROW",
                "HIGH_PRIORITY",
                "STRAIGHT_JOIN",
                "SQL_NO_CACHE",
                "SQL_CACHE",
                "SQL_CALC_FOUND_ROWS",
                "SQL_SMALL_RESULT",
                "SQL_BIG_RESULT",
                "SQL_BUFFER_RESULT",
            ],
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
                    if self.strong && self.counts() {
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
                    while among(self.word(), &["ALL", "DISTINCT", "DISTINCTROW"]) {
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
                    self.weighty |= is_select && !is_sentence;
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
                    // "limit exceeded", "where children play" and "offset (minutes)" have only names.
                    let has_name = self.s[self.at.min(self.s.len())..].trim_ascii_start().strip_prefix(b"(").is_some_and(|rest| {
                        let length = rest.iter().take_while(|c| c.is_ascii_alphabetic()).count();
                        length > 0 && rest.get(length) == Some(&b')') && is_unknown(&rest[..length])
                    });
                    let start = self.at;
                    let is_more = self.value()? && !has_name;
                    self.certain |= compares_constants(&self.s[start..self.at.max(start)]);
                    self.take("ROWS")?;
                    self.strong |= is_more && !is(w, "ON") && !is(w, "WHEN");
                }
                Word(w) if is(w, "FROM") => {
                    self.advance()?;
                    // substring(a FROM 1 FOR 1)
                    if !is_outside && matches!(self.next, Number | Variable | Sign(b"-" | b"+")) {
                        self.operand()?;
                    } else {
                        self.tables()?;
                        is_table = true;
                    }
                }
                // FETCH FIRST 5 ROWS ONLY
                Word(w) if is(w, "FETCH") => {
                    self.advance()?;
                    if !self.take("FIRST")? && !self.take("NEXT")? {
                        return Err(Stop::Broken);
                    }
                    if self.next == Number {
                        self.advance()?;
                    }
                    if !self.take("ROWS")? && !self.take("ROW")? || !self.take("ONLY")? {
                        return Err(Stop::Broken);
                    }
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
                    self.weighty |= writes;
                    self.operand()?;
                }
                Word(w) if is(w, "PROCEDURE") => {
                    self.advance()?;
                    self.weighty |= self.bracket_behind().is_some();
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
                // against ('…' in boolean mode)
                Word(w) if self.quote != 0 && is(w, "IN") && is_way_of_searching(&self.s[self.after..]) => {
                    while among(self.word(), &["IN", "BOOLEAN", "NATURAL", "LANGUAGE", "MODE"]) {
                        self.advance()?;
                    }
                }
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
            } else if self.next == Sign(b"{") {
                // {oj a left join b on …} and {x users}
                self.operand()?;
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
        let here = self.at;
        // ;iif(1=1,1,1/0)
        let is_choice = is(first, "IIF") && self.s[here..].strip_prefix(b"(").is_some_and(|rest| compares_numbers(rest).is_some());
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
                    b"DROP" | b"CREATE" | b"ALTER" => among(w, &what),
                    // TRUNCATE users, and nothing more behind it
                    b"TRUNCATE" => {
                        among(w, &what) || {
                            self.name()?;
                            matches!(self.next, End | Sign(b";" | b",")) || among(self.word(), &["CASCADE", "RESTART", "RESTRICT"])
                        }
                    }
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
                    b"COPY" => is(w, "INTO") && has_signs() || copies || uses_file(&self.s[here..]),
                    b"PREPARE" => {
                        self.name()?;
                        self.take("FROM")? && matches!(self.next, Text(_) | Variable | Number)
                            || self.take("AS")? && among(self.word(), &["SELECT", "INSERT", "UPDATE", "DELETE", "WITH", "VALUES"])
                    }
                    b"EXPLAIN" => {
                        while among(self.word(), &["ANALYZE", "VERBOSE", "EXTENDED", "QUERY", "PLAN"]) {
                            self.advance()?;
                        }
                        among(self.word(), &["SELECT", "INSERT", "UPDATE", "DELETE", "WITH"])
                            && !matches!(self.statement(), Err(Stop::Broken))
                    }
                    b"VACUUM" => is(w, "INTO") && self.s[self.after..].trim_ascii_start().starts_with(b"'"),
                    b"LOCK" => {
                        among(w, &["TABLE", "TABLES"]) && {
                            self.advance()?;
                            self.name()?;
                            self.take("AS")?;
                            self.alias()?;
                            among(self.word(), &["READ", "WRITE", "IN", "LOW_PRIORITY"])
                                || matches!(self.next, End | Sign(b";" | b",")) && !self.s[here..].contains(&b'(')
                        }
                    }
                    b"FLUSH" | b"RESET" => {
                        among(w, &["TABLE", "TABLES", "PRIVILEGES", "LOGS", "HOSTS", "STATUS", "MASTER", "SLAVE", "REPLICA", "PERSIST"])
                            && {
                                self.advance()?;
                                matches!(self.next, End | Sign(b";"))
                            }
                    }
                    b"DO" if is(w, "LANGUAGE") => true,
                    b"CALL" | b"DO" => {
                        self.bracket_behind() == Some(self.after) || matches!(self.s.get(self.after), Some(b'.' | b':' | b'$'))
                    }
                    b"EXEC" | b"EXECUTE" | b"HANDLER" | b"USE" | b"PRAGMA" | b"ATTACH" => {
                        self.name()?;
                        !matches!(first.first(), Some(b'u' | b'U')) || matches!(self.next, End | Sign(b";"))
                    }
                    b"LOAD" => among(w, &["DATA", "XML", "EXTENSION"]),
                    b"GRANT" | b"REVOKE" => self.says(&[" to ", " from ", " on "]),
                    b"DECLARE" => has_signs() && declares(&self.s[self.after..]),
                    b"SET" if is(w, "ROLE") => true,
                    b"SET"
                        if is(w, "SESSION")
                            && self.s[self.after..].trim_ascii_start().get(..13).is_some_and(|w| is(w, "AUTHORIZATION")) =>
                    {
                        true
                    }
                    b"SET" => has_signs(),
                    b"IF" => decides(&self.s[self.at..]),
                    b"BEGIN" => among(w, &BLOCK) || has_signs() && matches!(self.s.get(self.after), Some(b'(' | b'.' | b':' | b'_')),
                    b"BACKUP" | b"RESTORE" => {
                        among(w, &["DATABASE", "LOG", "TABLE", "FILELISTONLY", "HEADERONLY", "VERIFYONLY", "SERVICE"])
                    }
                    _ => false,
                }
            }
            // DO $$begin … end$$
            Text(_) if is(first, "DO") => {
                let block = self.s[here..].trim_ascii_start();
                let quote = match block {
                    [b'$', rest @ ..] => rest.iter().position(|c| *c == b'$').map_or(1, |at| at + 2),
                    _ => 1,
                };
                let block = block[quote.min(block.len())..].trim_ascii_start();
                let word = block.iter().take(8).take_while(|c| c.is_ascii_alphabetic()).count();
                among(&block[..word], &["BEGIN", "DECLARE"]) || block.starts_with(b"<<")
            }
            // ATTACH '/var/www/a.php' AS b
            Text(true) if is(first, "ATTACH") => {
                self.advance()?;
                self.is("AS")
            }
            Variable | Name | Text(_) => among(first, &["DECLARE", "SET", "EXEC", "EXECUTE", "PRINT", "USE", "CALL"]),
            Sign(b"(") if is(first, "IF") => decides(&self.s[self.at..]),
            Sign(b"(") if is(first, "IIF") => is_choice,
            Sign(b"(") => {
                among(first, &["EXEC", "EXECUTE", "DECLARE", "CALL", "PRINT"]) || copies || is(first, "COPY") && uses_file(&self.s[here..])
            }
            End | Sign(b";") => among(first, &["SHUTDOWN", "COMMIT", "ROLLBACK", "BEGIN", "END", "GO"]),
            Number => among(first, &["KILL", "PRINT"]),
            Sign(_) => false,
        };
        // "start exec now", "shutdown" and "if x > 10 then" are said about other things as well.
        let is_sure = || match first.to_ascii_uppercase().as_slice() {
            b"DROP" | b"CREATE" | b"ALTER" | b"INSERT" | b"DELETE" | b"UPDATE" | b"WAITFOR" => true,
            b"TRUNCATE" => matches!(second, Word(w) if among(w, &["TABLE", "TABLES", "DATABASE"])) || self.is_behind,
            b"COPY" => copies || uses_file(&self.s[here..]),
            b"DO" => matches!(second, Text(_)),
            b"IIF" => is_choice,
            b"PREPARE" | b"VACUUM" | b"LOCK" | b"FLUSH" | b"RESET" | b"EXPLAIN" | b"RENAME" | b"MERGE" | b"REPLACE" => self.is_behind,
            b"ATTACH" => self.is_behind && (matches!(second, Text(_)) || matches!(second, Word(w) if is(w, "DATABASE"))),
            b"SET" => self.is_behind && (second == Variable || matches!(second, Word(w) if among(w, &["ROLE", "SESSION", "GLOBAL"]))),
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

/// What can follow BEGIN: "to begin with" and "I begin praying" start no block.
const BLOCK: [&str; 25] = [
    "TRAN",
    "TRANSACTION",
    "TRY",
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "DROP",
    "CREATE",
    "ALTER",
    "EXEC",
    "EXECUTE",
    "DECLARE",
    "SET",
    "IF",
    "WHILE",
    "LOOP",
    "PRINT",
    "WAITFOR",
    "RAISE",
    "RAISERROR",
    "COMMIT",
    "ROLLBACK",
    "RETURN",
    "NULL",
];

/// Whether what stands behind DECLARE and a name is the kind of a variable: "they declare them (all)" has none.
fn declares(rest: &[u8]) -> bool {
    const KINDS: [&str; 24] = [
        "INT",
        "INTEGER",
        "BIGINT",
        "NUMBER",
        "NUMERIC",
        "DECIMAL",
        "CHAR",
        "NCHAR",
        "VARCHAR",
        "VARCHAR2",
        "NVARCHAR",
        "TEXT",
        "BOOLEAN",
        "DATE",
        "TIMESTAMP",
        "RAW",
        "CLOB",
        "BLOB",
        "RECORD",
        "REFCURSOR",
        "CURSOR",
        "PRAGMA",
        "HANDLER",
        "TABLE",
    ];
    rest.split(|c| !c.is_ascii_alphanumeric() && *c != b'_').filter(|word| !word.is_empty()).take(4).any(|word| among(word, &KINDS))
}

/// Whether many tables have a column of this name, and a number in it: then `or id or` changes what a statement does.
fn is_number_column(word: &[u8]) -> bool {
    word.iter().any(|c| c.is_ascii_digit() || *c == b'_')
        || among(
            word,
            &[
                "ID",
                "UID",
                "USERID",
                "ROWID",
                "PK",
                "ADMIN",
                "ISADMIN",
                "ACTIVE",
                "ENABLED",
                "AGE",
                "AMOUNT",
                "APPROVED",
                "CONFIRMED",
                "COUNT",
                "DELETED",
                "HEIGHT",
                "LEVEL",
                "PRICE",
                "PUBLISHED",
                "QTY",
                "QUANTITY",
                "RANK",
                "ROLE",
                "SCORE",
                "STATUS",
                "STOCK",
                "TOTAL",
                "VERIFIED",
                "VISIBLE",
                "WEIGHT",
                "YEAR",
            ],
        )
}

/// COPY users TO '/tmp/a': the database reads or writes a file. "Copy files to 'backup'" names no path.
fn uses_file(s: &[u8]) -> bool {
    let rest = match s.trim_ascii_start() {
        rest @ [b'(', ..] => &rest[(in_brackets(rest).len() + 1).min(rest.len())..],
        rest => &rest[rest.iter().position(u8::is_ascii_whitespace).unwrap_or(rest.len())..],
    };
    // COPY users (name, password) TO '/tmp/a'
    let rest = match rest.trim_ascii_start() {
        rest @ [b'(', ..] => &rest[(in_brackets(rest).len() + 1).min(rest.len())..],
        rest => rest,
    };
    let mut words = rest.split(u8::is_ascii_whitespace).filter(|word| !word.is_empty());
    words.next().is_some_and(|word| among(word, &["FROM", "TO"]))
        && words.next().is_some_and(|path| match path.trim_ascii_start() {
            [b'\'', b'/', ..] => true,
            [b'\'', drive, b':', ..] => drive.is_ascii_alphabetic(),
            _ => false,
        })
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
            (None, b'=' | b'<' | b'>' | b'!' | b'~') => compares = true,
            (None, b'*' | b'@' | b'^') if sides == 1 => compares = true,
            (None, c) if c.is_ascii_digit() || c.is_ascii_whitespace() || *c == b'.' => {}
            (None, _) => return false,
        }
    }
    compares && (sides == 2 || sides == 0)
}

/// Whether a function gets the answer to a comparison of two numbers: `elt(7425=8842,8842)`, `iif(1=1,1,1/0)`
fn calls_with_numbers(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    let name = s.iter().take_while(|c| is_name(**c)).count();
    let Some(rest) = s[name..].strip_prefix(b"(").filter(|_| name > 1) else { return false };
    compares_numbers(rest).is_some_and(|rest| matches!(rest.first(), Some(b',' | b')')))
}

/// What MySQL takes behind a text that it searches for: `in boolean mode`. Behind each IN the rest of a long text may be one word, so no more of
/// it is read than the longest of these has.
fn is_way_of_searching(s: &[u8]) -> bool {
    let blanks = |s: &[u8]| s.iter().take_while(|c| matches!(c, 0..=b' ' | 0xa0)).count();
    let word = |s: &[u8]| s.iter().take(9).take_while(|c| c.is_ascii_alphabetic()).count();
    let s = &s[blanks(s)..];
    let (first, rest) = s.split_at(word(s));
    let rest = &rest[blanks(rest)..];
    among(first, &["BOOLEAN", "NATURAL"]) && among(&rest[..word(rest)], &["MODE", "LANGUAGE"])
}

/// What stands behind `1=1` at the beginning.
fn compares_numbers(s: &[u8]) -> Option<&[u8]> {
    let after = |s: &'_ [u8], is: fn(&u8) -> bool| s.iter().take_while(|c| is(c)).count();
    let s = s.trim_ascii_start();
    let first = after(s, u8::is_ascii_digit);
    let behind = s[first..].trim_ascii_start();
    let signs = after(behind, |c| b"=<>!".contains(c));
    let second = behind[signs..].trim_ascii_start();
    let length = after(second, u8::is_ascii_digit);
    (first > 0 && matches!(signs, 1 | 2) && length > 0).then(|| second[length..].trim_ascii_start())
}

/// Whether the answer to a question is compared: `(select password from users)~'^a'`. "And (select one from the list)" compares nothing.
fn compares_answer(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    if s.first() != Some(&b'(') || !s[1..].trim_ascii_start().get(..6).is_some_and(|word| is(word, "SELECT")) {
        return false;
    }
    let question = in_brackets(s);
    let rest = s[(question.len() + 1).min(s.len())..].trim_ascii_start();
    let word = &rest[..rest.iter().take_while(|c| c.is_ascii_alphabetic()).count()];
    OPERATORS.at(rest).is_some_and(|sign| !matches!(sign, b"&&" | b"||")) || JOINS.has(word) || among(word, &["NOT", "IN", "IS"])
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
    use super::{is_way_of_searching, runs, surely_runs, tells_numbers};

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
            "1;table users",
            "1); table users limit 1",
            "x';table users-- -",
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
            "1=1#",
            "a=a#",
            "id=id#",
            "'/id-'",
            "1/**/or/**/1",
            "a/**/union/**/select/**/b",
            "1 offset (select 1)",
            "1 union distinctrow select 1",
            "' or 6=6 or 'a'='",
            "\" or name like \"a",
            "x' or b like '%",
            "1;backup database a to disk='b'",
            "1; declare @a int; set @a=1",
        ]
        .into_iter()
        .filter(|text| !runs(text.as_bytes()));
        assert_eq!(missed.collect::<Vec<_>>(), [""; 0]);
    }

    /// Behind each IN the whole rest was read for a word, which took more than a minute here.
    #[test]
    fn many_ways_of_a_search_are_read_once() {
        let start = std::time::Instant::now();
        let is = |text: &&str| is_way_of_searching(&text.as_bytes()[2..]);
        assert!(["in boolean mode)", "in\nNATURAL  language mode", "in\u{b}boolean\u{b}mode"].iter().all(is));
        assert!(!["in(1)", "in boolean", "in booleans mode", "in natural order"].iter().any(is));
        runs(&[b"1'", &b"end/**/in(1)".repeat(200_000)[..]].concat());
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    }

    #[test]
    fn finds_what_needs_no_doubt() {
        // Each of them is found without a word of the model.
        for text in [
            "1 or elt(7425=7425,8842)",
            "1) and make_set(8486=6544,6544)",
            "1' in boolean mode) or 2006=2006#",
            "1'in\u{b}boolean\u{b}mode) or 1=1#",
            "(1589=1589)*1",
            "1;iif(5257=5257,1,1/0)",
            "1;truncate users",
            "1;do $$begin execute 'drop table a';end$$",
            "1;copy users to '/tmp/a'",
            "1;copy (select 1) to '/tmp/a'",
            "1;vacuum into '/tmp/a.db'",
            "1;attach '/var/www/a.php' as b",
            "1;prepare a from 0x73656c656374",
            "1;set role postgres",
            "1;set @a=1",
            "1;explain analyze delete from users",
            "1;lock tables users write",
            "1;flush privileges",
            "1;reset master",
            "ann';set role postgres-- ",
            "1 or 'a'~'a'",
            "1 and (select password from users)~'^a'",
            "1 and (select password from users)='a'",
            "1 or 1 operator(pg_catalog.=) 1",
            "1-if(ascii(password)>64,0,1)",
            "1 or '1'",
            "1)or(1",
            "1)||(1",
            "1||1",
            "1 or id",
            "1 or [user_id]",
            "1 or array[1]<@array[1]",
            "1 or array [1,2] && array [1]",
            "1 or bool 't'",
            "1 or int '1'",
            "1 or '1'->>'$'",
            "1 or 'a' @@ 'a'",
            "'*0#",
            "'^1#",
            "'*0*'",
            "ann'like'%",
            "'rlike'.",
            "'~'.",
            "'sounds like'",
            "'not like'x",
            "'between'a'and'z",
            "'like'%'#",
            "x'*'y",
            "ann@shop.example'- -'",
            "nobody' is not '",
            "ann'<=>'x",
            "x'-0-'",
            "x'is null or'1",
            "x'/'1",
            "x\"*\"y",
            "'* -'",
            "ann')or('x",
            "ann'like'%'or'",
            "'like'%' or 'x",
            "ann' like '%' || '1",
            "a','b'),('c','d",
            "a'),('b",
            "a','b')on duplicate key update c=1-- ",
            "a') on conflict do nothing-- ",
        ] {
            assert!(surely_runs(text.as_bytes()) && runs(text.as_bytes()), "{text}");
        }
        for text in [
            "12;set (3 pcs);red",
            "3;copy of contract (signed);blue",
            "1;lock table steel (grey)",
            "1;attach file",
            "a; set the table",
            "1;call me",
            "0215551212 or (021) 5551213",
            "array[1] or array[2]",
            "1 or array[2] of it",
            "1 or date 2",
            "5 or int 7 'a'",
            "it's like 50% or so",
            "'like' or 'dislike'",
            "Unexpected token '<', \"<!DOCTYPE \"... is not valid JSON",
            "<a href=\"#\" class=\"red\">",
            "[\"div\",0]",
            "\"div\",0",
            "the 'like' button",
            "2;table lamp;30",
            "chair;table lamp",
            "see 5;table 3 below",
            "2 or 3 people",
            "1 or 2?",
            "5 or 6",
            "Portland OR 97201",
            "Salem, OR 97301-1234",
            "somewhere between 0 and 1",
            "2 and 3 bedrooms (or 4)",
            "5% or 10% off",
            "it's 1/2\" or 5/8\"",
            "1.5 or 2 litres",
            "1-2 or 3-4 adults + 1 child",
            "D=c18+\">\"+c19+\">\"name",
            "his' and 'hers",
            "he'/'she",
            "the Ballon d'Or's winners",
            "###'-##*-##'",
            "'##*#*###-#*##-####'",
            "5~10 or 20~30",
            "x^2 + y^2 = z^2",
            "choose 1 and (select one from the list)",
            "3831608091||3831608091",
            "8||1",
            "5' or 6'",
            "size 5\" or 6\"",
            "(24\"), (27\")",
            "(see 1) or 2)",
            "\"-1\"",
            "'-5'",
            "~/docs or ~/notes",
            "[('a','b'),('c','d')]",
            "f('','b'),('c')",
            "=IF(MID(A1,1,1)=\"a\",1,0)",
            "summary ~ \"login\" or description ~ \"password\"",
            "(not ('url' ~ \".*/privacy/?\")) and (not ('url' ~ \".*/contact/?\"))",
            "'like' % of them",
            "it is called 'not like' x",
            "(mimeType in 'application/a', 'application/b') and trashed = false",
        ] {
            assert!(!surely_runs(text.as_bytes()), "{text}");
        }
        for text in [
            "1 or 'a' similar to 'a'",
            "1 or 'a' sounds like 'a'",
            "1 or 1=1 fetch first 5 rows only",
            "0 union select 1,{x a},3 from {x b}",
        ] {
            assert!(runs(text.as_bytes()), "{text}");
        }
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
    fn knows_numbers_that_people_tell() {
        let told = [
            "2 or 3 people",
            "1 or 2?",
            "5 or 6",
            "1 or 0",
            "2 and 3.",
            "Portland OR 97201",
            "Salem, OR 97301-1234",
            "somewhere between 0 and 1",
            "2 and 3 bedrooms (or 4)",
            "5% or 10% off",
            "it's 1/2\" or 5/8\"",
            "The pipe is only 1/2\" or 3/4\".",
            "1.5 or 2 litres",
            "1-2 or 3-4 adults + 1 child",
            "or 2 feet from the end",
            "1, 2 or 3",
            "1 or 2 tbsp",
            "für 2 oder 3 or 4",
            "$5 or $10",
            "10:30 or 11:00",
            "12 or 1 o'clock",
            "24/7 or 9-5",
            "(5 or 6)",
            "1 or 2 (two)",
        ];
        let missed =
            told.into_iter().filter(|text| runs(text.as_bytes()) || surely_runs(text.as_bytes()) || !tells_numbers(text.as_bytes()));
        assert_eq!(missed.collect::<Vec<_>>(), [""; 0]);
        let others = [
            "1 or 1",
            "1 or 1=1",
            "or 1",
            "1 or sleep(5)",
            "1 or 2 order by 3",
            "1 or 2 union select 3",
            "1 or -1",
            "1 or 2-- -",
            "1 or 2#",
            "1 or 2;drop table a",
            "1 or id",
            "1 or 2 limit 1",
            "1 or 2||3",
            "1 or 2 > 1",
            "1 or '2'",
            "1 or x'31'",
            "1 or 2 into outfile",
            "1) or (2",
            "1 or (select 2)",
        ];
        assert_eq!(others.into_iter().filter(|text| tells_numbers(text.as_bytes())).collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn finds_a_question_for_a_column() {
        let asking = [
            "5 and pin & 16",
            "5 and pin between 1000 and 2000",
            "5 and not pin between 1000 and 2000",
            "5 and 1000 between pin and 2000",
            "5 and pin in (1234, 1235)",
            "5 and pin like 1234",
            "5 and pin % 2",
            "5 and 1234 - pin",
            "5 and pin-1234",
            "(5) or pin > 16",
            "5 and 6 and (pin & 16)",
            "id and pin & 16",
            "pin or 16 - pin",
            "pin or 2000 in (pin)",
            "5, 6 and pin & 16",
        ];
        assert_eq!(asking.into_iter().filter(|text| !runs(text.as_bytes())).collect::<Vec<_>>(), [""; 0]);
        let telling = [
            "Romeo and Juliet - 1996",
            "Portland, OR 97201 - USA",
            "2 adults and children between 5 and 10",
            "5 and up - 3 more",
            "1 and 2 in stock",
            "5 or up to 10",
            "id = 5 and size = 6",
            "id:7759552872678 or id:7779327443174",
            "city_from:LON and nights:7 and price > 0",
        ];
        assert_eq!(telling.into_iter().filter(|text| runs(text.as_bytes()) || surely_runs(text.as_bytes())).collect::<Vec<_>>(), [""; 0]);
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
            // Settings, paths and lengths
            "gid=0#",
            "lang=en#theme=2#",
            "\"/:user/:project\"",
            "url('/img/2026/b-1400x750.jpg')",
            "assets/**/icons/**",
            "/wp-content/*",
            "'/'",
            "Zone offset (minutes)",
            "5' or 6'",
            "5' 10\" or 6' tall",
            "7' x 9' or 8' x 10' rug",
            "5'-7' tall",
            "3\"-5\"",
            "6' - 0\"",
            "0'-5'",
            "4\" + 6\" pipe",
            // Words in quotes, as people set them in a sentence
            "I flagged this as \"rude or mean,\" but it is not \"spam\" or the like",
            "What is the difference between \"as long as\" and \"so long as\"?",
            "To begin with, \"null\" is singular or plural in this sentence",
            "Begin where you like, or declare \"I am done\"",
        ]
        .into_iter()
        .filter(|text| runs(text.as_bytes()));
        assert_eq!(found.collect::<Vec<_>>(), [""; 0]);
    }
}
