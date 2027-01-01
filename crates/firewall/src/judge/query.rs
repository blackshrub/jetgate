//! Reads a text as a piece of a question to a directory (LDAP), to a document (XPath) or to a database of documents, and says whether it ends
//! its place there and goes on with a question of its own.
use super::effort;
use memchr::{memchr, memchr_iter, memmem};

/// Whether such a question would be another one because of the text.
pub fn runs(s: &[u8]) -> bool {
    adds_filter(s) || opens_filter(s) || names_rule(s) || walks_document(s) || runs_in_database(s) || orders_redis(s) || asks_graph(s)
}

/// Lines that Redis would take as orders: `CONFIG SET dir /var/www/html`, `SLAVEOF 203.0.113.9 6379`, and the form in which its programs send them,
/// `*1\r\n$8\r\nFLUSHALL`
fn orders_redis(s: &[u8]) -> bool {
    let is =
        |word: Option<&[u8]>, names: &[&str]| word.is_some_and(|word| names.iter().any(|name| word.eq_ignore_ascii_case(name.as_bytes())));
    let is_number = |word: Option<&[u8]>| word.is_some_and(|word| word.iter().all(u8::is_ascii_digit));
    let mut count = 0;
    s.split(|c| matches!(c, b'\r' | b'\n')).any(|line| {
        count += 1;
        let mut words = line.split(|c| *c == b' ').filter(|word| !word.is_empty());
        let (first, second, third) = (words.next(), words.next(), words.next());
        match first.map(<[u8]>::len) {
            Some(4) if is(first, &["eval"]) => {
                // EVAL "return 1" 0
                second.is_some_and(|word| matches!(word, [b'"' | b'\'', ..])) && is_number(line.trim_ascii().rsplit(|c| *c == b' ').next())
            }
            Some(6) if is(first, &["config"]) => {
                is(second, &["set", "get"])
                    && is(third, &["dir", "dbfilename", "requirepass", "protected-mode", "rdbcompression", "slave-read-only", "*"])
            }
            Some(6) if is(first, &["module"]) => is(second, &["load"]) && third.is_some_and(|path| path.starts_with(b"/")),
            Some(7 | 9) if is(first, &["slaveof", "replicaof"]) => is_number(third) || is(second, &["no"]) && is(third, &["one"]),
            // A word of its own is an order only behind something else.
            Some(7 | 8) if is(first, &["flushall", "flushdb"]) => count > 1 && (second.is_none() || is(second, &["async", "sync"])),
            _ => false,
        }
    }) || s.first() == Some(&b'*') && {
        let digits = length_of(&s[1..], u8::is_ascii_digit);
        digits > 0 && s[1 + digits..].strip_prefix(b"\r\n$").is_some_and(|rest| rest.first().is_some_and(u8::is_ascii_digit))
    }
}

/// What a database of graphs would do: `MATCH (n) DETACH DELETE n`, `LOAD CSV FROM 'http://…'`, `CALL dbms.components()`
fn asks_graph(s: &[u8]) -> bool {
    let words = |s: &[u8], names: &[&str]| {
        let mut words = s.split(|c| c.is_ascii_whitespace()).filter(|word| !word.is_empty());
        names.iter().all(|name| words.next().is_some_and(|word| word.eq_ignore_ascii_case(name.as_bytes())))
    };
    effort::tries(memchr_iter(b' ', s)).any(|at| {
        let word = &s[at - length_of_end(&s[..at])..at];
        let rest = s[at..].trim_ascii_start();
        if word.eq_ignore_ascii_case(b"match") && rest.starts_with(b"(") {
            // (n:Person {name: 'a'})-[:KNOWS]->(m)
            let Some(end) = effort::find(&rest[..rest.len().min(256)], b")") else { return false };
            let inside = &rest[1..end];
            let name = length_of(inside, |c| c.is_ascii_alphanumeric() || *c == b'_');
            let behind = rest[end + 1..].trim_ascii_start();
            matches!(inside[name..].trim_ascii_start().first(), None | Some(b':' | b'{'))
                && (behind.starts_with(b"-[")
                    || ["return", "delete", "detach", "set", "where", "create", "remove", "with"].iter().any(|next| words(behind, &[next])))
        } else if word.eq_ignore_ascii_case(b"load") {
            words(rest, &["csv", "from"]) || words(rest, &["csv", "with", "headers", "from"])
        } else {
            word.eq_ignore_ascii_case(b"call")
                && ["db.", "dbms.", "apoc."].iter().any(|start| begins(rest, start))
                && rest[length_of(rest, is_name)..].starts_with(b"(")
        }
    })
}

/// How many letters stand at the end.
fn length_of_end(s: &[u8]) -> usize {
    s.iter().rev().take(16).take_while(|c| c.is_ascii_alphabetic()).count()
}

fn is_name(c: &u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b';' | b':')
}

fn length_of(s: &[u8], is: impl Fn(&u8) -> bool) -> usize {
    s.iter().position(|c| !is(c)).unwrap_or(s.len())
}

/// `*)(uid=*))(|(uid=*`: a bracket closes that the text has not opened, and a filter follows.
fn adds_filter(s: &[u8]) -> bool {
    let mut open = 0usize;
    for at in memchr::memchr2_iter(b'(', b')', s) {
        match s[at] {
            b'(' => open += 1,
            b')' if open > 0 => open -= 1,
            b')' => {
                let rest = &s[at + 1..];
                let rest = &rest[length_of(rest, |c| matches!(c, b')' | b' '))..];
                // admin*)((|userpassword=*)
                let brackets = length_of(rest, |c| *c == b'(');
                return brackets > 0 && begins_filter(&rest[brackets..], s.len() <= 64);
            }
            _ => {}
        }
    }
    false
}

/// What a name for a directory never is, though nothing in it closes a bracket and opens the next one: `*(|(objectclass=*)`, `*()|&'`, and `*))` with
/// a byte 0 behind it, where programs in C stop reading.
fn opens_filter(s: &[u8]) -> bool {
    let s = s.trim_ascii();
    if s.len() > 256 {
        return false;
    }
    let star = length_of(s, |c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'@'));
    let Some(rest) = s[star..].strip_prefix(b"*") else { return false };
    let ends = rest.strip_suffix(b"\0").or_else(|| rest.strip_suffix(b"%00"));
    ends.is_some_and(|rest| !rest.is_empty() && rest.iter().all(|c| matches!(c, b')' | b'(' | b'|' | b'&' | b' ')))
        || rest.starts_with(b"(") && begins_filter(rest[1..].trim_ascii_start(), false)
        || star == 0 && s.len() > 4 && b"()|&".iter().all(|sign| rest.contains(sign)) && rest.iter().all(|c| b"()|&!*'\"#".contains(c))
}

/// `userPassword:2.5.13.18:=a`: a comparison by the number of a rule, which only a directory knows.
fn names_rule(s: &[u8]) -> bool {
    memmem::find_iter(s, b":=").any(|at| {
        let number = s[..at].iter().rev().take(64).take_while(|c| c.is_ascii_digit() || **c == b'.').count();
        let front = &s[..at - number];
        number > 4
            && s[at - number..at].iter().filter(|c| **c == b'.').count() > 1
            && front.strip_suffix(b":").is_some_and(|front| front.last().is_some_and(u8::is_ascii_alphanumeric))
    })
}

/// What stands behind the first bracket of a filter: `&(`, `|(`, `!(`, `&)` or `name=`. In a long text a name of one letter is chance.
fn begins_filter(s: &[u8], is_short: bool) -> bool {
    let s = &s[length_of(s, |c| *c == b' ')..];
    match s {
        [b'&' | b'|' | b'!', rest @ ..] => {
            let rest = rest.trim_ascii_start();
            let name = length_of(&rest[..rest.len().min(64)], is_name);
            matches!(rest.first(), None | Some(b'(' | b')')) || name > 2 && matches!(&rest[name..], [b'=', value, ..] if *value != b'=')
        }
        _ => {
            let name = length_of(&s[..s.len().min(64)], is_name);
            let rest = &s[name..];
            let rest = rest.strip_prefix(b"~").or_else(|| rest.strip_prefix(b">")).or_else(|| rest.strip_prefix(b"<")).unwrap_or(rest);
            // Not == or =>, which belong to a program.
            (name > 1 || is_short && name > 0)
                && s[0].is_ascii_alphabetic()
                && rest.first() == Some(&b'=')
                && !matches!(rest.get(1), Some(b'=' | b'>'))
        }
    }
}

/// What only a question to a document has in it.
const STEPS: [&str; 26] = [
    "count(/",
    "count(//",
    "count(.",
    "string-length(",
    "name(/",
    "name(.",
    "name()",
    "local-name(",
    "position()",
    "last()",
    "text()",
    "node()",
    "comment()",
    "ancestor::",
    "parent::",
    "child::",
    "descendant::",
    "following::",
    "following-sibling::",
    "preceding-sibling::",
    "self::",
    "attribute::",
    "doc(",
    "doc-available(",
    "unparsed-text(",
    "contains(.",
];

/// `' or count(//user)=1 or ''='` and `'] | //password | a['`: a value ends, and a part of a question follows.
fn walks_document(s: &[u8]) -> bool {
    // A way through a document as a whole, `//*[@id='news']/div[2]`, says where something is.
    let start = s.trim_ascii_start();
    let front = length_of(start, |c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'@' | b' '));
    // doc('http://example.com/a') fetches it.
    if ["doc(", "document(", "unparsed-text(", "doc-available("]
        .iter()
        .any(|word| begins(start, word) && names_address(&start[word.len()..]))
    {
        return true;
    }
    let is_number =
        front > 0 && start[..length_of(start, u8::is_ascii_digit)].len() == length_of(start, |c| !c.is_ascii_whitespace() && *c != b']');
    let rest = match start.get(front) {
        Some(b'\'' | b'"') => &start[front + 1..],
        Some(b']') => &start[front..],
        // 1 or count(//a)=1
        _ if is_number => &start[length_of(start, u8::is_ascii_digit)..],
        _ => return false,
    };
    let rest = &rest[length_of(rest, |c| matches!(c, b' ' | b']' | b')'))..];
    let joins = ["or ", "and ", "or(", "and("].iter().any(|word| begins(rest, word));
    let is_path = matches!(rest, [b'|', ..] | [b'/', ..]);
    let has = |step: &str| find(rest, step.as_bytes());
    joins
        && (STEPS.iter().any(|step| has(step))
            || memmem::find(rest, b"//").is_some_and(|at| {
                rest.get(at + 2).is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, b'*' | b'@')) && !rest[..at].ends_with(b":")
            }))
        || is_path && {
            let path = &rest[length_of(rest, |c| matches!(c, b'|' | b' '))..];
            let is_step = matches!(path, [b'/', b'/', c, ..] | [b'/', c, ..] if c.is_ascii_alphabetic() || matches!(c, b'*' | b'@'));
            // a'/b' is a text with a slash; a question goes on behind the step.
            let name = path.iter().skip_while(|c| **c == b'/').take_while(|c| is_name(c)).count();
            is_step
                && (rest[0] == b'|' && path.contains(&b'|')
                    || path.contains(&b'[') && (name > 1 || path.starts_with(b"//"))
                    || path.starts_with(b"//*")
                    || path.starts_with(b"/*"))
        }
}

fn begins(s: &[u8], word: &str) -> bool {
    s.len() >= word.len() && s[..word.len()].eq_ignore_ascii_case(word.as_bytes())
}

fn find(s: &[u8], word: &[u8]) -> bool {
    memmem::find(s, word).is_some()
}

/// `'http://…'` or `'/a.xml'` behind a bracket.
fn names_address(s: &[u8]) -> bool {
    matches!(s.trim_ascii_start(), [b'\'' | b'"' | b'&', address @ ..] if memchr(b'/', address).is_some())
}

/// `'; return true; var a='` and `this.password.match(/a/)`: MongoDB runs such texts for each document.
fn runs_in_database(s: &[u8]) -> bool {
    let start = s.trim_ascii_start();
    // function(){return true}, as a whole
    if let Some(rest) = start.strip_prefix(b"function").map(<[u8]>::trim_ascii_start)
        && let Some(rest) = rest.strip_prefix(b"()").map(<[u8]>::trim_ascii_start)
        && let Some(rest) = rest.strip_prefix(b"{").map(<[u8]>::trim_ascii_start)
    {
        let value = rest.strip_prefix(b"return").map(<[u8]>::trim_ascii_start).unwrap_or_default();
        return value.starts_with(b"true") || value.starts_with(b"this.") || value.first().is_some_and(u8::is_ascii_digit);
    }
    // db.users.drop() is an order as a whole.
    if let Some(rest) = start.strip_prefix(b"db.") {
        let name = length_of(rest, |c| is_name(c) || matches!(c, b'$'));
        return rest[name..].starts_with(b"(")
            && [
                &b"drop"[..],
                b"find",
                b"findOne",
                b"insert",
                b"insertOne",
                b"insertMany",
                b"remove",
                b"update",
                b"updateOne",
                b"updateMany",
                b"deleteOne",
                b"deleteMany",
                b"aggregate",
                b"eval",
                b"runCommand",
                b"dropDatabase",
                b"getCollectionNames",
                b"adminCommand",
                b"mapReduce",
                b"count",
                b"distinct",
                b"save",
                b"createUser",
                b"stats",
                b"version",
                b"hostInfo",
                b"serverStatus",
                b"getUsers",
                b"shutdownServer",
            ]
            .contains(&rest[..name].rsplit(|c| *c == b'.').next().unwrap_or_default());
    }
    let is_condition = |s: &[u8]| {
        // this.name == 'a' || true, this.password.match(/^a/)
        s.strip_prefix(b"this.").is_some_and(|rest| {
            let name = length_of(rest, |c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b' '));
            let behind = &rest[name..];
            name > 0
                && (behind.starts_with(b"==")
                    || behind.starts_with(b"!=")
                    || rest[..name].ends_with(b".match") && behind.starts_with(b"(/")
                    || rest[..name].ends_with(b".length") && matches!(behind.first(), Some(b'<' | b'>')))
        })
    };
    if is_condition(start) {
        return find(start, b"||") || find(start, b"&&") || find(start, b".match(");
    }
    // Behind a value and its quote.
    let quote = s.iter().position(|c| matches!(c, b'\'' | b'"'));
    let rest = match quote {
        // ' } ], $comment:'a': the pipeline ends, and the next setting follows.
        Some(at) if sets_option(&s[at + 1..]) => return true,
        // '' && this.a is the same as ' && this.a where a program doubles quotes.
        Some(at) => &s[at + length_of(&s[at..], |c| *c == s[at])..],
        None => &s[length_of(s, u8::is_ascii_digit)..],
    };
    let rest = &rest[length_of(rest, |c| matches!(c, b' ' | b')' | b'}'))..];
    if let Some(rest) = rest.strip_prefix(b"||").or_else(|| rest.strip_prefix(b"&&")) {
        let rest = rest.trim_ascii_start();
        // || 1==1
        let number = length_of(rest, u8::is_ascii_digit);
        let other =
            rest[number..].trim_ascii_start().strip_prefix(b"==").map(|rest| rest.strip_prefix(b"=").unwrap_or(rest).trim_ascii_start());
        return is_condition(rest) || number > 0 && other.is_some_and(|other| other.first().is_some_and(u8::is_ascii_digit));
    }
    let Some(rest) = rest.strip_prefix(b";").map(<[u8]>::trim_ascii_start) else { return false };
    let word = &rest[..length_of(&rest[..rest.len().min(16)], |c| c.is_ascii_alphabetic())];
    let behind = rest[word.len()..].trim_ascii_start();
    match word {
        b"return" => {
            behind.is_empty()
                || matches!(behind.first(), Some(b'(' | b'\'' | b'"' | b'{' | b'!' | b'0'..=b'9' | b';' | b'}'))
                || [&b"true"[..], b"false", b"this", b"db", b"Date", b"new"].iter().any(|word| behind.starts_with(word))
        }
        b"while" | b"sleep" | b"for" => behind.starts_with(b"(") && memchr(b')', behind).is_some(),
        // ;var date = new Date(); do { … } while (…): the database waits.
        b"var" | b"let" | b"do" => find(behind, b"while") && find(behind, b"Date("),
        b"db" => behind.starts_with(b".") && find(behind, b"("),
        b"throw" => behind.starts_with(b"new "),
        _ => false,
    }
}

/// `} ], $comment: …` and `}, "$where": …`
fn sets_option(s: &[u8]) -> bool {
    let closed = length_of(s, |c| matches!(c, b' ' | b')' | b'}' | b']'));
    s[..closed].iter().any(|c| matches!(c, b'}' | b']'))
        && s[closed..].strip_prefix(b",").is_some_and(|rest| {
            let rest = rest.trim_ascii_start();
            let quoted = length_of(rest, |c| matches!(c, b'\'' | b'"'));
            rest[quoted..].strip_prefix(b"$").is_some_and(|rest| {
                let name = length_of(rest, u8::is_ascii_alphabetic);
                let behind = &rest[name + length_of(&rest[name..], |c| matches!(c, b'\'' | b'"' | b' '))..];
                name > 1 && behind.starts_with(b":")
            })
        })
}

#[cfg(test)]
mod tests {
    use super::runs;

    #[test]
    fn finds_a_question_of_its_own() {
        let missed = [
            "userPassword:2.5.13.18:=123",
            ";var date = new Date(); do{curDate = new Date();}while(curDate-date<10000)",
            // LDAP
            "*)(uid=*))(|(uid=*",
            "admin)(&)",
            "admin)(|(password=*)",
            "x))(|(cn=*",
            "*)(objectClass=*)",
            "a)(!(b=c))",
            "a) (mail~=b*)",
            "admin)(memberOf:1.2.840.113556.1.4.1941:=cn=a)",
            // XPath
            "' or count(//user)=1 or ''='",
            "x' or name()='username' or 'x'='y",
            "'] | //password | a['",
            "1 or count(/*)=1",
            "a' and string-length(name(/*[1]))=5 and '1'='1",
            "\"] | //*[contains(*,\"",
            "' and substring(//user[1]/a/text(),1,1)='a",
            "'] | /*[1",
            "doc('http://example.com/a.xml')",
            "') or position()=1 or ('a'='",
            "' or //a or '1'='",
            // Databases of documents
            "'; return true; var a='",
            "a'; while(true){}//",
            "'; sleep(5000); '",
            "1; return true",
            "' || this.password.match(/^a/)//",
            "this.a == 'b' || true",
            "\" && this.b != \"",
            "db.users.drop()",
            "';return(true);'",
            "'});db.a.insert({b:1});//",
            "x*)((|uid=*)",
            "*(|(cn=*)",
            "*()|&'",
            "*))\0",
            "*))%00",
            "' } ], $comment:'x'",
            "'' && this.a.match(/b/)//",
            "CONFIG SET dir /var/www/html",
            "SLAVEOF 203.0.113.9 6379",
            "EVAL \"return 1\" 0",
            "a\r\nFLUSHALL\r\n",
            "*1\r\n$8\r\nFLUSHALL\r\n",
            "MATCH (n) DETACH DELETE n",
            "' OR 1=1 RETURN n UNION MATCH (n:User) RETURN n//",
            "LOAD CSV FROM 'http://example.com/' AS l",
            "CALL db.labels() YIELD label",
            "|| 1==1",
            "function(){return true}",
            "db.version()",
        ]
        .into_iter()
        .filter(|text| !runs(text.as_bytes()));
        assert_eq!(missed.collect::<Vec<_>>(), [""; 0]);
    }

    #[test]
    fn knows_whole_questions_and_sentences() {
        let found = [
            "version:1.2:=3",
            "a:=5",
            "; do you have a date for me while I wait?",
            "",
            ")",
            "(",
            ")(",
            "(&(objectClass=person)(uid=ann))",
            "(uid=ann)",
            "a (b) (c=d)",
            "smile :) (really)",
            "f(a)(b=1)",
            "if (a) (b == c)",
            ":) (a => b)",
            "1) (see below)",
            "x) (2 of 3)",
            "//*[@id='news']/div[2]/a[1]",
            "/html/body/div[2]/text()",
            "id(\"main\")/p[1]",
            "it's either this or //that",
            "'a' or 'b'",
            "a's / b's",
            "rock 'n' roll",
            "10 or more",
            "it's a http://example.com/a or b",
            "doc('a')",
            "document.title",
            "doc (draft)",
            "this.a",
            "this is it == yes",
            "db.example.com",
            "db.t1.micro",
            "Say 'yes'; return it to us",
            "a'; b",
            "5; 6",
            "'use strict'; var a = 1",
            "she said \"ok\"; for me",
            "return policy",
            "'; returned goods",
            "*",
            "**bold** (see below)",
            "*.txt",
            "(*) required",
            "a*(b+c)",
            "5* (excellent)",
            "flushall",
            "config set up",
            "match (see below) and return",
            "a call to the db. (later)",
            "load csv files",
            "a || b",
            "function(){return o(t,r,arguments)}",
            "evaluate \"this\" 0",
        ]
        .into_iter()
        .filter(|text| runs(text.as_bytes()));
        assert_eq!(found.collect::<Vec<_>>(), [""; 0]);
    }
}
