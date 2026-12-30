//! Keeps passwords, their hashes, tokens and keys out of whatever shows a line of a configuration. A message about a mistake also ends up in
//! journals and in the logs of a build, where others read it than those who may read the file.
use crate::tree::distance;
use std::ops::Range;

/// What stands in the place of a secret, however long that is.
pub const HIDDEN: &str = "****";

/// Parts of a name behind which a secret follows, in the languages of all servers.
const NAMES: &[&str] = &[
    "secret",
    "passw",
    "passphrase",
    "token",
    "credential",
    "authorization",
    "bearer",
    "apikey",
    "api-key",
    "api_key",
    "access-key",
    "access_key",
    "private-key",
    "private_key",
    "x-auth",
    "x_auth",
    "_pwd",
    "-pwd",
];

/// Names that look like one of those, and say nothing that is secret.
const OPEN: &[&str] = &["server_tokens", "servertokens"];

/// How somebody may have wanted to write the name of a secret.
const MEANT: &[&str] = &["secret", "password", "token", "passphrase"];

/// Words that may follow such a name, and are no secret.
const PLAIN: &[&str] = &[
    "on", "off", "any", "all", "none", "file", "env", "is", "not", "in", "and", "or", "of", "from", "to", "for", "set", "add", "always",
    "append", "edit", "unset", "groups", "required", "optional", "str", "beg", "end", "sub", "reg", "found", "secure",
];

/// How the hash of a password begins, after the first "$" and up to the second one.
const HASHES: &[&str] =
    &["1", "2a", "2b", "2x", "2y", "5", "6", "7", "y", "gy", "apr1", "argon2i", "argon2d", "argon2id", "scrypt", "sha1"];

/// Where secrets stand in this line, in bytes and in order.
pub fn find(line: &str) -> Vec<Range<usize>> {
    let (mut found, mut at) = (Vec::new(), 0);
    while at < line.len() {
        at = statement(line, at, &mut found);
    }
    found
}

/// The line without its secrets.
pub fn hide(line: &str) -> String {
    mark(line, 0, 0).0
}

/// The line without its secrets, and where a marked part of it lies then.
pub fn mark(line: &str, start: usize, end: usize) -> (String, usize, usize) {
    let (mut out, mut last, mut new) = (String::with_capacity(line.len()), 0, (start, end));
    for secret in find(line) {
        out.push_str(&line[last..secret.start]);
        let begin = out.len();
        out.push_str(HIDDEN);
        last = secret.end;
        // A mark in a secret marks all of it, so that nobody learns how long it is.
        if start >= secret.end {
            new.0 = out.len() + start - secret.end;
        } else if start >= secret.start {
            new.0 = begin;
        }
        if end >= secret.end {
            new.1 = out.len() + end - secret.end;
        } else if end > secret.start {
            new.1 = out.len();
        }
    }
    out.push_str(&line[last..]);
    (out, new.0, new.1)
}

/// A text about this line, without what is secret in the line.
pub fn hide_in(text: &str, line: &str) -> String {
    let mut text = text.to_owned();
    for secret in find(line) {
        let raw = &line[secret];
        // In the text it may stand without the "\" that the line needs.
        for secret in [raw.to_owned(), raw.replace('\\', "")] {
            text = without(&text, &secret);
        }
    }
    text
}

/// Replaces a word wherever it is not only a part of another one.
fn without(text: &str, word: &str) -> String {
    if word.is_empty() {
        return text.to_owned();
    }
    let (mut out, mut rest) = (String::with_capacity(text.len()), text);
    while let Some(at) = rest.find(word) {
        let (before, after) = (&rest[..at], &rest[at + word.len()..]);
        let goes_on =
            |near: Option<char>, own: Option<char>| near.is_some_and(char::is_alphanumeric) && own.is_some_and(char::is_alphanumeric);
        let is_part = goes_on(before.chars().next_back(), word.chars().next()) || goes_on(after.chars().next(), word.chars().next_back());
        out.push_str(before);
        out.push_str(if is_part { word } else { HIDDEN });
        rest = after;
    }
    out + rest
}

/// Looks through the words up to the next ";" or brace, and says where that was.
fn statement(line: &str, mut at: usize, found: &mut Vec<Range<usize>>) -> usize {
    let (mut number, mut first, mut follows) = (0, String::new(), false);
    loop {
        at += line[at..].len() - line[at..].trim_start().len();
        let Some(letter) = line[at..].chars().next() else { return at };
        let is_alone = line[at + letter.len_utf8()..].chars().next().is_none_or(char::is_whitespace);
        if letter == ';' || letter == '}' || (letter == '{' && is_alone) {
            return at + 1;
        }
        let end = word_end(line, at);
        let inner = inner(line, at..end);
        let word = line[inner.clone()].to_ascii_lowercase();
        if number == 0 {
            first.clone_from(&word);
        }
        // The hash behind the name of a user, which may be a password by mistake.
        let is_hash = first == "user" && number >= 2 && !matches!(&*word, "password" | "insecure-password");
        if (follows || is_hash) && !is_plain(&word) {
            found.push(inner);
        } else {
            parts(line, inner, found);
        }
        follows |= names_secret(&word)
            || matches!((&*first, &*word), ("signed", "of") | ("stats", "auth"))
            || (number == 0 && matches!(&*word, "key" | "cluster-key" | "secure_link_md5"));
        (number, at) = (number + 1, end);
    }
}

/// Where the word that begins here ends. A quote that nobody closes goes on to the end of the line.
fn word_end(line: &str, start: usize) -> usize {
    let (mut quote, mut before, mut letters) = (None, None, line[start..].char_indices());
    while let Some((at, letter)) = letters.next() {
        match (quote, letter) {
            (_, '\\') => _ = letters.next(),
            (Some(open), _) => quote = Some(open).filter(|&open| open != letter),
            (None, '"' | '\'') if before.is_none_or(|before| matches!(before, '=' | ':' | '(' | ',')) => quote = Some(letter),
            (None, _) if letter == ';' || letter.is_whitespace() => return start + at,
            _ => {}
        }
        before = Some(letter);
    }
    line.len()
}

/// The word without its quotes.
fn inner(line: &str, all: Range<usize>) -> Range<usize> {
    let word = &line[all.clone()];
    let Some(quote) = word.chars().next().filter(|letter| matches!(letter, '"' | '\'')) else { return all };
    // A bracket may stand behind the second one.
    let end = word.rfind(quote).filter(|&end| end > 0).unwrap_or(word.len());
    all.start + 1..all.start + end
}

/// Secrets that show themselves, whatever stands before them.
fn parts(line: &str, all: Range<usize>, found: &mut Vec<Range<usize>>) {
    let word = &line[all.clone()];
    if let Some(at) = hash(word).or_else(|| is_random(word).then_some(0)) {
        return found.push(all.start + at..all.end);
    }
    // http://name:password@host
    let mut from = 0;
    if let Some(at) = word.find("://") {
        let host = at + 3;
        let end = word[host..].find(['/', '?']).map_or(word.len(), |end| host + end);
        if let Some(sign) = word[host..end].rfind('@').map(|sign| host + sign) {
            let start = word[host..sign].find(':').map_or(host, |colon| host + colon + 1);
            found.push(all.start + start..all.start + sign);
            from = sign;
        }
    }
    // name=value, also several of them in an address
    while let Some(sign) = word[from..].find('=').map(|at| from + at) {
        let name = word[from..sign].rsplit(['?', '&', ',', ' ']).next().unwrap_or_default().to_ascii_lowercase();
        let end = word[sign + 1..].find(['&', ' ']).map_or(word.len(), |end| sign + 1 + end);
        let value = inner(word, sign + 1..end);
        let is_secret = names_secret(&name) && !is_plain(&word[value.clone()].to_ascii_lowercase());
        if !value.is_empty() && (is_secret || is_random(&word[value.clone()])) {
            found.push(all.start + value.start..all.start + value.end);
        }
        from = end;
    }
}

/// Whether what follows this word is a secret.
fn names_secret(word: &str) -> bool {
    // An address or a file only has such a word in its name. A condition about a header has it in brackets.
    if word.contains('/') || (word.contains('.') && !word.contains(['(', '{', '%', '$'])) || word.contains('=') || OPEN.contains(&word) {
        return false;
    }
    NAMES.iter().any(|name| word.contains(name))
        || (!PLAIN.contains(&word) && MEANT.iter().any(|name| distance(word, name) <= word.len() / 3))
}

/// Whether this can follow the name of a secret and give nothing away: the place of a file, an address, a value of the request.
fn is_plain(word: &str) -> bool {
    let is_place = word.starts_with('/') || ["./", "../", "~/", "http://", "https://", "unix:"].iter().any(|start| word.starts_with(start));
    let is_file = [".json", ".jwk", ".jwks", ".pem", ".key", ".txt", ".conf", ".secret", ".password"].iter().any(|end| word.ends_with(end));
    let is_named = word.split_once('=').is_some_and(|(name, _)| name.bytes().all(|c| c.is_ascii_alphabetic() || matches!(c, b'_' | b'-')));
    let is_sign = !word.contains(char::is_alphanumeric) || (word.starts_with('-') && word.len() <= 3);
    is_place || is_file || is_named || is_sign || is_value(word) || PLAIN.contains(&word)
}

/// Whether nothing but one value of the request stands there, like `{header.x}`, `$http_x` or `%{HTTP:X}`.
fn is_value(word: &str) -> bool {
    let bare = word.trim_matches(['(', ')', '!']);
    let is_name =
        |text: &str| !text.is_empty() && text.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b':'));
    let bare = bare.trim_start_matches(['$', '%']);
    let in_braces = bare.strip_prefix('{').and_then(|text| text.strip_suffix('}')).or_else(|| bare.strip_prefix('[')?.strip_suffix(']'));
    in_braces.is_some_and(is_name) || (word.trim_start_matches(['(', '!']).starts_with('$') && is_name(bare))
}

/// Where the hash of a password begins in this word.
fn hash(word: &str) -> Option<usize> {
    let upper = ["{SHA", "{SSHA", "{CRYPT}", "{MD5}", "{PLAIN}"];
    let named = upper.iter().filter_map(|start| word.find(start)).min();
    let dollar = word.match_indices('$').map(|(at, _)| at).find(|at| {
        // Behind a "/" it is the first group of a pattern: /$1$2
        let is_start = word[..*at].chars().next_back().is_none_or(|before| matches!(before, ':' | '=' | '"' | '\''));
        let rest = word[at + 1..].split_once('$').filter(|_| is_start);
        rest.is_some_and(|(kind, rest)| HASHES.contains(&kind) && rest.len() >= 16)
    });
    named.or(dollar)
}

/// Whether a word is long and has no meaning, as only tokens, keys and hashes are.
fn is_random(word: &str) -> bool {
    let is_token = word.starts_with("eyJ") && word.len() > 20;
    let is_long = word.len() >= 32 && word.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_'));
    let is_mixed = word.bytes().any(|c| c.is_ascii_digit()) && word.bytes().any(|c| c.is_ascii_alphabetic());
    is_token
        || (is_long && is_mixed && !word.starts_with('/') && word.matches('=').count() <= 2 && !word.trim_end_matches('=').contains('='))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each line has its secrets in guillemets.
    const LINES: &str = r#"
user alice «$2y$10$5/hQQKJsL3Gkz1BfJ8lH6eJqzB1o2dW3k9uT7cXvY0aZrE4sNmPiW»
user alice «hunter2»
login "Members only" { user alice «hunter2»; user bob «pw» }
usr admin «$2y$12$averyrealbcrypthashthatshouldnotleak123456789abcdefghijk»
certificate /etc/ssl/a.pem /etc/ssl/a.key password /etc/ssl/a.password
certificate /etc/ssl/a.pem /etc/ssl/a.key password «hunter2»
password «hunter2»
passwrod «hunter2»
pasword "«two words»"
secert «hunter2»
tokn «hunter2»
cookie shop secure httponly
open shop
secret file /etc/jetgate/shop.secret
secret «8f1c»
client my-shop; secret «8f1c»; scope email profile
token keys.json
token off
token https://accounts.example.com
token https://name:«hunter2»@accounts.example.com
token «hunter2-as-a-token»
key «0011223344556677»
key file /etc/jetgate/session.key
app-header Authorization "«Basic YWxhZGRpbjpvcGVuc2VzYW1l»"
app-header Authorization {header.authorization}
app-header X-Api-Key «abc123»
app-header X-Shop shoes
if {header.x-api-key} is «abc123» { respond 403 }
if {header.x-shop} is shoes { respond 403 }
signed {query.s} until {query.until} of "«{query.until}{path} my-secret»"
cache-key {host}{uri}
proxy_set_header Authorization "«Bearer abc»";
proxy_set_header Authorization $http_authorization;
if ($http_x_api_key = "«abc123»") {
limit_req_zone $http_x_token zone=one:10m rate=1r/s;
fastcgi_param DB_PASSWORD «hunter2»;
secure_link_md5 "«$secure_link_expires$uri my-secret»";
ssl_password_file /etc/ssl/a.password;
server_tokens off;
server_tokens nginx;
client_secret "«hunter2»";
auth_jwt "closed" token=$cookie_auth;
rewrite ^/a/(.*)/(.*)/(.*)$ /$1$2$3/and/something/more/that/is/long last;
RequestHeader set Authorization "«Basic abc»"
OIDCClientSecret «hunter2»
SetEnv API_TOKEN «hunter2»
AuthUserFile /etc/apache2/users
user bob insecure-password «hunter2»
stats auth «admin:hunter2»
http-request deny unless { req.hdr(X-Api-Key) -m str «abc123» }
bob «$2a$14$Zkx19XLiW6VYouLHR5NmfOFU0z2GTNmpkT/5qqR7hx4IjWJPDhjvG»
header_up Authorization "«Basic abc»"
root:«$6$abcdefgh$ijklmnopqrstuvwxyz0123456789:19000:0:99999:7:::»
app http://127.0.0.1:3000/hook?api_key=«abc123»&shop=1
app http://name:«hunter2»@127.0.0.1:3000
«MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7»
include tokens/*.conf
secrets.example.com { app 127.0.0.1:3000 }
files /var/www/shop
"#;

    #[test]
    fn secrets_are_hidden_and_nothing_else() {
        let mut wrong = Vec::new();
        for text in LINES.lines().filter(|line| !line.is_empty()) {
            let line = text.replace(['«', '»'], "");
            let mut right = String::new();
            for (number, part) in text.split(['«', '»']).enumerate() {
                right += if number % 2 == 1 { HIDDEN } else { part };
            }
            wrong.extend(Some(hide(&line)).filter(|shown| *shown != right).map(|shown| format!("{text}\n    {shown}")));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_mark_stays_where_it_was() {
        let line = "password hunter2 more";
        let (shown, start, end) = mark(line, 9, 16);
        assert_eq!((&*shown, &shown[start..end]), ("password **** ****", "****"));
        let line = "app http://name:hunter2@host/ wrong";
        let (shown, start, end) = mark(line, 30, 35);
        assert_eq!((&*shown, &shown[start..end]), ("app http://name:****@host/ wrong", "wrong"));
    }

    #[test]
    fn a_text_about_a_line_loses_its_secrets_too() {
        let hidden = hide_in("\"hunter2\" is not known, hunter22 is", "password hunter2");
        assert_eq!(hidden, "\"****\" is not known, hunter22 is");
        assert_eq!(hide_in("cannot read a\"b", "password a\\\"b"), "cannot read ****");
    }

    /// Whatever somebody writes, there is an answer.
    #[test]
    fn odd_lines_do_no_harm() {
        for line in [
            "",
            " ",
            "\"",
            "password \"",
            "password '",
            "=",
            "a=\"",
            "\\",
            "password \\",
            "{",
            "}",
            ";;",
            "ü=ä password ö\u{a0}ß",
            "://@",
            "http://:@/",
            "$",
            "$1$",
        ] {
            for start in (0..=line.len()).filter(|&at| line.is_char_boundary(at)) {
                let (shown, from, to) = mark(line, start, line.len());
                assert!(shown.get(from..to).is_some(), "{line:?} from {start}");
            }
            hide_in(line, line);
        }
    }
}
