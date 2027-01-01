//! What nobody should read in a log: passwords, tokens and session cookies.
use crate::{pattern::Pattern, transform::percent_decode, vars::Var};
use std::{borrow::Cow, cmp::Reverse, ops::Range, sync::LazyLock};

/// Stands in the place of such a value.
pub(crate) const STARS: &[u8] = b"***";

/// What arguments and headers with a secret in them are usually called.
static USUAL: LazyLock<Pattern> = LazyLock::new(|| {
    let parts = "pass|pwd|secret|token|(?:api|access|private)[-_]?key|credential|card[-_]?n|sess(?:ion)?[-_]?id|signature|[cx]srf|\
                 authorization|katasandi|kennwort|contrase|senha";
    let words = "pin|otp|cvv|cvc|auth|jwt|sid|ssn|sig|cc[-_]?num(?:ber)?|sandi|clave|mdp";
    // In `otpCode` and `userPin` a capital begins the next word.
    let (small, large) = ("pin|otp|cvv|cvc|auth|jwt|ssn", "Pin|Otp|Cvv|Cvc|Auth|Jwt|Ssn");
    let inside = format!("(?:^|[^A-Za-z0-9])(?:{small})[A-Z]|[a-z0-9](?:{large})(?:[^a-z]|$)");
    Pattern::new(&format!("(?i:{parts}|(?:^|[^a-z0-9])(?:{words})(?:[^a-z0-9]|$))|{inside}")).expect("the pattern is fixed")
});

/// The names of the values that are a secret, in small letters.
#[derive(Default)]
pub struct Secrets {
    arguments: Vec<String>,
    headers: Vec<String>,
    answer_headers: Vec<String>,
    usual: bool,
}

fn is_one_of(names: &[String], name: &[u8]) -> bool {
    names.iter().any(|known| known.as_bytes().eq_ignore_ascii_case(name))
}

/// Splits `name=value`.
fn pair(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|b| *b == b'=')?;
    Some((&text[..at], &text[at + 1..]))
}

/// Changes the parts of a list. Nothing: all of them stay as they are.
fn changed<'a>(text: &'a [u8], separator: u8, change: impl Fn(usize, &'a [u8]) -> Option<Vec<u8>>) -> Cow<'a, [u8]> {
    let parts: Vec<_> = text.split(|b| *b == separator).enumerate().map(|(n, part)| (part, change(n, part))).collect();
    if parts.iter().all(|(_, change)| change.is_none()) {
        return Cow::Borrowed(text);
    }
    let parts: Vec<_> = parts.into_iter().map(|(part, change)| change.map_or(Cow::Borrowed(part), Cow::Owned)).collect();
    Cow::Owned(parts.join(&separator))
}

/// Where the password stands in an address such as `https://user:password@example.org/`.
fn password(text: &[u8]) -> Option<Range<usize>> {
    let start = text.windows(3).position(|some| some == b"://")? + 3;
    let host = text[start..].split(|b| b"/?# \t\"'<>".contains(b)).next()?;
    let end = host.iter().rposition(|b| *b == b'@')?;
    let colon = host[..end].iter().position(|b| *b == b':')?;
    (colon + 1 < end).then_some(start + colon + 1..start + end)
}

impl Secrets {
    /// What is usually a secret by its name, is one: `password`, `access_token`, the lines `Authorization` and `Cookie`.
    pub fn add_usual(&mut self) {
        self.usual = true;
    }

    /// Takes the word of `sanitiseArg`, `sanitiseRequestHeader` or `sanitiseResponseHeader`. False: it is another one.
    pub(crate) fn add(&mut self, action: &str, name: &str) -> bool {
        let names = match action.trim_start_matches("saniti").trim_start_matches(['s', 'z']) {
            "earg" => &mut self.arguments,
            "erequestheader" => &mut self.headers,
            "eresponseheader" => &mut self.answer_headers,
            _ => return false,
        };
        names.push(name.to_ascii_lowercase());
        true
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.usual && self.arguments.is_empty() && self.headers.is_empty() && self.answer_headers.is_empty()
    }

    fn has_argument(&self, name: &[u8]) -> bool {
        self.usual && (USUAL.is_match(name) || name.eq_ignore_ascii_case(b"key")) || is_one_of(&self.arguments, name)
    }

    fn has_header(&self, name: &[u8]) -> bool {
        const LINES: [&[u8]; 4] = [b"authorization", b"proxy-authorization", b"cookie", b"set-cookie"];
        let is_usual = self.usual && (LINES.iter().any(|line| name.eq_ignore_ascii_case(line)) || USUAL.is_match(name));
        is_usual || is_one_of(&self.headers, name)
    }

    fn has_answer_header(&self, name: &[u8]) -> bool {
        let is_usual = self.usual && (name.eq_ignore_ascii_case(b"set-cookie") || USUAL.is_match(name));
        is_usual || is_one_of(&self.answer_headers, name)
    }

    /// A list of arguments, as in a query.
    fn list<'a>(&self, text: &'a [u8], separator: u8) -> Cow<'a, [u8]> {
        changed(text, separator, |_, part| {
            let (written, value) = pair(part)?;
            let mut name = Vec::new();
            percent_decode(written, &mut name);
            let has_inside = || {
                let mut text = Vec::new();
                percent_decode(value, &mut text);
                matches!(self.inside(&text, separator), Cow::Owned(_))
            };
            (!value.is_empty() && (self.has_argument(&name) || has_inside())).then(|| [written, STARS].join(&b'='))
        })
    }

    /// A value whose name says nothing, without the secrets in it: an address, or JSON that names one.
    fn inside<'a>(&self, value: &'a [u8], separator: u8) -> Cow<'a, [u8]> {
        if !self.usual {
            return Cow::Borrowed(value);
        }
        if matches!(value.trim_ascii_start().first(), Some(b'{' | b'[')) && USUAL.is_match(value) {
            return Cow::Owned(STARS.to_vec());
        }
        let Some(at) = value.windows(3).position(|some| some == b"://") else { return Cow::Borrowed(value) };
        let hide = |part: &'a [u8]| {
            let (name, value) = pair(part)?;
            (!value.is_empty() && self.has_argument(name)).then(|| [name, STARS].join(&b'='))
        };
        let begin = value[at..].iter().position(|b| b"?#".contains(b)).map_or(value.len(), |place| at + place + 1);
        let (address, query) = value.split_at(begin);
        let query = changed(query, separator, |_, part| hide(part));
        match (password(address), query) {
            (None, Cow::Borrowed(_)) => Cow::Borrowed(value),
            (None, Cow::Owned(query)) => Cow::Owned([address, &query].concat()),
            (Some(place), query) => Cow::Owned([&address[..place.start], STARS, &address[place.end..], &query].concat()),
        }
    }

    /// An address with a query. What stands behind a `#` is a list too in many applications.
    pub(crate) fn target<'a>(&self, text: &'a [u8], separator: u8) -> Cow<'a, [u8]> {
        let begin = text.iter().position(|b| b"?#".contains(b)).map_or(text.len(), |at| at + 1);
        let (address, query) = text.split_at(begin);
        let list = |_, part| match self.list(part, separator) {
            Cow::Borrowed(_) => None,
            Cow::Owned(list) => Some(list),
        };
        match (password(address).filter(|_| self.usual), changed(query, b'#', list)) {
            (None, Cow::Borrowed(_)) => Cow::Borrowed(text),
            (None, Cow::Owned(query)) => Cow::Owned([address, &query].concat()),
            (Some(place), query) => Cow::Owned([&address[..place.start], STARS, &address[place.end..], &query].concat()),
        }
    }

    /// The value of a line of a request. Cookies keep their names.
    pub(crate) fn header<'a>(&self, name: &[u8], value: &'a [u8], separator: u8) -> Cow<'a, [u8]> {
        if value.is_empty() || !self.has_header(name) {
            // A proxy tells the address of a request in a line such as `X-Original-URL`.
            let is_address = value.starts_with(b"/") || value.windows(3).any(|some| some == b"://");
            return if is_address { self.target(value, separator) } else { Cow::Borrowed(value) };
        }
        if !name.eq_ignore_ascii_case(b"cookie") {
            return Cow::Owned(STARS.to_vec());
        }
        let hide = |part: &[u8]| pair(part).map_or_else(|| STARS.to_vec(), |(name, _)| [name, STARS].join(&b'='));
        changed(value, b';', |_, part| Some(hide(part)))
    }

    /// The same for an answer. A cookie that it sets keeps its name and all that stands behind its value.
    pub(crate) fn answer_header<'a>(&self, name: &[u8], value: &'a [u8], separator: u8) -> Cow<'a, [u8]> {
        if name.eq_ignore_ascii_case(b"location") {
            return self.target(value, separator);
        }
        if value.is_empty() || !self.has_answer_header(name) {
            return Cow::Borrowed(value);
        }
        if !name.eq_ignore_ascii_case(b"set-cookie") {
            return Cow::Owned(STARS.to_vec());
        }
        let hide = |part: &[u8]| pair(part).map_or_else(|| STARS.to_vec(), |(name, _)| [name, STARS].join(&b'='));
        changed(value, b';', |number, part| (number == 0).then(|| hide(part)))
    }

    /// The body of a request. In a form single values can be left out. Anything else is left out as a whole if it names a secret.
    pub(crate) fn body<'a>(&self, body: &'a [u8], is_form: bool, separator: u8) -> Cow<'a, [u8]> {
        /// Nobody reads more than that in a log, and looking for names in it takes time.
        const LONGEST: usize = 1 << 20;
        if is_form {
            return self.list(body, separator);
        }
        let names = |name: &String| body.windows(name.len()).any(|some| some.eq_ignore_ascii_case(name.as_bytes()));
        let has_secret = || self.usual && USUAL.is_match(body) || self.arguments.iter().any(names);
        if !self.is_empty() && (body.len() > LONGEST || has_secret()) { Cow::Owned(STARS.to_vec()) } else { Cow::Borrowed(body) }
    }

    /// The value of a variable with this name is a secret as a whole. The line with all cookies is not: each has a name.
    pub(crate) fn has(&self, var: Var, name: &[u8]) -> bool {
        match var {
            Var::Args | Var::ArgsGet | Var::ArgsPost => self.has_argument(name),
            Var::RequestCookies => self.has_header(b"cookie"),
            Var::RequestHeaders => !name.eq_ignore_ascii_case(b"cookie") && self.has_header(name),
            _ => false,
        }
    }

    /// The value of a variable, as a log may show it.
    pub(crate) fn shown<'a>(&self, var: Var, name: &[u8], value: &'a [u8], is_form: bool, separator: u8) -> Cow<'a, [u8]> {
        if self.is_empty() || value.is_empty() {
            return Cow::Borrowed(value);
        }
        let is_secret = match var {
            Var::RequestHeaders => return self.header(name, value, separator),
            Var::ResponseHeaders => return self.answer_header(name, value, separator),
            Var::QueryString => return self.list(value, separator),
            Var::RequestUri | Var::RequestUriRaw | Var::RequestLine => return self.target(value, separator),
            Var::RequestBody => return self.body(value, is_form, separator),
            // Texts without names, so nobody can tell what is in them.
            Var::FullRequest | Var::XmlText | Var::XmlAttributes => true,
            // The name says where it is from: `ARGS:password`.
            Var::MatchedVars => {
                let (from, own) = name.split_at(name.iter().position(|b| *b == b':').unwrap_or(name.len()));
                let own = own.get(1..).unwrap_or_default();
                let from = std::str::from_utf8(from).ok().and_then(Var::parse);
                from.is_some_and(|from| self.has(from, own))
            }
            _ => self.has(var, name),
        };
        match var {
            _ if is_secret => Cow::Owned(STARS.to_vec()),
            Var::Args | Var::ArgsGet | Var::ArgsPost | Var::MatchedVars => self.inside(value, separator),
            _ => Cow::Borrowed(value),
        }
    }
}

/// Copies at most `most` bytes of a text and leaves out the secrets in it.
pub(crate) fn copy_without<'a>(text: &[u8], secrets: impl Iterator<Item = &'a [u8]>, most: usize, out: &mut Vec<u8>) {
    /// Shorter values are found everywhere.
    const SHORTEST: usize = 4;
    /// Nobody sends more passwords than that. Looking for them takes time.
    const MOST: usize = 64;
    let mut secrets: Vec<_> = secrets.filter(|value| value.len() >= SHORTEST).take(MOST + 1).collect();
    if secrets.len() > MOST {
        return out.extend_from_slice(STARS);
    }
    // One can be the start of another.
    secrets.sort_by_key(|value| Reverse(value.len()));
    let (end, mut at) = (out.len() + most, 0);
    while at < text.len() && out.len() < end {
        if let Some(value) = secrets.iter().find(|value| text[at..].starts_with(value)) {
            out.extend_from_slice(STARS);
            at += value.len();
        } else {
            out.push(text[at]);
            at += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usual() -> Secrets {
        let mut secrets = Secrets::default();
        secrets.add_usual();
        secrets
    }

    #[test]
    fn names_tell_what_is_a_secret() {
        let secrets = usual();
        for name in
            ["password", "user[Password]", "new-passwd", "pwd1", "access_token", "json.user.pin", "PIN", "x-api-key", "jwt", "card_number"]
        {
            assert!(secrets.has_argument(name.as_bytes()), "{name}");
        }
        let more = "JSESSIONID PHPSESSID session_id sid csrf X-XSRF-Token X-Hub-Signature sig private_key X-Access-Key key ccnumber cc_num ssn otpCode \
                    userOtp userPin pinCode cvvCode authCode X-Forwarded-Authorization kata_sandi kennwort senha contrasena clave mdp";
        for name in more.split_whitespace() {
            assert!(secrets.has_argument(name.as_bytes()), "{name}");
        }
        let others = "side design signal assign keyboard monkey authorName pinterest spinner capOtpions outsider essay accNum code cc";
        for name in others.split_whitespace() {
            assert!(!secrets.has_argument(name.as_bytes()), "{name}");
        }
        for name in ["", "q", "keyword", "opinion", "shipping", "author", "message", "discard", "options"] {
            assert!(!secrets.has_argument(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn only_the_secret_part_goes() {
        let secrets = usual();
        let shown = |text: Cow<[u8]>| String::from_utf8(text.into_owned()).unwrap();
        let target = |text: &str| shown(secrets.target(text.as_bytes(), b'&'));
        assert_eq!(target("/login?user=a&pass%77ord=x%27y&next=/"), "/login?user=a&pass%77ord=***&next=/");
        assert_eq!(target("/login?password=&password"), "/login?password=&password");
        let header = |name: &str, value: &str| shown(secrets.header(name.as_bytes(), value.as_bytes(), b'&'));
        assert_eq!(header("Cookie", "sid=abc; theme=dark; odd"), "sid=***; theme=***;***");
        assert_eq!(header("AUTHORIZATION", "Bearer abc"), "***");
        assert_eq!(header("Referer", "https://a.example/?token=abc"), "https://a.example/?token=***");
        assert_eq!(header("User-Agent", "curl"), "curl");
        assert_eq!(header("Referer", "https://a.example/?a=b#access_token=abc&c=d"), "https://a.example/?a=b#access_token=***&c=d");
        assert_eq!(header("X-Original-URL", "/reset?token=abc"), "/reset?token=***");
        assert_eq!(target("/?data=%7B%22password%22:%22abc%22%7D&q=1"), "/?data=***&q=1");
        assert_eq!(target("/?u=ftp://me:abc@a.example/&v=http://a.example:80/@me"), "/?u=***&v=http://a.example:80/@me");
        let value = |value: &str| shown(secrets.shown(Var::Args, b"q", value.as_bytes(), false, b'&'));
        assert_eq!(value("http://me:a:b@a.example/?key=1&q=' or 1=1"), "http://me:***@a.example/?key=***&q=' or 1=1");
        assert_eq!(value("see http://a.example/ or me@a.example"), "see http://a.example/ or me@a.example");
        assert_eq!((value("[{\"Pin\": 1}]"), value("{\"q\": \"' or 1=1\"}")), ("***".to_owned(), "{\"q\": \"' or 1=1\"}".to_owned()));
        let answer = |name: &str, value: &str| shown(secrets.answer_header(name.as_bytes(), value.as_bytes(), b'&'));
        assert_eq!(answer("set-cookie", "sid=abc; Path=/; HttpOnly"), "sid=***; Path=/; HttpOnly");
        let body = |text: &str, is_form| shown(secrets.body(text.as_bytes(), is_form, b'&'));
        assert_eq!(body("log=me&pwd=abc", true), "log=me&pwd=***");
        assert_eq!(body(r#"{"name":"me","pin":"1234"}"#, false), "***");
        assert_eq!(body(r#"{"name":"me"}"#, false), r#"{"name":"me"}"#);
    }

    #[test]
    fn nothing_is_a_secret_that_nobody_named() {
        let mut secrets = Secrets::default();
        assert_eq!(&*secrets.target(b"/?password=a&code=b", b'&'), b"/?password=a&code=b");
        assert!(secrets.add("sanitisearg", "Code") && secrets.add("sanitizerequestheader", "X-Key") && !secrets.add("sanitisematched", ""));
        assert_eq!(&*secrets.target(b"/?password=a&code=b", b'&'), b"/?password=a&code=***");
        assert_eq!((&*secrets.header(b"x-key", b"a", b'&'), &*secrets.header(b"cookie", b"a=b", b'&')), (&b"***"[..], &b"a=b"[..]));
        assert_eq!(&*secrets.body(b"<code>1</code>", false, b'&'), b"***");
    }

    #[test]
    fn a_secret_is_left_out_wherever_it_stands() {
        let without = |text: &str, secrets: &[&str], most| {
            let mut out = b"> ".to_vec();
            copy_without(text.as_bytes(), secrets.iter().map(|s| s.as_bytes()), most, &mut out);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(without("found hunter2 within q: hunter22", &["hunter2", "hunter22"], 99), "> found *** within q: ***");
        assert_eq!(without("1 and 12", &["1"], 99), "> 1 and 12");
        assert_eq!(without("hunter2, and more", &["hunter2"], 5), "> ***, ");
        let many: Vec<_> = (0..65).map(|n| format!("secret{n}")).collect();
        let many: Vec<_> = many.iter().map(String::as_str).collect();
        assert_eq!(without("text", &many, 99), "> ***");
        assert_eq!(without("text secret63", &many[..64], 99), "> text ***");
    }

    #[test]
    fn the_name_of_a_match_says_where_it_is_from() {
        let secrets = usual();
        let hides = |name: &str| secrets.shown(Var::MatchedVars, name.as_bytes(), b"value", false, b'&') == STARS;
        for name in ["ARGS:password", "ARGS_POST:pin", "REQUEST_COOKIES:theme", "REQUEST_HEADERS:Authorization"] {
            assert!(hides(name), "{name}");
        }
        for name in ["ARGS:q", "ARGS_NAMES:password", "REQUEST_COOKIES_NAMES:sid", "REQUEST_HEADERS:User-Agent", "TX:score", ""] {
            assert!(!hides(name), "{name}");
        }
    }
}
