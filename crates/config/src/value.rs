//! Texts with places to fill in: `https://{host}{uri}`.
use std::fmt::{self, Write};

/// A text that is complete once a request is there.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Text(pub Vec<Piece>);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Piece {
    Fixed(String),
    Value(Value),
}

macro_rules! values {
    ($($name:literal $kind:ident $about:literal,)*) => {
        /// What can be filled in.
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub enum Value {
            $(#[doc = $about] $kind,)*
            Header(String),
            /// Every line of a header, each one with a line feed behind it.
            HeaderLines(String),
            Cookie(String),
            Field(String),
            /// A field of the form, or of the JSON document, that the visitor sends.
            Form(String),
            /// A header of the answer, and of the application's answer.
            Answer(String),
            AppHeader(String),
            /// What the provider says about the visitor who has logged in there.
            Login(String),
            /// A claim of the token that the block asks for.
            Token(String),
            /// A parameter of that token's header.
            TokenHead(String),
            /// What a group of the last pattern matched.
            Group(usize),
            /// Something that `set` or a named group has filled.
            Slot(usize),
            /// Whether a set or a named group has supplied a value, even an empty one.
            Defined(usize),
            Map(usize),
        }

        impl Value {
            /// The value with this name of its own.
            pub fn named(name: &str) -> Option<Self> {
                Some(match name {
                    $($name => Self::$kind,)*
                    _ => return None,
                })
            }

            fn own_name(&self) -> Option<&'static str> {
                Some(match self {
                    $(Self::$kind => $name,)*
                    _ => return None,
                })
            }
        }

        const VALUES: &str = concat!($($name, " ", $about, "\n",)*);

        /// Every value that has a name of its own, and what it is.
        pub fn all() -> impl Iterator<Item = (&'static str, &'static str)> {
            crate::texts::pairs(VALUES)
        }
    };
}

values! {
    "host" Host "The name that the visitor asked for, in small letters.",
    "path" Path "The path without its query, decoded. In the address of a redirect or of an application it is encoded again.",
    "path.raw" RawPath "The current path as sent to the application, without the query and with percent escapes intact.",
    "uri" Uri "The path and the query as the visitor sent them.",
    "query" Query "What follows the question mark.",
    "?query" MarkedQuery "The same with its question mark, or nothing.",
    "?" Mark "A question mark if there is a query.",
    "method" Method "GET, POST and so on.",
    "scheme" Scheme "http or https.",
    "https" Https "on, or nothing.",
    "protocol" Protocol "HTTP/1.1, HTTP/2.0 or HTTP/3.0.",
    "request" Request "The first line of the request.",
    "request.size" RequestSize "How many bytes the request had.",
    "id" Id "A number for this request, 32 characters.",
    "client" Client "The address of the visitor.",
    "client.network" ClientNetwork "The same, but for IPv6 the network of its first 64 bits, which belongs to one visitor as a whole.",
    "client.port" ClientPort "The port of the visitor.",
    "client.country" Country "The country of this address in two letters, such as ID. This and the next ones need the line \"countries\".",
    "client.country-name" CountryName "Its name in English.",
    "client.continent" Continent "Its continent in two letters, such as AS.",
    "client.region" Region "The largest part of the country that the address belongs to, as its code, such as JK.",
    "client.region-name" RegionName "The name of this part in English.",
    "client.city" City "The city in English.",
    "client.postcode" Postcode "The postcode.",
    "client.time-zone" TimeZone "The time zone, such as Asia/Jakarta.",
    "client.latitude" Latitude "The latitude in degrees.",
    "client.longitude" Longitude "The longitude in degrees.",
    "client.network-number" NetworkNumber "The number of the network that the address belongs to (AS number).",
    "client.network-owner" NetworkOwner "The organization that runs this network.",
    "peer" Peer "The address that the connection comes from.",
    "forwarded-for" ForwardedFor "The header X-Forwarded-For with this visitor added.",
    "user" User "Who has logged in.",
    "signed" Signed "1 if the link has the signature that the line signed asks for, 0 if its time is over, otherwise nothing.",
    "signed.until" SignedUntil "Until when the link is good, as it says itself.",
    "server.address" ServerAddress "The address of this server that the connection came to.",
    "port" ServerPort "Its port.",
    "front.address" FrontAddress "The address that the visitor reached. It is that of the server in front, if that one says so.",
    "front.port" FrontPort "Its port.",
    "front.client" FrontClient "The address of the visitor that the server in front names with the PROXY protocol, also without \"trust\".",
    "front.client.port" FrontClientPort "Its port.",
    "server.name" ServerName "The name of this machine.",
    "site" Site "The first name of the site.",
    "file" File "The file that belongs to the path.",
    "script" Script "The PHP script in the path.",
    "script.rest" ScriptRest "What follows the script in the path.",
    "root" Root "The folder of the site.",
    "root.real" RealRoot "The same, once all links in it are followed.",
    "status" Status "The number of the answer.",
    "sent" Sent "How many bytes were sent.",
    "sent.body" SentBody "The same without the head.",
    "seconds" Seconds "How long the request took.",
    "time" Time "The time as nginx writes it in logs.",
    "time.iso" TimeIso "The time as 2026-12-31T23:59:59+00:00.",
    "time.unix" TimeUnix "Seconds since 1970, with thousandths.",
    "connection" Connection "The number of the connection.",
    "connection.requests" ConnectionRequests "How many requests came on it.",
    "app" App "The application as the block names it: an address, or a group.",
    "app.port" AppPort "Its port.",
    "app.address" AppAddress "The address that the request was sent to.",
    "app.status" AppStatus "The number of the application's answer.",
    "app.seconds" AppSeconds "How long the application took.",
    "app.connect" AppConnect "How long it took to reach it.",
    "app.head" AppHead "How long until the head of its answer was there.",
    "app.size" AppSize "How many bytes its answer had.",
    "cache" Cache "HIT, MISS, STALE and so on.",
    "tls" Tls "TLSv1.3, or nothing.",
    "tls.cipher" TlsCipher "The cipher.",
    "tls.name" TlsName "The name that the visitor gave in TLS.",
    "tls.group" TlsGroup "The key exchange, such as X25519MLKEM768.",
    "tls.quantum" TlsQuantum "yes if the key exchange is safe from quantum computers, otherwise no.",
    "tls.resumed" TlsResumed "r for a session that goes on, otherwise a dot.",
    "tls.early" TlsEarly "Always empty, because no request is accepted with the first bytes (0-RTT).",
    "tls.client" TlsClient "Whether the certificate of the visitor was good.",
    "tls.client.name" TlsClientName "The name in that certificate.",
    "tls.client.issuer" TlsClientIssuer "Who has signed it.",
    "tls.client.serial" TlsClientSerial "Its serial number.",
    "tls.client.print" TlsClientPrint "Its fingerprint.",
    "http2" Http2 "h2, or nothing.",
    "http3" Http3 "h3, or nothing.",
    "version" Version "The version of jetgate.",
    "process" Process "The number of the process.",
}

impl Value {
    /// Whether it is empty as long as the request has no answer.
    pub fn is_of_the_answer(&self) -> bool {
        matches!(
            self,
            Self::Status
                | Self::Sent
                | Self::SentBody
                | Self::Seconds
                | Self::AppAddress
                | Self::AppStatus
                | Self::AppSeconds
                | Self::AppConnect
                | Self::AppHead
                | Self::AppSize
                | Self::Cache
                | Self::Answer(_)
                | Self::AppHeader(_)
        )
    }
}

impl Value {
    /// Whether only the files of the line `countries` can say it.
    pub fn is_place(&self) -> bool {
        use Value::*;
        matches!(self, Country | CountryName | Continent | Region | RegionName | City | Postcode | TimeZone)
            || matches!(self, Latitude | Longitude | NetworkNumber | NetworkOwner)
    }
}

/// Those that go on with a name or are a number, each with an example.
pub const NAMED_VALUES: &[(&str, &str)] = &[
    ("header.user-agent", "A header of the request."),
    ("header-lines.x-role", "Every line of a header of the request, each one with a line feed behind it. Nothing without the header."),
    (
        "cookie.session",
        "A cookie. Its name is written exactly as it is. With * at its end, as in {cookie.wordpress_logged_in_*}, any that begins so.",
    ),
    ("query.page", "A field of the query. Its name is written exactly as it is."),
    (
        "form.username",
        "A field of a form or of JSON that the visitor sends. Only a limit can use it, as in: limit 20/h per {form.username} for 401. A dot leads into an object.",
    ),
    ("answer.content-type", "A header of the answer."),
    ("app.header.content-type", "A header of the application's answer."),
    ("login.email", "What the provider of a login says about the visitor, by the name of the claim."),
    ("ask.remote-user", "A header from the answer of the service that `ask` names, if the line `pass` has it."),
    ("token.sub", "A claim of the JSON Web Token. A dot leads into an object, as in {token.realm_access.roles}."),
    ("token-header.kid", "A parameter of the header of the JSON Web Token, such as the name of its key."),
    ("defined.mine", "yes if set or a named group has given {mine} a value, even an empty one. Otherwise no."),
    ("1", "What the first group of the last pattern with groups has matched, and so on up to {9}."),
];

/// Finds the value that a name stands for. `known` gives those that the configuration has made itself.
pub fn value(name: &str, known: &dyn Fn(&str) -> Option<Value>) -> Option<Value> {
    if let Some(value) = Value::named(name) {
        return Some(value);
    }
    if let Ok(number) = name.parse() {
        return (number < 10).then_some(Value::Group(number));
    }
    let small = |rest: &str| rest.to_ascii_lowercase();
    type Make = fn(String) -> Value;
    let starts: [(&str, Make); 10] = [
        ("header.", Value::Header),
        ("header-lines.", Value::HeaderLines),
        ("cookie.", Value::Cookie),
        ("query.", Value::Field),
        ("form.", Value::Form),
        ("answer.", Value::Answer),
        ("app.header.", Value::AppHeader),
        ("login.", Value::Login),
        ("token.", Value::Token),
        ("token-header.", Value::TokenHead),
    ];
    for (start, make) in starts {
        if let Some(rest) = name.strip_prefix(start).filter(|rest| !rest.is_empty()) {
            // The star stands for any ending, so nothing follows it.
            if start == "cookie." && rest.find('*').is_some_and(|at| at + 1 < rest.len()) {
                return None;
            }
            // Names of cookies, query fields and claims are exact.
            return Some(make(if matches!(start, "cookie." | "query." | "form." | "login." | "token." | "token-header.") {
                rest.to_owned()
            } else {
                small(rest)
            }));
        }
    }
    if let Some(slot) = name.strip_prefix("defined.") {
        return match known(slot)? {
            Value::Slot(number) => Some(Value::Defined(number)),
            _ => None,
        };
    }
    known(name)
}

fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'?')
}

/// A name between braces. The opening brace has already been read.
pub(crate) fn braced_name(rest: &str) -> Option<&str> {
    // Whoever makes the tokens names the claims, also with a space or like an address.
    let is_claim = ["token.", "token-header.", "login."].iter().any(|start| rest.starts_with(start));
    let is_cookie = rest.starts_with("cookie.");
    let is_end = |byte| if is_claim { byte == b'}' } else { !(is_name(byte) || is_cookie && byte == b'*') };
    let end = rest.bytes().position(is_end)?;
    (end != 0 && rest.as_bytes()[end] == b'}').then(|| &rest[..end])
}

impl Text {
    pub fn fixed(text: impl Into<String>) -> Self {
        let text = text.into();
        Self(if text.is_empty() { Vec::new() } else { vec![Piece::Fixed(text)] })
    }

    /// Reads a text. `{name}` is filled in, `\{` is a brace, and so is one that begins nothing of the kind.
    /// An error is where an unknown name lies, and the name.
    pub fn parse(text: &str, known: &dyn Fn(&str) -> Option<Value>) -> Result<Self, (usize, String)> {
        let (mut pieces, mut fixed, mut at) = (Vec::new(), String::new(), 0);
        while let Some(found) = text[at..].find(['{', '\\']) {
            fixed.push_str(&text[at..at + found]);
            at += found;
            let rest = &text[at + 1..];
            if text.as_bytes()[at] == b'\\' {
                // Only a backslash that keeps a brace from its meaning goes away.
                if rest.starts_with('{') {
                    fixed.push('{');
                    at += 2;
                } else {
                    fixed.push('\\');
                    at += 1;
                }
                continue;
            }
            let Some(name) = braced_name(rest) else {
                fixed.push('{');
                at += 1;
                continue;
            };
            let value = value(name, known).ok_or_else(|| (at + 1, name.to_owned()))?;
            if !fixed.is_empty() {
                pieces.push(Piece::Fixed(std::mem::take(&mut fixed)));
            }
            pieces.push(Piece::Value(value));
            at += name.len() + 2;
        }
        fixed.push_str(&text[at..]);
        if !fixed.is_empty() {
            pieces.push(Piece::Fixed(fixed));
        }
        Ok(Self(pieces))
    }

    /// Whether it depends on the path of a request, or on the file that belongs to it.
    pub fn reads_path(&self) -> bool {
        use Value::*;
        self.values().any(|value| matches!(value, Path | Uri | Request | File | Script | ScriptRest | Group(_)))
    }

    /// The text if nothing is to be filled in.
    pub fn as_fixed(&self) -> Option<&str> {
        match &self.0[..] {
            [] => Some(""),
            [Piece::Fixed(text)] => Some(text),
            _ => None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a slash is written at its end, whatever is filled in before.
    pub fn ends_with_slash(&self) -> bool {
        matches!(self.0.last(), Some(Piece::Fixed(text)) if text.ends_with('/'))
    }

    /// Whether it fills in what the groups of a pattern have found.
    pub fn has_parts(&self) -> bool {
        self.values().any(|value| matches!(value, Value::Group(_)))
    }

    /// Whether the filled text shows where each of its values ends. If not, other values can make the same text: `/a` and `bc` as well as `/ab`
    /// and `c`. A name may have more values than one behind it, a field of the query has more spellings than one, and a cookie or a header can
    /// be there with nothing in it.
    pub fn is_clear(&self) -> bool {
        use Value::{
            Client, ClientNetwork, Cookie, Country, Field, Header, HeaderLines, Host, Map, Method, Path, RawPath, Scheme, Site, Slot, Uri,
        };
        self.0.iter().enumerate().all(|(at, piece)| {
            let Piece::Value(value) = piece else { return true };
            let next = self.0.get(at + 1);
            let begins_path = match next {
                Some(Piece::Value(next)) => matches!(next, Path | RawPath | Uri),
                Some(Piece::Fixed(text)) => text.starts_with('/'),
                None => false,
            };
            match value {
                Map(_) | Slot(_) | Field(_) | Cookie(_) | HeaderLines(_) => false,
                Header(name) => name == "host" && (begins_path || next.is_none()),
                _ if next.is_none() => true,
                // Only GET and HEAD have pages that are kept.
                Method => true,
                // Without more, "http" and "sexample.org" would be "https" and "example.org".
                Scheme => {
                    begins_path
                        || matches!(next, Some(Piece::Value(Method)))
                        || matches!(next, Some(Piece::Fixed(text)) if !text.starts_with('s'))
                }
                // No slash stands in any of these.
                Host | Site | Client | ClientNetwork | Country => begins_path,
                _ => false,
            }
        })
    }

    pub fn values(&self) -> impl Iterator<Item = &Value> {
        self.0.iter().filter_map(|piece| if let Piece::Value(value) = piece { Some(value) } else { None })
    }

    /// Whether it is an address and nothing else.
    pub fn is_address(&self) -> bool {
        use Value::{Client, FrontAddress, FrontClient, Peer, ServerAddress};
        matches!(self.0[..], [Piece::Value(Client | Peer | ServerAddress | FrontAddress | FrontClient)])
    }
}

impl From<Value> for Text {
    fn from(value: Value) -> Self {
        Self(vec![Piece::Value(value)])
    }
}

/// Keeps a text from being read as something to fill in.
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        let rest = &text[at + c.len_utf8()..];
        let end = rest.bytes().position(|byte| !is_name(byte)).unwrap_or(rest.len());
        if c == '{' && end > 0 && rest[end..].starts_with('}') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if let Some(name) = self.own_name() {
            return write!(f, "{{{name}}}");
        }
        match self {
            Self::Header(name) => write!(f, "{{header.{name}}}"),
            Self::HeaderLines(name) => write!(f, "{{header-lines.{name}}}"),
            Self::Cookie(name) => write!(f, "{{cookie.{name}}}"),
            Self::Field(name) => write!(f, "{{query.{name}}}"),
            Self::Form(name) => write!(f, "{{form.{name}}}"),
            Self::Answer(name) => write!(f, "{{answer.{name}}}"),
            Self::AppHeader(name) => write!(f, "{{app.header.{name}}}"),
            Self::Login(name) => write!(f, "{{login.{name}}}"),
            Self::Token(name) => write!(f, "{{token.{name}}}"),
            Self::TokenHead(name) => write!(f, "{{token-header.{name}}}"),
            Self::Group(number) => write!(f, "{{{number}}}"),
            _ => write!(f, "{{...}}"),
        }
    }
}

impl fmt::Display for Text {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.iter().try_for_each(|piece| match piece {
            Piece::Fixed(text) => f.write_str(&plain(text)),
            Piece::Value(value) => write!(f, "{value}"),
        })
    }
}

impl fmt::Debug for Text {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_char('"')?;
        fmt::Display::fmt(self, f)?;
        f.write_char('"')
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn examples_are_values() {
        for (name, _) in NAMED_VALUES {
            assert!(value(name, &|name| matches!(name, "mine" | "ask.remote-user").then_some(Value::Slot(0))).is_some(), "{name}");
        }
    }

    #[test]
    fn a_text_shows_where_its_values_end() {
        let known = |name: &str| (name == "mine").then_some(Value::Slot(3));
        let clear =
            ["", "{uri}", "{host}{uri}", "{scheme}://{host}{uri}", "{scheme}{method}{host}{path}", "{header.host}{uri}", "{scheme}:{uri}"];
        let clear = clear.into_iter().chain(["{client.country}{uri}", "{host}/de{path}", "de{user}", "{header.host}"]);
        let unclear = [
            "{host}{uri}{cookie.a}",
            "{scheme}{host}{uri}",
            "{user}{uri}",
            "{uri}|{user}",
            "{header.a}{uri}",
            "{query.a}",
            "{mine}",
            "{cookie.a}",
            "{header.a}",
        ];
        for (text, is_clear) in clear.map(|text| (text, true)).chain(unclear.map(|text| (text, false))) {
            assert_eq!(Text::parse(text, &known).unwrap().is_clear(), is_clear, "{text}");
        }
    }

    #[test]
    fn reads_what_is_to_be_filled_in() {
        let known = |name: &str| (name == "mine").then_some(Value::Slot(3));
        let read = |text: &str| Text::parse(text, &known);
        assert_eq!(
            read("https://{host}{uri}?{1}{mine}").unwrap().0,
            [
                Piece::Fixed("https://".to_owned()),
                Piece::Value(Value::Host),
                Piece::Value(Value::Uri),
                Piece::Fixed("?".to_owned()),
                Piece::Value(Value::Group(1)),
                Piece::Value(Value::Slot(3)),
            ]
        );
        assert_eq!(
            read("{header.X-A}{cookie.Sid}").unwrap().values().cloned().collect::<Vec<_>>(),
            [Value::Header("x-a".to_owned()), Value::Cookie("Sid".to_owned())]
        );
        assert_eq!(
            read("{cookie.a_*}{cookie.*}").unwrap().values().cloned().collect::<Vec<_>>(),
            [Value::Cookie("a_*".to_owned()), Value::Cookie("*".to_owned())]
        );
        assert_eq!(read("{cookie.a*b}"), Err((1, "cookie.a*b".to_owned())));
        assert_eq!(read("{query.a*}").unwrap().as_fixed(), Some("{query.a*}"));
        // Braces that begin nothing are themselves.
        for text in ["{\"a\": {}}", "{ host }", "a\\d{2,3}", "{", "{host", "\\"] {
            assert_eq!(read(text).unwrap().as_fixed(), Some(text));
        }
        assert_eq!(read("\\{host}").unwrap().as_fixed(), Some("{host}"));
        assert_eq!(read("a{hosst}"), Err((2, "hosst".to_owned())));
        for text in ["{host}", "a {b} \\ {c", "{\"x\":\"{method}\"}"] {
            assert_eq!(read(&plain(text)).unwrap().as_fixed(), Some(text));
        }
    }

    #[test]
    fn names_are_unique() {
        for (at, (name, _)) in all().enumerate() {
            assert!(all().take(at).all(|(other, _)| other != name));
            assert_eq!(Value::named(name).unwrap().to_string(), format!("{{{name}}}"));
        }
    }
}
