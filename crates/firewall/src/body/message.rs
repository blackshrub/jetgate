//! Messages of WebSocket connections. Most of them hold JSON, often inside something else, and the rules should see the values and not
//! the wrapping: Socket.IO puts numbers in front (`42["chat","hello"]`), SignalR a mark behind each document, STOMP a head with lines
//! like those of HTTP, and SockJS puts a message as a string into an array. Everything else is one text.
use super::{Result, TOO_MANY, json};

/// The name of a text that is not taken apart.
const NAME: &[u8] = b"message";
/// Stands behind each document of SignalR.
const MARK: u8 = 0x1e;
/// So many times a string may hold JSON or STOMP again.
const WITHIN: u8 = 2;
/// What a visitor says with STOMP.
const COMMANDS: [&[u8]; 11] =
    [b"SEND", b"SUBSCRIBE", b"UNSUBSCRIBE", b"ACK", b"NACK", b"BEGIN", b"COMMIT", b"ABORT", b"CONNECT", b"STOMP", b"DISCONNECT"];

/// Receives the name of a value and the value, or no value for a key that holds an object or an array.
type Each<'a> = &'a mut dyn FnMut(&[u8], Option<&[u8]>) -> Result;

/// Calls `each` for every value in a message. At most `depth` levels of JSON are accepted. An error says that some of it was not read.
pub fn parse(content: &[u8], depth: usize, is_whole: bool, each: Each<'_>) -> Result {
    content.split(|&byte| byte == MARK).try_for_each(|text| read(text, (NAME, b"json", b"stomp"), depth, WITHIN, is_whole, each))
}

/// The names for a text, for the values of JSON, and for the lines of STOMP.
type Names<'a> = (&'a [u8], &'a [u8], &'a [u8]);

fn read(text: &[u8], names: Names<'_>, depth: usize, within: u8, is_whole: bool, each: Each<'_>) -> Result {
    let mut rest = text;
    while let Some(frame) = Frame::read(rest) {
        for (name, value) in frame.lines() {
            each(&[names.2, b".", name].concat(), Some(&unescaped(value)))?;
        }
        read_one(frame.body, names, depth, within, is_whole, each)?;
        rest = frame.rest;
    }
    read_one(rest, names, depth, within, is_whole, each)
}

/// Reads JSON, with a few signs in front or not, or a text.
fn read_one(text: &[u8], names: Names<'_>, depth: usize, within: u8, is_whole: bool, each: Each<'_>) -> Result {
    let end = text.iter().rposition(|byte| !matches!(byte, 0 | b'\r' | b'\n')).map_or(0, |last| last + 1);
    let text = &text[..end];
    if text.is_empty() {
        return Ok(());
    }
    if let Some(at) = text.iter().position(|byte| matches!(byte, b'{' | b'[')) {
        let (front, document) = text.split_at(at);
        let result = json::parse(document, depth, is_whole, &mut |name, value| {
            let name = [names.1, name.strip_prefix(b"json").unwrap_or(name)].concat();
            match value {
                Some(value) if within > 0 && (value.first().is_some_and(|first| b"{[".contains(first)) || Frame::read(value).is_some()) => {
                    read(value, (&name, &name, &name), depth, within - 1, is_whole, each)
                }
                _ => each(&name, value),
            }
        });
        match result {
            Ok(()) if front.iter().all(u8::is_ascii_digit) => return Ok(()),
            Ok(()) => return each(names.0, Some(front)),
            Err(why) if [TOO_MANY, json::TOO_DEEP, json::TOO_LONG].contains(&why) => return Err(why),
            // It only looked like it.
            Err(_) => {}
        }
    }
    each(names.0, Some(text))
}

/// A message of STOMP: a command, lines with names and values, an empty line and a body up to a zero.
struct Frame<'a> {
    head: &'a [u8],
    body: &'a [u8],
    rest: &'a [u8],
}

impl<'a> Frame<'a> {
    fn read(text: &'a [u8]) -> Option<Self> {
        let start = text.iter().position(|byte| !matches!(byte, b'\r' | b'\n'))?;
        let text = &text[start..];
        let (command, mut after) = line(text)?;
        if !COMMANDS.contains(&command) {
            return None;
        }
        let head = after;
        loop {
            let (next, rest) = line(after)?;
            if next.is_empty() {
                let head = &head[..head.len() - after.len()];
                let end = rest.iter().position(|&byte| byte == 0);
                let (body, rest) = end.map_or((rest, &rest[rest.len()..]), |end| (&rest[..end], &rest[end + 1..]));
                return Some(Self { head, body, rest });
            }
            if !next.contains(&b':') {
                return None;
            }
            after = rest;
        }
    }

    fn lines(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + use<'a> {
        self.head.split(|&byte| byte == b'\n').filter_map(|line| {
            let at = line.iter().position(|&byte| byte == b':')?;
            Some((&line[..at], line[at + 1..].strip_suffix(b"\r").unwrap_or(&line[at + 1..])))
        })
    }
}

/// The first line without its end, and what comes after it.
fn line(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = text.iter().position(|&byte| byte == b'\n')?;
    Some((text[..end].strip_suffix(b"\r").unwrap_or(&text[..end]), &text[end + 1..]))
}

/// A value of a line as the application reads it. STOMP writes some signs in two.
fn unescaped(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value;
    while let [first, after @ ..] = rest {
        let sign = match (first, after.first()) {
            (b'\\', Some(b'c')) => Some(b':'),
            (b'\\', Some(b'n')) => Some(b'\n'),
            (b'\\', Some(b'r')) => Some(b'\r'),
            (b'\\', Some(b'\\')) => Some(b'\\'),
            _ => None,
        };
        out.push(sign.unwrap_or(*first));
        rest = if sign.is_some() { &after[1..] } else { after };
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every value as `name=value`.
    fn values(message: &str) -> Vec<String> {
        let mut all = Vec::new();
        let result = parse(message.as_bytes(), 512, false, &mut |name, value| {
            if let Some(value) = value {
                all.push(format!("{}={}", String::from_utf8_lossy(name), String::from_utf8_lossy(value)));
            }
            Ok(())
        });
        assert_eq!(result, Ok(()), "{message}");
        all
    }

    #[test]
    fn values_come_out_of_what_applications_put_around_them() {
        for (message, expected) in [
            ("hello", &["message=hello"][..]),
            ("", &[]),
            (r#"{"type":"chat","text":"hi","to":[1,2]}"#, &["json.type=chat", "json.text=hi", "json.to.array_0=1", "json.to.array_1=2"]),
            // Socket.IO, also with a room and a number for the answer, and what it says about itself.
            (r#"42["chat message","hello"]"#, &["json.array_0=chat message", "json.array_1=hello"]),
            (r#"42/admin,13["x"]"#, &["json.array_0=x", "message=42/admin,13"]),
            ("2probe", &["message=2probe"]),
            // SignalR.
            ("{\"protocol\":\"json\",\"version\":1}\x1e", &["json.protocol=json", "json.version=1"]),
            ("{\"a\":1}\x1e{\"b\":2}\x1e", &["json.a=1", "json.b=2"]),
            // STOMP, and several of it at once.
            (
                "SEND\ndestination:/app/chat\ncontent-type:application/json\n\n{\"text\":\"hi\"}\0",
                &["stomp.destination=/app/chat", "stomp.content-type=application/json", "json.text=hi"],
            ),
            ("CONNECT\r\nhost:a\\cb\\\\n\r\n\r\n\0\n", &["stomp.host=a:b\\n"]),
            ("ACK\nid:1\n\n\0ACK\nid:2\n\n\0\n", &["stomp.id=1", "stomp.id=2"]),
            ("SEND\nwithout a value\n\nhello", &["message=SEND\nwithout a value\n\nhello"]),
            ("SEND me the file", &["message=SEND me the file"]),
            // SockJS, and JSON in JSON as Rails has it.
            (r#"["SEND\ndestination:/a\n\n{\"b\":\"c\"}\u0000"]"#, &["json.array_0.destination=/a", "json.array_0.b=c"]),
            (r#"{"command":"message","data":"{\"text\":\"hi\"}"}"#, &["json.command=message", "json.data.text=hi"]),
        ] {
            assert_eq!(values(message), expected, "{message}");
        }
    }

    #[test]
    fn what_only_looks_like_json_is_read_as_a_whole() {
        for text in ["[12:30] ' or 1=1", "{name} says hello", "a[0]{", r#"{"a":"b"} ' or 1=1"#, r#"{"a":"b"}\0{"c"}"#, "x\0y"] {
            assert!(values(text).iter().any(|value| value == &format!("message={text}")), "{text}");
        }
        // A string that is no JSON after all keeps its name.
        assert_eq!(values(r#"{"a":"[b] c"}"#), ["json.a=[b] c"]);
    }

    #[test]
    fn what_cannot_be_read_to_its_end_is_an_error() {
        let result = |message: &str, depth| parse(message.as_bytes(), depth, false, &mut |_, _| Ok(()));
        assert_eq!(result(&"[".repeat(20), 10), Err(json::TOO_DEEP));
        assert_eq!(result(&format!("{{\"a\":\"{}\"}}", "[".repeat(20)), 10), Err(json::TOO_DEEP));
        let mut left = 2;
        let limited = &mut |_: &[u8], _: Option<&[u8]>| {
            left -= 1;
            if left == 0 { Err(TOO_MANY) } else { Ok(()) }
        };
        assert_eq!(parse(b"[1,2,3]", 10, false, limited), Err(TOO_MANY));
    }
}
