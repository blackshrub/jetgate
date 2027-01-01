//! HTTP/1.1: what strangers and applications send, and whether the next one reads the same in what we write. Two that disagree about where
//! a message ends are how requests are smuggled.
#![no_main]
#[path = "../../crates/jetgate/src/http.rs"]
mod http1;

/// Ours takes the cookies of a login out. Here there is none.
mod signin {
    pub fn clean(_: &mut Vec<u8>, _: usize) {}
}

use config::model::REQUEST_HEAD;
use http1::{Body, Chunks, Dropped, Field, Fields, Head, Names, Places, Request};
use jetgate_fuzz::{in_lower_case, pieces};
use libfuzzer_sys::fuzz_target;

/// What says something about one connection only (RFC 9110, section 7.6.1), or is answered by us.
const ENDS: [&[u8]; 8] =
    [b"connection", b"keep-alive", b"proxy-connection", b"transfer-encoding", b"te", b"trailer", b"upgrade", b"expect"];
/// Names that a visitor may not use, because the application believes what stands there.
const TAKEN: [&str; 3] = ["X-Forwarded-For", "X-Real-IP", "Remote-User"];

type Lines = Vec<(Vec<u8>, Vec<u8>)>;

fuzz_target!(|input: &[u8]| {
    let Some((&[kind, flags], rest)) = input.split_first_chunk() else { return };
    match kind % 5 {
        0 => asked(&rest[..rest.len().min(REQUEST_HEAD)], flags & 1 == 1),
        1 => answered(&rest[..rest.len().min(64 * 1024)], flags),
        2 => chunks(rest),
        3 => packed(flags, rest),
        _ => streams(rest, flags),
    }
});

/// A request in HTTP/1.1.
fn asked(bytes: &[u8], underscores: bool) {
    let mut room = Fields::new();
    let Head::Ok(request) = http1::request(bytes, &mut room) else { return };
    let used = request.used;
    assert!(used <= bytes.len() && bytes[..used].ends_with(b"\r\n\r\n"), "the head does not end there");
    only_whole(used, |end| matches!(http1::request(&bytes[..end], &mut Fields::new()), Head::Partial));

    let mut headers = [httparse::EMPTY_HEADER; 100];
    let mut other = httparse::Request::new(&mut headers);
    assert_eq!(other.parse(bytes), Ok(httparse::Status::Complete(used)), "somebody else finds another end");
    assert_eq!(other.method.map(str::as_bytes), Some(request.method));
    let (target, minor) = (other.path.expect("a target").as_bytes(), other.version.expect("a version"));
    // A proxy can be asked with a whole address.
    let is_whole = target.ends_with(request.target) && !target.starts_with(b"/") && request.target.starts_with(b"/");
    assert!(target == request.target || is_whole, "another target");
    assert_eq!(request.version, if minor == 1 { b"HTTP/1.1" } else { b"HTTP/1.0" });
    let theirs: Vec<Field<'_>> = other.headers.iter().map(|header| (header.name.as_bytes(), header.value.trim_ascii())).collect();
    assert_eq!(request.headers, theirs, "other headers");

    let all = |name: &str| -> Vec<&[u8]> {
        theirs.iter().filter(|(own, _)| own.eq_ignore_ascii_case(name.as_bytes())).map(|one| one.1).collect()
    };
    let hosts = all("host");
    assert!(hosts.len() == 1 || hosts.is_empty() && minor == 0, "{} hosts", hosts.len());
    assert_eq!(request.host(), hosts.first().copied().unwrap_or_default());
    let body = match (&all("transfer-encoding")[..], &all("content-length")[..]) {
        ([], []) => Body::NONE,
        ([], [length]) => Body::Length(std::str::from_utf8(length).ok().and_then(|text| text.parse().ok()).expect("a length")),
        ([coding], []) if coding.eq_ignore_ascii_case(b"chunked") && minor == 1 => Body::Chunked,
        _ => panic!("nobody knows where this body ends"),
    };
    assert_eq!(request.body, body, "another end of the body");
    passed_on(&request, underscores);
}

/// A head that is not complete yet is never refused and never taken.
fn only_whole(used: usize, is_partial: impl Fn(usize) -> bool) {
    let step = used / 64 + 1;
    let ends = (0..used).step_by(step).chain(used.saturating_sub(64)..used);
    ends.for_each(|end| assert!(is_partial(end), "an answer after {end} of {used} bytes"));
}

/// What the firewall and the application get of a request.
fn passed_on(request: &Request<'_>, underscores: bool) {
    let named: Vec<&[u8]> = request
        .headers
        .iter()
        .filter(|one| one.0.eq_ignore_ascii_case(b"connection"))
        .flat_map(|one| one.1.split(|&c| c == b','))
        .collect();
    // Usually it names nothing but these. If it names more, every name counts.
    let is_usual =
        |name: &&&[u8]| [&b""[..], b"close", b"keep-alive", b"upgrade"].iter().any(|own| own.eq_ignore_ascii_case(name.trim_ascii()));
    let names_more = named.iter().filter(is_usual).count() < named.len();
    let is_named = |name: &[u8]| names_more && named.iter().any(|one| one.trim_ascii().eq_ignore_ascii_case(name));
    let is_same = |own: &[u8], name: &[u8]| own.eq_ignore_ascii_case(name);

    // The firewall reads the copy.
    let (mut copy, mut places, mut room) = (Vec::new(), Places::nothing(0), Fields::new());
    request.copy(&mut copy, &mut places);
    let stays: Vec<Field<'_>> = request.headers.iter().copied().filter(|one| !is_named(one.0)).collect();
    let again = http1::request_again(&copy, &mut room).expect("our own copy");
    assert_eq!(
        (again.method, again.target, again.version),
        (request.method, request.target, request.version),
        "the copy has another start"
    );
    // Cookies of HTTP/2 that were put together may have a space at their end, which no reader of HTTP/1.1 sees.
    let trimmed: Vec<Field<'_>> = stays.iter().map(|one| (one.0, one.1.trim_ascii())).collect();
    assert_eq!((again.headers, again.used), (&trimmed[..], copy.len()), "the copy has other headers");
    let lines: Vec<_> = stays.iter().map(|(name, value)| [name, &b": "[..], value].concat()).collect();
    assert!(places.lines(&copy).eq(lines.iter().map(|line| &line[..])), "a line of the copy lies somewhere else");

    // The application reads this, and after it what we add.
    let mut without = Names::default();
    TAKEN.iter().for_each(|name| without.add(name));
    let mut out = Vec::new();
    request.write(&without, underscores, &mut out);
    let out = lines_of(out);
    let is_plain = |name: &[u8]| name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-');
    let goes_on = |&&(name, value): &&Field<'_>| {
        let hyphens = name.iter().map(|&c| if c == b'_' { b'-' } else { c }).collect::<Vec<_>>();
        let is_taken = |name: &[u8]| TAKEN.iter().any(|own| is_same(own.as_bytes(), name));
        let is_about_message = ENDS.iter().chain(&[&b"host"[..], b"content-length"]).any(|own| is_same(own, &hyphens));
        let is_fine = is_plain(name) || underscores && is_plain(&hyphens) && !is_taken(&hyphens) && !is_about_message;
        // A number with zeros in front is not the same for everybody. We write it ourselves then.
        let has_zeros = is_same(b"content-length", name) && value.len() > 1 && value[0] == b'0' && request.body != Body::NONE;
        // Calls of gRPC come with "te: trailers", which HTTP/2 allows.
        let is_of_calls = request.version == b"HTTP/2.0" && name == b"te";
        is_fine && !is_taken(name) && !is_named(name) && !has_zeros && (is_of_calls || !ENDS.iter().any(|own| is_same(own, name)))
    };
    let meant = in_lower_case(request.headers.iter().filter(goes_on).map(|one| (one.0, one.1.trim_ascii())));
    assert_eq!(out, meant, "the application gets other headers");
}

/// The headers that somebody else reads in lines that we have written.
fn lines_of(mut out: Vec<u8>) -> Lines {
    out.extend_from_slice(b"\r\n");
    let mut headers = [httparse::EMPTY_HEADER; 101];
    let Ok(httparse::Status::Complete((used, headers))) = httparse::parse_headers(&out, &mut headers) else {
        panic!("nobody can read this: {}", out.escape_ascii())
    };
    assert_eq!(used, out.len(), "the headers end before we meant it");
    in_lower_case(headers.iter().map(|header| (header.name.as_bytes(), header.value.trim_ascii())))
}

/// An answer of an application.
fn answered(bytes: &[u8], flags: u8) {
    let to_head = flags & 1 == 1;
    if let Head::Ok(status) = http1::final_status(&mut bytes.to_vec()) {
        assert!(status >= 200 || status == 101, "{status} is not the last answer");
    }
    let mut room = Fields::new();
    let Head::Ok(answer) = http1::response(bytes, to_head, &mut room) else { return };
    let used = answer.head_len;
    assert!(used <= bytes.len() && bytes[..used].ends_with(b"\r\n\r\n"), "the head does not end there");
    only_whole(used, |end| matches!(http1::response(&bytes[..end], to_head, &mut Fields::new()), Head::Partial));

    let first = bytes.windows(2).position(|two| two == b"\r\n").expect("a line") + 2;
    let mut headers = [httparse::EMPTY_HEADER; 100];
    let Ok(httparse::Status::Complete((length, theirs))) = httparse::parse_headers(&bytes[first..], &mut headers) else {
        panic!("nobody else can read this")
    };
    assert_eq!(first + length, used, "somebody else finds another end");
    let theirs: Vec<Field<'_>> = theirs.iter().map(|header| (header.name.as_bytes(), header.value.trim_ascii())).collect();
    assert_eq!(answer.headers, theirs, "other headers");

    let all = |name: &str| -> Vec<&[u8]> {
        theirs.iter().filter(|(own, _)| own.eq_ignore_ascii_case(name.as_bytes())).map(|one| one.1).collect()
    };
    let (codings, lengths) = (all("transfer-encoding"), all("content-length"));
    assert!(codings.len() <= 1 && (codings.is_empty() || lengths.is_empty()), "nobody knows where this body ends");
    let lengths: Vec<u64> =
        lengths.iter().map(|one| std::str::from_utf8(one).ok().and_then(|text| text.parse().ok()).expect("a length")).collect();
    assert!(lengths.windows(2).all(|two| two[0] == two[1]), "two lengths");
    let has_none = to_head || answer.status < 200 || matches!(answer.status, 204 | 304);
    let body = if has_none {
        Body::NONE
    } else if !codings.is_empty() {
        Body::Chunked
    } else {
        lengths.first().map_or(Body::UntilClose, |&length| Body::Length(length))
    };
    assert_eq!(answer.body, body, "another end of the body");
    let closes = all("connection").iter().any(|one| one.split(|&c| c == b',').any(|one| one.trim_ascii().eq_ignore_ascii_case(b"close")));
    let may_follow = has_none && (!codings.is_empty() || lengths.first().is_some_and(|&length| length > 0));
    assert!(!answer.reusable || !closes && !may_follow && body != Body::UntilClose, "the next visitor gets what is left of it");

    let mut without = Dropped::default();
    without.add("Server", true);
    without.add("X-Powered-By", false);
    without.add_same("X-Frame-Options", "DENY", true);
    let (is_good, mut out) = (flags & 2 == 2, Vec::new());
    answer.write(&without, is_good, &mut out);
    let start = out.windows(2).position(|two| two == b"\r\n").expect("a line") + 2;
    assert_eq!(out[..start], [b"HTTP/1.1 ", &bytes[9..first]].concat(), "another status");
    for (name, value) in lines_of(out.split_off(start)) {
        let is = |own: &str| name == own.as_bytes();
        assert!(
            !is("server") && !(is("x-powered-by") && is_good) && !(is("x-frame-options") && value == b"DENY"),
            "a line that was taken out"
        );
        // `Trailer` and the like may only be about the connection to the application.
        assert!(!ENDS.contains(&&name[..]), "{} goes on", name.escape_ascii());
    }
}

/// A body in chunks, in any pieces.
fn chunks(input: &[u8]) {
    let (cut, whole) = pieces(input);
    let at_once = unpacked(&[whole]);
    assert_eq!(unpacked(&cut), at_once, "the pieces have changed the body");
    let Some((content, used, is_done)) = at_once else { return };
    assert!(used <= whole.len());
    if is_done {
        assert_eq!(simply(&whole[..used]), Some((content, used)), "somebody else reads another body");
    } else {
        assert_eq!(used, whole.len(), "it waits, although there is more");
    }
}

/// The content, how many of the bytes belong to the body, and whether it is complete.
fn unpacked(pieces: &[&[u8]]) -> Option<(Vec<u8>, usize, bool)> {
    let (mut chunks, mut content, mut used) = (Chunks::default(), Vec::new(), 0);
    for piece in pieces {
        let mut piece = piece.to_vec();
        let (kept, read) = chunks.read(&mut piece)?;
        assert!(kept <= read && read <= piece.len());
        content.extend_from_slice(&piece[..kept]);
        used += read;
    }
    Some((content, used, chunks.is_done()))
}

/// The simplest way to read chunks.
fn simply(body: &[u8]) -> Option<(Vec<u8>, usize)> {
    let (mut content, mut at) = (Vec::new(), 0);
    let line = |at: usize| Some(&body[at..at + body[at..].windows(2).position(|two| two == b"\r\n")?]);
    loop {
        let size = line(at)?;
        at += size.len() + 2;
        let digits = size.iter().take_while(|c| c.is_ascii_hexdigit()).count();
        let length = usize::from_str_radix(std::str::from_utf8(&size[..digits]).ok()?, 16).ok()?;
        if length == 0 {
            break;
        }
        content.extend_from_slice(body.get(at..at + length)?);
        at += length;
        at += body[at..].starts_with(b"\r\n").then_some(2)?;
    }
    loop {
        let length = line(at)?.len();
        at += length + 2;
        if length == 0 {
            return Some((content, at));
        }
    }
}

/// A body that we have packed comes back, and the next request behind it stays as it is.
fn packed(flags: u8, input: &[u8]) {
    let (parts, content) = pieces(input);
    let mut all = Vec::new();
    for part in parts.iter().filter(|part| !part.is_empty()) {
        let extension = if flags & 1 == 1 { " ;a=\"b\"" } else { "" };
        let size = if flags & 2 == 2 { format!("{:04X}", part.len()) } else { format!("{:x}", part.len()) };
        all.extend([size.as_bytes(), extension.as_bytes(), b"\r\n", part, b"\r\n"].concat());
    }
    all.extend_from_slice(if flags & 4 == 4 { b"0\r\nA: b\r\n\r\n" } else { b"0\r\n\r\n" });
    let length = all.len();
    all.extend_from_slice(b"GET /next HTTP/1.1\r\n");
    assert_eq!(unpacked(&[&all]), Some((content.to_vec(), length, true)), "another body than was sent");
    assert_eq!(unpacked(&all.iter().map(std::slice::from_ref).collect::<Vec<_>>()[..length]), Some((content.to_vec(), length, true)));
}

/// A request in HTTP/2 or HTTP/3, one field in each line, as it goes to an application in HTTP/1.1.
fn streams(text: &[u8], flags: u8) {
    let mut fields = http::Fields::default();
    for line in text.split(|&c| c == b'\n').take(120) {
        let Some(at) = line.iter().skip(1).position(|&c| c == b':') else { continue };
        fields.push(&line[..=at], &line[at + 2..]);
    }
    let Ok(length) = http::check_request(&mut fields, true) else { return };
    let body = match length {
        _ if flags & 2 == 2 && length.unwrap_or(0) == 0 => Body::NONE,
        Some(length) => Body::Length(length),
        None => Body::Chunked,
    };
    let mut room = Fields::new();
    let Ok(request) = http1::request_of(fields.iter(), fields.has_odd, b"HTTP/2.0", body, || b"dGhlIHNhbXBsZSBub25jZQ==", &mut room) else {
        return;
    };
    passed_on(&request, flags & 1 == 1);
    let lengths = request.headers.iter().filter(|one| one.0 == b"content-length").count();
    let is_said = matches!(request.body, Body::Length(length) if length > 0);
    assert!(lengths <= 1 && (lengths == 1) >= is_said, "the application does not learn how long the body is");
    assert!(lengths == 0 || is_said || length == Some(0), "the application waits for a body that never comes");
}
