//! The bodies and lines of WebDAV, and the answers that repeat what stood in them.
#![no_main]
use dav::{Asked, Entry, Held, Properties};
use jetgate_fuzz::grown;
use libfuzzer_sys::fuzz_target;

/// No body may be longer.
const LONGEST: usize = 64 * 1024;
const HREF: &[u8] = b"/files/a.txt";
/// So many elements are around a property in an answer, and around the owner of a lock.
const PROPERTY: usize = 4;
const OWNER: usize = 3;

fuzz_target!(|input: &[u8]| {
    let Some((&kind, rest)) = input.split_first() else { return };
    let text = grown(rest, LONGEST);
    match kind % 4 {
        0 => propfind(&text),
        1 => lock(&text),
        2 => proppatch(&text),
        _ => lines(&text),
    }
});

/// An answer has at most one element for each property that was asked for.
fn propfind(body: &[u8]) {
    let Ok(asked) = dav::propfind(body) else { return };
    let answer = about(&asked, &Properties::new());
    let properties = outline(&answer).iter().filter(|(depth, _)| *depth == PROPERTY).count();
    if let Asked::These(names) = asked {
        assert!(properties <= names.len(), "a property that nobody has asked for");
    }
}

/// Whoever takes a lock chooses its owner, and everybody who asks for the locks gets to read that.
fn lock(body: &[u8]) {
    let Ok(Some(wish)) = dav::lock(body) else { return };
    let around = |owner: Vec<u8>| {
        let (path, href, user) = (HREF.to_vec(), HREF.to_vec(), b"joe".to_vec());
        let token = dav::token([7; 16]);
        let held = Held { token, user, path, href, is_deep: false, is_shared: wish.is_shared, owner, until: 1_800_000_000 };
        let mut answer = Vec::new();
        dav::locked(&held, 100, &mut answer);
        let all = outline(&answer).into_iter().filter(|(depth, name)| *depth <= OWNER && !name.ends_with("owner"));
        all.map(|(depth, name)| (depth, name.to_owned())).collect::<Vec<_>>()
    };
    assert_eq!(around(wish.owner.clone()), around(Vec::new()), "the owner of a lock says more than who it is");
}

/// What programs give to a file stays in its place in every answer, and it is still the same after it was kept.
fn proppatch(bodies: &[u8]) {
    let mut own = Properties::new();
    for body in bodies.split(|&byte| byte == 2) {
        let Ok(changes) = dav::proppatch(body) else { continue };
        dav::is_from_windows(&changes);
        let (said, mut answer) = (own.change(changes), Vec::new());
        dav::start(&mut answer);
        dav::patched(HREF, &said, &mut answer);
        dav::end(&mut answer);
        assert!(outline(&answer).iter().filter(|(depth, _)| *depth == PROPERTY).count() <= said.len());
    }
    assert_eq!(Properties::read(&own.write()), own, "what was kept is not what was given");
    outline(&about(&Asked::All, &own));
}

/// The lines of a request that say where to, on which conditions and for how long.
fn lines(text: &[u8]) {
    let mut lines = text.split(|&byte| byte == b'\n');
    let [to, conditions, timeout] = [(); 3].map(|()| lines.next().unwrap_or_default());
    if let Ok(path) = dav::destination(to, b"files.example.com") {
        assert!(path.starts_with(b"/"), "a destination that is no path");
    }
    if let Ok(tokens) = dav::conditions(Some(conditions)) {
        let _ = tokens.holds(|_| Some(b"\"5-1\"".to_vec()), |_, token| tokens.has(token));
    }
    assert!(dav::seconds(Some(timeout), 3600) <= 3600);
}

fn about(asked: &Asked, own: &Properties) -> Vec<u8> {
    let (etag, kind) = (b"\"5-1\"", b"text/plain");
    let entry = Entry { href: HREF, is_folder: false, size: 5, changed: 1_800_000_000, etag, kind, locks: None, own };
    let mut answer = Vec::new();
    dav::start(&mut answer);
    dav::entry(asked, &entry, &mut answer);
    dav::end(&mut answer);
    answer
}

/// The elements of an answer, each with the number of those around it. It has no limits, unlike the reader of the server.
fn outline(answer: &[u8]) -> Vec<(usize, &str)> {
    let mut rest = std::str::from_utf8(answer).expect("an answer in UTF-8");
    let (mut open, mut all) = (Vec::new(), Vec::new());
    while let Some((text, tag)) = rest.split_once('<') {
        assert!(!open.is_empty() || text.trim().is_empty(), "text outside of the answer");
        let mut is_quoted = false;
        let is_end = |sign| {
            is_quoted ^= sign == '"';
            sign == '>' && !is_quoted
        };
        let end = tag.find(is_end).expect("the end of a tag");
        let tag = &tag[..end];
        rest = &rest[text.len() + end + 2..];
        if let Some(name) = tag.strip_prefix('/') {
            assert_eq!(open.pop(), Some(name), "an element ends that has not begun");
        } else if !tag.starts_with('?') {
            let name = tag.split([' ', '/']).next().unwrap_or_default();
            all.push((open.len(), name));
            if !tag.ends_with('/') {
                open.push(name);
            }
        }
    }
    assert!(open.is_empty() && rest.trim().is_empty(), "the answer goes on behind its end");
    all
}
