//! What the usual programs send, what goes wrong, and answers that the reader of this crate reads back.

use dav::xml::{self, Event, Reader};
use dav::*;
use std::time::{Duration, Instant};

const HOST: &[u8] = b"files.example.org";

/// Windows Explorer, after each file that it has written.
const EXPLORER_PATCH: &str = r#"<?xml version="1.0" encoding="utf-8" ?><D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:"><D:set><D:prop><Z:Win32CreationTime>Sat, 26 Dec 2026 09:12:33 GMT</Z:Win32CreationTime><Z:Win32LastAccessTime>Sat, 26 Dec 2026 09:12:33 GMT</Z:Win32LastAccessTime><Z:Win32LastModifiedTime>Sat, 26 Dec 2026 09:12:33 GMT</Z:Win32LastModifiedTime><Z:Win32FileAttributes>00000020</Z:Win32FileAttributes></D:prop></D:set></D:propertyupdate>"#;
const EXPLORER_LOCK: &str = r#"<?xml version="1.0" encoding="utf-8" ?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>OFFICE\Maria</D:href></D:owner></D:lockinfo>"#;
const FINDER_FIND: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:propfind xmlns:D=\"DAV:\">\n<D:prop>\n<D:getlastmodified/>\n<D:getcontentlength/>\n<D:creationdate/>\n<D:resourcetype/>\n</D:prop>\n</D:propfind>\n";
const FINDER_LOCK: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:lockinfo xmlns:D=\"DAV:\">\n<D:lockscope><D:exclusive/></D:lockscope>\n<D:locktype><D:write/></D:locktype>\n<D:owner>\n<D:href>http://www.apple.com/webdav_fs/</D:href>\n</D:owner>\n</D:lockinfo>\n";
const RCLONE_FIND: &str = "<?xml version=\"1.0\"?>\r\n<d:propfind  xmlns:d=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\" xmlns:nc=\"http://nextcloud.org/ns\">\r\n <d:prop>\r\n  <d:displayname />\r\n  <d:getlastmodified />\r\n  <d:getcontentlength />\r\n  <d:resourcetype />\r\n  <d:getcontenttype />\r\n  <oc:checksums />\r\n </d:prop>\r\n</d:propfind>";
const OFFICE_FIND: &str = r#"<?xml version="1.0" encoding="UTF-8"?><propfind xmlns="DAV:"><prop><resourcetype xmlns="DAV:"/><supportedlock/><lockdiscovery/></prop></propfind>"#;
const OFFICE_LOCK: &str = r#"<?xml version="1.0" encoding="UTF-8"?><lockinfo xmlns="DAV:"><lockscope><exclusive/></lockscope><locktype><write/></locktype><owner>Maria &amp; Jo</owner></lockinfo>"#;
const SAMPLES: [&str; 7] = [EXPLORER_PATCH, EXPLORER_LOCK, FINDER_FIND, FINDER_LOCK, RCLONE_FIND, OFFICE_FIND, OFFICE_LOCK];

struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % end as u64) as usize
    }
}

fn name(space: &str, name: &str) -> Name {
    Name { space: space.into(), name: name.into() }
}

fn these(names: &[&str]) -> Asked {
    Asked::These(names.iter().map(|own| name("DAV:", own)).collect())
}

/// Each element without elements inside: its path and its text. A foreign namespace stands before the name.
fn read(answer: &[u8]) -> Vec<String> {
    let text = xml::text(answer).unwrap();
    let mut reader = Reader::new(&text);
    let (mut path, mut lines, mut content, mut is_leaf) = (Vec::new(), Vec::new(), String::new(), false);
    while let Some(event) = reader.next().unwrap() {
        match event {
            Event::Start(name) => {
                let space = String::from_utf8(name.space).unwrap();
                path.push(if space == "DAV:" { String::new() } else { format!("{{{space}}}") } + std::str::from_utf8(&name.name).unwrap());
                content.clear();
                is_leaf = true;
            }
            Event::Text(text) => content.push_str(&text),
            Event::End => {
                if std::mem::take(&mut is_leaf) {
                    lines.push(format!("{}={content}", path.join("/")).trim_start_matches("multistatus/response/").to_owned());
                }
                path.pop();
            }
        }
    }
    lines
}

fn answer(write: impl Fn(&mut Vec<u8>)) -> Vec<String> {
    let mut out = Vec::new();
    start(&mut out);
    write(&mut out);
    end(&mut out);
    read(&out)
}

fn file(href: &[u8]) -> Entry<'_> {
    static NONE: Properties = Properties::new();
    Entry { href, is_folder: false, size: 5, changed: 1_000_000_000, etag: b"\"5-abc\"", kind: b"text/plain", locks: None, own: &NONE }
}

#[test]
fn methods_and_simple_headers() {
    assert_eq!(method(b"PROPFIND"), Some(Method::Propfind));
    assert_eq!(method(b"UNLOCK"), Some(Method::Unlock));
    assert_eq!([method(b"GET"), method(b"put"), method(b"")], [None; 3]);

    assert_eq!(depth(None, Depth::All), Some(Depth::All));
    for (value, wanted) in [("0", Depth::Zero), (" 1 ", Depth::One), ("infinity", Depth::All), ("Infinity", Depth::All)] {
        assert_eq!(depth(Some(value.as_bytes()), Depth::Zero), Some(wanted), "{value}");
    }
    for value in ["", "2", "-1", "1,noroot"] {
        assert_eq!(depth(Some(value.as_bytes()), Depth::Zero), None, "{value}");
    }

    assert_eq!([overwrites(None), overwrites(Some(b"T")), overwrites(Some(b"f"))], [Some(true), Some(true), Some(false)]);
    assert_eq!([overwrites(Some(b"")), overwrites(Some(b"yes"))], [None; 2]);

    // Explorer, Finder, and what does not fit into a number.
    for (value, wanted) in [
        ("Second-3600", 3600),
        ("Second-600", 600),
        ("Infinite, Second-60", 7200),
        ("Extend, second-5", 5),
        ("Second-4100000000", 7200),
        ("Second-99999999999999999999", 7200),
        ("Second-", 7200),
        ("Second-+5", 7200),
        ("", 7200),
    ] {
        assert_eq!(seconds(Some(value.as_bytes()), 7200), wanted, "{value}");
    }
    assert_eq!(seconds(None, 7200), 7200);
}

#[test]
fn destinations() {
    for (value, host, path) in [
        ("http://files.example.org/a%20b.txt", "files.example.org", "/a%20b.txt"),
        ("HTTPS://FILES.example.org:443/a", "files.example.org", "/a"),
        ("https://files.example.org/a", "Files.Example.org:443", "/a"),
        ("http://files.example.org:80/a/", "files.example.org", "/a/"),
        ("http://[::1]:8080/a", "[::1]:8080", "/a"),
        ("https://[::1]/a", "[::1]:443", "/a"),
        ("https://10.0.0.1/a", "10.0.0.1", "/a"),
        ("https://files.example.org", "files.example.org", "/"),
        (" /a..b/..c/d../... ", "files.example.org", "/a..b/..c/d../..."),
        ("/café", "files.example.org", "/café"),
    ] {
        assert_eq!(destination(value.as_bytes(), host.as_bytes()), Ok(path.as_bytes()), "{value}");
    }
    for value in [
        "https://other.example.org/a",
        "https://files.example.org.example.com/a",
        "https://files.example.org:8443/a",
        "http://files.example.org:443/a",
        "https://files.example.org:99999/a",
        "https://maria@files.example.org/a",
        "https:///a",
    ] {
        assert_eq!(destination(value.as_bytes(), HOST), Err(Wrong::Elsewhere), "{value}");
    }
    for value in [
        "",
        "a/b",
        "ftp://files.example.org/a",
        "//files.example.org/a",
        "/a?b",
        "/a#b",
        "https://files.example.org?b",
        "/a/../b",
        "/a/%2e%2E/b",
        "/a/.%2e",
        "/a%2f..%2fb",
        "/./a",
        "https://files.example.org/..",
        "/a%00",
        "/a%4",
        "/a%zz",
        "/a%+1",
        "/a b",
        "/a\nb",
    ] {
        assert_eq!(destination(value.as_bytes(), HOST), Err(Wrong::Request), "{value}");
    }
}

#[test]
fn what_programs_ask() {
    // Explorer asks without a body.
    assert_eq!(propfind(b""), Ok(Asked::All));
    assert_eq!(propfind(FINDER_FIND.as_bytes()), Ok(these(&["getlastmodified", "getcontentlength", "creationdate", "resourcetype"])));
    assert_eq!(propfind(OFFICE_FIND.as_bytes()), Ok(these(&["resourcetype", "supportedlock", "lockdiscovery"])));
    let Ok(Asked::These(names)) = propfind(RCLONE_FIND.as_bytes()) else { panic!() };
    assert_eq!((names.len(), &names[5]), (6, &name("http://owncloud.org/ns", "checksums")));

    let changes = proppatch(EXPLORER_PATCH.as_bytes()).unwrap();
    assert_eq!((changes.len(), &changes[3].name), (4, &name("urn:schemas-microsoft-com:", "Win32FileAttributes")));
    assert!(is_from_windows(&changes));
    let both =
        br#"<propertyupdate xmlns="DAV:"><remove><prop><a xmlns=""/></prop></remove><set><prop><b><c/></b></prop></set></propertyupdate>"#;
    let text = Some(br#"<b xmlns="DAV:"><c/></b>"#.to_vec());
    assert_eq!(proppatch(both), Ok(vec![Change { name: name("", "a"), text: None }, Change { name: name("DAV:", "b"), text }]));
    assert!(!is_from_windows(&proppatch(both).unwrap()));

    assert_eq!(lock(b""), Ok(None));
    for (body, owner) in [
        (EXPLORER_LOCK, r"<D:href>OFFICE\Maria</D:href>"),
        (FINDER_LOCK, "&#10;<D:href>http://www.apple.com/webdav_fs/</D:href>&#10;"),
        (OFFICE_LOCK, "Maria &amp; Jo"),
    ] {
        assert_eq!(lock(body.as_bytes()), Ok(Some(Wish { is_shared: false, owner: owner.into() })));
    }
}

#[test]
fn unusual_bodies() {
    for body in [
        "\u{feff}<?xml version='1.0'?><!-- a --><?b c?><propfind xmlns='DAV:'><allprop/><include><a/></include></propfind> <!-- d -->\n",
        "<D:propfind xmlns:D='&#68;AV&#x3a;' D:a='&lt;' xml:lang='id'>\r\n<x xmlns='urn:x'><D:prop/></x><D:allprop></D:allprop ></D:propfind>",
        "<propfind xmlns='DAV:'>a<![CDATA[<b>&]]><allprop/></propfind>",
    ] {
        assert_eq!(propfind(body.as_bytes()), Ok(Asked::All), "{body}");
    }
    assert_eq!(propfind(b"<propfind xmlns='DAV:'><propname/></propfind>"), Ok(Asked::Names));
    // The same prefix with another meaning further inside, which ends with its element.
    let twice = b"<a:propfind xmlns:a='DAV:'><a:prop><a:b xmlns:a='urn:b'/><a:c/></a:prop></a:propfind>";
    assert_eq!(propfind(twice), Ok(Asked::These(vec![name("urn:b", "b"), name("DAV:", "c")])));

    let wish = |scope: &str, owner: &str| {
        let body = format!("<lockinfo xmlns='DAV:'>{scope}<locktype><write/></locktype><owner>{owner}</owner></lockinfo>");
        lock(body.as_bytes()).map(|wish| wish.map(|wish| (wish.is_shared, String::from_utf8(wish.owner).unwrap())))
    };
    let shared = "<lockscope><shared/></lockscope>";
    let owner = r#"<who xmlns="urn:a&amp;b">A &lt; B<b xmlns=""></b></who>"#;
    assert_eq!(wish(shared, "<x:who xmlns:x='urn:a&amp;b' id='1'>A &#60; B<b xmlns=''/></x:who>"), Ok(Some((true, owner.into()))));
    assert_eq!(wish(shared, &"a".repeat(1024)), Ok(Some((true, "a".repeat(1024)))));
    assert_eq!(wish(shared, &"a".repeat(1025)), Err(Wrong::Request));
    assert_eq!(wish("", ""), Err(Wrong::Request));
    assert_eq!(wish("<lockscope><shared/><exclusive/></lockscope>", ""), Err(Wrong::Request));
    assert_eq!(lock(b"<lockinfo xmlns='DAV:'><lockscope><shared/></lockscope></lockinfo>"), Err(Wrong::Request));
}

#[test]
fn refused_bodies() {
    let inside = |inside: &str| format!("<propfind xmlns='DAV:'><prop>{inside}</prop></propfind>");
    assert!(propfind(inside("<a/>").as_bytes()).is_ok());
    for wrong in [
        "&nbsp;",
        "&",
        "&;",
        "&#0;",
        "&#1;",
        "&#xd800;",
        "&#x110000;",
        "&#+65;",
        "&#;",
        "&#x;",
        "\u{1}",
        "\u{ffff}",
        "<a>",
        "</a>",
        "<a></b>",
        "<a:b/>",
        "<a:b xmlns:a=''/>",
        "<a b='1' b='2'/>",
        "<a b/>",
        "<a b=1/>",
        "<a b='<'/>",
        "<a b='1'c='2'/>",
        "<a:b:c xmlns:a='d'/>",
        "<a b:c='1'/>",
        "<1/>",
        "<:a/>",
        "<a:/>",
        "< a/>",
        "<a / >",
        "<!-- a -- b -->",
        "<!-- a",
        "<![CDATA[ a",
        "<!ELEMENT a>",
        "<a xmlns:xmlns='b'/>",
    ] {
        assert_eq!(propfind(inside(wrong).as_bytes()), Err(Wrong::Request), "{wrong}");
    }
    let bomb = "<!DOCTYPE a [<!ENTITY b \"c\">]>".to_owned() + &inside("<a/>");
    let twice = inside("<a/>") + "<a/>";
    for wrong in [
        &bomb,
        &twice,
        " ",
        "a",
        "<?xml version='1.0'?>",
        "<propfind><allprop/></propfind>",
        "<prop xmlns='DAV:'><a/></prop>",
        // RFC 4918, appendix A: two that exclude each other, and nothing that is known.
        "<propfind xmlns='DAV:'><allprop/><propname/></propfind>",
        "<propfind xmlns='DAV:'><a xmlns='urn:a'/></propfind>",
    ] {
        assert_eq!(propfind(wrong.as_bytes()), Err(Wrong::Request), "{wrong}");
    }
    assert_eq!(propfind(b"<propfind xmlns='DAV:'><allprop/>\xff</propfind>"), Err(Wrong::Request));
    assert_eq!(proppatch(b""), Err(Wrong::Request));
    assert_eq!(proppatch(b"<propertyupdate xmlns='DAV:'><set><prop/></set></propertyupdate>"), Err(Wrong::Request));

    // The limits, each with the last body that passes: levels, names, bytes, and the length of a namespace.
    let limits: [(usize, &dyn Fn(usize) -> String); 4] = [
        (30, &|count| "<a>".repeat(count) + &"</a>".repeat(count)),
        (253, &|count| "<a/>".repeat(count)),
        (65_536 - inside("").len(), &|count| " ".repeat(count)),
        (256, &|count| format!("<a xmlns='{}'/>", "a".repeat(count))),
    ];
    for (most, body) in limits {
        assert!(propfind(inside(&body(most)).as_bytes()).is_ok(), "{most}");
        assert_eq!(propfind(inside(&body(most + 1)).as_bytes()), Err(Wrong::Request), "{most}");
    }
}

/// Whatever is accepted gives an answer that can be read.
fn try_all(body: &[u8]) {
    if let Ok(asked) = propfind(body) {
        let lines = answer(|out| entry(&asked, &file(b"/a"), out));
        assert!(lines.len() > 1);
    }
    if let Ok(changes) = proppatch(body) {
        let mut own = Properties::new();
        let count = changes.len();
        let said = own.change(changes);
        assert!(said.len() == count && answer(|out| patched(b"/a", &said, out)).len() > 1);
        // What is kept comes back as it was, and stands in an answer without a harm to it.
        assert_eq!(Properties::read(&own.write()), own);
        let few = answer(|out| entry(&Asked::Names, &file(b"/a"), out)).len();
        assert!(answer(|out| entry(&Asked::Names, &Entry { own: &own, ..file(b"/a") }, out)).len() >= few);
        assert!(answer(|out| entry(&Asked::All, &Entry { own: &own, ..file(b"/a") }, out)).len() > 1);
    }
    if let Ok(Some(wish)) = lock(body) {
        let mut out = Vec::new();
        locked(Locks::new().take(held(b"/a", false, wish, 61, 7), 1).unwrap(), 60, &mut out);
        assert!(read(&out).len() > 5);
    }
}

#[test]
fn cut_and_random_bodies() {
    for sample in SAMPLES {
        try_all(sample.as_bytes());
        for end in 1..sample.trim_end().len() {
            let piece = &sample.as_bytes()[..end];
            assert!(propfind(piece).is_err() && proppatch(piece).is_err() && lock(piece).is_err(), "{sample} up to {end}");
        }
    }
    let parts = [
        "<",
        ">",
        "/",
        "/>",
        "</",
        "<D:propfind xmlns:D='DAV:'>",
        "</D:propfind>",
        "<D:prop>",
        "</D:prop>",
        "<D:prop/>",
        "<a",
        "<b/>",
        " xmlns='c'",
        " xmlns:e=''",
        "&",
        "&amp;",
        "&#",
        "&#65;",
        ";",
        "<!--",
        "-->",
        "<![CDATA[",
        "]]>",
        "<?",
        "?>",
        "\"",
        "'",
        "=",
        ":",
        "é",
        " ",
        "\r",
        "\n",
        "\0",
        "<!DOCTYPE a>",
        "\u{10ffff}",
    ];
    let mut random = Random(20_261_228);
    for _ in 0..30_000 {
        let middle: String = (0..random.below(12)).map(|_| parts[random.below(parts.len())]).collect();
        try_all(middle.as_bytes());
        try_all(format!("<D:propfind xmlns:D='DAV:'><D:prop>{middle}</D:prop></D:propfind>").as_bytes());
        let mut body = SAMPLES[random.below(SAMPLES.len())].as_bytes().to_vec();
        for _ in 0..=random.below(3) {
            let at = random.below(body.len());
            body[at] = if random.below(2) == 0 { b"<>&;/:='\" a!?-"[random.below(14)] } else { random.below(256) as u8 };
        }
        try_all(&body);
    }
}

#[test]
fn long_bodies_take_no_longer_than_their_length() {
    let begun = Instant::now();
    for (begin, part) in [
        ("", "<"),
        ("", "<a>"),
        ("<", "a"),
        ("<", "a:"),
        ("<a ", " "),
        ("<a ", "b='c' "),
        ("<a ", "xmlns:b='c' "),
        ("<a b='", "&amp;"),
        ("<a>", "&"),
        ("<a>", "&amp;"),
        ("<a>", "&#"),
        ("<a>", "<!--"),
        ("<a>", "<!-- -->"),
        ("<a>", "<?"),
        ("<a>", "<![CDATA["),
        ("<a>", "<![CDATA[]]>"),
        ("<a>", "]]"),
        ("<a>", "</"),
        ("<a>", "\r"),
    ] {
        let body = begin.to_owned() + &part.repeat((65_536 - begin.len()) / part.len());
        assert!(propfind(body.as_bytes()).is_err());
    }
    // Quadratic work would take many seconds.
    assert!(begun.elapsed() < Duration::from_secs(1), "{:?}", begun.elapsed());
}

#[test]
fn answers_about_files_and_folders() {
    let odd = Entry { kind: b"text/a\"b", ..file(b"/Team%20A/a%26b%3Cc%0Ad%FF&'e\n.txt") };
    let locks = ["exclusive", "shared"].map(|scope| {
        let at = "propstat/prop/supportedlock/lockentry";
        [format!("{at}/lockscope/{scope}="), format!("{at}/locktype/write=")]
    });
    let mut wanted: Vec<String> = [
        "href=/Team%20A/a%26b%3Cc%0Ad%FF&'e%0A.txt",
        "propstat/prop/resourcetype=",
        "propstat/prop/getcontentlength=5",
        "propstat/prop/getlastmodified=Sun, 09 Sep 2001 01:46:40 GMT",
        "propstat/prop/getetag=\"5-abc\"",
        "propstat/prop/getcontenttype=text/a\"b",
        "propstat/prop/creationdate=2001-09-09T01:46:40Z",
        "propstat/prop/displayname=a&b<c\nd\u{fffd}&'e\n.txt",
    ]
    .map(String::from)
    .into();
    wanted.extend(locks.concat());
    wanted.extend(["propstat/prop/lockdiscovery=", "propstat/status=HTTP/1.1 200 OK"].map(String::from));
    assert_eq!(answer(|out| entry(&Asked::All, &odd, out)), wanted);

    let folder = Entry { is_folder: true, etag: b"", ..file(b"/Team%20A/") };
    let mut asked =
        vec![name("DAV:", "resourcetype"), name("DAV:", "getcontentlength"), name("DAV:", "displayname"), name("urn:a&b", "resourcetype")];
    let wanted = [
        "href=/Team%20A/",
        "propstat/prop/resourcetype/collection=",
        "propstat/prop/displayname=Team A",
        "propstat/status=HTTP/1.1 200 OK",
        "propstat/prop/getcontentlength=",
        "propstat/prop/{urn:a&b}resourcetype=",
        "propstat/status=HTTP/1.1 404 Not Found",
    ];
    assert_eq!(answer(|out| entry(&Asked::These(asked.clone()), &folder, out)), wanted);
    asked.retain(|name| !name.is("resourcetype") && !name.is("displayname"));
    let missing = answer(|out| entry(&Asked::These(asked.clone()), &folder, out));
    assert_eq!(missing, [&wanted[..1], &wanted[4..]].concat(), "nothing was found, so there is no 200");
    assert_eq!(answer(|out| entry(&these(&[]), &folder, out)), ["href=/Team%20A/", "propstat/prop=", "propstat/status=HTTP/1.1 200 OK"]);

    let names = |entry: &Entry| answer(|out| dav::entry(&Asked::Names, entry, out)).len();
    assert_eq!([names(&odd), names(&folder), names(&Entry { kind: b"", ..odd })], [11, 8, 10]);
    let root = Entry { is_folder: true, ..file(b"/") };
    assert_eq!(answer(|out| entry(&these(&["displayname"]), &root, out))[1], "propstat/prop/displayname=/");

    for (changed, modified, created) in [
        (i64::MIN, "Mon, 01 Jan 0001 00:00:00 GMT", "0001-01-01T00:00:00Z"),
        (-1, "Wed, 31 Dec 1969 23:59:59 GMT", "1969-12-31T23:59:59Z"),
        (0, "Thu, 01 Jan 1970 00:00:00 GMT", "1970-01-01T00:00:00Z"),
        (951_782_400, "Tue, 29 Feb 2000 00:00:00 GMT", "2000-02-29T00:00:00Z"),
        (4_107_542_399, "Sun, 28 Feb 2100 23:59:59 GMT", "2100-02-28T23:59:59Z"),
        (4_107_542_400, "Mon, 01 Mar 2100 00:00:00 GMT", "2100-03-01T00:00:00Z"),
        (i64::MAX, "Fri, 31 Dec 9999 23:59:59 GMT", "9999-12-31T23:59:59Z"),
    ] {
        let lines = answer(|out| entry(&these(&["getlastmodified", "creationdate"]), &Entry { changed, ..file(b"/a") }, out));
        assert_eq!(lines[1..3], [format!("propstat/prop/getlastmodified={modified}"), format!("propstat/prop/creationdate={created}")]);
    }
}

/// What a program says about a file means the same in every answer, wherever its namespaces and languages were told.
#[test]
fn properties_come_back_as_they_were() {
    let body = r#"<?xml version="1.0"?>
        <D:propertyupdate xmlns:D="DAV:" xmlns:x="urn:x" xmlns:unused="urn:unused" xmlns="urn:usual" xml:lang="de"><D:set xmlns:y="urn:y"><D:prop>
        <x:author y:kind='"a"'>Jürgen &amp; <x:b xmlns:x="urn:other">Co</x:b><!-- so --><![CDATA[<1>]]></x:author>
        <plain/><none xmlns="" xml:lang="en">a<b/></none></D:prop></D:set>
        <D:remove><D:prop><x:gone/></D:prop></D:remove></D:propertyupdate>"#;
    let mut own = Properties::new();
    let said = own.change(proppatch(body.as_bytes()).unwrap());
    assert_eq!(said.iter().map(|(_, status)| *status).collect::<Vec<_>>(), [200; 4]);
    let kept = String::from_utf8(own.write()).unwrap();
    let wanted = [
        r#"<x:author xmlns:x="urn:x" xmlns:y="urn:y" xmlns="urn:usual" xml:lang="de" y:kind='"a"'>Jürgen &amp; <x:b xmlns:x="urn:other">Co</x:b><!-- so --><![CDATA[<1>]]></x:author>"#,
        r#"<plain xmlns="urn:usual" xml:lang="de"/>"#,
        r#"<none xmlns="" xml:lang="en">a<b/></none>"#,
    ];
    assert_eq!(kept.len(), wanted.iter().map(|text| text.len()).sum::<usize>(), "{kept}");
    assert!(kept.ends_with(&wanted[1..].concat()), "{kept}");
    assert_eq!(Properties::read(kept.as_bytes()), own);
    let asked = Asked::These(vec![name("urn:x", "author"), name("DAV:", "getcontentlength"), name("urn:x", "gone"), name("", "none")]);
    assert!(asked.is_about_own() && !these(&["getetag"]).is_about_own() && Asked::All.is_about_own());
    let file = Entry { own: &own, ..file(b"/a") };
    let lines = answer(|out| entry(&asked, &file, out));
    let wanted = [
        "href=/a",
        "propstat/prop/{urn:x}author/{urn:other}b=Co",
        "propstat/prop/getcontentlength=5",
        "propstat/prop/{}none/{}b=",
        "propstat/status=HTTP/1.1 200 OK",
        "propstat/prop/{urn:x}gone=",
        "propstat/status=HTTP/1.1 404 Not Found",
    ];
    assert_eq!(lines, wanted);
    let mut raw = Vec::new();
    entry(&asked, &file, &mut raw);
    assert!(
        String::from_utf8(raw).unwrap().contains(r#"Jürgen &amp; <x:b xmlns:x="urn:other">Co</x:b><!-- so --><![CDATA[<1>]]></x:author>"#)
    );
    assert!(answer(|out| entry(&Asked::Names, &file, out)).contains(&"propstat/prop/{urn:usual}plain=".to_owned()));
    assert!(answer(|out| entry(&Asked::All, &file, out)).contains(&"propstat/prop/{urn:usual}plain=".to_owned()));

    // The later one counts. With one that nobody can set, nothing changes at all.
    let set = |what: &str| proppatch(format!("<D:propertyupdate xmlns:D='DAV:'>{what}</D:propertyupdate>").as_bytes()).unwrap();
    own.change(set("<D:set><D:prop><a>1</a></D:prop></D:set><D:set><D:prop><a>2</a></D:prop></D:set>"));
    assert!(String::from_utf8(own.write()).unwrap().ends_with("<a>2</a>"));
    let before = own.clone();
    let said = own.change(set("<D:remove><D:prop><a/></D:prop></D:remove><D:set><D:prop><D:getetag>x</D:getetag></D:prop></D:set>"));
    assert_eq!((said, &own), (vec![(name("", "a"), 424), (name("DAV:", "getetag"), 403)], &before));
    // Whatever somebody else has written into the attribute of the file does no harm.
    for odd in ["", "text", "<a>", "<a/><b", "</kept><a/><kept>", "<a>]]></a>", "<?php ?><a/>"] {
        assert_eq!(Properties::read(odd.as_bytes()), Properties::new(), "{odd}");
    }
}

#[test]
fn the_xml_prefix_declaration_is_optional() {
    for declaration in ["", r#" xmlns:xml="http://www.w3.org/XML/1998/namespace""#] {
        let body = format!(
            r#"<D:propertyupdate xmlns:D="DAV:"{declaration} xml:lang="de">
            <D:set><D:prop><title xmlns="urn:x">Reise</title></D:prop></D:set></D:propertyupdate>"#
        );
        let mut own = Properties::new();
        own.change(proppatch(body.as_bytes()).unwrap());
        let kept = own.write();
        assert_eq!(kept, br#"<title xml:lang="de" xmlns="urn:x">Reise</title>"#);
        assert_eq!(Properties::read(&kept), own);
    }
}

/// A file may have more properties than one request can name. All of them come back, and quickly.
#[test]
fn a_file_keeps_many_properties() {
    let mut own = Properties::new();
    for request in 0..30 {
        let some: String = (0..100).map(|one| format!("<p{request}-{one}/>")).collect();
        let body = format!("<D:propertyupdate xmlns:D='DAV:' xmlns='u'><D:set><D:prop>{some}</D:prop></D:set></D:propertyupdate>");
        own.change(proppatch(body.as_bytes()).unwrap());
        own = Properties::read(&own.write());
    }
    for name in ["p0-0", "p0-99", "p29-0", "p29-99"].map(|own| name("u", own)) {
        let lines = answer(|out| entry(&Asked::These(vec![name.clone()]), &Entry { own: &own, ..file(b"/a") }, out));
        assert!(lines.iter().any(|line| line.ends_with("200 OK")), "{lines:?}");
    }
    // One alone has no more names than a request can have.
    let huge = format!("<a xmlns='u'>{}</a>", "<b/>".repeat(300));
    assert_eq!(Properties::read(huge.as_bytes()), Properties::new());
}

#[test]
fn answers_about_changes_and_locks() {
    let said = Properties::new().change(proppatch(EXPLORER_PATCH.as_bytes()).unwrap());
    let lines = answer(|out| patched(b"/a", &said, out));
    assert_eq!((lines.len(), lines[5].as_str()), (6, "propstat/status=HTTP/1.1 200 OK"), "Explorer is content");
    let mixed = [(name("urn:x", "one"), 424), (name("DAV:", "getetag"), 403), (name("urn:x", "two"), 424)];
    let wanted = [
        "href=/a",
        "propstat/prop/getetag=",
        "propstat/status=HTTP/1.1 403 Forbidden",
        "propstat/prop/{urn:x}one=",
        "propstat/prop/{urn:x}two=",
        "propstat/status=HTTP/1.1 424 Failed Dependency",
    ];
    assert_eq!(answer(|out| patched(b"/a", &mixed, out)), wanted);
    assert_eq!(answer(|out| refused(b"/a/b", 423, out)), ["href=/a/b", "status=HTTP/1.1 423 Locked"]);

    let mut locks = Locks::new();
    let wish = lock(EXPLORER_LOCK.as_bytes()).unwrap().unwrap();
    let held = locks.take(held(b"/100% a&b/", true, wish, 650, 0xff), 50).unwrap();
    assert_eq!(held.header(), b"<opaquelocktoken:ffffffff-ffff-4fff-bfff-ffffffffffff>");
    let mut out = Vec::new();
    locked(held, held.left(50), &mut out);
    let wanted = [
        "lockscope/exclusive=",
        "locktype/write=",
        "depth=infinity",
        r"owner/href=OFFICE\Maria",
        "timeout=Second-600",
        "locktoken/href=opaquelocktoken:ffffffff-ffff-4fff-bfff-ffffffffffff",
        "lockroot/href=/100%25%20a&b",
    ]
    .map(|line| format!("prop/lockdiscovery/activelock/{line}"));
    assert_eq!(read(&out), wanted);
    let about = Entry { locks: Some((&locks, b"/100% a&b/c", 150)), ..file(b"/100%25%20a&b/c") };
    let lines = answer(|out| entry(&these(&["lockdiscovery"]), &about, out));
    assert_eq!((lines.len(), lines[5].as_str()), (9, "propstat/prop/lockdiscovery/activelock/timeout=Second-500"));
}

/// A lock of Maria on a path, until this second.
fn held(path: &[u8], is_deep: bool, wish: Wish, until: u64, random: u8) -> Held {
    let mut href = Vec::new();
    for part in path.strip_suffix(b"/").unwrap_or(path) {
        match part {
            b'%' => href.extend_from_slice(b"%25"),
            b' ' => href.extend_from_slice(b"%20"),
            other => href.push(*other),
        }
    }
    let Wish { is_shared, owner } = wish;
    Held { token: token([random; 16]), user: b"maria".to_vec(), path: path.to_vec(), href, is_deep, is_shared, owner, until }
}

fn by(tokens: &Tokens) -> Caller<'_> {
    Caller { user: b"maria", tokens }
}

fn wish(is_shared: bool) -> Wish {
    Wish { is_shared, owner: b"Maria".to_vec() }
}

/// The header `If` with these tokens.
fn came(tokens: &[[u8; 36]]) -> Tokens {
    let lists: Vec<u8> = tokens.iter().flat_map(|token| [b"(<opaquelocktoken:", &token[..], b">)"].concat()).collect();
    conditions(Some(lists.as_slice()).filter(|lists| !lists.is_empty())).unwrap()
}

#[test]
fn locks_exclude_each_other() {
    let mut locks = Locks::new();
    let mut count = 0;
    // Each at the second `now`, for 60 seconds.
    let mut take = |path: &str, is_deep, is_shared, now| {
        count += 1;
        locks.take(held(path.as_bytes(), is_deep, wish(is_shared), now + 60, count), now).map(|held| held.until)
    };
    let blocked = Err(Blocked::Held);
    assert_eq!(take("/a/b.txt", false, false, 100), Ok(160));
    for (path, is_deep) in [("/a/b.txt", false), ("/a/b.txt/", false), ("/a/", true), ("/", true), ("", true)] {
        assert_eq!([take(path, is_deep, false, 159), take(path, is_deep, true, 159)], [blocked; 2], "{path}");
    }
    // The folder alone, and a name that only begins in the same way.
    assert_eq!([take("/a", false, false, 100), take("/a/b.txt.old", true, false, 100)], [Ok(160); 2]);
    assert_eq!(take("/a", true, false, 160), Ok(220), "all of them are over");
    assert_eq!([take("/a/b/c", false, true, 160), take("/a/b", true, false, 160)], [blocked; 2], "a deep one above");
    assert_eq!(take("/ab", false, false, 160), Ok(220));

    assert_eq!([take("/s", true, true, 160), take("/s", false, true, 160), take("/s/t", false, true, 160)], [Ok(220); 3]);
    assert_eq!([take("/s", false, false, 160), take("/s/t", false, false, 160), take("/", true, false, 160)], [blocked; 3]);

    let mut locks = Locks::new();
    let of = |user: usize, path: &str, until| Held {
        user: user.to_string().into_bytes(),
        ..held(path.as_bytes(), false, wish(false), until, 1)
    };
    for index in 0..10_000 {
        locks.take(of(index / 1_000, &format!("/{index}"), 160), 100).unwrap();
        if index == 999 {
            assert_eq!(locks.take(of(0, "/a", 160), 100).err(), Some(Blocked::Full), "one of them has their share");
        }
    }
    assert_eq!(locks.take(of(10, "/a", 219), 159).err(), Some(Blocked::Full));
    assert!(locks.take(of(10, "/a", 220), 160).is_ok());
    assert_eq!([Blocked::Held.status(), Blocked::Full.status(), Wrong::Request.status(), Wrong::Elsewhere.status()], [423, 507, 400, 502]);
}

#[test]
fn who_may_change_what() {
    let mut locks = Locks::new();
    let mut take =
        |path: &str, is_deep, is_shared, byte| locks.take(held(path.as_bytes(), is_deep, wish(is_shared), 160, byte), 100).unwrap().token;
    let (file, folder) = (take("/a/b.txt", false, false, 1), take("/a", false, false, 2));
    let (deep, one, two) = (take("/d", true, false, 3), take("/s", true, true, 4), take("/s/t", false, true, 5));
    let none = came(&[]);
    for (path, is_deep, tokens, wanted) in [
        ("/a/b.txt", false, vec![], false),
        ("/a/b.txt", false, vec![file], true),
        ("/a/b.txt", false, vec![folder], false),
        ("/a/c.txt", false, vec![], true),
        ("/a/", false, vec![folder], true),
        ("/a", true, vec![folder], false),
        ("/a", true, vec![folder, file], true),
        ("/d/e/f", false, vec![], false),
        ("/d/e/f", true, vec![deep], true),
        ("/de", true, vec![], true),
        // One of several shared locks is enough, but it has to cover the path.
        ("/s/t", false, vec![one], true),
        ("/s/t", false, vec![two], true),
        ("/s", true, vec![one], true),
        ("/s", true, vec![two], false),
        ("/", false, vec![], true),
        ("/", true, vec![file, folder, deep], false),
        ("/", true, vec![file, folder, deep, one], true),
    ] {
        assert_eq!(locks.allows(path.as_bytes(), is_deep, by(&came(&tokens)), 159), wanted, "{path}");
    }
    assert!(locks.allows(b"/", true, by(&none), 160), "all of them are over");
    assert_eq!(locks.at(b"/d/e/", 159).map(|held| held.token), Some(deep));
    assert_eq!([locks.at(b"/a/c", 159), locks.at(b"/d", 160)], [None; 2]);
    assert!(locks.knows(b"/d/e", &deep, 159) && !locks.knows(b"/a/c", &folder, 159));

    assert_eq!(locks.renew(b"/d/e", by(&came(&[deep])), 60, 159).map(|held| held.until), Some(219));
    assert!(locks.renew(b"/d", by(&none), 60, 159).is_none() && locks.renew(b"/d", by(&came(&[file])), 60, 159).is_none());
    assert_eq!(locks.renew(b"/a", by(&came(&[folder])), 60, 160), None, "it is over");

    let header = locks.at(b"/d", 200).unwrap().header();
    // Whoever has seen the token of somebody else can do nothing with it.
    let (stolen, header_of_it) = (came(&[deep]), [b"<opaquelocktoken:", &deep[..], b">"].concat());
    let thief = Caller { user: b"tono", tokens: &stolen };
    assert!(!locks.allows(b"/d", true, thief, 159) && locks.renew(b"/d", thief, 60, 159).is_none());
    assert!(!locks.leave(b"/d", b"tono", &header_of_it));
    assert!(!locks.leave(b"/d", b"maria", &file) && !locks.leave(b"/x", b"maria", &header));
    assert!(locks.leave(b"/d/e", b"maria", &header) && !locks.leave(b"/d/e", b"maria", &header));

    locks.moved(b"/s/t");
    assert_eq!(locks.at(b"/s/t", 159).map(|held| held.token), Some(one), "the one above stays");
    locks.moved(b"/a/");
    assert_eq!([locks.at(b"/a", 159), locks.at(b"/a/b.txt", 159)], [None; 2]);
}

#[test]
fn conditions_of_a_request() {
    // The file of the request has the tag "e1", `/b` has "e2", and only the token `t` is known.
    let holds = |value: &str| {
        let etag = |about: Option<&[u8]>| match about.map(|address| destination(address, HOST)) {
            None | Some(Ok(b"/a")) => Some(b"\"e1\"".to_vec()),
            Some(Ok(b"/b")) => Some(b"W/\"e2\"".to_vec()),
            _ => None,
        };
        conditions(Some(value.as_bytes())).map(|tokens| tokens.holds(etag, |_, token| token == b"t"))
    };
    for (value, wanted) in [
        // Explorer, Finder and LibreOffice send one token; cadaver and davfs2 name the file as well.
        ("(<opaquelocktoken:t>)", true),
        ("<https://files.example.org/a> (<opaquelocktoken:t>)", true),
        ("(<opaquelocktoken:u>)", false),
        ("(<DAV:no-lock>)", false),
        ("(Not <DAV:no-lock>)", true),
        ("(<opaquelocktoken:u>) (Not <DAV:no-lock>)", true),
        ("(<opaquelocktoken:t> [\"e1\"])", true),
        ("(<opaquelocktoken:t>[\"e2\"])", false),
        ("([\"e2\"])([W/\"e1\"])", true),
        ("(not [\"e1\"] <OpaqueLockToken:t>)", false),
        ("</b> ([\"e1\"])", false),
        ("</b> ([\"e1\"]) ([\"e2\"]) </c> ([\"e1\"])", true),
        ("</c> (Not [\"e1\"])", true),
        ("([\"a])b\"])", false),
        ("(<urn:uuid:181d4fae-7d8c-11d0-a765-00a0c91e6bf2> [\"I am an ETag\"]) ([\"I am another ETag\"])", false),
    ] {
        assert_eq!(holds(value), Ok(wanted), "{value}");
    }
    let many = "(<t>)".repeat(257);
    for wrong in [
        "",
        " ",
        "t",
        "()",
        "(",
        ")",
        "(<>)",
        "(<t)",
        "(<t>",
        "([e1])",
        "([\"e1\")",
        "([\"e1])",
        "(Not)",
        "(<t>) t",
        "</a>",
        "</a> </b> (<t>)",
        "(<t>) </a> (<t>)",
        "(<t>) </a>",
        "<> (<t>)",
        &many,
    ] {
        assert_eq!(holds(wrong), Err(Wrong::Request), "{wrong}");
    }
    assert!(conditions(None).unwrap().holds(|_| None, |_, _| false), "without the header nothing is asked");

    let tokens = conditions(Some(b"</a> (Not <opaquelocktoken:t> [\"e1\"]) (<urn:uuid:u>)")).unwrap();
    assert!(tokens.has(b"t") && tokens.has(b"<opaquelocktoken:t>") && tokens.has(b"urn:uuid:u"));
    assert!(!tokens.has(b"\"e1\"") && !tokens.has(b"u") && !tokens.has(b""));

    let mut random = Random(4918);
    let parts = ["(", ")", "<", ">", "[", "]", "\"", "W/", "Not", " ", "t", "<t>", "[\"e1\"]", "(<t>)", "</b>", "\u{e9}"];
    for _ in 0..50_000 {
        let value: String = (0..random.below(14)).map(|_| parts[random.below(parts.len())]).collect();
        let _ = holds(&value);
    }
}
