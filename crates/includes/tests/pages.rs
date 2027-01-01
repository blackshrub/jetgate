//! Pages as people write them for several servers, pages with mistakes, and pages that mean harm.

use includes::{Limits, Page, Step, Values};
use std::{
    fmt::Write as _,
    mem,
    time::{Duration, Instant},
};

/// A server with a few variables. A pattern fits a text that holds its letters, and is the variable `1` from then on.
#[derive(Default)]
struct Server {
    pattern: Option<Vec<u8>>,
}

impl Values for Server {
    fn get(&self, name: &str) -> Option<Vec<u8>> {
        let value = match name {
            "one" => "1",
            "empty" => "",
            "uri" | "DOCUMENT_URI" => "/shop/index.html",
            "visitor" => "<a href='x'>\"&",
            "trick" => "x' || '1' = '1",
            "1" => return self.pattern.clone(),
            _ => return None,
        };
        Some(value.into())
    }

    fn time(&self, format: &str, is_local: bool) -> Vec<u8> {
        format!("{format} {}", if is_local { "here" } else { "GMT" }).into()
    }

    fn is_match(&mut self, pattern: &[u8], text: &[u8]) -> Result<bool, &'static str> {
        if pattern == b"unknown" {
            return Err("nobody can tell");
        }
        self.pattern = Some(pattern.to_vec());
        let letters: Vec<u8> = pattern.iter().copied().filter(|sign| !b"^$\\".contains(sign)).collect();
        Ok(!letters.is_empty() && text.windows(letters.len()).any(|part| part == letters))
    }
}

/// What a page sends: `[...]` stands for what it includes, and `{!}` for a mistake.
fn send(text: &str, limits: Limits) -> String {
    let (mut page, mut server, mut sent) = (Page::new(text.as_bytes(), limits), Server::default(), String::new());
    while let Some(step) = page.next(&mut server) {
        match step {
            Step::Text(range) => sent.push_str(&text[range]),
            Step::Said(said) => sent.push_str(&String::from_utf8(said).unwrap()),
            Step::Include { target, is_file, stub, set, wait } => {
                let target = String::from_utf8(target).unwrap();
                write!(sent, "[{}{target}{}", if is_file { "file " } else { "" }, if wait { " wait" } else { "" }).unwrap();
                if let Some(name) = set {
                    write!(sent, " set {name}").unwrap();
                    page.set(&name, format!("<from {target}>").into()).unwrap();
                }
                if let Some(stub) = stub {
                    write!(sent, " or {}", String::from_utf8(stub).unwrap()).unwrap();
                }
                sent.push(']');
            }
            Step::Failed { .. } => sent.push_str("{!}"),
        }
    }
    sent
}

fn check(cases: &[(&str, &str)]) {
    for (page, expected) in cases {
        assert_eq!(send(page, Limits::default()), *expected, "{page}");
    }
}

/// The mistakes of a page: for the log, and for the visitor.
fn mistakes(text: &str) -> Vec<(&'static str, String)> {
    let (mut page, mut server, mut found) = (Page::new(text.as_bytes(), Limits::default()), Server::default(), Vec::new());
    while let Some(step) = page.next(&mut server) {
        if let Step::Failed { why, shown } = step {
            found.push((why, String::from_utf8(shown).unwrap()));
        }
    }
    found
}

#[test]
fn includes() {
    check(&[
        (r#"<p><!--#include virtual="/menu.html" --></p>"#, "<p>[/menu.html]</p>"),
        (r#"<!--# include virtual="/menu.html" wait="yes" -->"#, "[/menu.html wait]"),
        ("<!--#include file='footer.html'-->", "[file footer.html]"),
        ("<!--#INCLUDE Virtual = '/menu.html'\twait='No'-->", "[/menu.html]"),
        ("<!--#\n  include\r\n  virtual=\"/menu.html\"\n-->", "[/menu.html]"),
        (r#"<!--#include virtual="/news?page=$one&of=${one}0" -->"#, "[/news?page=1&of=10]"),
        (r#"<!--#include virtual="/a-->b.html" -->"#, "[/a-->b.html]"),
        (r#"<!--#include virtual="/a\"b\\c\d\$one$ ${one $" -->"#, r#"[/a"b\c\d$one$ ${one $]"#),
        ("<!--#include virtual='/m' set='menu' -->|<!--#echo var='menu' encoding='none' -->", "[/m wait set menu]|<from /m>"),
        // A quote that is forgotten costs one command, and not the rest of the page.
        (r#"<!--#include virtual="/a -->b <a href="c">d</a>"#, r#"{!}b <a href="c">d</a>"#),
    ]);
}

#[test]
fn everything_else_stays_as_it_is() {
    let same =
        ["", "<p>no commands</p>", "<!-- a comment --><!---->", "<!--#include virtual=\"/a\"", "a<!--#<!--#", "<!- -#echo var='one' -->"];
    check(&same.map(|page| (page, page)));
    check(&[("<<!--#echo var='one'-->>", "<1>"), ("<!--<!--#echo var='one'-->-->", "<!--1-->"), ("<!--### Header ###-->a", "{!}a")]);
}

#[test]
fn echo() {
    check(&[
        (r#"<!--#echo var="one" -->"#, "1"),
        (r#"<!--# echo var="visitor" -->"#, "&lt;a href=&#39;x&#39;&gt;&quot;&amp;"),
        (r#"<!--#echo encoding="none" var="visitor" -->"#, "<a href='x'>\"&"),
        (r#"<!--#echo var="visitor" encoding="URL" -->"#, "%3Ca%20href=%27x%27%3E%22&"),
        (r#"<!--#echo var="none" -->"#, "(none)"),
        (r#"<!--# echo var="none" default="No, $one" -->"#, "No, 1"),
        (r#"<!--# echo var="none" default="" -->|<!--#echo var="empty" default="a" -->"#, "|"),
        (r#"<!--#echo var="DATE_LOCAL" -->"#, "%A, %d-%b-%Y %H:%M:%S %Z here"),
        (r#"<!--#config timefmt="%H:%M" --><!--# echo var="date_gmt" -->"#, "%H:%M GMT"),
    ]);
}

#[test]
fn variables_of_the_page() {
    check(&[
        (r#"<!--#set var="a" value="x" -->|<!--#echo var="a" -->"#, "|x"),
        (r#"<!--# set var="Name" value="$one-${one}" --><!--# echo var="name" -->"#, "1-1"),
        (r#"<!--#set var="one" value="2" --><!--#echo var="one" --><!--#set var="one" value="$one$one" --><!--#echo var="one" -->"#, "222"),
        (r#"<!--#set var='a' value='say "it\'s"' --><!--#echo var="a" encoding="none"-->"#, "say \"it's\""),
        // What a value holds is never read as a command.
        (r#"<!--#set var="a" value="<!--#bad-->" --><!--#echo var="a" encoding="none" -->"#, "<!--#bad-->"),
    ]);

    let mut server = Server::default();
    let outer = br#"<!--#set var="a" value="Shop" --><!--#include virtual="/settings.html" --><!--#echo var="a" --><!--#echo var="b" -->"#;
    let mut outer = Page::new(outer, Limits::default());
    assert!(matches!(outer.next(&mut server), Some(Step::Include { .. })));
    let mut inner = Page::new(br#"<!--#set var="b" value="$a, blue" -->"#, Limits::default());
    inner.variables = mem::take(&mut outer.variables);
    assert_eq!(inner.next(&mut server), None);
    outer.variables = inner.variables;
    assert_eq!(outer.next(&mut server), Some(Step::Said(b"Shop".to_vec())));
    assert_eq!(outer.next(&mut server), Some(Step::Said(b"Shop, blue".to_vec())));
    assert_eq!(outer.next(&mut server), None);
}

#[test]
fn conditions() {
    let holds = [
        "$one",
        "${one}",
        "text",
        "$one = 1",
        "$one=1",
        "$one == 1",
        "$one!=2",
        "$none = ",
        "$none = ''",
        "$one = $one",
        "'$one' = '1'",
        r#"\"$one\" = \"1\""#,
        r"$uri = \/shop/index.html",
        "$uri = '/shop/index.html'",
        "$uri = /shop/",
        "$uri = /^/shop/index/",
        r"$uri = /\.html\$/",
        "$one = 1 || $none",
        "$none && $none || $one",
        "$one || $none && $none",
        "!$none",
        "!!$one",
        "! $one = 2",
        "($uri = /shop/) && ($one = 1)",
        "((($one)))",
        "$one = 1 && !($none || $empty)",
    ];
    let fails = [
        "$none",
        "$empty",
        "",
        "  ",
        "$one != 1",
        "$one = 1 && $none",
        "($one || $none) && $none",
        "!($one = 1)",
        "$uri != /shop/",
        "$uri = /",
        "$uri = /$one/",
        "$one = a (b) = c",
        "$one = 1)",
        "$trick = x",
        "'$trick' = 'x'",
    ];
    let broken = [
        "$one < 2",
        "$one = /shop",
        "($one",
        "$one)",
        "$one &&",
        "= 1",
        "$one =~ /1/",
        "v('one')",
        "%{one}",
        "$one = 'a",
        "$one = 'a' b",
        "$one -eq 1",
        "&&",
        "!",
        "()",
        "$one $one",
    ];
    for (conditions, expected) in [(&holds[..], "yes"), (&fails[..], "no"), (&broken[..], "{!}no")] {
        for condition in conditions {
            let page = format!("<!--#if expr=\"{condition}\" -->yes<!--#else-->no<!--#endif-->");
            assert_eq!(send(&page, Limits::default()), expected, "{condition}");
        }
    }
    for (condition, pattern) in [(r"$uri = /\.html$/", r"\.html$"), (r"$uri = /\.(a|b)\$/", r"\.(a|b)$"), ("($uri = /^/a/$one/)", "^/a/1")]
    {
        let page = format!("<!--# if expr=\"{condition}\" --><!--# endif --><!--# echo var=\"1\" encoding=\"none\" -->");
        assert_eq!(send(&page, Limits::default()), pattern, "{condition}");
    }
}

#[test]
fn parts() {
    check(&[
        ("1<!--#if expr='$none'-->2<!--#elif expr='$one'-->3<!--#else-->4<!--#endif-->5", "135"),
        ("<!--#if expr='$one'-->a<!--#if expr='$none'-->b<!--#else-->c<!--#endif-->d<!--#else-->e<!--#endif-->f", "acdf"),
        ("<!--#if expr='$none'-->a<!--#if expr='$one'-->b<!--#else-->c<!--#endif--><!--#bad--><!--#else-->d<!--#endif-->e", "de"),
        ("<!--#if expr='$one'-->a<!--#elif expr='('-->b<!--#elif expr='$one'-->c<!--#endif-->d", "ad"),
        // A condition with a mistake does not hold.
        ("<!--#if expr='$one -->a<!--#else-->b<!--#endif-->c", "{!}bc"),
        ("a<!--#endif-->b<!--#else-->c", "a{!}b{!}c"),
        ("<!--#if expr='$none'-->a<!--#else-->b<!--#else-->c<!--#elif expr='$one'-->d<!--#endif-->e", "b{!}{!}e"),
        ("<!--#if expr='$one'-->a", "a"),
    ]);
    let nested = |depth: usize| format!("{}a{}b", "<!--#if expr='$one'-->".repeat(depth), "<!--#else-->c<!--#endif-->".repeat(depth));
    assert_eq!(send(&nested(32), Limits::default()), "ab");
    assert_eq!(send(&nested(33), Limits::default()), "{!}b");
    let brackets = |depth: usize| format!("<!--#if expr='{}$one{}'-->a<!--#endif-->b", "(".repeat(depth), ")".repeat(depth));
    assert_eq!((send(&brackets(32), Limits::default()), send(&brackets(33), Limits::default())), ("ab".into(), "{!}b".into()));
}

#[test]
fn blocks() {
    check(&[
        (
            "a<!--# block name='x' --><b><!--#echo var='one'--></b><!--# endblock -->b<!--# include virtual='/y' stub='x' -->",
            "ab[/y or <b><!--#echo var='one'--></b>]",
        ),
        (
            "<!--#block name='x'-->1<!--#endblock--><!--#block name='x'-->2<!--#endblock--><!--#include virtual='/y' stub='x'-->",
            "[/y or 1]",
        ),
        ("<!--#if expr='$none'--><!--#block name='x'-->1<!--#endblock--><!--#endif--><!--#include virtual='/y' stub='x'-->", "{!}"),
        ("a<!--#block name='x'-->b<!--#block name='y'-->c", "a{!}b{!}c"),
    ]);
}

#[test]
fn mistakes_say_what_is_wrong() {
    for (command, expected) in [
        ("inclde virtual='/a'", "there is no such command"),
        ("", "there is no such command"),
        ("include virtual=/a", r#"the command cannot be read: an attribute is written as name="value""#),
        ("include virtual='/a' onerror='/b'", "the command has an attribute that it does not know"),
        ("include virtual='/a' virtual='/b'", "an attribute stands twice in the command"),
        ("include wait='yes'", r#""include" needs one address, "virtual" or "file""#),
        ("include virtual='/a' file='b'", r#""include" needs one address, "virtual" or "file""#),
        ("include virtual='$none'", r#"the address of "include" is empty"#),
        ("include virtual='/a' wait='1'", r#""wait" is "yes" or "no""#),
        ("include virtual='/a' stub='x'", r#""stub" names a block that does not stand before it"#),
        (
            "include virtual='/a' stub='x' set='part'",
            r#""include" cannot keep a part with "set" and show a block with "stub" together. Choose one"#,
        ),
        ("echo", "the command lacks an attribute"),
        ("echo var=''", "a variable needs a name"),
        ("echo var='one' encoding='base64'", r#""encoding" is "entity", "url" or "none""#),
        ("set var='a'", "the command lacks an attribute"),
        ("config", "the command lacks an attribute"),
        ("config sizefmt='kilo'", r#""sizefmt" is "bytes" or "abbrev""#),
        ("block name='x'", r#""block" has no "endblock""#),
        ("endblock", r#""endblock" has no "block""#),
        ("if", "the command lacks an attribute"),
        ("if expr='$uri = /a'", r#"the pattern has no "/" at its end, and a text that begins with "/" needs quotes"#),
        ("elif expr='$one'", r#"there is no "if" before the command"#),
        ("exec cmd='ls /var/www'", r#""exec" is refused: a page cannot start programs"#),
        ("printenv", r#""printenv" is refused: it would show every variable to visitors"#),
        ("fsize file='a'", r#""fsize" and "flastmod" are not supported"#),
    ] {
        let found: Vec<_> = mistakes(&format!("<!--#{command} -->")).into_iter().map(|(why, _)| why).collect();
        assert_eq!(found, [expected], "{command}");
    }
    check(&[("<!--#comment It's \"free\" text -->a<!--#comment text='b' -->", "a"), ("<!--#config sizefmt='abbrev'-->", "")]);

    let shown: Vec<_> =
        mistakes(r#"<!--#a--><!--#config errmsg="<a href=\"/\">\$5 $one</a>" --><!--#a--><!--#config errmsg="" --><!--#a-->"#);
    let shown: Vec<_> = shown.iter().map(|(_, shown)| shown.as_str()).collect();
    assert_eq!(shown, ["", r#"<a href="/">$5 $one</a>"#, ""]);
}

#[test]
fn a_page_cannot_ask_for_too_much() {
    let echo = "<!--#echo var='one'-->";
    let page = format!(
        "{echo}a{echo}b{echo}c{echo}d{echo}<!--#if expr='$one'-->e{echo}<!--#else-->f<!--#endif--><!--#block name='x'-->g<!--#endblock-->h"
    );
    assert_eq!(send(&page, Limits { commands: 3, ..Limits::default() }), "1a1b1c{!}dh");

    // 16 bytes that double each time: 64 KiB after twelve times, and no more.
    let doubled = |times| format!("<!--#set var='a' value='0123456789abcdef'-->{}", "<!--#set var='a' value='$a$a'-->".repeat(times));
    let sent = send(&format!("{}<!--#echo var='a'-->", doubled(20)), Limits::default());
    assert_eq!((sent.matches("{!}").count(), sent.len()), (8, 8 * 3 + 64 * 1024));
    // One MiB for all variables and their names: 15 of these.
    let many: String = (0..20).map(|n| format!("<!--#set var='b{n}' value='$a'-->")).collect();
    assert_eq!(send(&(doubled(12) + &many), Limits::default()), "{!}".repeat(6));
}

/// What a visitor sends can be the reason that nobody can tell. Then no part of the condition is sent, also not with `!=` or `else`.
#[test]
fn a_condition_that_nobody_can_decide_shows_nothing() {
    for condition in ["$one = /unknown/", "$one != /unknown/", "!($one = /unknown/)", "$none || $one != /unknown/"] {
        let page = format!("a<!--#if expr='{condition}'-->b<!--#elif expr='$one'-->c<!--#else-->d<!--#endif-->e");
        assert_eq!(send(&page, Limits::default()), "a{!}e", "{condition}");
    }
    // What does not count is not asked for.
    let page = "<!--#if expr='$one || $one != /unknown/'-->a<!--#endif--><!--#if expr='$none'-->b<!--#else-->c<!--#endif-->";
    assert_eq!(send(page, Limits::default()), "ac");
}

/// Seven signs of a page name a variable of 64 KiB twice.
#[test]
fn conditions_compare_only_so_much() {
    let long = format!("<!--#set var='a' value='{}'-->", "x".repeat(60_000));
    let all = |times: usize| format!("<!--#if expr='{}$a'-->yes<!--#else-->no<!--#endif-->", "$a=$a&&".repeat(times));
    assert_eq!(send(&(long.clone() + &all(100)), Limits::default()), "yes");

    let start = Instant::now();
    assert_eq!(send(&(long.clone() + &all(100_000)), Limits::default()), "{!}");
    // Shorter conditions count together, and so do those of a page that is included.
    assert_eq!(send(&(long.clone() + &all(50).repeat(5)), Limits::default()), "yesyes{!}{!}{!}");
    let (mut server, text) = (Server::default(), long + &all(100));
    let mut outer = Page::new(text.as_bytes(), Limits::default());
    while outer.next(&mut server).is_some() {}
    let text = all(100);
    let mut inner = Page::new(text.as_bytes(), Limits::default());
    inner.variables = mem::take(&mut outer.variables);
    assert!(matches!(inner.next(&mut server), Some(Step::Failed { why, .. }) if why.contains("more than 16 MB")));
    assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
}

/// The same numbers for the same seed.
struct Random(u64);

impl Random {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }

    fn pick<'a>(&mut self, list: &[&'a str]) -> &'a str {
        list[self.below(list.len())]
    }
}

const PIECES: [&str; 42] = [
    "<!--#",
    "<!--#",
    "<!--# ",
    "-->",
    "-->",
    " -->",
    "--",
    ">",
    "<",
    "\"",
    "'",
    "\\",
    "=",
    " ",
    "\n",
    "#",
    "text",
    "\u{e9}",
    "\0",
    "$",
    "${",
    "}",
    "$one",
    "include ",
    "echo ",
    "set ",
    "config ",
    "comment ",
    "exec ",
    "virtual=\"/a\" ",
    "file='b' ",
    "var=\"a\" ",
    "value=\"$a$a\" ",
    "value='b' ",
    "set='c' ",
    "errmsg='e' ",
    "timefmt='%H' ",
    "encoding=\"none\" ",
    "default='$one' ",
    "wait='yes' ",
    "stub='a' ",
    "endblock",
];
const LEAVING_OUT: [&str; 22] = [
    "if ",
    "elif ",
    "else",
    "endif",
    "block ",
    "endblock",
    "name=\"a\" ",
    "expr=\"$one\" ",
    "expr='$none' ",
    "expr='",
    "(",
    ")",
    "!",
    "&&",
    "||",
    "/",
    " = ",
    "<!--#if expr='$none'-->",
    "<!--#endif-->",
    "<!--#else-->",
    "<!--#block name='a'-->",
    "<!--#endblock-->",
];

#[test]
fn torn_pages_lose_nothing_but_commands() {
    for seed in 1..=60_000 {
        let mut random = Random::new(seed);
        let is_whole = random.below(2) == 0;
        let length = random.below(40);
        let pick = |_| if is_whole || random.below(3) > 0 { random.pick(&PIECES) } else { random.pick(&LEAVING_OUT) };
        let text: String = (0..length).map(pick).collect();
        let (mut page, mut server, mut at) = (Page::new(text.as_bytes(), Limits::default()), Server::default(), 0);
        for steps in 0.. {
            assert!(steps <= text.len(), "seed {seed}: {text:?}");
            let step = page.next(&mut server);
            let range = match &step {
                Some(Step::Text(range)) => range.clone(),
                Some(_) => continue,
                None => text.len()..text.len(),
            };
            assert!(at <= range.start && range.start <= range.end, "seed {seed}: {text:?}");
            if is_whole {
                let (between, sent) = (&text[at..range.start], &text[range.clone()]);
                assert!(between.is_empty() || between.starts_with("<!--#") && between.ends_with("-->"), "seed {seed}: {text:?}");
                let has_command = sent.find("<!--#").is_some_and(|open| text[range.start + open + 5..].contains("-->"));
                assert!(!has_command, "seed {seed}: {text:?}");
            }
            at = range.end;
            if step.is_none() {
                break;
            }
        }
    }
}

const TEXTS: [&str; 11] = ["text ", "<b>", "<!-- note -->", "--> ", "\u{e9}", "\"'", "$one", "\\", " # ", "<!-", "\n"];
const SILENT: [&str; 4] = [
    "<!--#set var='x' value='$x-->$one'-->",
    "<!--#comment it's -->",
    "<!--# config timefmt=\"%H\" -->",
    "<!--# block name=\"b\" -->$one<!--#if expr='$one'-->x<!--#endif--><!--# endblock -->",
];
const TRUE: [&str; 6] = ["$one", "$one = 1", "!$none", "'$one' != '2' && ($none || $one)", "$uri = /shop/", "$one = 1 || $none"];
const FALSE: [&str; 6] = ["$none", "$one = 2", "!$one", "$uri = /blog/ || $none", "($none)", "$one && $none"];

/// Writes a random page, and beside it what has to be sent.
fn write(random: &mut Random, depth: usize, counts: bool, page: &mut String, expected: &mut String) {
    for _ in 0..random.below(6) {
        match random.below(if depth == 0 { 4 } else { 5 }) {
            0 | 1 => {
                let text = random.pick(&TEXTS);
                page.push_str(text);
                expected.push_str(if counts { text } else { "" });
            }
            2 => {
                page.push_str("<!--#echo var=\"one\" -->");
                expected.push_str(if counts { "1" } else { "" });
            }
            3 => page.push_str(random.pick(&SILENT)),
            _ => {
                let (mut is_decided, mut word) = (false, "if");
                for _ in 0..=random.below(3) {
                    let holds = random.below(2) == 0;
                    write!(page, "<!--#{word} expr=\"{}\" -->", random.pick(if holds { &TRUE } else { &FALSE })).unwrap();
                    write(random, depth - 1, counts && holds && !is_decided, page, expected);
                    is_decided |= holds;
                    word = "elif";
                }
                if random.below(2) == 0 {
                    page.push_str("<!--#else-->");
                    write(random, depth - 1, counts && !is_decided, page, expected);
                }
                page.push_str("<!--# endif -->");
            }
        }
    }
}

#[test]
fn random_pages_send_what_they_should() {
    for seed in 1..=10_000 {
        let (mut page, mut expected) = (String::new(), String::new());
        write(&mut Random::new(seed), 5, true, &mut page, &mut expected);
        assert_eq!(send(&page, Limits { commands: usize::MAX, ..Limits::default() }), expected, "seed {seed}: {page:?}");
    }
}

/// Pages of a megabyte that make a careless reader start again and again.
#[test]
fn the_time_grows_with_the_length_only() {
    let units = [
        "<!--#",
        "<",
        "#",
        "-->",
        "<!--#-->",
        "<!--#a b=\"",
        "<!--#a b=\"-->",
        "<!--#a b='--><!--#a b=\"-->",
        "<!--#a\" b=\"-->",
        " b=\"--><!--#a\"",
        "<!--#a b='\"--><!--#a b=\"'-->",
        "<!--#if expr=\"$a\"-->",
        "<!--#if expr='!$a'-->",
        "<!--#endif-->",
        "<!--#else-->",
        "<!--#block name='a'-->",
        "<!--#endblock-->",
        "<!--#block name='a'--><!--#endblock-->",
        "<!--#include virtual='/a'-->",
        "<!--#comment \"-->",
        "<!--#set var='a' value='$a$a'-->",
        "<!--#echo var='a'-->",
        "<!--#a b=\"\\\"-->",
    ];
    let long = [
        ("", "<!--#", "-->"),
        ("<!--#a b=\"--><!--#a\"", " b=\"--><!--#a\"", ""),
        ("<!--#if expr='", "(", "'-->"),
        ("<!--#if expr='", "!", "1'-->"),
        ("<!--#if expr='$a = ", "/ ", "'-->"),
        ("<!--#if expr='$a = /", "/ ", "x/'-->"),
        ("<!--#if expr='1", "&& $a ", "'-->"),
        ("<!--#if expr='1", " || 1", "'-->"),
        ("<!--#if expr='", "\\\"", "'-->"),
        ("<!--#set var='a' value='", "$a", "'-->"),
        ("<!--#set var='a' value='", "${", "'-->"),
        ("<!--#echo ", "a='b' ", "-->"),
        ("<!--#echo var='", "\\'", "'-->"),
        ("<!--#", " ", "-->"),
        ("<!--#", "if", "-->"),
    ];
    let mut slowest = (Duration::ZERO, String::new());
    for (start, unit, end) in units.iter().map(|unit| ("", *unit, "")).chain(long) {
        let text = format!("{start}{}{end}", unit.repeat(1_000_000 / unit.len()));
        for commands in [1000, usize::MAX] {
            let (mut page, mut server) = (Page::new(text.as_bytes(), Limits { commands, ..Limits::default() }), Server::default());
            let begin = Instant::now();
            while page.next(&mut server).is_some() {}
            let time = begin.elapsed();
            assert!(time < Duration::from_secs(1), "{start}{unit}...{end}: {time:?}");
            slowest = slowest.max((time, format!("{start}{unit}...{end} with {commands} commands")));
        }
    }
    println!("slowest: {slowest:?}");
}
