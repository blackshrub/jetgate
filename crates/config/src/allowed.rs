//! The exceptions of the firewall in the file beside a configuration: `jetgate allow` writes them, and people can.
use crate::{
    model::Config,
    tree::{self, Fix, Line, Problem, Sources, Word},
};
use plain::named;
use std::{fmt::Write, path::Path};

/// How the file is called, whatever server the configuration beside it was written for.
pub const FILE: &str = "allowed.rules";

/// What the file begins with.
pub const HEAD: &str = "\
# What the firewall lets through although a rule finds something in it. \"jetgate allow\" writes here, and so can you.
# In each line: the site and the address, the number of the rule, and the part of the request. A * stands for any text, and %3B for the
# sign with this number, as in an address.
# Take a line out and say \"jetgate reload\", and the rule holds there again.
";

/// The parts of a request that rules look at. The names are theirs.
const PARTS: [&str; 22] = [
    "ARGS",
    "ARGS_GET",
    "ARGS_GET_NAMES",
    "ARGS_NAMES",
    "ARGS_POST",
    "ARGS_POST_NAMES",
    "FILES",
    "FILES_NAMES",
    "MULTIPART_PART_HEADERS",
    "PATH_INFO",
    "QUERY_STRING",
    "REQUEST_BASENAME",
    "REQUEST_BODY",
    "REQUEST_COOKIES",
    "REQUEST_COOKIES_NAMES",
    "REQUEST_FILENAME",
    "REQUEST_HEADERS",
    "REQUEST_HEADERS_NAMES",
    "REQUEST_LINE",
    "REQUEST_URI",
    "REQUEST_URI_RAW",
    "XML",
];

/// One line of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    /// The names of the site. None: it holds for every site.
    pub names: Vec<String>,
    /// None: every address.
    pub path: Option<String>,
    pub rule: u32,
    /// The part of the request, as `ARGS:comment`. None: the rule looks at nothing there.
    pub part: Option<String>,
}

/// Reads the file in this folder, if it is there.
pub(crate) fn read(sources: &mut Sources, folder: &Path) -> Result<Vec<Allowed>, Vec<Problem>> {
    let path = folder.join(FILE);
    if !named::exists(&path) {
        return Ok(Vec::new());
    }
    let number = sources.read(&path).map_err(|why| vec![crate::load::cannot_read(Default::default(), &path, why)])?;
    let (mut all, mut problems) = (Vec::new(), Vec::new());
    for line in tree::parse(sources, number).map_err(|problem| vec![problem])? {
        match one(&line) {
            Ok(allowed) => all.push(allowed),
            Err(problem) => problems.push(problem),
        }
    }
    if problems.is_empty() { Ok(all) } else { Err(problems) }
}

fn one(line: &Line) -> Result<Allowed, Problem> {
    let example = || Fix::Line("shop.example.com/comment 942100 ARGS:comment".to_owned());
    let (place, rule, part) = match (&line.words[..], &line.block) {
        ([place, rule], None) => (place, rule, None),
        ([place, rule, part], None) => (place, rule, Some(part)),
        _ => {
            let text = "a line here has a site with its address, the number of a rule, and a part of the request";
            return Err(Problem::new(line.at(), text.to_owned(), example()));
        }
    };
    let (site, path) = place.text.find('/').map_or((&*place.text, None), |at| (&place.text[..at], Some(&place.text[at..])));
    if site.is_empty() {
        let text = format!("\"{}\" does not say for which site", place.text);
        return Err(Problem::new(place.at, text, Fix::Here(format!("shop.example.com{}", place.text))));
    }
    let number = rule.text.parse().ok().filter(|&number| number > 0);
    let number = number.ok_or_else(|| Problem::new(rule.at, format!("\"{}\" is not the number of a rule", rule.text), example()))?;
    Ok(Allowed {
        names: if site == "*" { Vec::new() } else { vec![site.to_owned()] },
        path: path.filter(|path| *path != "/*").map(str::to_owned),
        rule: number,
        part: part.map(part_of).transpose()?,
    })
}

fn part_of(word: &Word) -> Result<String, Problem> {
    let (kind, name) = word.text.split_once(':').map_or((&*word.text, None), |(kind, name)| (kind, Some(name)));
    if PARTS.contains(&kind) && name != Some("") {
        return Ok(word.text.clone());
    }
    let text = format!("\"{}\" is not a part of a request that a rule looks at", word.text);
    // Whoever writes only the name of a field means a field of a form.
    let is_name = kind.bytes().any(|c| c.is_ascii_lowercase());
    let fix = if is_name && name.is_none() {
        Fix::Here(format!("ARGS:{kind}"))
    } else {
        Fix::Do(
            "Fields of a form or of the address are ARGS:NAME, cookies REQUEST_COOKIES:NAME, and lines of the head REQUEST_HEADERS:NAME."
                .to_owned(),
        )
    };
    Err(Problem::new(word.at, text, fix))
}

/// Gives the exceptions to all rules of a configuration. One name of a site stands for all that it has.
pub(crate) fn give(config: &mut Config, mut all: Vec<Allowed>) {
    for one in &mut all {
        let Some(name) = one.names.first() else { continue };
        if let Some(site) = config.sites.iter().find(|site| site.names.iter().any(|known| known.eq_ignore_ascii_case(name))) {
            one.names.clone_from(&site.names);
        }
    }
    config.rules.iter_mut().for_each(|set| set.allowed.clone_from(&all));
}

/// The name of a site, or the path of an address without its escapes, as it stands in a line. A visitor has chosen it, so a sign that
/// means something in the file, or that nobody sees, is written with its number. A * would let more through than the line shows.
pub fn exact(text: &[u8]) -> String {
    let is_open = |c: char| {
        !c.is_whitespace()
            && !c.is_control()
            && !matches!(c, '"' | '\'' | '\\' | '{' | '}' | ';' | ',' | '#' | '*' | '%' | '\u{61c}' | '\u{feff}')
            && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
    };
    let mut out = String::with_capacity(text.len());
    let numbers = |out: &mut String, bytes: &[u8]| bytes.iter().for_each(|byte| _ = write!(out, "%{byte:02X}"));
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            if is_open(c) { out.push(c) } else { numbers(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes()) }
        }
        numbers(&mut out, chunk.invalid());
    }
    out
}

/// A part of a request as it stands in a line. Numbers that count the fields of a form become a *, so that the next one passes too.
pub fn part(name: &str) -> String {
    let Some((kind, name)) = name.split_once(':') else { return exact(name.as_bytes()) };
    let (mut out, mut rest) = (format!("{kind}:"), name);
    while let Some(at) = rest.find(['[', '.', '_']) {
        let sign = &rest[at..=at];
        let before = &rest[..at + 1];
        let digits = rest[at + 1..].bytes().take_while(u8::is_ascii_digit).count();
        let behind = &rest[at + 1 + digits..];
        let ends = if sign == "[" { behind.starts_with(']') } else { behind.is_empty() || behind.starts_with(['.', '[']) };
        // In JSON "array_3" is the fourth in a list, and a name such as "line_2" may stay as it is.
        let counts = digits > 0 && ends && (sign != "_" || before.ends_with("array_"));
        out.push_str(&exact(before.as_bytes()));
        if counts {
            out.push('*');
        }
        rest = if counts { behind } else { &rest[at + 1..] };
    }
    out + &exact(rest.as_bytes())
}

/// Writes these exceptions as rules, which have to stand before those that they speak about. `first` is the number of the first one.
pub fn rules(all: &[Allowed], first: u32) -> String {
    let mut out = String::new();
    for (number, one) in (first..).zip(all) {
        let control = match &one.part {
            Some(part) => {
                let part = part.split_once(':').map_or_else(|| part.clone(), |(kind, name)| format!("{kind}:/^{}$/", pattern(name)));
                format!("ctl:ruleRemoveTargetById={};{part}", one.rule)
            }
            None => format!("ctl:ruleRemoveById={}", one.rule),
        };
        let mut tests = Vec::new();
        if let Some(path) = &one.path {
            tests.push(format!("SecRule REQUEST_FILENAME \"@rx ^{}$\"", pattern(path)));
        }
        if !one.names.is_empty() {
            let names: Vec<_> = one.names.iter().map(|name| pattern(name)).collect();
            tests.push(format!("SecRule SERVER_NAME \"@rx (?i)^(?:{})$\"", names.join("|")));
        }
        let head = format!("id:{number},phase:1,pass,nolog,noauditlog,t:none");
        _ = match &tests[..] {
            [] => writeln!(out, "SecAction \"{head},{control}\""),
            [test] => writeln!(out, "{test} \"{head},{control}\""),
            // What the first line of a chain does, it does even if the second one does not fit.
            [test, second, ..] => writeln!(out, "{test} \"{head},chain\"\n{second} \"t:none,{control}\""),
        };
    }
    out
}

/// A pattern for this text, in which a * stands for anything and %3B for the sign with this number. Every other sign can only mean itself,
/// whoever has chosen it.
fn pattern(text: &str) -> String {
    let (mut out, mut rest) = (String::new(), text.as_bytes());
    while let [c, behind @ ..] = rest {
        let number = match rest {
            [b'%', high, low, ..] => char::from(*high).to_digit(16).zip(char::from(*low).to_digit(16)),
            _ => None,
        };
        rest = if number.is_some() { &behind[2..] } else { behind };
        match (c, number) {
            (_, Some((high, low))) => _ = write!(out, "\\x{high:x}{low:x}"),
            (b'*', None) => out.push_str(".*"),
            (c, None) if c.is_ascii_alphanumeric() => out.push((*c).into()),
            (c, None) => _ = write!(out, "\\x{c:02x}"),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_text(text: &str) -> Result<Vec<Allowed>, String> {
        let mut sources = Sources::default();
        let number = sources.add(Path::new(FILE), text.to_owned());
        tree::parse(&sources, number)
            .map_err(|problem| problem.text)?
            .iter()
            .map(|line| one(line).map_err(|problem| problem.text))
            .collect()
    }

    #[test]
    fn a_line_says_where_which_rule_and_what() {
        let one = |line: &str| read_text(line).unwrap().remove(0);
        let wanted = Allowed {
            names: vec!["shop.example.com".to_owned()],
            path: Some("/comment".to_owned()),
            rule: 942_100,
            part: Some("ARGS:comment".to_owned()),
        };
        assert_eq!(one("shop.example.com/comment 942100 ARGS:comment # Refusal 12"), wanted);
        assert_eq!(one("*/x* 7"), Allowed { names: vec![], path: Some("/x*".to_owned()), rule: 7, part: None });
        for line in ["shop.example.com 7", "shop.example.com/* 7"] {
            assert_eq!(one(line), Allowed { names: vec!["shop.example.com".to_owned()], path: None, rule: 7, part: None });
        }
        assert_eq!(read_text(HEAD), Ok(vec![]));
        for line in
            ["/comment 7", "a.test x", "a.test 0", "a.test", "a.test 7 comment", "a.test 7 TX:score", "a.test 7 ARGS:", "a.test 7 ARGS:a b"]
        {
            assert!(read_text(line).is_err(), "{line}");
        }
    }

    #[test]
    fn a_line_that_is_written_is_read_as_it_was_meant() {
        for (name, wanted) in [
            ("ARGS:comment", "ARGS:comment"),
            ("ARGS:items[12][title]", "ARGS:items[*][title]"),
            ("ARGS:json.lines.array_3.text", "ARGS:json.lines.array_*.text"),
            ("ARGS:a.0", "ARGS:a.*"),
            ("ARGS:line_2", "ARGS:line_2"),
            ("ARGS:field-7", "ARGS:field-7"),
            ("ARGS:x\" \"id:1;y", "ARGS:x%22%20%22id:1%3By"),
            ("ARGS:;", "ARGS:%3B"),
            ("ARGS:*", "ARGS:%2A"),
            ("ARGS:50%3b[3]", "ARGS:50%253b[*]"),
            ("REQUEST_FILENAME", "REQUEST_FILENAME"),
        ] {
            assert_eq!(part(name), wanted);
            let line = format!("a.test{} 942100 {wanted}", exact("/a b/c;d\u{202e}/m\u{fc}ller".as_bytes()));
            let read = read_text(&line).unwrap().remove(0);
            assert_eq!((read.path.as_deref(), read.part.as_deref()), (Some("/a%20b/c%3Bd%E2%80%AE/m\u{fc}ller"), Some(wanted)));
        }
    }

    #[test]
    fn nothing_in_a_line_gets_out_of_its_pattern() {
        let one = Allowed {
            names: vec!["a.test".to_owned(), "b.test".to_owned()],
            path: Some("/x\",deny".to_owned()),
            rule: 7,
            part: Some("ARGS:a*[b]/;\"".to_owned()),
        };
        let wanted = "SecRule REQUEST_FILENAME \"@rx ^\\x2fx\\x22\\x2cdeny$\" \"id:5,phase:1,pass,nolog,noauditlog,t:none,chain\"\n\
                      SecRule SERVER_NAME \"@rx (?i)^(?:a\\x2etest|b\\x2etest)$\" \"t:none,\
                      ctl:ruleRemoveTargetById=7;ARGS:/^a.*\\x5bb\\x5d\\x2f\\x3b\\x22$/\"\n";
        assert_eq!(rules(&[one], 5), wanted);
        assert_eq!(exact(b"/*\xff%2a\n"), "/%2A%FF%252a%0A");
        assert_eq!([pattern(&exact(b"/*\xff%2a\n")), pattern("100%/%f*")], [r"\x2f\x2a\xff\x252a\x0a", r"100\x25\x2f\x25f.*"]);
        let whole = Allowed { names: vec![], path: None, rule: 7, part: None };
        assert_eq!(rules(&[whole], 5), "SecAction \"id:5,phase:1,pass,nolog,noauditlog,t:none,ctl:ruleRemoveById=7\"\n");
    }
}
