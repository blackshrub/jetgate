//! What the files say that Apache comes with on Debian, Ubuntu, Red Hat, Fedora and Alpine. Nearly everybody has these lines and has never
//! thought about them, so a site does not wait for them. What is different without them is said once.
use super::{Sites, is_in, last, values};
use crate::tree::Line;
use plain::named;
use std::path::Path;

/// How the lists of folders look.
const LOOKS: &str = " indexoptions addicon addiconbytype addiconbyencoding defaulticon adddescription indexstylesheet indexorderdefault \
    indexheadinsert indexignorereset ";
const LANGUAGES: &str = " addlanguage languagepriority forcelanguagepriority defaultlanguage removelanguage ";
/// Names that the systems leave out of these lists: copies of editors, folders of old version controls, and the texts around a list.
const LEFT_OUT: &str = " .??* *~ *# header* readme* header.html readme.html rcs cvs *,v *,t . .. ";
/// Values of `SSLOptions` that only give something to a script, or save time.
const FOR_SCRIPTS: &str = " stdenvvars exportcertdata legacydnstringformat optrenegotiate ";
const TEXTS: &str = " html htm txt text css js mjs json xml svg csv md php shtml xhtml rss atom ";

/// Whether this is the page of Apache about itself, for clients that only a name describes.
pub(super) fn is_own_page(section: &Line) -> bool {
    let is_one = |line: &Line| line.name() == "sethandler" && is_in(" server-status server-info ", &values(line).to_ascii_lowercase());
    section.block.iter().flatten().any(is_one) && names_hosts(section)
}

/// Whether the names of clients say who gets in. Nobody can translate that, so such a page stays closed.
fn names_hosts(section: &Line) -> bool {
    let is_one = |line: &Line| {
        line.name() == "require"
            && is_in(" host forward-dns ", &line.words.get(1).map_or_else(String::new, |word| word.text.to_ascii_lowercase()))
    };
    section.block.iter().flatten().any(|line| is_one(line) || names_hosts(line))
}

/// A path as Apache compares it: without `//`, `.` and `..`. It looks at no link for that.
pub(in crate::apache) fn clean(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => _ = parts.pop(),
            part => parts.push(part),
        }
    }
    let end = if path.ends_with('/') && !parts.is_empty() { "/" } else { "" };
    format!("/{}{end}", parts.join("/"))
}

/// The signs that stand for other ones in the name of a folder.
pub(in crate::apache) const WILD: [char; 3] = ['*', '?', '['];

/// The name of a folder with these signs as a pattern for its path.
pub(in crate::apache) fn as_pattern(wild: &str) -> Option<String> {
    let mut out = "^".to_owned();
    let mut signs = wild.trim_end_matches('/').chars();
    while let Some(sign) = signs.next() {
        match sign {
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '[' => {
                let (inner, rest) = signs.as_str().split_once(']')?;
                let names = inner.trim_start_matches(['!', '^']);
                let is_plain = names.chars().all(|sign| sign.is_ascii_alphanumeric() || matches!(sign, '-' | '_'));
                if names.is_empty() || !is_plain || names.starts_with('-') || names.ends_with('-') || inner.len() > names.len() + 1 {
                    return None;
                }
                // No such sign ever stands for a slash.
                out.push_str(&if inner == names { format!("[{names}]") } else { format!("[^{names}/]") });
                signs = rest.chars();
            }
            '\\' => return None,
            '.' | '+' | '(' | ')' | '{' | '}' | '|' | '^' | '$' => out.extend(['\\', sign]),
            _ => out.push(sign),
        }
    }
    Some(out + "/")
}

/// Whether a line in here names a folder that begins like this, or one around it.
fn names(lines: &[Line], start: &str, base: &str) -> bool {
    let is_near = |text: &str| {
        let path = clean(&if text.starts_with('/') { text.to_owned() } else { format!("{base}/{text}") });
        // What follows such a sign is different for each address.
        match path.split_once(['%', '$', '*']) {
            Some((path, _)) => path.contains(start) || start.starts_with(path),
            None => path.contains(start) || Path::new(start).starts_with(&path),
        }
    };
    lines.iter().any(|line| {
        let is_one =
            is_in(" serverroot documentroot virtualdocumentroot virtualscriptalias alias aliasmatch scriptalias userdir ", line.name());
        // The first word of an alias is an address.
        let first = if line.words.len() == 3 && line.name().contains("alias") { 2 } else { 1 };
        is_one && line.words.iter().skip(first).any(|word| is_near(&word.text))
            || names(line.block.as_deref().unwrap_or_default(), start, base)
    })
}

impl<'a> Sites<'a> {
    /// Whether no site has its files below a folder like `/home/*/public_html`, which Red Hat brings for the pages of its users.
    pub(super) fn is_apart(&self, wild: &str) -> bool {
        let base = last(self.main, "serverroot").map_or("", |root| &*root.text);
        wild.find(WILD).is_some_and(|end| !names(self.main, &wild[..end], base))
    }

    /// Says what a line of these does here. `false` if it is none, or if it does more than usual.
    pub(super) fn usual(&mut self, line: &'a Line) -> bool {
        let words = || line.words[1..].iter().map(|word| word.text.to_ascii_lowercase());
        let text = match line.name() {
            name if is_in(LOOKS, name) => {
                "jetgate draws the lists of folders in its own way, without the lines about their icons and columns".to_owned()
            }
            "headername" | "readmename" => "a list of a folder comes without the texts from HEADER and README around it".to_owned(),
            "indexignore" => {
                let more: Vec<_> = words().filter(|name| !is_in(LEFT_OUT, name)).collect();
                if !more.is_empty() {
                    let text = format!("the lists of folders would show what this line hides: {}", more.join(" "));
                    let fix = "Refuse these files, then no list shows them: <Files \"NAME\"> with Require all denied. Take the names out of this line";
                    self.once(line.at(), text, Some(fix));
                    return true;
                }
                "a list of a folder shows every file that visitors may open, apart from those that begin with a dot".to_owned()
            }
            name if is_in(LANGUAGES, name) => {
                "jetgate does not say in which language a file is, and does not choose one by the language of the visitor".to_owned()
            }
            // The first word is the charset. One that is missing is a slip in the files of Alpine.
            "addcharset" if !words().skip(1).any(|ending| is_in(TEXTS, ending.trim_start_matches('.'))) => {
                "jetgate says the charset of a whole site or folder (AddDefaultCharset), and not that of single endings".to_owned()
            }
            "removetype" => {
                format!("files that end in {} keep the type that jetgate knows for them", words().collect::<Vec<_>>().join(" "))
            }
            "addhandler" if words().next().as_deref() == Some("type-map") => {
                "a file with a list of languages (.var) is sent as it is, and chooses no other file".to_owned()
            }
            "scriptalias" => {
                let Some(folder) = line.words.get(2) else { return false };
                let is_empty =
                    named::list(Path::new(&folder.text)).map_or_else(|e| e.kind() == std::io::ErrorKind::NotFound, |all| all.is_empty());
                if !is_empty {
                    return false;
                }
                format!("there is no program in {}, so nothing is missing without this line", folder.text)
            }
            "ssloptions" if words().all(|word| is_in(FOR_SCRIPTS, word.trim_start_matches(['+', '-']))) => {
                "scripts get HTTPS, and none of the other values about TLS that begin with SSL_".to_owned()
            }
            _ => return false,
        };
        if self.is_new(&text) {
            self.note(line.at(), text);
        }
        true
    }
}
