//! The files `.htaccess`. Apache looks for them with every request. Here they are read once, with the rest of the configuration.
use super::sites::usual;
use super::{Reader, parse, sites};
use crate::pattern::Pattern;
use crate::tree::{At, Line, Problem, Word};
use plain::named::{From, Kind};
use std::{
    collections::HashSet,
    io::ErrorKind::{NotADirectory, NotFound},
    path::{Path, PathBuf},
};

// Names of lines that the reader makes itself. The space in them keeps them apart from the lines of Apache.
/// The lines of one file. The second word is its folder.
pub(super) const FILE: &str = "access file";
/// The files of the main server, which has no block of its own.
pub(super) const MAIN: &str = "main server";
/// A line that Apache does not take in such a file.
pub(super) const REFUSED: &str = "refused line";
/// The page that WordPress wants for everything that is no file.
pub(super) const FRONT: &str = "front page";
/// What the search left out, in words.
pub(super) const ENDED: &str = "search end";

/// The most folders below one `DocumentRoot` or `Alias` that are searched.
const MOST: usize = 20_000;

/// The word of `AllowOverride` that a line needs.
const KINDS: [(&str, &str); 5] = [
    (
        "AuthConfig",
        " authtype authname authuserfile authgroupfile authbasicprovider authbasicauthoritative authbasicfake authmerging cgipassauth \
         require requireall requireany requirenone satisfy sslrequire sslrequiressl ",
    ),
    ("Limit", " order allow deny "),
    ("Options", " options xbithack ssloptions php_value php_flag "),
    (
        "Indexes",
        " directoryindex directoryindexredirect expiresactive expiresdefault expiresbytype fallbackresource indexoptions indexignore \
         indexignorereset indexorderdefault indexstylesheet headername readmename adddescription addicon addiconbytype addiconbyencoding \
         addalt addaltbytype addaltbyencoding defaulticon ",
    ),
    (
        "FileInfo",
        " errordocument redirect redirectmatch redirectpermanent redirecttemp header requestheader addtype adddefaultcharset \
         addoutputfilterbytype addoutputfilter setoutputfilter addinputfilter setinputfilter setenv setenvif setenvifnocase browsermatch \
         browsermatchnocase unsetenv passenv sethandler addhandler removehandler removetype addcharset addencoding addlanguage \
         defaultlanguage forcetype fileetag acceptpathinfo directoryslash rewriteengine rewritebase rewritecond rewriterule \
         rewriteoptions ",
    ),
];

/// Each word of `AllowOverride` is enough for these.
const ANY: &str = " files filesmatch limit limitexcept limitrequestbody limitxmlrequestbody if elseif else ifmodule ifdefine ifversion \
    serversignature ";

/// The reader would follow these, and Apache never takes them here.
const NEVER: &str = " include includeoptional define undefine loadmodule serverroot ";

fn kind(name: &str) -> Option<&'static str> {
    let name = format!(" {name} ");
    KINDS.iter().find(|(_, names)| names.contains(&name)).map(|(kind, _)| *kind)
}

/// Why Apache refuses a line with this name, and what to do about it.
pub(super) fn refusal(name: &str) -> (String, String) {
    let is_any = ANY.contains(&format!(" {name} "));
    match kind(name).or(is_any.then_some("All")) {
        Some(kind) => (
            format!(
                "needs \"AllowOverride {kind}\" to count here, and without it Apache answers every request for this folder with an error"
            ),
            format!("Add {kind} to the line AllowOverride in the <Directory> section of this folder, or delete the line here"),
        ),
        None => (
            "may not stand in a file like this, and Apache answers every request for this folder with an error".to_owned(),
            "Write it into the configuration of the site, or delete the line here".to_owned(),
        ),
    }
}

/// A line `AllowOverride` or `AllowOverrideList`, with the folder of its section.
struct Rule {
    /// The folder, or what stands before the first `*` of its name.
    folder: PathBuf,
    wild: Option<Pattern>,
    depth: usize,
    is_list: bool,
    /// In small letters and without `none`.
    words: Vec<String>,
}

impl Rule {
    fn holds(&self, folder: &Path) -> bool {
        let fits = |wild: &Pattern| wild.is_match(format!("{}/", folder.display()).as_bytes());
        self.wild.as_ref().map_or_else(|| folder.starts_with(&self.folder), fits)
    }

    fn is_open(&self) -> bool {
        self.words.iter().any(|word| !word.starts_with("nonfatal"))
    }
}

/// What the files of a folder may hold.
struct Allowed<'r> {
    kinds: &'r [String],
    names: &'r [String],
}

impl<'r> Allowed<'r> {
    /// The rule of the nearest folder counts. Without one nothing is allowed.
    fn at(rules: &'r [Rule], folder: &str) -> Self {
        let of = |is_list: bool| {
            let fits = rules.iter().filter(|rule| rule.is_list == is_list && rule.holds(on_disk(folder)));
            fits.max_by_key(|rule| rule.depth).map_or(&[][..], |rule| &rule.words[..])
        };
        Self { kinds: of(false), names: of(true) }
    }

    fn has_kind(&self) -> bool {
        self.kinds.iter().any(|kind| !kind.starts_with("nonfatal"))
    }

    fn is_open(&self) -> bool {
        self.has_kind() || !self.names.is_empty()
    }

    /// Whether Apache takes this line.
    fn takes(&self, line: &Line) -> bool {
        let name = line.name();
        let is_in = |list: &str| list.contains(&format!(" {name} "));
        if is_in(NEVER) || is_in(ANY) || self.names.iter().any(|one| one == name) {
            return !is_in(NEVER) && (self.has_kind() || self.names.iter().any(|one| one == name));
        }
        match kind(name) {
            Some(kind) if self.kinds.iter().any(|one| one == "all" || one.eq_ignore_ascii_case(kind)) => true,
            Some("Options") if name == "options" => {
                let some: Vec<_> =
                    self.kinds.iter().filter_map(|one| one.strip_prefix("options=")).flat_map(|some| some.split(',')).collect();
                let has = |word: &Word| some.contains(&&*word.text.trim_start_matches(['+', '-']).to_ascii_lowercase());
                !some.is_empty() && line.words[1..].iter().all(has)
            }
            Some(_) => false,
            // A name that nobody knows gets its answer with all others.
            None => !is_in(sites::DONE),
        }
    }

    /// Marks each line that Apache refuses. With `Nonfatal` it leaves them out.
    fn sift(&self, lines: Vec<Line>) -> Vec<Line> {
        let is_lenient = self.kinds.iter().any(|kind| matches!(&**kind, "nonfatal=override" | "nonfatal=all"));
        let one = |mut line: Line| {
            if self.takes(&line) {
                line.block = line.block.map(|block| self.sift(block));
                return Some(line);
            }
            line.words[0].text = REFUSED.to_owned();
            line.block = None;
            (!is_lenient).then_some(line)
        };
        lines.into_iter().filter_map(one).collect()
    }
}

/// The folder at the top is the empty text, as in the sections.
fn on_disk(folder: &str) -> &Path {
    Path::new(if folder.is_empty() { "/" } else { folder })
}

/// For folders that nobody looked into. A file there can close them, so nothing goes on without an answer.
fn left_out(at: At, text: String, fix: &str) -> Line {
    Line::new(at, [ENDED.to_owned(), text, fix.to_owned()])
}

/// WordPress writes these lines itself: everything that is no file goes to one page. They become one line.
fn front_page(lines: &mut Vec<Line>) {
    let is_about = |line: &Line| line.name().starts_with("rewrite");
    let said = |line: &Line| line.words.iter().map(|word| &*word.text).collect::<Vec<_>>().join(" ");
    let all: Vec<String> = lines.iter().filter(|line| is_about(line)).map(said).collect();
    let is_on = |line: &str| line.eq_ignore_ascii_case("rewriteengine on");
    let is_extra = |line: &str| line.starts_with("rewritebase ") || line == "rewriterule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]";
    let rest: Vec<&str> = all.iter().map(|line| &**line).filter(|line| !is_on(line) && !is_extra(line)).collect();
    let before = [r"rewriterule ^index\.php$ - [L]", "rewritecond %{REQUEST_FILENAME} !-f", "rewritecond %{REQUEST_FILENAME} !-d"];
    let Some((last, others)) = rest.split_last() else { return };
    let page = last.strip_prefix("rewriterule . ").and_then(|rest| rest.strip_suffix(" [L]"));
    let is_page = |page: &&str| page.starts_with('/') && page.ends_with("/index.php") && !page.contains([' ', '{']);
    if let Some(page) = page.filter(is_page)
        && others == before
        && all.iter().any(|line| is_on(line))
    {
        let at = lines.iter().rfind(|line| is_about(line)).map(Line::at).unwrap_or_default();
        lines.retain(|line| !is_about(line));
        lines.push(Line::new(at, [FRONT, page]));
    }
}

impl Reader<'_> {
    /// Puts the files of each site behind its own lines.
    pub(super) fn access_files(&mut self, lines: &mut Vec<Line>) -> Result<(), Problem> {
        let all: &[Line] = lines;
        let port = |word: &Word| word.text.rsplit(':').next().and_then(|port| port.parse::<u16>().ok());
        let (mut found, mut taken) = (Vec::new(), Vec::new());
        for (number, site) in all.iter().enumerate().filter(|(_, line)| line.name() == "virtualhost") {
            taken.extend(site.words[1..].iter().map(port));
            found.push((number, self.search(all, site.block.as_deref().unwrap_or_default())?));
        }
        // The main server answers on the ports that no site takes.
        let is_left = |line: &Line| line.name() == "listen" && line.words.get(1).is_some_and(|word| !taken.contains(&port(word)));
        let main = if !taken.contains(&None) && all.iter().any(is_left) { self.search(all, &[])? } else { Vec::new() };
        for (number, files) in found {
            lines[number].block.get_or_insert_default().extend(files);
        }
        if let Some(at) = main.first().map(Line::at) {
            lines.push(Line::new(at, [MAIN]).with_block(main));
        }
        Ok(())
    }

    /// The files for one site. `main` holds for all sites, `own` only for this one.
    fn search(&mut self, main: &[Line], own: &[Line]) -> Result<Vec<Line>, Problem> {
        let all = |name: &'static str| main.iter().chain(own).filter(move |line| line.name() == name);
        let mut rules = Vec::new();
        for section in all("directory") {
            let Some(folder) = section.words.get(1) else { continue };
            let path = usual::clean(&folder.text);
            let wild = usual::as_pattern(&path).filter(|_| path.contains(usual::WILD));
            let wild = wild.and_then(|pattern| Pattern::new(&pattern, false).ok());
            let start = path.split(usual::WILD).next().and_then(|start| start.rsplit_once('/')).filter(|_| wild.is_some());
            let folder = PathBuf::from(start.map_or(&*path, |(start, _)| if start.is_empty() { "/" } else { start }));
            let depth = Path::new(&path).components().count();
            for line in section.block.iter().flatten().filter(|line| line.name().starts_with("allowoverride")) {
                let words = line.words[1..].iter().map(|word| word.text.to_ascii_lowercase()).filter(|word| word != "none").collect();
                let is_list = line.name() != "allowoverride";
                rules.push(Rule { folder: folder.clone(), wild: wild.clone(), depth, is_list, words });
            }
        }
        let mut out = Vec::new();
        if !rules.iter().any(Rule::is_open) {
            return Ok(out);
        }
        let names: Vec<&str> = match all("accessfilename").next_back() {
            Some(line) => line.words[1..].iter().map(|word| &*word.text).collect(),
            None => vec![".htaccess"],
        };
        let base = all("serverroot").next_back().and_then(|line| line.words.get(1)).map_or("", |word| word.text.trim_end_matches('/'));
        let root = all("documentroot").next_back().and_then(|line| line.words.get(1));
        let mut seen = HashSet::new();
        let is_searched = |folder: &str| {
            let may_be_below = |rule: &Rule| rule.wild.is_some() && on_disk(folder).starts_with(&rule.folder);
            let opens_later = |rule: &Rule| rule.is_open() && (rule.folder.starts_with(on_disk(folder)) || may_be_below(rule));
            Allowed::at(&rules, folder).is_open() || rules.iter().any(opens_later)
        };
        for start in root.into_iter().chain(all("alias").filter_map(|line| line.words.get(2))) {
            let at = start.at;
            let path = if start.text.starts_with('/') { start.text.clone() } else { format!("{base}/{}", start.text) };
            let path = usual::clean(&path);
            let start = path.trim_end_matches('/');
            // Apache looks above the folder of the site too.
            let mut above = vec![start];
            while let Some((before, _)) = above.last().copied().and_then(|folder: &str| folder.rsplit_once('/')) {
                above.push(before.trim_end_matches('/'));
            }
            for folder in above.into_iter().rev() {
                self.access_file(folder, &names, &rules, &mut seen, &mut out)?;
            }
            let Ok(real) = From::Site.canonicalize(on_disk(start)) else { continue };
            // Each folder comes with the links that led to it.
            let mut open = vec![(start.to_owned(), Vec::<PathBuf>::new())];
            let (mut count, mut rounds) = (0, Vec::new());
            while let Some((folder, links)) = open.pop() {
                self.access_file(&folder, &names, &rules, &mut seen, &mut out)?;
                if !is_searched(&folder) {
                    continue;
                }
                count += 1;
                if count > MOST {
                    let text = format!(
                        "the search for .htaccess files ended after {MOST} folders, at {folder}, and rules in the rest would be missing"
                    );
                    let fix = "Write \"AllowOverride None\" in a <Directory> section for the folder that holds so many folders";
                    out.push(left_out(at, text, fix));
                    break;
                }
                let entries = match From::Site.entries(on_disk(&folder)) {
                    Ok(entries) => entries,
                    Err(why) if matches!(why.kind(), NotFound | NotADirectory) => continue,
                    Err(why) => {
                        out.push(left_out(
                            at,
                            format!("{folder} cannot be searched for .htaccess files, and rules below it would be missing: {why}"),
                            "Allow jetgate to list this folder, or write \"AllowOverride None\" in a <Directory> section for it",
                        ));
                        continue;
                    }
                };
                let mut inner = Vec::new();
                for (kind, name) in entries {
                    let path = format!("{folder}/{}", name.to_string_lossy());
                    let there = on_disk(&folder).join(&name);
                    if kind != Kind::Folder && !(kind == Kind::Link && From::Site.is_dir(&there)) {
                        continue;
                    }
                    if name.to_str().is_none() {
                        let text = format!("the name of {path} is not UTF-8, and rules in .htaccess files there would be missing");
                        let fix = "Rename the folder, or write \"AllowOverride None\" in a <Directory> section for the folder around it";
                        out.push(left_out(at, text, fix));
                        continue;
                    }
                    let mut links = links.clone();
                    if kind == Kind::Link {
                        let to = From::Site.canonicalize(&there).unwrap_or_default();
                        let is_around = || From::Site.canonicalize(on_disk(&folder)).is_ok_and(|here| here.starts_with(&to));
                        if links.contains(&to) || to.starts_with(&real) && is_around() {
                            rounds.push((path, to));
                            continue;
                        }
                        links.push(to);
                    }
                    inner.push((path, links));
                }
                inner.sort_unstable_by(|one, other| other.cmp(one));
                open.extend(inner);
            }
            // Behind these links the same folders come again and again, each time with a longer address.
            rounds.retain(|(path, _)| is_searched(path));
            if rounds.is_empty() {
                continue;
            }
            let files = out.iter().filter(|line| line.name() == FILE).map(|line| on_disk(&line.words[1].text));
            let files: Vec<_> = files.filter_map(|folder| Some((folder.to_owned(), From::Site.canonicalize(folder).ok()?))).collect();
            for (path, to) in rounds {
                // The file of a folder around the link holds behind it anyway.
                if files.iter().any(|(folder, real)| real.starts_with(&to) && !Path::new(&path).starts_with(folder)) {
                    let text = format!(
                        "the link {path} leads back to a folder around it, and rules in .htaccess files behind it would be missing"
                    );
                    out.push(left_out(at, text, "Delete the link, or write \"AllowOverride None\" in a <Directory> section for it"));
                }
            }
        }
        // Without a rule for them, a section for a folder like /.well-known would show the files themselves.
        let is_rule = |line: &Line| {
            let name = line.words.last().map_or("", |word| word.text.trim_start_matches(['^', '\\']));
            line.name().starts_with("files") && matches!(name, ".ht" | ".ht*" | ".ht.*")
        };
        if let Some(at) = out.iter().find(|line| line.name() == FILE).map(Line::at)
            && !main.iter().chain(own).any(is_rule)
        {
            let closed = Line::new(at, ["require", "all", "denied"]);
            out.push(Line::new(at, ["filesmatch", r"^\.ht"]).with_block(vec![closed]));
        }
        Ok(out)
    }

    /// Reads the file of a folder, if there is one and it counts.
    fn access_file(
        &mut self,
        folder: &str,
        names: &[&str],
        rules: &[Rule],
        seen: &mut HashSet<String>,
        out: &mut Vec<Line>,
    ) -> Result<(), Problem> {
        let allowed = Allowed::at(rules, folder);
        if !allowed.is_open() || !seen.insert(folder.to_owned()) {
            return Ok(());
        }
        let mut paths = names.iter().map(|name| PathBuf::from(format!("{folder}/{name}")));
        let Some(path) = paths.find(|path| From::Site.is_file(path)) else { return Ok(()) };
        // Two sites may share a folder, and one message is enough.
        let known = self.sources.paths().position(|known| known == path);
        let file = match known {
            Some(file) => file as u32,
            None => {
                self.sources.read_of(&path, From::Site).map_err(|why| crate::load::cannot_read_of(From::Site, At::default(), &path, why))?
            }
        };
        self.sources.access.insert(file);
        let sifted = allowed.sift(parse(self.sources, file)?);
        let mut lines = Vec::new();
        self.take(sifted, 0, &mut lines)?;
        front_page(&mut lines);
        if let Some(at) = lines.first().map(Line::at) {
            out.push(Line::new(at, [FILE, folder]).with_block(lines));
        }
        Ok(())
    }
}
