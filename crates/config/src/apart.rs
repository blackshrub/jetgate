//! The sites of another server, each on its own, so that some of them can move and others stay.
use crate::{
    caddy,
    model::{Certificate, Config, Issuer, Site},
    nginx,
    report::{self, Checked, Kind},
    tree::{self, At, Fix, Line, Problem, Sources},
    words::{self, Place},
};
use std::{collections::HashMap, path::Path};

/// How a new configuration is called while nobody has written it.
const NEW: &str = "jetgate.conf";

/// A site that cannot move, because of these mistakes in it.
pub struct Left {
    pub names: String,
    /// Where it begins.
    pub at: String,
    pub why: Problem,
}

/// Reads a configuration as `report::check` does. A site with a line that this server cannot follow does not keep the others from
/// moving: it is left out, as far as the sites of that language can be told apart before they are translated. `judge` may find more
/// that is wrong.
pub fn check(path: &Path, mut judge: impl FnMut(Checked) -> Checked) -> (Checked, Vec<Left>) {
    let (mut without, mut left): (Vec<At>, Vec<Left>) = (Vec::new(), Vec::new());
    loop {
        let checked = judge(report::check_without(path, "", &without));
        let wrong: Vec<&Problem> =
            checked.problems.iter().chain(checked.notes.iter().filter(|note| !matches!(note.fix, Fix::Nothing))).collect();
        if wrong.is_empty() || !matches!(checked.kind, Kind::Nginx | Kind::Caddy) {
            return (checked, left);
        }
        // The files are read in the same order again, so each place has the same number.
        let mut sources = Sources::default();
        let first = report::first_file(path);
        let lines = match checked.kind {
            Kind::Caddy => caddy::blocks(&mut sources, &first).map(|(blocks, _)| blocks),
            _ => nginx::read(&mut sources, &first),
        };
        let lines = lines.unwrap_or_default();
        let sites: Vec<(&Line, String)> = match checked.kind {
            Kind::Caddy => {
                lines.iter().filter(|block| caddy::sites::is_site(block)).map(|site| (site, caddy::sites::names(site))).collect()
            }
            _ => nginx::servers(&lines).map(|server| (server, nginx::names(server))).collect(),
        };
        let before = without.len();
        for problem in wrong {
            for (site, names) in sites.iter().filter(|(site, _)| holds(site, problem.at)) {
                if !without.contains(&site.at()) {
                    without.push(site.at());
                    left.push(Left { names: names.clone(), at: sources.place(site.at()), why: problem.clone() });
                }
            }
        }
        if without.len() == before {
            return (checked, left);
        }
    }
}

/// Whether every site does the same in both. The places of the lines do not count.
fn is_same(one: &Checked, other: &Checked) -> bool {
    let (Some(one), Some(other)) = (&one.config, &other.config) else { return false };
    let without = |text: String, start: &str, end: char| {
        let mut parts = text.split(start);
        let first = parts.next().unwrap_or_default().to_owned();
        parts.fold(first, |all, part| all + part.split_once(end).map_or(part, |(_, rest)| rest))
    };
    // The number of an issuer says only where its line stands.
    let bare = |site: &Site| without(without(format!("{site:?}"), "At {", '}'), "issuer: ", ',');
    let issuer = |config: &Config, site: &Site| match &site.tls.certificate {
        Certificate::Automatic { issuer, .. } => config.issuers.get(*issuer).map(|one| Issuer { at: At::default(), ..one.clone() }),
        _ => None,
    };
    let is_same = |(mine, its): (&Site, &Site)| bare(mine) == bare(its) && issuer(one, mine) == issuer(other, its);
    one.sites.len() == other.sites.len() && one.sites.iter().zip(&other.sites).all(is_same)
}

/// Whether a block has something in this place, also through a file that it includes.
fn holds(line: &Line, at: At) -> bool {
    line.words.iter().any(|word| (word.at.file, word.at.line) == (at.file, at.line))
        || line.block.iter().flatten().any(|line| holds(line, at))
}

impl Checked {
    /// The sites of these files, each on its own, in the order of the files. What several of them use stands in `shared`.
    pub fn pieces(&self, base: &Path) -> Result<Pieces, Vec<Problem>> {
        // It says whether every line can be written, and as what.
        let text = self.converted(base)?;
        let whole = report::check_text(NEW, text.clone(), "");
        let mut sources = Sources::default();
        let number = sources.add(Path::new(NEW), text);
        let lines = tree::parse(&sources, number).map_err(|problem| vec![problem])?;
        // The lines are the same ones, only their places are others.
        let rows: HashMap<At, [String; 3]> = self.rows().into_iter().collect();
        let streams: Vec<At> = self.config.iter().flat_map(|config| &config.streams).map(|stream| stream.at).collect();
        let is_shared = |line: &Line| !rows.contains_key(&line.at());
        // Above the sites, such a line would also hold for those of another server, or for the ones that are here already.
        let (mut of_each, mut pieces) = (Vec::new(), Pieces { shared: Vec::new(), sites: Vec::new() });
        let mut all = Vec::new();
        for (_, line) in self.lines.iter().zip(&lines).filter(|(old, _)| is_shared(old)) {
            let is_of_each = words::place(line.name()) == Some(Place::Anywhere);
            if is_of_each { of_each.push(line.clone()) } else { pieces.shared.push(line.clone()) }
        }
        for (old, mut line) in self.lines.iter().zip(lines) {
            let Some([names, ports, answer]) = rows.get(&old.at()) else { continue };
            if let Some(block) = line.block.as_mut().filter(|_| !streams.contains(&old.at())) {
                block.splice(0..0, of_each.iter().cloned());
            }
            all.push(line.clone());
            let name = first_name(names);
            // The same name often stands twice: once for port 80, and once for port 443.
            match pieces.sites.iter_mut().find(|site| site.name == name) {
                Some(site) => {
                    let mut all: Vec<&str> = site.names.split(", ").collect();
                    for alias in names.split(", ") {
                        if !all.contains(&alias) {
                            // The catch-all, if present, stays at the end of the list.
                            let at = all.len() - usize::from(all.last() == Some(&"*"));
                            all.insert(at, alias);
                        }
                    }
                    site.names = all.join(", ");
                    site.lines.push(line);
                    site.parts.push((ports.clone(), answer.clone()));
                }
                None => {
                    let parts = vec![(ports.clone(), answer.clone())];
                    pieces.sites.push(Piece { name, names: names.clone(), parts, at: self.sources.place(old.at()), lines: vec![line] });
                }
            }
        }
        let apart = report::check_text(NEW, tree::write(&pieces.shared) + &tree::write(&all), "");
        match is_same(&whole, &apart) {
            true => {
                pieces.shared.retain(|line| !OF_THE_PROCESS.contains(&line.name()));
                Ok(pieces)
            }
            false => {
                let fix = "All of them can move together. Please report this: https://github.com/blackshrub/jetgate/issues";
                Err(vec![Problem::new(At::default(), "jetgate cannot take the sites of this configuration apart", Fix::Do(fix.to_owned()))])
            }
        }
    }
}

/// They speak of the process of the other server, which goes on or is gone. Two programs with one pid-file would lose each other.
const OF_THE_PROCESS: &[&str] = &["pid-file", "workers", "memory", "finish-within", "temporary-files"];

/// A configuration, taken apart.
pub struct Pieces {
    /// Lines that hold for all sites, or that any of them may use.
    pub shared: Vec<Line>,
    pub sites: Vec<Piece>,
}

/// One site, in our own words.
pub struct Piece {
    /// The first name, or the port if it has none.
    pub name: String,
    /// All of them, as people read them.
    pub names: String,
    /// Its ports, and what answers there.
    pub parts: Vec<(String, String)>,
    /// Where it begins in the files that it comes from.
    pub at: String,
    pub lines: Vec<Line>,
}

impl Piece {
    pub fn text(&self) -> String {
        format!("# From {}\n{}", self.at, tree::write(&self.lines))
    }

    /// How its file is called, without the ending.
    pub fn file(&self) -> String {
        // A wildcard and a host actually named "any" can be two sites in the same configuration.
        let name: String = self
            .name
            .chars()
            .map(|c| match c {
                '*' => '+',
                '.' | '-' => c,
                c if c.is_alphanumeric() => c,
                _ => '_',
            })
            .collect();
        let name = name.trim_matches(['.', '_']);
        if name.is_empty() { "default".to_owned() } else { name.to_owned() }
    }
}

fn first_name(names: &str) -> String {
    names.split([',', ' ']).next().unwrap_or_default().to_owned()
}
