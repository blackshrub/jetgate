//! The web servers of this machine with their sites, and which of these can move here.
use super::{
    around::{self, Holder},
    beside, inside,
    switch::Record,
};
use crate::commands::Found;
use config::{
    apart::{self, Piece},
    tree::{Line, Problem, Sources, Word},
};
use std::{
    fs,
    path::{Path, PathBuf},
};

/// A server, or files of one that does not run.
#[derive(Default)]
pub struct Source {
    pub name: String,
    pub path: PathBuf,
    pub holder: Option<Holder>,
    /// It runs behind this one already.
    pub is_beside: bool,
    /// Lines that any of its sites may use.
    pub shared: Vec<Line>,
    pub sites: Vec<One>,
    /// Why none of them can move.
    pub trouble: Option<String>,
    /// Its files come out of a container.
    pub copies: Option<inside::Files>,
}

#[derive(Default)]
pub struct One {
    pub names: String,
    /// Its ports, and what answers there.
    pub does: String,
    /// The site in our own words, if it can move.
    pub piece: Option<Piece>,
    pub why: Option<String>,
    /// It shows the server itself, and ends with it.
    pub ends: bool,
}

impl Source {
    /// Whether this is only for names that no other site has, in place of a page that comes with the program in a container.
    pub fn is_for_the_rest(&self, site: &One) -> bool {
        let is_of_ours = self.copies.as_ref().is_some_and(|files| files.own_page.is_some()) && site.does.starts_with("answers 404");
        is_of_ours && super::switch::names(&site.names).all(|name| name == "_")
    }

    /// Where its files are, as people say it. Empty if nobody can tell.
    pub fn place(&self) -> String {
        match self.holder.as_ref().and_then(|holder| holder.container.as_ref()).filter(|_| self.copies.is_some()) {
            Some(container) => format!("container {}", container.name),
            None => self.path.display().to_string(),
        }
    }
}

/// Everything that runs here as a web server.
pub fn all() -> Vec<Source> {
    around::servers(&around::listeners()).into_iter().map(of_server).collect()
}

pub(super) fn of_server(holder: Holder) -> Source {
    if let Some(container) = &holder.container {
        let source = container.files().map_or_else(|why| Source { trouble: Some(why), ..Source::default() }, of_container);
        return Source { name: holder.name.clone(), holder: Some(holder), ..source };
    }
    match holder.path.clone() {
        Some(path) => match (beside::original(&path), &holder.service) {
            (Some(own), Some(service)) => {
                let record = Record::read();
                let mut source = of_file(&own);
                source.sites.retain(|site| !record.has(service, &site.names));
                Source { name: holder.name.clone(), is_beside: true, holder: Some(holder), ..source }
            }
            _ => Source { name: holder.name.clone(), holder: Some(holder), ..of_file(&path) },
        },
        None => Source {
            name: holder.name.clone(),
            trouble: Some("jetgate does not read the files of this server".to_owned()),
            holder: Some(holder),
            ..Source::default()
        },
    }
}

/// The sites of a server whose files have been put together here.
fn of_container(files: inside::Files) -> Source {
    let mut source = of_file(&files.main);
    source.trouble = source.trouble.map(|why| files.placed(&why));
    for site in &mut source.sites {
        site.why = site.why.take().map(|why| files.placed(&why));
        let Some(piece) = &mut site.piece else { continue };
        piece.at = files.placed(&piece.at);
        site.why = piece.lines.iter().find_map(|line| files.missing(line));
        if site.why.is_some() {
            site.piece = None;
        }
    }
    let lost =
        files.lost.iter().map(|lost| One { names: lost.names.clone(), why: Some(lost.why.to_owned()), ends: lost.ends, ..One::default() });
    source.sites.extend(lost);
    if files.needs_docker {
        source.shared.push(Line::new(Default::default(), [config::containers::WORD]));
    }
    Source { copies: Some(files), ..source }
}

/// The sites in the files that begin here.
pub fn of_file(path: &Path) -> Source {
    // Preparing a configuration enters its folder. The next file may be relative to the caller.
    let here = std::env::current_dir();
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let base = if path.is_dir() { path.clone() } else { path.parent().map_or_else(PathBuf::new, Path::to_path_buf) };
    let (mut checked, left) = apart::check(&path, |checked| {
        let mut found = Found { path: path.clone(), base: base.clone(), checked, shown: None };
        let live = found.prepare(true, None);
        found.checked.config = live.map(|live| live.config);
        found.checked
    });
    let name = checked.kind.name().map_or_else(|| "jetgate".to_owned(), |name| around::proper(name).to_owned());
    let mut trouble = None;
    let pieces = match checked.is_fine() {
        true => checked.pieces(&base).map_err(|problems| checked.problems.extend(problems)).ok(),
        false => None,
    };
    if let (None, Some(problem)) = (&pieces, checked.problems.first()) {
        trouble = Some(reason(problem, &checked.sources));
    }
    let (shared, sites) = pieces.map_or_else(Default::default, |pieces| (pieces.shared, pieces.sites));
    let ready = sites.into_iter().map(|mut piece| {
        let does = in_words(&piece);
        keep_certificates(&mut piece, &name);
        One { names: piece.names.clone(), does, piece: Some(piece), ..One::default() }
    });
    let left = left.into_iter().map(|left| One { why: Some(reason(&left.why, &checked.sources)), names: left.names, ..One::default() });
    let sites = ready.chain(left).collect();
    if let Ok(folder) = here
        && let Err(why) = std::env::set_current_dir(&folder)
    {
        trouble = Some(format!("cannot return to {}: {why}. Run jetgate switch from a folder that can be entered.", folder.display()));
    }
    Source { name, path, shared, sites, trouble, ..Source::default() }
}

/// A mistake in one line, with its place.
fn reason(problem: &Problem, sources: &Sources) -> String {
    let text = sources.hide(problem.at, &problem.text);
    if problem.at.line == 0 { text } else { format!("{text} ({})", sources.place(problem.at)) }
}

/// The certificates that a site has go on, and jetgate renews them from now on: whoever has done that until now asks the old server.
fn keep_certificates(piece: &mut Piece, server: &str) {
    let names: Vec<String> = piece.names.split(", ").map(str::to_owned).collect();
    // Only a DNS service proves all names of a domain at once, and somebody has to say which.
    let is_provable = !names.iter().any(|name| name.starts_with(['*', '.', '~']));
    for line in &mut piece.lines {
        let Some(block) = &mut line.block else { continue };
        let mut has_one = false;
        for line in block.iter_mut().filter(|line| line.name() == "certificate") {
            has_one = true;
            let is_of_certbot = line.words.get(1).is_some_and(|word| word.text.contains("/etc/letsencrypt/live/"));
            if is_of_certbot && is_provable && line.words.len() == 3 {
                line.words.push(Word { text: "renew".to_owned(), ..Word::default() });
            }
        }
        if !has_one && server == "Caddy" {
            let homes = ["/var/lib/caddy", "/root"].map(|home| Path::new(home).join(".local/share/caddy/certificates"));
            let found: Vec<Line> = names.iter().filter_map(|name| of_caddy(&homes, name)).collect();
            block.splice(0..0, found);
        }
    }
}

/// The certificate that Caddy has got for a name. Those that it made itself last for hours: for such names this machine makes its own.
fn of_caddy(homes: &[PathBuf], name: &str) -> Option<Line> {
    let name = name.replace('*', "wildcard_");
    let makers = homes.iter().filter_map(|home| fs::read_dir(home).ok()).flatten().flatten();
    let makers = makers.filter(|maker| maker.file_name() != "local");
    let folder = makers.map(|maker| maker.path().join(&name)).find(|folder| folder.join(format!("{name}.crt")).is_file())?;
    let file = |ending: &str| folder.join(format!("{name}.{ending}")).display().to_string();
    Some(Line::new(Default::default(), ["certificate".to_owned(), file("crt"), file("key"), "renew".to_owned()]))
}

/// What a site does, as people say it: "app on port 3000", and a port of its own that nobody would expect.
fn in_words(piece: &Piece) -> String {
    let mut all: Vec<String> = Vec::new();
    for (ports, answer) in &piece.parts {
        let own: Vec<&str> = ports.split(' ').filter_map(|port| port.split_once(':').map(|(_, port)| port)).collect();
        let answer = match answer.strip_prefix("app 127.0.0.1:") {
            Some(port) if port.bytes().all(|byte| byte.is_ascii_digit()) => format!("app on port {port}"),
            _ => answer.clone(),
        };
        let text = if own.is_empty() { answer } else { format!("{answer}, asked on port {}", own.join(" and ")) };
        if !all.contains(&text) {
            all.push(text);
        }
    }
    all.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Those from its own authority are good for twelve hours, and nobody but Caddy can renew them.
    #[test]
    fn a_certificate_that_caddy_made_itself_stays_with_it() {
        let home = std::env::temp_dir().join(format!("jetgate-of-caddy-{}", std::process::id()));
        for (maker, name) in
            [("local", "nas.lan"), ("local", "shop.example.com"), ("acme-v02.api.letsencrypt.org-directory", "shop.example.com")]
        {
            let folder = home.join(maker).join(name);
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join(format!("{name}.crt")), "").unwrap();
        }
        let homes = [home.clone()];
        let found = of_caddy(&homes, "shop.example.com").unwrap();
        assert!(found.words[1].text.contains("letsencrypt"), "{}", found.words[1].text);
        assert!(of_caddy(&homes, "nas.lan").is_none());
        fs::remove_dir_all(home).unwrap();
    }
}
