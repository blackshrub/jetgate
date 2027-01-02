//! The sites that containers ask for with their labels. The server writes them down in our own words, and here they come to the
//! configuration of the person who runs it. That one always has the first and the last word.
use crate::{
    load,
    tree::{self, Fix, Line, Problem, Sources},
};
use std::{
    collections::HashMap,
    env,
    path::{Path, PathBuf},
};

/// The line that switches it on.
pub const WORD: &str = "docker";
/// The folder below the one for what has to outlive a restart, and the file in it.
pub const FOLDER: &str = "containers";
pub const FILE: &str = "sites.conf";
/// Where Docker is, if nobody says it.
pub const USUAL: &str = "/var/run/docker.sock";

/// Where the server keeps what it has to know after a restart, if nobody says it.
const STATE: &str = "/var/lib/jetgate";

/// The folder for what the server has to know after a restart.
pub fn state() -> PathBuf {
    env::var_os("JETGATE_STATE").filter(|state| !state.is_empty()).map_or_else(|| STATE.into(), PathBuf::from)
}

fn file() -> PathBuf {
    state().join(FOLDER).join(FILE)
}

/// Whether this file is ours, and not one of the person who runs the server.
pub(crate) fn is_ours(path: &Path) -> bool {
    path.ends_with(Path::new(FOLDER).join(FILE)) && path == file()
}

/// The sites as they were written down last. After a restart they are there at once, before Docker has answered.
pub(crate) fn kept() -> String {
    plain::named::read_to_string(&file()).unwrap_or_default()
}

/// Reads this text. A name that the `own` lines have as well is not taken from a container.
pub(crate) fn sites(sources: &mut Sources, own: &[Line], text: &str) -> (u32, Vec<Line>, Vec<Problem>) {
    let number = sources.add(&file(), text.to_owned());
    // Only this server writes there. What cannot be read is replaced as soon as Docker has answered.
    let mut sites = tree::parse(sources, number).unwrap_or_default();
    let known: HashMap<String, _> = load::names_of_sites(own).into_iter().map(|word| (plain(&word.text), word.at)).collect();
    let mut notes = Vec::new();
    for site in &mut sites {
        site.words.retain(|word| {
            let Some(&at) = known.get(&plain(&word.text)) else { return true };
            let text =
                format!("a container asks for {} too, and gets none of its visitors, because this line has the name", plain(&word.text));
            notes.push(Problem::note(at, text));
            false
        });
    }
    sites.retain(|site| !site.words.is_empty() && site.block.is_some());
    (number, sites, notes)
}

/// The name alone, without what stands before and behind it.
fn plain(name: &str) -> String {
    let name = name.to_lowercase();
    let name = name.split_once("://").map_or(&*name, |(_, name)| name).trim_end_matches('/');
    let end = name.rfind(':').filter(|&colon| !name.ends_with(']') && name[colon + 1..].bytes().all(|byte| byte.is_ascii_digit()));
    name[..end.unwrap_or(name.len())].to_owned()
}

/// Takes out the sites that these problems are about, and says why. Whatever a container asks for, it never keeps the others from working.
pub(crate) fn leave_out(sites: &mut Vec<Line>, problems: &[Problem]) -> Vec<Problem> {
    let mut notes = Vec::new();
    let lines = |site: &Line| {
        let last = site.block.iter().flatten().map(|line| line.at().line).max();
        site.at().line..=last.unwrap_or(site.at().line)
    };
    let mut note = |site: &Line, why: &str| {
        let names: Vec<_> = site.words.iter().map(|word| &*word.text).collect();
        notes.push(Problem::note(site.at(), format!("the container of {} is left out: {why}", names.join(", "))));
    };
    let count = sites.len();
    sites.retain(|site| {
        let is_here = |problem: &&Problem| problem.at.file == site.at().file && lines(site).contains(&problem.at.line);
        let Some(problem) = problems.iter().find(is_here) else { return true };
        note(site, &said(problem));
        false
    });
    if sites.len() == count {
        // Nobody can tell which one it is.
        let why = problems.first().map(said).unwrap_or_default();
        sites.drain(..).for_each(|site| note(&site, &why));
    }
    notes
}

/// What is wrong, and what helps, in one line.
fn said(problem: &Problem) -> String {
    match &problem.fix {
        Fix::Do(cure) => format!("{}. {cure}", problem.text),
        _ => problem.text.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Checked, Own};

    fn own(text: &str) -> Own {
        let mut sources = Sources::default();
        let number = sources.add(Path::new("jetgate.conf"), text.to_owned());
        let lines = tree::parse(&sources, number).unwrap();
        Own::new(sources, lines, Vec::new())
    }

    fn names(checked: &Checked) -> Vec<Vec<String>> {
        assert!(checked.is_fine(), "{:?}", checked.problems);
        checked.config.iter().flat_map(|config| &config.sites).map(|site| site.names.clone()).collect()
    }

    const SHOP: &str = "http://shop.example.com, http://www.example.com {\n  app 172.18.0.3:3000\n}\n";

    #[test]
    fn a_container_brings_its_site() {
        let checked = own("docker\nhttp://own.example.com files /var/www").load(SHOP);
        assert_eq!(names(&checked), [&["http://own.example.com"][..], &["http://shop.example.com", "http://www.example.com"]]);
        assert_eq!(checked.config.unwrap().docker.unwrap().sites, SHOP);
        // Nobody finds a file in the history that is not theirs.
        let own = own("docker").load(SHOP);
        assert_eq!(own.files().iter().map(|(path, _)| path.to_owned()).collect::<Vec<_>>(), [Path::new("jetgate.conf")]);
        assert_eq!(names(&own).len(), 1);
    }

    #[test]
    fn a_server_may_wait_for_its_first_container() {
        let checked = own("docker").load("");
        assert_eq!(names(&checked), Vec::<Vec<String>>::new());
        assert!(checked.notes.is_empty(), "{:?}", checked.notes);
    }

    #[test]
    fn what_a_person_has_written_comes_first() {
        for head in ["http://Shop.Example.com", "http://shop.example.com:80", "tcp://shop.example.com:9000"] {
            let checked = own(&format!("docker\n{head} {{\n  app 127.0.0.1:1\n}}")).load(SHOP);
            let all = names(&checked);
            assert_eq!(all.last().unwrap(), &["http://www.example.com"], "{head}");
            assert_eq!(checked.notes.len(), 1, "{:?}", checked.notes);
            assert_eq!(checked.notes[0].at.file, 0);
        }
    }

    #[test]
    fn a_container_never_keeps_the_others_from_working() {
        // Nobody gives a certificate for the second name.
        let text = format!("{SHOP}https://printer {{\n  app 172.18.0.4:3000\n}}\nhttp://last.example.com {{\n  app 172.18.0.5:3000\n}}\n");
        let checked = own("docker\nhttp://own.example.com files /var/www").load(&text);
        let all = names(&checked).concat();
        assert_eq!(all, ["http://own.example.com", "http://shop.example.com", "http://www.example.com", "http://last.example.com"]);
        assert_eq!(checked.notes.len(), 1, "{:?}", checked.notes);
        assert!(checked.notes[0].text.starts_with("the container of https://printer is left out: "), "{:?}", checked.notes);
        // The same text would come again, and nothing would be new.
        assert_eq!(checked.config.unwrap().docker.unwrap().sites, text);
        // A mistake of the person stays theirs.
        let checked = own("docker\nhttp://own.example.com fles /var/www").load(SHOP);
        assert!(!checked.is_fine() && checked.problems.iter().all(|problem| problem.at.file == 0), "{:?}", checked.problems);
    }
}
