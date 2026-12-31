//! What `jetgate certificates` shows.
use crate::{clock, setup::Live};
use certificates::{Certificate, covers, day};
use config::{model, report::count};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

const DAY: u64 = 86_400;

/// A name, and the certificate that its visitors get. The first to look at comes first.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Row {
    until: Option<u64>,
    name: String,
    by: String,
    /// What is wrong, and what to do.
    trouble: Option<String>,
    /// Whether somebody has to do something.
    is_bad: bool,
}

/// All names that visitors can ask for with TLS, by their site.
pub fn names(live: &Live) -> BTreeMap<usize, BTreeSet<String>> {
    let mut all = BTreeMap::<usize, BTreeSet<String>>::new();
    for listener in live.config.listeners.iter().filter(|listener| listener.tls) {
        let (hosts, streams) = (&listener.hosts, &listener.streams);
        hosts.all().for_each(|target| _ = all.entry(target.site).or_default());
        let ends = hosts.ends.iter().map(|(end, target)| (format!("*{end}"), target));
        let whole = hosts.exact.iter().map(|(name, target)| (String::from_utf8_lossy(name).into_owned(), target));
        for (name, target) in whole.chain(ends) {
            all.entry(target.site).or_default().insert(name);
        }
        let ends = streams.ends.iter().map(|(end, number)| (format!("*{end}"), number));
        let named =
            streams.exact.iter().map(|(name, number)| (name.clone(), number)).chain(ends).map(|(name, number)| (Some(name), number));
        for (name, number) in named.chain(streams.other.iter().map(|number| (None, number))) {
            all.entry(live.config.sites.len() + number).or_default().extend(name);
        }
    }
    all
}

fn rows(live: &Live, now: u64) -> BTreeSet<Row> {
    let mut rows = BTreeSet::new();
    for (site, mut names) in names(live) {
        let shown: Vec<_> = live.ports.shown(site).iter().map(|one| Certificate::read(one)).collect();
        let mut paths: Vec<String> = Vec::new();
        // The application has the certificate if the connection is sent on as it came.
        let Some(tls) = live.config.tls(site) else { continue };
        match &tls.certificate {
            model::Certificate::None => continue,
            model::Certificate::Files(pairs) => {
                paths = pairs.iter().map(|pair| pair.chain.display().to_string()).collect();
                if names.is_empty() {
                    names.extend(shown.iter().flatten().flat_map(|one| one.names.clone()));
                }
            }
            model::Certificate::Local { names: own } => names = own.iter().cloned().collect(),
            // Names in the house that stand beside public ones get no certificate.
            model::Certificate::Automatic { names: wanted, .. } => names = wanted.iter().cloned().collect(),
        }
        for name in names {
            let fitting = shown.iter().enumerate().filter_map(|(at, one)| Some((at, one.as_ref()?)));
            let found = fitting.filter(|(_, one)| covers(&one.names, &name)).min_by_key(|(_, one)| (one.from <= now, one.until));
            let path = paths.get(found.map_or(0, |(at, _)| at));
            let troubles = &live.ports.troubles;
            let known = if path.is_some() { troubles.of_site(site) } else { troubles.of_name(&name) };
            let mut row = row(name, found.map(|(_, one)| one), path, known, now);
            if matches!(tls.certificate, model::Certificate::Local { .. }) {
                row.by = row.by.replace("by jetgate", "by this machine");
            }
            rows.insert(row);
        }
    }
    rows
}

/// When the certificate for each name ends, if there is one, and whether something is wrong with it. Of a name that several sites have,
/// the first end counts.
pub fn numbers(live: &Live, now: u64) -> BTreeMap<String, (Option<u64>, bool)> {
    let mut all = BTreeMap::new();
    for Row { until, name, trouble, .. } in rows(live, now) {
        all.entry(name).or_insert((until, false)).1 |= trouble.is_some();
    }
    all
}

/// The certificates in use. It is an error if somebody has to do something about one of them.
pub fn list(live: &Live, now: u64) -> Result<String, String> {
    let rows = rows(live, now);
    let width = rows.iter().map(|row| row.name.chars().count()).max().unwrap_or_default().max(4);
    let mut out = format!("  {:<width$}  Days  Good until  Renewed\n", "Name");
    let mut troubles = Vec::<(&str, Vec<&str>)>::new();
    for Row { until, name, by, trouble, .. } in &rows {
        let days = until.map_or_else(|| "-".to_owned(), |until| (until.saturating_sub(now) / DAY).to_string());
        let until = until.map_or_else(|| "not there".to_owned(), day);
        let _ = writeln!(out, "  {name:<width$}  {days:>4}  {until:<10}  {by}");
        match troubles.iter_mut().find(|(known, _)| Some(*known) == trouble.as_deref()) {
            Some((_, names)) => names.push(name),
            None => troubles.extend(trouble.as_deref().map(|trouble| (trouble, vec![&**name]))),
        }
    }
    troubles.iter().for_each(|(trouble, names)| _ = writeln!(out, "\n{}: {trouble}", names.join(", ")));
    let bad = rows.iter().filter(|row| row.is_bad).count();
    match (rows.len(), bad) {
        (0, _) => Ok("No site here has a certificate, because none of them can be reached with https://.\n".to_owned()),
        (all, 0) => Ok(format!("{out}\n{} with a good certificate.\n", count(all, "name"))),
        (all, bad) => Err(format!("{out}\n{bad} of {} without a good certificate.\n", count(all, "name"))),
    }
}

/// `path` is where somebody else puts the certificate, and `trouble` what has gone wrong with getting a new one.
fn row(name: String, found: Option<&Certificate>, path: Option<&String>, mut trouble: Option<String>, now: u64) -> Row {
    let own = path.map(|path| format!("not by jetgate, in {path}"));
    let by = own.unwrap_or_else(|| found.map_or("by jetgate".to_owned(), |one| format!("by jetgate, about {}", day(one.renewal()))));
    let is_wrong = path.is_some() && trouble.is_some();
    let is_bad = is_wrong || found.is_none_or(|one| one.from > now || one.is_ending(now));
    if trouble.is_none() && is_bad {
        let more = "See how jetgate can do that by itself with: jetgate words certificate";
        trouble = Some(match (found, path) {
            (None, None) => "the certificate is ordered, and not here yet. The log says it when it comes.".to_owned(),
            (None, Some(path)) => {
                format!("the certificate in {path} is for other names, so browsers warn their users. Get one that has this name too.")
            }
            (Some(one), _) if one.from > now => {
                let place = path.map_or_else(String::new, |path| format!(" in {path}"));
                format!(
                    "the certificate{place} is not valid until {}. Check the server clock or use a certificate that is valid now.",
                    clock::date(one.from)
                )
            }
            (Some(one), None) if one.until > now => "the next certificate is late. The log says why.".to_owned(),
            (Some(_), None) => "the certificate has ended, so browsers warn their users. The log says why there is no new one.".to_owned(),
            (Some(one), Some(path)) => {
                let what = if one.until > now { "ends soon" } else { "has ended, so browsers warn their users" };
                format!("the certificate {what}. Put a new one into {path}, and it is in use within a minute. {more}")
            }
        });
    }
    Row { until: found.map(|one| one.until), name, by, trouble, is_bad }
}
