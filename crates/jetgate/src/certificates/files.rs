//! Certificates that somebody else renews. The server sees by itself when there is a new one, so nobody has to say it.
use super::list::names;
use crate::{clock, setup::Live};
use certificates::{Certificate, covers, day};
use config::model;
use std::{
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// How often the files are looked at.
const OFTEN: Duration = Duration::from_secs(60);

/// What changes when a file is written, replaced or handed to somebody else.
type Stamp = (u64, u64, u64, i64, i64);

/// The files of all sites, by those who share them.
pub struct Files {
    groups: Vec<Group>,
    next: Instant,
}

struct Group {
    /// The numbers of the sites.
    sites: Vec<usize>,
    /// Pairs of chain and key.
    pairs: Vec<(PathBuf, PathBuf)>,
    /// How the files were when they were read last.
    seen: Vec<Option<Stamp>>,
    /// Why they cannot be used, and whether the log has it.
    wrong: Option<(String, bool)>,
}

impl Files {
    pub fn new(live: &Live, base: &Path) -> Self {
        let mut groups: Vec<Group> = Vec::new();
        for (number, site) in live.config.sites.iter().enumerate() {
            let model::Certificate::Files(files) = &site.tls.certificate else { continue };
            // Without a port for TLS, nobody has read them.
            if live.ports.shown(number).is_empty() {
                continue;
            }
            let pairs: Vec<_> = files.iter().map(|(chain, key)| (base.join(chain), base.join(key))).collect();
            match groups.iter_mut().find(|group| group.pairs == pairs) {
                Some(group) => group.sites.push(number),
                None => groups.push(Group { sites: vec![number], pairs, seen: Vec::new(), wrong: None }),
            }
        }
        Self { groups, next: Instant::now() + OFTEN }
    }

    /// The time until the next look, if there is anything to look at.
    pub fn time(&self) -> Option<Duration> {
        (!self.groups.is_empty()).then(|| self.next.saturating_duration_since(Instant::now()))
    }

    /// Has visitors get what is new in the files, also if it is too early for the usual look.
    pub fn look(&mut self, live: &Live) {
        self.next = Instant::now() + OFTEN;
        for group in &mut self.groups {
            let seen: Vec<_> = group.pairs.iter().flat_map(|(chain, key)| [chain, key]).map(|path| stamp(path)).collect();
            let is_new = group.seen != seen;
            if !is_new && group.wrong.is_none() {
                continue;
            }
            // What was no good before is tried each time, because it may be better than one that has ended since.
            let before = group.wrong.take();
            group.seen = seen;
            if let Err(why) = group.take(live) {
                let is_said = before.is_some_and(|(known, is_said)| is_said && known == why);
                // The first time, somebody may still be writing.
                if !is_new && !is_said {
                    eprintln!("{why} Until then, visitors get the one from before.");
                }
                group.wrong = Some((why, is_said || !is_new));
            }
        }
    }

    /// Why the files of a site cannot be used as they are now.
    pub fn problem(&self, site: usize) -> Option<&str> {
        let group = self.groups.iter().find(|group| group.sites.contains(&site))?;
        group.wrong.as_ref().map(|(why, _)| &**why)
    }
}

impl Group {
    /// Uses what is in the files, if it is new and no worse than what visitors get now.
    fn take(&self, live: &Live) -> Result<(), String> {
        let read = |(chain, key): &(PathBuf, PathBuf)| tls::Certificate::from_files(chain, key).map_err(|problem| problem.to_string());
        let new = self.pairs.iter().map(read).collect::<Result<Vec<_>, _>>()?;
        let shown = live.ports.shown(self.sites[0]);
        if new.iter().map(tls::Certificate::first).eq(shown.iter().map(Some)) {
            return Ok(());
        }
        let now = clock::since_1970() / 1000;
        let kept: Vec<_> = shown.iter().filter_map(|one| Certificate::read(one)).filter(|one| one.until > now).collect();
        let kept_names: Vec<_> = kept.iter().flat_map(|one| one.names.clone()).collect();
        let new_names: Vec<_> = new.iter().filter_map(|one| Certificate::read(one.first()?)).flat_map(|one| one.names).collect();
        let mut until = u64::MAX;
        for (one, (path, _)) in new.iter().zip(&self.pairs) {
            let path = path.display();
            until = until.min(one.expires().unwrap_or(u64::MAX));
            if let Some(end) = one.expires().filter(|&end| end <= now && !kept.is_empty()) {
                return Err(format!("The new certificate in {path} ended on {}. Put another one there.", day(end)));
            }
        }
        let path = self.pairs[0].0.display();
        let asked = names(live);
        let mut asked = self.sites.iter().filter_map(|site| asked.get(site)).flatten();
        if let Some(name) = asked.find(|name| covers(&kept_names, name) && !covers(&new_names, name)) {
            return Err(format!(
                "The new certificate in {path} is not for {name}, and the one in use is. Put another one there, or use it as it is with: jetgate reload."
            ));
        }
        self.sites.iter().for_each(|&site| live.ports.renew(site, &new, Vec::new()));
        eprintln!("There is a new certificate in {path}, and it is in use. It is good until {}.", clock::date(until));
        Ok(())
    }
}

fn stamp(path: &Path) -> Option<Stamp> {
    let about = fs::metadata(path).ok()?;
    Some((about.dev(), about.ino(), about.size(), about.ctime(), about.ctime_nsec()))
}
