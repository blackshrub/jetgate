//! Certificates that somebody else renews. The server sees by itself when there is a new one, so nobody has to say it.
use super::list::names;
use crate::{clock, say, secure::List, setup::Live};
use certificates::{Certificate, covers, day};
use config::model;
use plain::named;
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// How often the files are looked at.
const OFTEN: Duration = Duration::from_secs(60);

/// What changes when a file is written, replaced or handed to somebody else.
pub type Stamp = (u64, u64, u64, i64, i64);

/// The files of all sites, by those who share them.
pub struct Files {
    groups: Vec<Group>,
    /// Those that hold for more than one site, as they were when they were read. The whole configuration is taken over again for them.
    others: Vec<(PathBuf, Option<Stamp>)>,
    /// What stood in the way of that, how the files were then, and whether the log has it.
    failed: Option<(String, Vec<Option<Stamp>>, bool)>,
    /// The lists of revoked certificates, and what the owner has heard about each.
    lists: Vec<(List, Option<String>)>,
    next: Instant,
}

struct Group {
    /// The numbers of the sites.
    sites: Vec<usize>,
    pairs: Vec<model::Pair>,
    /// How the files were when they were read last.
    seen: Vec<Option<Stamp>>,
    /// Why they cannot be used, and whether the log has it.
    wrong: Option<(String, bool)>,
}

impl Files {
    pub fn new(live: &Live, base: &Path) -> Self {
        let mut groups: Vec<Group> = Vec::new();
        for number in 0..live.config.sites.len() + live.config.streams.len() {
            let Some(model::Certificate::Files(files)) = live.config.tls(number).map(|tls| &tls.certificate) else { continue };
            if !live.ports.is_open(number) {
                continue;
            }
            let pairs: Vec<_> = files.iter().map(|pair| pair.below(base)).collect();
            match groups.iter_mut().find(|group| group.pairs == pairs) {
                Some(group) => group.sites.push(number),
                None => groups.push(Group { sites: vec![number], pairs, seen: Vec::new(), wrong: None }),
            }
        }
        let lists = live.ports.lists.iter().map(|list| (list.clone(), list.note())).collect();
        Self { groups, others: live.ports.read.clone(), failed: None, lists, next: Instant::now() + OFTEN }
    }

    /// The time until the next look, if there is anything to look at.
    pub fn time(&self) -> Option<Duration> {
        (!self.groups.is_empty() || !self.others.is_empty()).then(|| self.next.saturating_duration_since(Instant::now()))
    }

    /// Has visitors get what is new in the files, also if it is too early for the usual look. Gives back the names of new files that need
    /// the whole configuration to be taken over again.
    pub fn look(&mut self, live: &Live) -> Option<Vec<PathBuf>> {
        self.next = Instant::now() + OFTEN;
        for (list, said) in &mut self.lists {
            let note = list.note();
            if note != *said {
                note.iter().for_each(|note| say::warning!("{note}"));
                *said = note;
            }
        }
        for group in &mut self.groups {
            let files = group.pairs.iter().flat_map(|pair| [Some(&pair.chain), Some(&pair.key), pair.password.as_ref()]);
            let seen: Vec<_> = files.flatten().map(|path| stamp(path)).collect();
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
                    let until = match live.ports.shown(group.sites[0]).is_empty() {
                        true => "nobody gets in who needs it",
                        false => "visitors get the one from before",
                    };
                    say::error!("{why} Until then, {until}.");
                }
                group.wrong = Some((why, is_said || !is_new));
            }
            live.ports.troubles.note_files(&group.sites, group.wrong.as_ref().map(|(why, _)| &**why));
        }
        let new: Vec<_> = self.others.iter().filter(|(path, then)| stamp(path) != *then).map(|(path, _)| path.clone()).collect();
        (!new.is_empty()).then_some(new)
    }

    /// The configuration could not be taken over again with what is in the files now.
    pub fn failed(&mut self, new: &str, why: String) {
        let now: Vec<_> = self.others.iter().map(|(path, _)| stamp(path)).collect();
        let before = self.failed.take().filter(|(known, ..)| *known == why);
        let mut is_said = before.as_ref().is_some_and(|(.., is_said)| *is_said);
        // The first time, somebody may still be writing.
        if !is_said && before.is_some_and(|(_, then, _)| then == now) {
            say::error!("What is new in {new} cannot be used, so what was there before still counts: {why}");
            is_said = true;
        }
        self.failed = Some((why, now, is_said));
    }
}

impl Group {
    /// Uses what is in the files, if it is new and no worse than what visitors get now.
    fn take(&self, live: &Live) -> Result<(), String> {
        let read = |pair: &model::Pair| {
            let password = pair.password.as_deref();
            tls::Certificate::from_files(&pair.chain, &pair.key, password).map_err(|problem| problem.to_string())
        };
        let new = self.pairs.iter().map(read).collect::<Result<Vec<_>, _>>()?;
        if live.ports.shows(self.sites[0], &new) {
            return Ok(());
        }
        let now = clock::since_1970() / 1000;
        let shown = live.ports.shown(self.sites[0]);
        let kept: Vec<_> = shown.iter().filter_map(|one| Certificate::read(one)).filter(|one| one.from <= now && one.until > now).collect();
        let kept_names: Vec<_> = kept.iter().flat_map(|one| one.names.clone()).collect();
        let mut new_names = Vec::new();
        let mut until = u64::MAX;
        for (one, pair) in new.iter().zip(&self.pairs) {
            let path = pair.chain.display();
            if let Some(leaf) = one.first().and_then(|der| Certificate::read(der)) {
                if leaf.from > now {
                    return Err(format!(
                        "The new certificate in {path} is not valid until {}. Wait until then or put another one there.",
                        clock::date(leaf.from)
                    ));
                }
                new_names.extend(leaf.names);
            }
            until = until.min(one.expires().unwrap_or(u64::MAX));
            if let Some(end) = one.expires().filter(|&end| end <= now && !kept.is_empty()) {
                return Err(format!("The new certificate in {path} ended on {}. Put another one there.", day(end)));
            }
        }
        let path = self.pairs[0].chain.display();
        let asked = names(live);
        let mut asked = self.sites.iter().filter_map(|site| asked.get(site)).flatten();
        if let Some(name) = asked.find(|name| covers(&kept_names, name) && !covers(&new_names, name)) {
            return Err(format!(
                "The new certificate in {path} is not for {name}, and the one in use is. Put another one there, or use it as it is with: jetgate reload."
            ));
        }
        self.sites.iter().for_each(|&site| live.ports.renew(site, &new, Vec::new()));
        self.pairs.iter().for_each(|pair| live.ports.found(pair));
        say::info!("There is a new certificate in {path}, and it is in use. It is good until {}.", clock::date(until));
        Ok(())
    }
}

pub fn stamp(path: &Path) -> Option<Stamp> {
    let about = named::metadata(path).ok()?;
    Some((about.dev(), about.ino(), about.size(), about.ctime(), about.ctime_nsec()))
}
