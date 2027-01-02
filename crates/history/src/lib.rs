//! Keeps every configuration that went live, shows the difference between two of them, and puts one back.
//!
//! The store is a folder that only its owner may open. `objects/HASH` has the contents of a file, once for all changes, and
//! `changes/NUMBER` says which files a change had, where they stood and who had which rights. Everything is written into `new`,
//! synced and only then renamed, so a crash leaves a change whole or not at all. `return` is there while files are put back:
//! `finish` completes that work after a crash. Of keys and passwords only path, size and hash are known.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
mod diff;
mod disk;
mod place;
mod record;
#[cfg(test)]
mod tests;

use aws_lc_rs::digest::{Digest, SHA256, digest};
use place::{Moves, look, state, unstage};
use record::{Entry, Record};
use rustix::{
    fs::{FlockOperation, OFlags, flock},
    io::Errno,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::{self, Write},
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    thread::sleep,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub type Number = u64;
pub type Result<T> = std::result::Result<T, Error>;

/// How long another process may be at work in the store.
const PATIENCE: Duration = Duration::from_secs(10);

/// A file that the configuration was read from.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    pub path: &'a Path,
    /// What the server read. Without it the file is read now.
    pub contents: Option<&'a [u8]>,
    /// A key, a password file or another secret: it is never copied.
    pub is_secret: bool,
}

/// A change in the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub number: Number,
    pub time: SystemTime,
    pub who: String,
    pub files: Vec<PathBuf>,
    /// Only their size and hash are known.
    pub secrets: Vec<PathBuf>,
    /// The files that are not as in the change before, or are gone since. Of the oldest these are all.
    pub changed: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept {
    pub number: Number,
    /// `false` when the last change has the same files, and nothing was written.
    pub is_new: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restored {
    /// The files as they were before: with this number the return can be undone.
    pub before: Number,
    pub written: Vec<PathBuf>,
    pub removed: Vec<PathBuf>,
    /// These are not as they were at that change and stay as they are: secrets, and files outside the folder of the
    /// configuration that a link leads to.
    pub different: Vec<PathBuf>,
    /// What was there before, and what is there now.
    records: (Record, Record),
}

#[derive(Debug)]
pub enum Error {
    /// Another process keeps the store busy.
    Busy,
    /// A return was interrupted: `finish` first, then read the configuration again.
    Interrupted,
    Unknown(Number),
    Broken(PathBuf),
    /// Somebody else changed this file in the meantime.
    Changed(PathBuf),
    /// The file has a secret now, so its present state cannot be kept.
    Secret(PathBuf),
    /// This folder is a link now.
    Link(PathBuf),
    NoFile(PathBuf),
    /// The store belongs to another user, or is no folder.
    Store(PathBuf),
    Disk(&'static str, PathBuf, io::Error),
}

impl Error {
    fn disk(what: &'static str, path: &Path, error: io::Error) -> Self {
        Self::Disk(what, path.to_owned(), error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, to: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy => write!(to, "Another process is at work on the kept configurations. Please try again."),
            Self::Interrupted => write!(to, "A return to an earlier configuration was interrupted and has to be completed first."),
            Self::Unknown(number) => write!(to, "There is no change {number}."),
            Self::Broken(path) => write!(to, "{} is damaged and cannot be used.", path.display()),
            Self::Changed(path) => write!(to, "{} was changed by somebody else in the meantime.", path.display()),
            Self::Secret(path) => write!(
                to,
                "{} contains a key or passwords now. These are never copied, so the file cannot be replaced. Move them into a file of their own first.",
                path.display()
            ),
            Self::Link(path) => write!(to, "{} is a link now, and nothing is written through it.", path.display()),
            Self::NoFile(path) => write!(to, "{} is not a file.", path.display()),
            Self::Store(path) => write!(to, "{} has to be a folder of the user that runs jetgate.", path.display()),
            Self::Disk(what, path, error) => write!(to, "jetgate could not {what} {}: {error}", path.display()),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Disk(_, _, error) = self { Some(error) } else { None }
    }
}

struct Limits {
    changes: usize,
    age: Duration,
    bytes: u64,
    /// So many stay in any case.
    always: usize,
}

const LIMITS: Limits = Limits { changes: 200, age: Duration::from_secs(90 * 24 * 60 * 60), bytes: 100_000_000, always: 5 };

pub struct History {
    store: PathBuf,
    folder: PathBuf,
    limits: Limits,
}

/// How far a return has come. The note about it is in the store before the first file moves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The new files are written beside their places, and nothing has moved.
    Prepare,
    Go,
    /// A step failed, so all files become what they were.
    Back,
}

/// The files as they are now.
struct Now {
    entries: Vec<Entry>,
    contents: HashMap<String, Vec<u8>>,
}

impl Now {
    fn look<'a>(sources: impl IntoIterator<Item = Source<'a>>, mut secrets: HashSet<String>) -> Result<Self> {
        let mut all = BTreeMap::new();
        for source in sources {
            let Some((entry, found)) = look(&source)? else { continue };
            // Named twice, once as a secret: then it is one.
            if found.is_none() || !all.contains_key(&entry.place) {
                all.insert(entry.place.clone(), (entry, found));
            }
        }
        // A copy of a secret under another name is one as well, also of one that was replaced since.
        secrets.extend(all.values().filter(|(entry, found)| found.is_none() && entry.size > 0).map(|(entry, _)| entry.hash.clone()));
        let (mut entries, mut contents) = (Vec::new(), HashMap::new());
        for (mut entry, found) in all.into_values() {
            if secrets.contains(&entry.hash) {
                entry.rights = None;
            } else if let Some(found) = found {
                contents.insert(entry.hash.clone(), found);
            }
            entries.push(entry);
        }
        Ok(Self { entries, contents })
    }
}

impl History {
    /// `store` is made when it is not there. `folder` is the one of the configuration: no link that leads out of it is followed
    /// when files are put back.
    pub fn open(store: &Path, folder: &Path) -> Result<Self> {
        let folder = fs::canonicalize(folder).map_err(|error| Error::disk("read", folder, error))?;
        let make = |path: &Path| {
            let made = DirBuilder::new().recursive(true).mode(0o700).create(path).and_then(|()| fs::symlink_metadata(path));
            made.map_err(|error| Error::disk("write", path, error))
        };
        let found = make(store)?;
        if !found.is_dir() || found.uid() != rustix::process::geteuid().as_raw() {
            return Err(Error::Store(store.to_owned()));
        }
        fs::set_permissions(store, Permissions::from_mode(0o700)).map_err(|error| Error::disk("write", store, error))?;
        for name in ["objects", "changes", "new"] {
            make(&store.join(name))?;
        }
        disk::sync_folder(store)?;
        Ok(Self { store: store.to_owned(), folder, limits: LIMITS })
    }

    /// Keeps the configuration that went live. An error may also mean that only the tidying after it failed.
    pub fn keep(&self, sources: &[Source], time: SystemTime, who: &str) -> Result<Kept> {
        let _lock = self.lock()?;
        if self.journal()?.is_some() {
            return Err(Error::Interrupted);
        }
        let kept = Now::look(sources.iter().copied(), self.known_secrets()?).and_then(|now| self.keep_now(now, time, who));
        let tidied = self.tidy(time);
        kept.and_then(|kept| tidied.map(|()| kept))
    }

    /// The changes, the newest first, and the numbers of those that are damaged.
    pub fn list(&self) -> Result<(Vec<Change>, Vec<Number>)> {
        let _lock = self.lock()?;
        let (mut records, mut damaged) = (Vec::new(), Vec::new());
        for number in self.numbers()?.into_iter().rev() {
            match self.record(number) {
                Ok(record) => records.push(record),
                Err(Error::Broken(_)) => damaged.push(number),
                Err(error) => return Err(error),
            }
        }
        let change = |(at, record): (usize, &Record)| {
            let before = records.get(at + 1).map_or(&[][..], |before| &before.entries);
            let new = record.entries.iter().filter(|entry| !before.contains(entry));
            let gone = before.iter().filter(|old| record.entries.iter().all(|entry| entry.path != old.path));
            Change {
                number: record.number,
                time: UNIX_EPOCH + Duration::from_secs(record.time),
                who: record.who.clone(),
                files: record.files().map(|entry| entry.path.clone()).collect(),
                secrets: record.secrets().map(|entry| entry.path.clone()).collect(),
                changed: new.chain(gone).map(|entry| entry.path.clone()).collect(),
            }
        };
        let changes = records.iter().enumerate().map(change).collect();
        Ok((changes, damaged))
    }

    /// What changed from one to the other, as `diff -u` shows it. Of a secret it only says that it is different.
    pub fn difference(&self, old: Number, new: Number) -> Result<String> {
        let _lock = self.lock()?;
        let (from, to) = (self.record(old)?, self.record(new)?);
        let names = (format!("change {old}"), format!("change {new}"));
        self.compare(&from.entries, &to.entries, &names, None)
    }

    /// What `restore` would change. `sources` are the files of the present configuration.
    pub fn preview(&self, number: Number, sources: &[Source]) -> Result<String> {
        let _lock = self.lock()?;
        let mut to = self.record(number)?;
        let now = self.present(&to, sources)?;
        // present also saves existing files that a restored link will point to. Compare these
        // with the intended files on disk, or the preview would show them being removed.
        let mut targets: BTreeMap<_, _> = to.files().filter_map(|e| e.link.as_ref().map(|(_, target)| (target, e))).collect();
        for entry in &to.entries {
            targets.remove(&entry.path);
        }
        let mut extra = Vec::new();
        for entry in &now.entries {
            if let Some(&file) = targets.get(&entry.path) {
                extra.push(Entry { path: entry.path.clone(), place: entry.path.clone(), link: None, ..file.clone() });
            }
        }
        to.entries.extend(extra);
        self.compare(&now.entries, &to.entries, &("now".to_owned(), format!("change {number}")), Some(&now.contents))
    }

    /// Puts the files of a change back. `sources` are the files of the present configuration, which are read again: they are
    /// kept as a change first, and those that the earlier configuration did not have are removed.
    /// After an error the files are as before, or `finish` still has work to do.
    pub fn restore(&self, number: Number, sources: &[Source], time: SystemTime, who: &str) -> Result<Restored> {
        let _lock = self.lock()?;
        if self.journal()?.is_some() {
            return Err(Error::Interrupted);
        }
        let to = self.record(number)?;
        // A damaged store has to show before anything is changed.
        to.files().try_for_each(|entry| self.object(&entry.hash).map(drop))?;
        let kept = self.present(&to, sources).and_then(|now| self.keep_now(now, time, who));
        if kept.is_err() {
            _ = self.tidy(time);
        }
        let from = self.record(kept?.number)?;
        let nodes = to.nodes(&self.folder);
        if let Some(place) = from.secret_places().into_iter().find(|place| nodes.contains_key(place)) {
            return Err(Error::Secret(place));
        }
        let moves = self.swap(&from, &to)?;
        let mut different = moves.outside;
        for old in &to.entries {
            let source = Source { path: &old.path, contents: None, is_secret: old.rights.is_none() };
            if !matches!(look(&source), Ok(Some((now, _))) if &now == old) {
                different.push(old.path.clone());
            }
        }
        different.sort();
        different.dedup();
        // Everything is in its place. What cannot be tidied now is tried again with the next change.
        _ = self.tidy(time);
        let written = moves.write.into_iter().map(|(place, _)| place).collect();
        Ok(Restored { before: from.number, written, removed: moves.remove, different, records: (from, to) })
    }

    /// Takes a return back whose configuration turned out to be of no use. The files are as before it, and nothing new is kept.
    pub fn undo(&self, restored: &Restored) -> Result<()> {
        let _lock = self.lock()?;
        if self.journal()?.is_some() {
            return Err(Error::Interrupted);
        }
        let (before, now) = &restored.records;
        self.swap(now, before).map(drop)
    }

    /// Completes a return that a crash interrupted, and says to which change. Call it before the configuration is read, at the
    /// start and at every reload. When somebody changed a file since the crash, all files stay as they are, and the error says so.
    pub fn finish(&self) -> Result<Option<Number>> {
        let _lock = self.lock()?;
        let Some((phase, from, to)) = self.journal()? else { return Ok(None) };
        let (from, to) = (self.record(from)?, self.record(to)?);
        let result = if phase == Phase::Prepare { Ok(None) } else { self.go(phase, &from, &to).map(|()| Some(to.number)) };
        if matches!(result, Ok(_) | Err(Error::Changed(_))) {
            self.end(&from, &to)?;
        }
        result
    }

    /// The hashes of all secrets that a change knows.
    fn known_secrets(&self) -> Result<HashSet<String>> {
        let mut all = HashSet::new();
        for number in self.numbers()? {
            match self.record(number) {
                Ok(record) => all.extend(record.secrets().filter(|entry| entry.size > 0).map(|entry| entry.hash.clone())),
                Err(Error::Broken(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(all)
    }

    /// The files of the present configuration, and those of the change that stand on the disk without belonging to it now.
    fn present(&self, to: &Record, sources: &[Source]) -> Result<Now> {
        let sources: Vec<_> = sources.iter().map(|source| Source { contents: None, ..*source }).collect();
        let now = Now::look(sources.iter().copied(), self.known_secrets()?)?;
        let known = Record { number: 0, time: 0, who: String::new(), entries: now.entries };
        let (nodes, secrets) = (known.nodes(&self.folder), known.secret_places());
        let mut also = Vec::new();
        for (place, (_, is_outside)) in to.nodes(&self.folder) {
            if !is_outside && !nodes.contains_key(&place) && !secrets.contains(&place) && state(&place)?.is_some() {
                also.push(place);
            }
        }
        let also = also.iter().map(|path| Source { path, contents: None, is_secret: false });
        Now::look(sources.iter().copied().chain(also), self.known_secrets()?)
    }

    fn swap(&self, from: &Record, to: &Record) -> Result<Moves> {
        let moves = self.plan(Phase::Go, from, to)?;
        if moves.is_empty() {
            return Ok(moves);
        }
        self.note(Phase::Prepare, from, to)?;
        // A full disk shows here, when nothing is changed yet. The second look finds what somebody changed in the meantime.
        let staged = moves.stage(&|hash| self.object(hash)).and_then(|()| self.plan(Phase::Go, from, to));
        if let Err(error) = staged.and_then(|_| self.note(Phase::Go, from, to)) {
            // The note may be there although it could not be synced. Nothing has moved, so it can go.
            self.end(from, to)?;
            return Err(error);
        }
        if let Err(error) = self.go(Phase::Go, from, to) {
            self.note(Phase::Back, to, from)?;
            self.go(Phase::Back, to, from)?;
            self.end(from, to)?;
            return Err(error);
        }
        self.end(from, to)?;
        Ok(moves)
    }

    fn plan(&self, phase: Phase, from: &Record, to: &Record) -> Result<Moves> {
        let (old, new) = (from.nodes(&self.folder), to.nodes(&self.folder));
        // Only what the configuration names itself may go, not what its links lead to. On the way back everything may go that
        // was not there before.
        let mut may_go: BTreeSet<_> = match phase {
            Phase::Back => old.keys().cloned().collect(),
            _ => from.files().map(|entry| entry.place.clone()).collect(),
        };
        for secret in to.secret_places() {
            may_go.remove(&secret);
        }
        Moves::plan(&old, &new, &may_go)
    }

    /// All files of a change to their places. It can be repeated until it succeeds.
    fn go(&self, phase: Phase, from: &Record, to: &Record) -> Result<()> {
        let moves = self.plan(phase, from, to)?;
        moves.stage(&|hash| self.object(hash))?;
        moves.carry_out()
    }

    fn end(&self, from: &Record, to: &Record) -> Result<()> {
        unstage(&from.nodes(&self.folder), &to.nodes(&self.folder))?;
        disk::remove(&self.store.join("return"))?;
        // The work is done. Should the note come back after a power failure, `finish` finds nothing to do.
        _ = disk::sync_folder(&self.store);
        Ok(())
    }

    fn note(&self, phase: Phase, from: &Record, to: &Record) -> Result<()> {
        let word = match phase {
            Phase::Prepare => "prepare",
            Phase::Go => "go",
            Phase::Back => "back",
        };
        self.place("return", format!("{word} {} {}\n", from.number, to.number).as_bytes())?;
        disk::sync_folder(&self.store)
    }

    fn journal(&self) -> Result<Option<(Phase, Number, Number)>> {
        let path = self.store.join("return");
        let text = match fs::read_to_string(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            text => text.map_err(|error| Error::disk("read", &path, error))?,
        };
        let found = || {
            let mut words = text.split_whitespace();
            let phase = match words.next()? {
                "prepare" => Phase::Prepare,
                "go" => Phase::Go,
                "back" => Phase::Back,
                _ => return None,
            };
            Some((phase, words.next()?.parse().ok()?, words.next()?.parse().ok()?))
        };
        found().map(Some).ok_or(Error::Broken(path))
    }

    fn keep_now(&self, now: Now, time: SystemTime, who: &str) -> Result<Kept> {
        for (hash, contents) in &now.contents {
            // One that is damaged is written again.
            if fs::read(self.store.join("objects").join(hash)).ok().as_ref() != Some(contents) {
                self.place(&format!("objects/{hash}"), contents)?;
            }
        }
        disk::sync_folder(&self.store.join("objects"))?;
        let last = self.numbers()?.last().copied();
        if let Some(number) = last
            && self.record(number).is_ok_and(|last| last.entries == now.entries)
        {
            return Ok(Kept { number, is_new: false });
        }
        let number = last.unwrap_or(0) + 1;
        let time = time.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let record = Record { number, time, who: who.to_owned(), entries: now.entries };
        self.place(&format!("changes/{number}"), record.encode().as_bytes())?;
        disk::sync_folder(&self.store.join("changes"))?;
        Ok(Kept { number, is_new: true })
    }

    /// A file of the store, whole or not at all.
    fn place(&self, name: &str, contents: &[u8]) -> Result<()> {
        let new = self.store.join("new").join(name.replace('/', "-"));
        disk::write_new(&new, contents, None)?;
        disk::rename(&new, &self.store.join(name))
    }

    /// Removes the changes beyond the limits, and contents that no change needs.
    fn tidy(&self, time: SystemTime) -> Result<()> {
        for name in self.names("new")? {
            disk::remove(&self.store.join("new").join(name))?;
        }
        // Changes store whole seconds. Compare both ends at the same precision.
        let now = time.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let (mut needed, mut bytes, mut is_whole) = (HashSet::new(), 0, true);
        for (index, number) in self.numbers()?.into_iter().rev().enumerate() {
            let may_go = index >= self.limits.always;
            let path = self.store.join("changes").join(number.to_string());
            let record = match self.record(number) {
                Ok(record) => record,
                Err(Error::Broken(_)) if may_go => {
                    disk::remove(&path)?;
                    continue;
                }
                Err(Error::Broken(_)) => {
                    is_whole = false;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut more = HashSet::new();
            bytes += record
                .files()
                .filter(|entry| !needed.contains(&entry.hash) && more.insert(&entry.hash))
                .map(|entry| entry.size)
                .sum::<u64>();
            let is_old = now.saturating_sub(record.time) > self.limits.age.as_secs();
            if may_go && (index >= self.limits.changes || is_old || bytes > self.limits.bytes) {
                disk::remove(&path)?;
            } else {
                needed.extend(record.files().map(|entry| entry.hash.clone()));
            }
        }
        disk::sync_folder(&self.store.join("changes"))?;
        // What a damaged change needs is not known.
        for name in if is_whole { self.names("objects")? } else { Vec::new() } {
            if !needed.contains(&name) {
                disk::remove(&self.store.join("objects").join(name))?;
            }
        }
        Ok(())
    }

    fn names(&self, folder: &str) -> Result<Vec<String>> {
        let folder = self.store.join(folder);
        let names =
            fs::read_dir(&folder).and_then(|all| all.map(|one| Ok(one?.file_name().into_string().ok())).collect::<io::Result<Vec<_>>>());
        Ok(names.map_err(|error| Error::disk("read", &folder, error))?.into_iter().flatten().collect())
    }

    /// The oldest first.
    fn numbers(&self) -> Result<Vec<Number>> {
        let mut all: Vec<_> = self.names("changes")?.iter().filter_map(|name| name.parse().ok()).collect();
        all.sort_unstable();
        Ok(all)
    }

    fn record(&self, number: Number) -> Result<Record> {
        let path = self.store.join("changes").join(number.to_string());
        let contents = fs::read(&path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Error::Unknown(number),
            _ => Error::disk("read", &path, error),
        })?;
        let record = String::from_utf8(contents).ok().and_then(|text| Record::decode(&text));
        record.filter(|record| record.number == number).ok_or(Error::Broken(path))
    }

    fn object(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.store.join("objects").join(name);
        match fs::read(&path) {
            Ok(contents) if hash(&contents) == name => Ok(contents),
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(Error::disk("read", &path, error)),
            _ => Err(Error::Broken(path)),
        }
    }

    fn compare(&self, from: &[Entry], to: &[Entry], names: &(String, String), now: Option<&HashMap<String, Vec<u8>>>) -> Result<String> {
        let mut pairs: BTreeMap<&Path, [Option<&Entry>; 2]> = BTreeMap::new();
        for (side, entries) in [from, to].into_iter().enumerate() {
            for entry in entries {
                pairs.entry(&entry.path).or_default()[side] = Some(entry);
            }
        }
        let contents = |entry: Option<&Entry>| match entry {
            None => Ok(Vec::new()),
            Some(entry) => now.and_then(|all| all.get(&entry.hash)).map_or_else(|| self.object(&entry.hash), |found| Ok(found.clone())),
        };
        let mut all = String::new();
        for (path, [old, new]) in pairs {
            let shown = path.display();
            if old.or(new).is_some_and(|one| one.rights.is_none()) || new.is_some_and(|new| new.rights.is_none()) {
                if old.map(|old| &old.hash) != new.map(|new| &new.hash) {
                    _ = writeln!(all, "Secret file {shown} is different. Its contents are not shown.");
                }
                continue;
            }
            if let (Some(old), Some(new)) = (old, new) {
                if old.rights != new.rights {
                    let of = |entry: &Entry| entry.rights.map_or_else(String::new, |r| format!("{:04o} {}:{}", r.mode, r.user, r.group));
                    _ = writeln!(all, "Rights of {shown}: {} -> {}", of(old), of(new));
                }
                if old.place != new.place {
                    _ = writeln!(all, "Location of {shown}: {} -> {}", old.place.display(), new.place.display());
                }
                let of = |entry: &Entry| {
                    entry.link.as_ref().map_or_else(|| "a file".to_owned(), |(text, _)| format!("a link to {}", text.display()))
                };
                if of(old) != of(new) {
                    _ = writeln!(all, "{shown}: {} -> {}", of(old), of(new));
                } else if let (Some((_, before)), Some((_, after))) = (&old.link, &new.link)
                    && before != after
                {
                    _ = writeln!(all, "Target of {shown}: {} -> {}", before.display(), after.display());
                    if now.is_some() && old.place == new.place {
                        _ = writeln!(all, "The link itself is unchanged. Check the links along its path before restoring this change.");
                    }
                }
                if old.hash == new.hash {
                    continue;
                }
            }
            let name = |entry: Option<&Entry>, name| entry.map_or_else(|| "/dev/null".to_owned(), |_| format!("{shown}\t{name}"));
            let head = (name(old, &names.0), name(new, &names.1));
            if old.is_none_or(|one| one.size == 0) && new.is_none_or(|one| one.size == 0) {
                _ = writeln!(all, "--- {}\n+++ {}", head.0, head.1);
            }
            diff::unified(&contents(old)?, &contents(new)?, (&head.0, &head.1), &mut all);
        }
        Ok(all)
    }

    /// One process at a time, until the file is closed. A crash closes it as well.
    fn lock(&self) -> Result<File> {
        let path = self.store.join("lock");
        let mut options = OpenOptions::new();
        options.create(true).truncate(false).write(true).mode(0o600).custom_flags(OFlags::NOFOLLOW.bits() as i32);
        let file = options.open(&path).map_err(|error| Error::disk("write", &path, error))?;
        let start = Instant::now();
        loop {
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(file),
                Err(Errno::WOULDBLOCK) if start.elapsed() > PATIENCE => return Err(Error::Busy),
                Err(Errno::WOULDBLOCK | Errno::INTR) => sleep(Duration::from_millis(5)),
                Err(error) => return Err(Error::disk("write", &path, error.into())),
            }
        }
    }
}

fn hash(contents: &[u8]) -> String {
    text_of(digest(&SHA256, contents))
}

fn text_of(hash: Digest) -> String {
    hash.as_ref().iter().fold(String::new(), |mut all, byte| {
        _ = write!(all, "{byte:02x}");
        all
    })
}
