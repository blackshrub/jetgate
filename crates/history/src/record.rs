//! What is known about one change: its files with their rights and the hashes of their contents.
use crate::{Number, disk::Rights, hash};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt::Write,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

const FIRST: &str = "jetgate-change 1";
/// Stands where there is no link. No escaped text looks like this.
const NOTHING: &str = "%";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// As the configuration names it.
    pub path: PathBuf,
    /// The same without a link among its folders.
    pub place: PathBuf,
    /// What a link at this place says, and the file it leads to in the end.
    pub link: Option<(PathBuf, PathBuf)>,
    pub hash: String,
    pub size: u64,
    /// Nothing for a secret: its contents are not kept.
    pub rights: Option<Rights>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub number: Number,
    pub time: u64,
    pub who: String,
    pub entries: Vec<Entry>,
}

/// What stands at one place of the disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    File(String, Rights),
    Link(PathBuf),
}

/// The places of a change. `true` marks one that only a link out of the folder of the configuration leads to.
pub type Nodes = BTreeMap<PathBuf, (Node, bool)>;

impl Record {
    pub fn files(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|entry| entry.rights.is_some())
    }

    pub fn secrets(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|entry| entry.rights.is_none())
    }

    /// Nothing may ever be written or removed here.
    pub fn secret_places(&self) -> BTreeSet<PathBuf> {
        let secrets = self.secrets().flat_map(|entry| [Some(&entry.place), entry.link.as_ref().map(|(_, target)| target)]);
        secrets.flatten().cloned().collect()
    }

    pub fn nodes(&self, folder: &Path) -> Nodes {
        let mut nodes = Nodes::new();
        let mut add = |place: &Path, node, is_outside: bool| {
            nodes.entry(place.to_owned()).and_modify(|(_, known)| *known &= is_outside).or_insert((node, is_outside));
        };
        for entry in self.files() {
            let Some(rights) = entry.rights else { continue };
            let file = Node::File(entry.hash.clone(), rights);
            let is_outside = entry.place != entry.path && !entry.place.starts_with(folder);
            match &entry.link {
                None => add(&entry.place, file, is_outside),
                Some((text, target)) => {
                    add(&entry.place, Node::Link(text.clone()), is_outside);
                    add(target, file, !target.starts_with(folder));
                }
            }
        }
        nodes
    }

    pub fn encode(&self) -> String {
        let mut text = format!("{FIRST}\nnumber {}\ntime {}\nwho {}\n", self.number, self.time, escape(self.who.as_bytes()));
        for Entry { path, place, link, hash, size, rights } in &self.entries {
            let kind = rights.map_or_else(|| "secret".to_owned(), |Rights { mode, user, group }| format!("file {mode:o} {user} {group}"));
            let of = |path: &Path| escape(path.as_os_str().as_bytes());
            let (says, target) = link.as_ref().map_or((NOTHING.to_owned(), NOTHING.to_owned()), |(says, target)| (of(says), of(target)));
            _ = writeln!(text, "{hash} {size} {} {} {says} {target} {kind}", of(path), of(place));
        }
        _ = writeln!(text, "end {}", hash(text.as_bytes()));
        text
    }

    /// Nothing when one sign of it is not as it was written.
    pub fn decode(text: &str) -> Option<Self> {
        let (body, end) = text.trim_end_matches('\n').rsplit_once('\n')?;
        if end.strip_prefix("end ")? != hash(format!("{body}\n").as_bytes()) {
            return None;
        }
        let mut lines = body.lines();
        (lines.next()? == FIRST).then_some(())?;
        let number = lines.next()?.strip_prefix("number ")?.parse().ok()?;
        let time = lines.next()?.strip_prefix("time ")?.parse().ok()?;
        let who = String::from_utf8(unescape(lines.next()?.strip_prefix("who ")?)?).ok()?;
        let entries = lines.map(entry).collect::<Option<_>>()?;
        Some(Self { number, time, who, entries })
    }
}

fn entry(line: &str) -> Option<Entry> {
    let parts: Vec<_> = line.split(' ').collect();
    let [hash, size, path, place, says, target, kind @ ..] = &parts[..] else { return None };
    let of = |text: &str| Some(PathBuf::from(OsString::from_vec(unescape(text)?)));
    let rights = match kind {
        ["secret"] => None,
        ["file", mode, user, group] => {
            Some(Rights { mode: u32::from_str_radix(mode, 8).ok()?, user: user.parse().ok()?, group: group.parse().ok()? })
        }
        _ => return None,
    };
    let link = if *says == NOTHING { None } else { Some((of(says)?, of(target)?)) };
    Some(Entry { path: of(path)?, place: of(place)?, link, hash: (*hash).to_owned(), size: size.parse().ok()?, rights })
}

fn escape(text: &[u8]) -> String {
    text.iter().fold(String::new(), |mut all, &sign| {
        if sign.is_ascii_graphic() && sign != b'%' {
            all.push(sign.into());
        } else {
            _ = write!(all, "%{sign:02x}");
        }
        all
    })
}

fn unescape(text: &str) -> Option<Vec<u8>> {
    let mut all = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [sign, after @ ..] = rest {
        rest = after;
        if *sign == b'%' {
            all.push(u8::from_str_radix(std::str::from_utf8(rest.get(..2)?).ok()?, 16).ok()?);
            rest = &rest[2..];
        } else {
            all.push(*sign);
        }
    }
    Some(all)
}
