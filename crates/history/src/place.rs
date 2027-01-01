//! The files at their places: what stands there now, and how all of them become those of another change.
use crate::{
    Error, Result, Source, disk,
    disk::Rights,
    hash,
    record::{Entry, Node, Nodes},
    text_of,
};
use aws_lc_rs::digest::{Context, SHA256};
use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder},
    io::{Error as IoError, ErrorKind, Read, Result as IoResult},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

/// Nobody has more in a file of a configuration. One with passwords may lie in a folder of somebody else.
const MEGABYTES: u64 = 64;

/// A file that is not there is no mistake here.
fn there<T>(result: IoResult<T>, path: &Path) -> Result<Option<T>> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(error) => Err(Error::disk("read", path, error)),
    }
}

/// Reads a file of the configuration. Nothing when it is not there.
pub fn look(source: &Source) -> Result<Option<(Entry, Option<Vec<u8>>)>> {
    let path = std::path::absolute(source.path).map_err(|error| Error::disk("read", source.path, error))?;
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else { return Err(Error::NoFile(path)) };
    let Some(folder) = there(fs::canonicalize(folder), &path)? else { return Ok(None) };
    let place = folder.join(name);
    let Some(found) = there(fs::symlink_metadata(&place), &path)? else { return Ok(None) };
    let (link, found) = if found.is_symlink() {
        let Some(target) = there(fs::canonicalize(&place), &path)? else { return Ok(None) };
        let Some(text) = there(fs::read_link(&place), &path)? else { return Ok(None) };
        let Some(found) = there(fs::metadata(&target), &path)? else { return Ok(None) };
        (Some((text, target)), found)
    } else {
        (None, found)
    };
    if !found.is_file() {
        return Err(Error::NoFile(path));
    }
    if source.is_secret && source.contents.is_none() {
        let Some((hash, size)) = there(hash_of(&place), &path)? else { return Ok(None) };
        return Ok(Some((Entry { path, place, link, hash, size, rights: None }, None)));
    }
    let contents = match source.contents {
        Some(contents) => contents.to_vec(),
        None => match there(plain::read(&place, MEGABYTES), &path)? {
            Some(contents) => contents,
            None => return Ok(None),
        },
    };
    let is_secret = source.is_secret || looks_secret(&contents);
    let rights = (!is_secret).then(|| Rights::of(&found));
    let entry = Entry { path, place, link, hash: hash(&contents), size: contents.len() as u64, rights };
    Ok(Some((entry, (!is_secret).then_some(contents))))
}

/// The hash and the size of a file whose contents nobody keeps. So there is never more than a part of it in memory.
fn hash_of(place: &Path) -> IoResult<(String, u64)> {
    let mut file = plain::open(place)?.take((MEGABYTES << 20) + 1);
    let (mut all, mut part, mut size) = (Context::new(&SHA256), vec![0; 64 * 1024], 0);
    loop {
        let length = file.read(&mut part)?;
        if length == 0 {
            break;
        }
        all.update(&part[..length]);
        size += length as u64;
    }
    if size > MEGABYTES << 20 {
        return Err(IoError::new(ErrorKind::FileTooLarge, format!("it has more than {MEGABYTES} MB")));
    }
    Ok((text_of(all.finish()), size))
}

/// A private key, or a file with passwords, also when nobody said so.
pub fn looks_secret(contents: &[u8]) -> bool {
    const KEY: &[u8] = b"PRIVATE KEY-----";
    let is_password = |line: &[u8]| {
        let Some(at) = line.iter().position(|&sign| sign == b':') else { return false };
        !line[..at].iter().any(u8::is_ascii_whitespace) && matches!(line.get(at + 1), Some(b'$' | b'{'))
    };
    let mut lines = contents.split(|&sign| sign == b'\n').map(<[u8]>::trim_ascii);
    let mut lines = lines.by_ref().filter(|line| !line.is_empty() && !line.starts_with(b"#")).peekable();
    contents.windows(KEY.len()).any(|part| part == KEY) || (lines.peek().is_some() && lines.all(is_password))
}

pub fn state(place: &Path) -> Result<Option<Node>> {
    let Some(found) = there(fs::symlink_metadata(place), place)? else { return Ok(None) };
    if found.is_symlink() {
        return Ok(there(fs::read_link(place), place)?.map(Node::Link));
    }
    if !found.is_file() {
        return Err(Error::NoFile(place.to_owned()));
    }
    Ok(there(plain::read(place, MEGABYTES), place)?.map(|contents| Node::File(hash(&contents), Rights::of(&found))))
}

/// The name that the new file has until it takes its place.
fn beside(place: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(place.file_name().unwrap_or_default());
    name.push(".jetgate-new");
    place.with_file_name(name)
}

/// The way from one change to another.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Moves {
    pub write: Vec<(PathBuf, Node)>,
    pub remove: Vec<PathBuf>,
    /// These are different, but only a link out of the folder leads to them.
    pub outside: Vec<PathBuf>,
}

impl Moves {
    /// Only looks. Every place has to be as in one of the two changes, or somebody else was at work there.
    /// Only the places in `may_go` are removed when the second one does not have them.
    pub fn plan(from: &Nodes, to: &Nodes, may_go: &BTreeSet<PathBuf>) -> Result<Self> {
        let mut moves = Self::default();
        for (place, (node, is_outside)) in to {
            let now = state(place)?;
            if now.as_ref() == Some(node) {
                continue;
            }
            if *is_outside {
                moves.outside.push(place.clone());
                continue;
            }
            if now.as_ref() != from.get(place).map(|(node, _)| node) {
                return Err(Error::Changed(place.clone()));
            }
            check_folder(place)?;
            moves.write.push((place.clone(), node.clone()));
        }
        for (place, (node, is_outside)) in from {
            if to.contains_key(place) || !may_go.contains(place) {
                continue;
            }
            match state(place)? {
                None => {}
                Some(_) if *is_outside => moves.outside.push(place.clone()),
                Some(now) if now != *node => return Err(Error::Changed(place.clone())),
                Some(_) => {
                    check_folder(place)?;
                    moves.remove.push(place.clone());
                }
            }
        }
        // A link has to find its file.
        moves.write.sort_by_key(|(_, node)| matches!(node, Node::Link(_)));
        Ok(moves)
    }

    pub const fn is_empty(&self) -> bool {
        self.write.is_empty() && self.remove.is_empty()
    }

    /// Writes every new file beside its place. The configuration is not touched.
    pub fn stage(&self, contents: &dyn Fn(&str) -> Result<Vec<u8>>) -> Result<()> {
        for (place, node) in &self.write {
            let folder = place.parent().unwrap_or(place);
            let missing: Vec<_> = folder.ancestors().take_while(|folder| !folder.exists()).collect();
            let made = DirBuilder::new().recursive(true).mode(0o750).create(folder);
            made.map_err(|error| Error::disk("write", folder, error))?;
            missing.into_iter().filter_map(Path::parent).try_for_each(disk::sync_folder)?;
            let new = beside(place);
            // After a crash it may be there already, and the disk may be full.
            if state(&new)?.as_ref() == Some(node) {
                continue;
            }
            match node {
                Node::File(hash, rights) => disk::write_new(&new, &contents(hash)?, Some(*rights))?,
                Node::Link(text) => disk::write_link(&new, text)?,
            }
        }
        Ok(())
    }

    pub fn carry_out(&self) -> Result<()> {
        for (place, _) in &self.write {
            disk::rename(&beside(place), place)?;
        }
        for place in &self.remove {
            disk::remove(place)?;
        }
        let places = self.write.iter().map(|(place, _)| place).chain(&self.remove);
        let folders: BTreeSet<_> = places.filter_map(|place| place.parent()).collect();
        folders.into_iter().try_for_each(disk::sync_folder)
    }
}

/// Removes what `stage` left behind.
pub fn unstage(from: &Nodes, to: &Nodes) -> Result<()> {
    let mut all = from.iter().chain(to).filter(|(_, (_, is_outside))| !is_outside);
    all.try_for_each(|(place, _)| disk::remove(&beside(place)))
}

/// No folder on the way to a place may have become a link since.
fn check_folder(place: &Path) -> Result<()> {
    for folder in place.ancestors().skip(1) {
        if let Some(real) = there(fs::canonicalize(folder), folder)? {
            return if real == folder { Ok(()) } else { Err(Error::Link(folder.to_owned())) };
        }
        // A link that leads nowhere is not there for `canonicalize`.
        if there(fs::symlink_metadata(folder), folder)?.is_some() {
            return Err(Error::Link(folder.to_owned()));
        }
    }
    Ok(())
}
