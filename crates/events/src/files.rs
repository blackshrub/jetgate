//! The files of the store. `NUMBER.log` holds the events from that number on, one after the other. `NUMBER.index` holds the
//! earliest and the latest time in it (8 bytes each), then 8 bytes for each event: its distance to NUMBER and its place.
//!
//! Only the thread of the store writes. It publishes how far a file is good after the bytes are there, and readers open
//! the files by themselves, so neither waits for the other.
use crate::entry::{self, HEAD, Head, LONGEST, u32_at, u64_at};
use crate::{Event, Limits, lock};
use rustix::fs::{FlockOperation, OFlags, flock};
use rustix::io::Errno;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

const LARGEST: u64 = 64 << 20;
const DAY: u64 = 86_400_000_000;
/// The two times at the start of an index.
const TIMES: u64 = 16;

/// How far one pair of files is good.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Part {
    pub first: u64,
    pub last: u64,
    count: u64,
    size: u64,
    earliest: u64,
    latest: u64,
}

impl Part {
    fn new(first: u64) -> Part {
        Part { first, last: first, count: 0, size: 0, earliest: u64::MAX, latest: 0 }
    }

    /// Takes an event in, and adds its line to the index.
    fn add(&mut self, head: &Head, index: &mut Vec<u8>) {
        index.extend(((head.number - self.first) as u32).to_le_bytes());
        index.extend((self.size as u32).to_le_bytes());
        self.last = head.number;
        self.count += 1;
        self.size += head.size as u64;
        self.earliest = self.earliest.min(head.time);
        self.latest = self.latest.max(head.time);
    }

    fn index_size(&self) -> u64 {
        TIMES + self.count * 8
    }
}

fn path(folder: &Path, first: u64, end: &str) -> PathBuf {
    folder.join(format!("{first:020}.{end}"))
}

fn open(path: &Path, write: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .create(write)
        .truncate(false)
        .mode(0o600)
        .custom_flags(OFlags::NOFOLLOW.bits() as i32)
        .open(path)
}

fn all(file: &File) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; file.metadata()?.len() as usize];
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes)
}

/// The folder, made if it is not there. A link in its place is an error.
pub fn folder(path: &Path) -> io::Result<File> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    let folder = OpenOptions::new().read(true).custom_flags((OFlags::NOFOLLOW | OFlags::DIRECTORY).bits() as i32).open(path)?;
    folder.set_permissions(fs::Permissions::from_mode(0o700))?;
    Ok(folder)
}

/// The file with the number below which every number may have been given to an event. It also keeps a second process out.
pub struct Numbers(File);

impl Numbers {
    pub fn open(folder: &Path) -> io::Result<(Numbers, Option<u64>)> {
        let path = folder.join("numbers");
        // An empty file left by a failed write is not a new store.
        let (file, new) = match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path) {
            Ok(file) => (file, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (open(&path, true)?, false),
            Err(error) => return Err(error),
        };
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Err(Errno::WOULDBLOCK) => {
                let used = format!("another process already writes events into {}", folder.display());
                return Err(io::Error::new(io::ErrorKind::ResourceBusy, used));
            }
            result => result?,
        }
        let numbers = Numbers(file);
        let saved = if new { Some(1) } else { numbers.read()? };
        Ok((numbers, saved))
    }

    /// A torn write can be recovered from the logs. A read error must leave the file alone.
    fn read(&self) -> io::Result<Option<u64>> {
        let mut bytes = [0; 12];
        match self.0.read_exact_at(&mut bytes, 0) {
            Ok(()) => Ok((zlib_rs::crc32::crc32(0, &bytes[..8]) == u32_at(&bytes, 8)).then(|| u64_at(&bytes, 0))),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Returns only when the number is on the disk. It is written in place, which also works on a full disk.
    pub fn write(&self, number: u64) -> io::Result<()> {
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&number.to_le_bytes());
        let sum = zlib_rs::crc32::crc32(0, &bytes[..8]);
        bytes[8..].copy_from_slice(&sum.to_le_bytes());
        self.0.write_all_at(&bytes, 0)?;
        self.0.sync_data()
    }
}

impl Drop for Numbers {
    fn drop(&mut self) {
        // A program that is just being started has a copy of the descriptor for a moment, and would keep the lock with it.
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

struct Newest {
    part: Part,
    log: File,
    index: File,
}

pub struct Files {
    path: PathBuf,
    folder: File,
    limits: Limits,
    /// The size at which a new file begins.
    full: u64,
    newest: Option<Newest>,
    parts: Arc<Mutex<Vec<Part>>>,
    pub unsynced: bool,
}

impl Files {
    pub fn open(path_: &Path, folder: File, limits: Limits, saved: Option<u64>) -> io::Result<(Files, u64)> {
        let limits = Limits { bytes: limits.bytes.max(1 << 20), ..limits };
        let mut firsts: Vec<u64> = vec![];
        for file in fs::read_dir(path_)? {
            let file = file?;
            let name = file.file_name();
            if let Some(first) = name.to_str().and_then(|name| name.strip_suffix(".log")?.parse().ok())
                && file.path() == path(path_, first, "log")
            {
                firsts.push(first);
            }
        }
        firsts.sort_unstable();
        let newest = firsts.last().copied();
        // Only the newest file can have a torn end. The others are taken as they are when their index fits.
        // A file that cannot be read is left alone and does not keep the server from starting.
        let read = |first| if Some(first) == newest { None } else { known(path_, first) }.or_else(|| repair(path_, first).ok().flatten());
        let parts: Vec<Part> = firsts.into_iter().filter_map(read).collect();
        // A file that returns later must not overlap newer events written into its predecessor.
        let last = parts.last().filter(|part| Some(part.first) == newest);
        let next = match (saved, last, newest) {
            (Some(number), _, _) if newest.is_none_or(|first| number > first) => {
                number.max(last.map_or(1, |part| part.last.saturating_add(1)))
            }
            // If the number file is damaged, leave room for numbers reserved but not written. For an unreadable
            // log, even the last offset is unknown. Leave room for the entire range of its index.
            (_, Some(part), _) => part.last.saturating_add(1 + 2 * crate::AHEAD),
            (_, None, Some(first)) => first.saturating_add(1 + u64::from(u32::MAX) + 2 * crate::AHEAD),
            (_, None, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the event number is damaged and no log remains. Restore the last valid \"numbers\" file before reopening the store",
                ));
            }
        };
        let newest = match last {
            Some(part) => Some(Newest {
                part: *part,
                log: open(&path(path_, part.first, "log"), true)?,
                index: open(&path(path_, part.first, "index"), true)?,
            }),
            None => None,
        };
        let full = (limits.bytes / 4).min(LARGEST);
        Ok((Files { path: path_.into(), folder, limits, full, newest, parts: Arc::new(Mutex::new(parts)), unsynced: false }, next))
    }

    pub fn parts(&self) -> Arc<Mutex<Vec<Part>>> {
        self.parts.clone()
    }

    fn fits(&self, part: &Part, head: &Head) -> bool {
        // A file covers a day at most, so that the limit in days also holds for a site with few events.
        let span = part.latest.max(head.time) - part.earliest.min(head.time);
        let room = part.size + head.size as u64 <= self.full && span < DAY;
        head.number - part.first <= u32::MAX as u64 && (part.count == 0 || room)
    }

    /// Writes the events and says how many of them were lost, for example because the disk is full.
    pub fn append(&mut self, mut batch: &mut [u8]) -> u64 {
        let mut lost = 0;
        let mut index = vec![];
        while let Some(head) = entry::head(batch) {
            let begun = self.begin(&head);
            let before = self.newest.as_ref().map_or(Part::new(head.number), |newest| newest.part);
            let (mut part, mut used) = (before, 0);
            index.clear();
            while let Some(head) = entry::head(&batch[used..]).filter(|head| begun.is_err() || self.fits(&part, head)) {
                entry::seal(&mut batch[used..used + head.size]);
                part.add(&head, &mut index);
                used += head.size;
            }
            let (now, later) = batch.split_at_mut(used);
            match begun.and_then(|()| self.write(&before, &part, now, &index)) {
                Ok(()) => self.publish(part),
                Err(_) => lost += index.len() as u64 / 8,
            }
            batch = later;
        }
        lost
    }

    /// Makes sure that the newest file has room for this event.
    fn begin(&mut self, head: &Head) -> io::Result<()> {
        if self.newest.as_ref().is_some_and(|newest| self.fits(&newest.part, head)) {
            return Ok(());
        }
        self.sync();
        let log = open(&path(&self.path, head.number, "log"), true)?;
        let index = open(&path(&self.path, head.number, "index"), true)?;
        self.newest = Some(Newest { part: Part::new(head.number), log, index });
        self.folder.sync_all()
    }

    fn write(&mut self, before: &Part, after: &Part, events: &[u8], index: &[u8]) -> io::Result<()> {
        let header = if before.count == 0 { TIMES } else { 0 };
        self.prune(after.latest, (events.len() + index.len()) as u64 + header);
        let Some(newest) = &self.newest else { return Err(io::ErrorKind::NotFound.into()) };
        let times = [after.earliest.to_le_bytes(), after.latest.to_le_bytes()].concat();
        let written = (newest.log.write_all_at(events, before.size))
            .and_then(|()| newest.index.write_all_at(index, before.index_size()))
            .and_then(|()| newest.index.write_all_at(&times, 0));
        if written.is_err() {
            // What is there of these events goes away again. If that fails too, the next events are written over it.
            let _ = newest.log.set_len(before.size);
            let _ = newest.index.set_len(before.index_size());
        }
        self.unsynced = true;
        written
    }

    fn publish(&mut self, part: Part) {
        if let Some(newest) = &mut self.newest {
            newest.part = part;
        }
        let mut parts = lock(&self.parts);
        match parts.last_mut() {
            Some(last) if last.first == part.first => *last = part,
            _ => parts.push(part),
        }
    }

    /// Removes the oldest files until the next write fits, and those that are too old.
    pub fn prune(&mut self, now: u64, more: u64) {
        let oldest = if self.limits.days == 0 { 0 } else { now.saturating_sub(self.limits.days as u64 * DAY) };
        // Only a write in progress needs to keep the open pair.
        let newest = self.newest.as_ref().map(|newest| newest.part.first);
        let mut gone = vec![];
        let mut parts = lock(&self.parts);
        let mut size = more + parts.iter().map(|part| part.size + part.index_size()).sum::<u64>();
        parts.retain(|part| {
            let stays = more > 0 && Some(part.first) == newest || (size <= self.limits.bytes && part.latest >= oldest);
            if !stays {
                if Some(part.first) == newest {
                    self.newest = None;
                }
                size -= part.size + part.index_size();
                gone.push(part.first);
            }
            stays
        });
        drop(parts);
        for first in gone {
            // The index goes first: a log without an index gets a new one, an index without a log would stay forever.
            let _ = fs::remove_file(path(&self.path, first, "index"));
            let _ = fs::remove_file(path(&self.path, first, "log"));
        }
    }

    /// An error here changes nothing for the running server: the events are written, and only a loss of power could take them.
    pub fn sync(&mut self) {
        if let Some(newest) = &self.newest {
            let _ = newest.log.sync_data();
            let _ = newest.index.sync_data();
        }
        self.unsynced = false;
    }
}

/// A file whose index leads exactly to its last event.
fn known(folder: &Path, first: u64) -> Option<Part> {
    let index = open(&path(folder, first, "index"), false).ok()?;
    let log = open(&path(folder, first, "log"), false).ok()?;
    let (long, size) = (index.metadata().ok()?.len(), log.metadata().ok()?.len());
    let count = long.checked_sub(TIMES).filter(|lines| lines % 8 == 0 && *lines > 0)? / 8;
    let mut times = [0; TIMES as usize];
    index.read_exact_at(&mut times, 0).ok()?;
    let (away, at) = line(&index, count - 1)?;
    let last = read(&log, at, size)?;
    let ends = at + (HEAD + last.text.len()) as u64 == size && last.number == first + away;
    ends.then(|| Part { first, last: last.number, count, size, earliest: u64_at(&times, 0), latest: u64_at(&times, 8) })
}

/// Reads a file from the start, cuts off a torn end and writes the index anew. A file without an event is removed.
fn repair(folder: &Path, first: u64) -> io::Result<Option<Part>> {
    let (log, index) = (open(&path(folder, first, "log"), true)?, open(&path(folder, first, "index"), true)?);
    let (bytes, old) = (all(&log)?, all(&index)?);
    let mut places = old.get(TIMES as usize..).unwrap_or(&[]).chunks_exact(8).map(|line| u32_at(line, 4) as usize).peekable();
    let (mut part, mut lines, mut at) = (Part::new(first), vec![0; TIMES as usize], 0);
    let sound = |at: usize, part: &Part| {
        let head = entry::sound(bytes.get(at..)?)?;
        let rises = head.number > part.last || (part.count == 0 && head.number >= first);
        (rises && head.number - first <= u32::MAX as u64).then_some(head)
    };
    loop {
        if let Some(head) = sound(at, &part) {
            // The place in the file counts, also behind a damaged entry.
            part.size = at as u64;
            part.add(&head, &mut lines);
            at += head.size;
            continue;
        }
        // Behind a damaged entry the old index knows where the next one starts, or else the lengths do. A search through
        // the bytes would also find what a visitor has put into a text to look like an entry.
        while places.next_if(|place| *place <= at).is_some() {}
        let next = places.clone().find(|place| sound(*place, &part).is_some());
        let mut lengths = std::iter::successors(Some(at), |at| Some(at + entry::head(bytes.get(*at..)?)?.size)).skip(1);
        let next = next.or_else(|| lengths.find(|place| sound(*place, &part).is_some()));
        let Some(next) = next else { break };
        at = next;
    }
    if part.count == 0 {
        fs::remove_file(path(folder, first, "index"))?;
        fs::remove_file(path(folder, first, "log"))?;
        return Ok(None);
    }
    lines[..8].copy_from_slice(&part.earliest.to_le_bytes());
    lines[8..16].copy_from_slice(&part.latest.to_le_bytes());
    log.set_len(part.size)?;
    index.set_len(0)?;
    index.write_all_at(&lines, 0)?;
    log.sync_data()?;
    index.sync_data()?;
    Ok(Some(part))
}

/// A line of the index: how far the number is from the first one, and the place.
fn line(index: &File, at: u64) -> Option<(u64, u64)> {
    let mut line = [0; 8];
    index.read_exact_at(&mut line, TIMES + at * 8).ok()?;
    Some((u32_at(&line, 0) as u64, u32_at(&line, 4) as u64))
}

fn read(log: &File, at: u64, end: u64) -> Option<Event> {
    let mut bytes = vec![0; end.checked_sub(at)?.min(1024) as usize];
    log.read_exact_at(&mut bytes, at).ok()?;
    let size = entry::head(&bytes)?.size;
    if size > bytes.len() {
        bytes.resize(size, 0);
        log.read_exact_at(&mut bytes, at).ok()?;
    }
    entry::event(&bytes)
}

pub fn find(folder: &Path, parts: &[Part], number: u64) -> Option<Event> {
    let part = parts[..parts.partition_point(|part| part.first <= number)].last().filter(|part| number <= part.last)?;
    let index = open(&path(folder, part.first, "index"), false).ok()?;
    let away = number - part.first;
    // Without a gap the line is the distance itself, and with one it is before that.
    let (mut low, mut high) = (0, away.min(part.count - 1));
    let mut middle = high;
    let at = loop {
        let (found, at) = line(&index, middle)?;
        match found.cmp(&away) {
            std::cmp::Ordering::Equal => break at,
            std::cmp::Ordering::Less => low = middle + 1,
            std::cmp::Ordering::Greater => high = middle.checked_sub(1)?,
        }
        if low > high {
            return None;
        }
        middle = low + (high - low) / 2;
    };
    read(&open(&path(folder, part.first, "log"), false).ok()?, at, part.size).filter(|event| event.number == number)
}

pub fn between(folder: &Path, parts: &[Part], from: u64, to: u64, most: usize) -> Vec<Event> {
    let mut found = vec![];
    for part in parts.iter().rev().filter(|part| part.earliest <= to && part.latest >= from) {
        if found.len() >= most {
            break;
        }
        // A file that has just been removed is gone for the reader too.
        let _ = newest_first(folder, part, from, to, most, &mut found);
    }
    found
}

/// Reads the file from its end in steps. The clock may have been set back, so the times need not rise.
fn newest_first(folder: &Path, part: &Part, from: u64, to: u64, most: usize, found: &mut Vec<Event>) -> io::Result<()> {
    const STEP: u64 = 256;
    let (log, index) = (open(&path(folder, part.first, "log"), false)?, open(&path(folder, part.first, "index"), false)?);
    let (mut left, mut end) = (part.count, part.size);
    while left > 0 {
        let step = left.min(STEP);
        let mut lines = vec![0; step as usize * 8];
        index.read_exact_at(&mut lines, TIMES + (left - step) * 8)?;
        let start = u32_at(&lines, 4) as u64;
        // A damaged index can say anything. A step is never longer than its events can be.
        let long = end.checked_sub(start).filter(|long| *long <= STEP * (HEAD + LONGEST) as u64 * 2).ok_or(io::ErrorKind::InvalidData)?;
        let mut bytes = vec![0; long as usize];
        log.read_exact_at(&mut bytes, start)?;
        for line in lines.chunks_exact(8).rev() {
            let at = (u32_at(line, 4) as u64).checked_sub(start).map(|at| at as usize);
            let Some(entry) = at.and_then(|at| bytes.get(at..)) else { continue };
            let Some(head) = entry::head(entry).filter(|head| (from..=to).contains(&head.time)) else { continue };
            found.extend(entry::event(entry).filter(|_| head.number >= part.first));
            if found.len() >= most {
                return Ok(());
            }
        }
        (left, end) = (left - step, start);
    }
    Ok(())
}
