//! Records on the disk. They survive a crash and a restart, and the oldest go when the place is used up.
//!
//! The folder holds segments: files that are only added to. A full one ends with a table of its records, so that
//! opening reads the tables and not the bodies. Several servers may use one folder at the same time: each of them
//! writes only into segments that it has made itself.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod segment;
mod sum;

use segment::{Fresh, Growing};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fmt, process};
use sum::Sum;

const SMALLEST: u64 = 1 << 20;
const LARGEST: u64 = 1 << 30;

/// The files of all segments stay open, so there are never more of them. Only a server that starts again and
/// again comes near this number.
const FILES: usize = 256;

/// Where a record is. It is good for the store that gave it, and not after another opening.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    segment: u32,
    /// Of the body.
    start: u32,
    length: u32,
    /// With it a body is read and checked in one call.
    sum: u64,
}

impl Place {
    /// The number of its segment. An older one has a smaller number.
    pub fn segment(self) -> u32 {
        self.segment
    }
}

/// What an opening finds.
#[derive(Clone, Copy, Debug)]
pub enum Seen<'a> {
    Record {
        place: Place,
        label: &'a [u8],
        /// The length of the body.
        bytes: u64,
    },
    Note(&'a [u8]),
}

pub struct Disk {
    folder: PathBuf,
    most: AtomicU64,
    /// The size at which a segment is full, its table included.
    full: AtomicU64,
    /// Its own segments have this name with other numbers.
    own: Name,
    /// The oldest first. The one that is being written is the last.
    list: RwLock<Vec<Segment>>,
    writer: Mutex<Writer>,
}

struct Segment {
    id: u32,
    name: Name,
    size: u64,
    /// None: another server has made it since the opening, so there is no place that leads to it.
    file: Option<Arc<File>>,
}

#[derive(Default)]
struct Writer {
    now: Option<Growing>,
    /// The room made for this segment. A larger segment has to ask for room again.
    reserved: u64,
    /// Whether the folder has the name of the present segment for good.
    named: bool,
    next: u32,
}

impl Writer {
    fn id(&mut self) -> u32 {
        self.next += 1;
        self.next
    }
}

impl Disk {
    /// Tells about all that is there, the oldest first. The segments together take at most `most` bytes.
    pub fn open(folder: &Path, most: u64, seen: &mut dyn FnMut(Seen<'_>)) -> io::Result<Self> {
        Self::open_with(folder, most, usual(most), seen)
    }

    /// With segments of this size, for records that would not fit into the usual ones.
    pub fn open_with(folder: &Path, most: u64, full: u64, seen: &mut dyn FnMut(Seen<'_>)) -> io::Result<Self> {
        let started = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_nanos() as u64);
        let mut disk = Self {
            folder: folder.to_owned(),
            most: most.into(),
            full: full.min(most).min(LARGEST).into(),
            own: Name { number: 0, process: process::id(), started },
            list: RwLock::default(),
            writer: Mutex::default(),
        };
        let number = disk.room(&mut disk.writer(), false)?;
        // Only to learn now whether the folder can be written. A segment is made for the first record.
        let (name, _) = disk.create(number)?;
        disk.delete(name)?;
        let mut bytes = Vec::new();
        for segment in disk.list.get_mut().unwrap_or_else(PoisonError::into_inner) {
            // What cannot be read counts as lost, and goes when it is the oldest.
            let Ok(file) = File::open(segment.name.path(folder)) else { continue };
            segment::tell(&file, segment.id, segment.size.min(LARGEST), &mut bytes, seen);
            segment.file = Some(Arc::new(file));
        }
        Ok(disk)
    }

    /// From now on this is the most, with segments of this size. What is too much goes when the next segment begins.
    pub fn resize(&self, most: u64, full: u64) {
        let mut writer = self.writer();
        let full = full.min(most).min(LARGEST);
        writer.reserved = if most < self.most() { 0 } else { writer.reserved.min(full) };
        self.most.store(most, Relaxed);
        self.full.store(full, Relaxed);
    }

    /// None: it is larger than a segment may be.
    pub fn write(&self, label: &[u8], body: &[&[u8]]) -> io::Result<Option<Place>> {
        let length = body.iter().map(|piece| piece.len() as u64).sum();
        let needed = segment::needs(label, length);
        if needed > self.full() {
            return Ok(None);
        }
        let record = Fresh::new(segment::RECORD, label, body, length);
        let mut writer = self.writer();
        // The limit may have fallen while the checksum was being calculated.
        if needed > self.full() {
            return Ok(None);
        }
        self.append(&mut writer, &record).map(Some)
    }

    /// Something that holds for the records before it, for example that some of them are gone. It is on the disk
    /// for good when this returns.
    pub fn note(&self, text: &[u8]) -> io::Result<()> {
        self.notes(&[text])
    }

    /// The same for several, at the price of one.
    pub fn notes(&self, texts: &[impl AsRef<[u8]>]) -> io::Result<()> {
        let mut rest = texts;
        while let Some((first, more)) = rest.split_first() {
            let mut writer = self.writer();
            let place = self.append_note(&mut writer, first.as_ref())?;
            rest = more;
            // As many as go into the same segment.
            while let Some((next, more)) = rest.split_first() {
                let fresh = Fresh::new(segment::NOTE, next.as_ref(), &[], 0);
                if !writer.now.as_ref().is_some_and(|now| now.fits(&fresh, writer.reserved)) {
                    break;
                }
                self.append_note(&mut writer, next.as_ref())?;
                rest = more;
            }
            self.save(writer, place)?;
        }
        Ok(())
    }

    fn append_note(&self, writer: &mut Writer, text: &[u8]) -> io::Result<Place> {
        if segment::needs(text, 0) > self.full() {
            return Err(io::Error::new(ErrorKind::InvalidInput, "the note is larger than a segment may be"));
        }
        self.append(writer, &Fresh::new(segment::NOTE, text, &[], 0))
    }

    /// Waits until the segment of this place is on the disk for good.
    fn save(&self, mut writer: MutexGuard<'_, Writer>, place: Place) -> io::Result<()> {
        let mut saved = Ok(());
        if !writer.named {
            saved = File::open(&self.folder).and_then(|folder| folder.sync_all());
            writer.named = saved.is_ok();
        }
        // Others write on while the disk is busy with it.
        drop(writer);
        let saved = saved.and_then(|()| self.file(place).map_or(Ok(()), |file| file.sync_data()));
        if saved.is_err() {
            // Nobody knows what the disk has of this segment. The next record gets a new one.
            self.writer().now.take_if(|now| now.id == place.segment);
        }
        saved
    }

    /// The body. None: its segment is deleted, or the bytes are damaged.
    pub fn read(&self, place: Place) -> io::Result<Option<Vec<u8>>> {
        let Some(file) = self.file(place) else { return Ok(None) };
        let mut body = vec![0; place.length as usize];
        match file.read_exact_at(&mut body, u64::from(place.start)) {
            Ok(()) => Ok((Sum::of(&body) == place.sum).then_some(body)),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Without a look at the disk.
    pub fn is_there(&self, place: Place) -> bool {
        self.file(place).is_some()
    }

    /// It goes within the next quarter of what is written.
    pub fn is_old(&self, place: Place) -> bool {
        let list = self.list();
        let since = list.iter().rev().take_while(|segment| segment.id >= place.segment);
        let most = self.most();
        since.map(|segment| segment.size).sum::<u64>() > most - most / 4
    }

    /// Bytes on the disk, all segments together. What another server has written counts as far as it was there
    /// when the present segment was begun.
    pub fn size(&self) -> u64 {
        self.list().iter().map(|segment| segment.size).sum()
    }

    /// The number of the oldest segment. All with a smaller one are gone.
    pub fn oldest(&self) -> u32 {
        self.list().first().map_or(0, |segment| segment.id)
    }

    /// Deletes the oldest segment. False: there is none but the one that is being written.
    pub fn drop_oldest(&self) -> io::Result<bool> {
        let writer = self.writer();
        let mut list = self.list_mut();
        if list.first().is_none_or(|first| writer.now.as_ref().is_some_and(|now| now.id == first.id)) {
            return Ok(false);
        }
        let first = list.remove(0);
        drop(list);
        self.delete(first.name).map(|()| true)
    }

    /// Deletes what other servers have written here since this one has looked. If that fails, some of it may still be there.
    pub fn drop_others(&self) -> io::Result<()> {
        let _writer = self.writer();
        let mut list = self.list_mut();
        list.retain(|known| known.file.is_some());
        let own: Vec<Name> = list.iter().map(|known| known.name).collect();
        drop(list);
        let there = self.there()?;
        let others = there.iter().map(|(name, _)| *name).filter(|name| !own.contains(name));
        others.map(|name| self.delete(name)).fold(Ok(()), Result::and)
    }

    /// Deletes all segments in the folder, also those of other servers.
    pub fn clear(&self) -> io::Result<()> {
        let mut writer = self.writer();
        writer.now = None;
        let gone = std::mem::take(&mut *self.list_mut());
        let there = self.there()?;
        let names = gone.iter().map(|segment| segment.name).chain(there.iter().map(|(name, _)| *name));
        // One that cannot be deleted keeps nobody from trying the others.
        names.map(|name| self.delete(name)).fold(Ok(()), Result::and)
    }

    /// Ends the segment with its table. Also done when the store is dropped.
    pub fn close(&self) {
        let mut writer = self.writer();
        if let Some(now) = writer.now.take() {
            self.end(now);
        }
    }

    fn append(&self, writer: &mut Writer, record: &Fresh<'_>) -> io::Result<Place> {
        let mut now = match writer.now.take() {
            Some(now) if now.fits(record, writer.reserved) => now,
            full => {
                if let Some(full) = full {
                    self.end(full);
                }
                self.begin(writer)?
            }
        };
        let place = now.add(record);
        // After an error the part that was written goes again. If that fails too, the next record gets a new
        // segment.
        if place.is_ok() || now.cut().is_ok() {
            self.grown(now.length);
            writer.now = Some(now);
        }
        place
    }

    fn begin(&self, writer: &mut Writer) -> io::Result<Growing> {
        let number = self.room(writer, true)?;
        let (name, file) = self.create(number)?;
        let (id, file) = (writer.id(), Arc::new(file));
        writer.named = false;
        writer.reserved = self.full();
        self.list_mut().push(Segment { id, name, size: 0, file: Some(file.clone()) });
        Ok(Growing::new(id, file))
    }

    /// Without a table a segment is read record by record, so an error loses nothing.
    fn end(&self, mut now: Growing) {
        if now.end().is_ok() || now.cut().is_ok() {
            self.grown(now.length);
        }
    }

    fn grown(&self, size: u64) {
        if let Some(last) = self.list_mut().last_mut() {
            last.size = size;
        }
    }

    /// Enforces both limits and returns the next segment number. Only a write needs room for a new segment.
    fn room(&self, writer: &mut Writer, writing: bool) -> io::Result<u64> {
        let made = DirBuilder::new().recursive(true).mode(0o700).create(&self.folder);
        made.map_err(|error| cannot("make the folder", &self.folder, &error))?;
        let there = self.there().map_err(|error| cannot("read the folder", &self.folder, &error))?;
        let is_there = |name: &Name| there.binary_search_by_key(name, |found| found.0).is_ok();
        let mut list = self.list_mut();
        let mut gone: Vec<Segment> = list.extract_if(.., |known| !is_there(&known.name)).collect();
        for &(name, size) in &there {
            match list.iter_mut().find(|known| known.name == name) {
                Some(known) => known.size = size,
                None => list.push(Segment { id: writer.id(), name, size, file: None }),
            }
        }
        let (mut old, mut left) = (0, list.iter().map(|segment| segment.size).sum::<u64>());
        let most = self.most();
        let (reserve, files) = if writing { (self.full(), FILES - 1) } else { (0, FILES) };
        while old < list.len() && (left + reserve > most || list.len() - old > files) {
            left -= list[old].size;
            old += 1;
        }
        gone.extend(list.drain(..old));
        // Deleting and closing take their time, and nobody who reads has to wait for it.
        drop(list);
        gone.iter().try_for_each(|segment| self.delete(segment.name))?;
        Ok(there.last().map_or(1, |(name, _)| name.number.saturating_add(1)))
    }

    /// The segments in the folder with their sizes, sorted. Other files are none of our business.
    fn there(&self) -> io::Result<Vec<(Name, u64)>> {
        let mut there = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().and_then(Name::read) else { continue };
            // Another server may have deleted it in this moment.
            let Ok(about) = entry.metadata() else { continue };
            if about.is_file() {
                there.push((name, about.len()));
            }
        }
        there.sort_unstable();
        Ok(there)
    }

    fn create(&self, mut number: u64) -> io::Result<(Name, File)> {
        loop {
            let name = Name { number, ..self.own };
            let path = name.path(&self.folder);
            match OpenOptions::new().read(true).append(true).create_new(true).mode(0o600).open(&path) {
                Ok(file) => return Ok((name, file)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => number = number.wrapping_add(1),
                Err(error) => return Err(cannot("make the file", &path, &error)),
            }
        }
    }

    fn delete(&self, name: Name) -> io::Result<()> {
        let path = name.path(&self.folder);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(cannot("delete the file", &path, &error)),
            _ => Ok(()),
        }
    }

    fn full(&self) -> u64 {
        self.full.load(Relaxed)
    }

    fn most(&self) -> u64 {
        self.most.load(Relaxed)
    }

    fn file(&self, place: Place) -> Option<Arc<File>> {
        let list = self.list();
        let at = list.binary_search_by_key(&place.segment, |segment| segment.id).ok()?;
        list[at].file.clone()
    }

    fn list(&self) -> RwLockReadGuard<'_, Vec<Segment>> {
        self.list.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn list_mut(&self) -> RwLockWriteGuard<'_, Vec<Segment>> {
        self.list.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn writer(&self) -> MutexGuard<'_, Writer> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Disk {
    fn drop(&mut self) {
        self.close();
    }
}

/// The usual size of a segment.
pub fn usual(most: u64) -> u64 {
    (most / 64).max(SMALLEST).min(most)
}

/// The name of a segment. The number grows, the rest tells the servers apart that use the folder.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Name {
    number: u64,
    process: u32,
    started: u64,
}

impl Name {
    fn read(text: &str) -> Option<Self> {
        let mut parts = text.strip_suffix(".records")?.split('-');
        let mut part = || u64::from_str_radix(parts.next()?, 16).ok();
        let name = Self { number: part()?, process: part()?.try_into().ok()?, started: part()? };
        // Only what is spelled exactly as here.
        (name.to_string() == text).then_some(name)
    }

    fn path(self, folder: &Path) -> PathBuf {
        folder.join(self.to_string())
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}-{:08x}-{:016x}.records", self.number, self.process, self.started)
    }
}

fn cannot(what: &str, path: &Path, error: &io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("cannot {what} {}: {error}", path.display()))
}
