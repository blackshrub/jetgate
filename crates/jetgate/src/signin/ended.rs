//! Sessions that were signed out before their time was up. A copy of such a cookie lets nobody in any more: not after a restart or a crash,
//! and not on another server of the cluster.
//!
//! The file has a record for each of them. While a new version takes over, two processes write into it. So each looks once a second whether
//! the other one has added something.
use super::note;
use crate::say;
use std::{
    cmp::Reverse,
    collections::HashMap,
    fs::{File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{FileExt, OpenOptionsExt},
    },
    path::Path,
    sync::{
        Arc, LazyLock, PoisonError, RwLock, RwLockWriteGuard,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

/// So many are remembered.
const MOST: usize = 100_000;
/// When there are more, so many make room at once, because finding them takes a while.
const ROOM: usize = MOST / 10;
/// The sum of the session, the second in which it ends by itself, and a shorter sum that stands for the account.
pub const RECORD: usize = 32 + 8 + 8;
/// So many records that nobody needs may stay in the file, besides as many as there are good ones.
const SPARE: usize = 1_000;

static LIST: LazyLock<RwLock<List>> = LazyLock::new(RwLock::default);
/// The second of the last look at the file.
static LOOKED: AtomicU64 = AtomicU64::new(0);
/// When the log last heard that the file cannot be written.
static UNWRITTEN: AtomicU64 = AtomicU64::new(0);

struct List {
    /// By the sum of the session: when it ends by itself, and whose it is.
    all: HashMap<[u8; 32], (u64, u64)>,
    file: Option<Arc<File>>,
    /// So many bytes of the file are in the list.
    read: u64,
    /// The record before this place.
    last: [u8; RECORD],
}

impl Default for List {
    fn default() -> Self {
        Self { all: HashMap::new(), file: None, read: 0, last: [0; RECORD] }
    }
}

pub fn record(session: [u8; 32], until: u64, account: u64) -> [u8; RECORD] {
    let mut out = [0; RECORD];
    out[..32].copy_from_slice(&session);
    out[32..40].copy_from_slice(&until.to_be_bytes());
    out[40..].copy_from_slice(&account.to_be_bytes());
    out
}

fn read(record: &[u8; RECORD]) -> ([u8; 32], u64, u64) {
    let mut session = [0; 32];
    session.copy_from_slice(&record[..32]);
    let number = |at: usize| record[at..at + 8].iter().fold(0, |number, byte| number << 8 | u64::from(*byte));
    (session, number(32), number(40))
}

/// Only one process at a time works with the file.
fn lock(file: &File, how: libc::c_int) -> io::Result<()> {
    // SAFETY: the file is open, and the call has nothing to do with memory.
    if unsafe { libc::flock(file.as_raw_fd(), how) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// The record that ends at this place of the file.
fn record_before(file: &File, place: u64) -> io::Result<[u8; RECORD]> {
    let mut record = [0; RECORD];
    if let Some(start) = place.checked_sub(RECORD as u64) {
        file.read_exact_at(&mut record, start)?;
    }
    Ok(record)
}

impl List {
    /// Adds these records, and returns those that are new.
    fn add(&mut self, records: &[u8], now: u64) -> Vec<u8> {
        let mut new = Vec::new();
        for record in records.as_chunks::<RECORD>().0 {
            let (session, until, account) = read(record);
            if until <= now || self.all.contains_key(&session) {
                continue;
            }
            if self.all.len() >= MOST {
                self.make_room(now);
            }
            self.all.insert(session, (until, account));
            new.extend(record);
        }
        new
    }

    /// Those go that are over by now. If that is not enough, the accounts with the most sessions lose those that end first. So nobody can
    /// bring back the session of somebody else by signing in and out again and again.
    fn make_room(&mut self, now: u64) {
        self.all.retain(|_, (until, _)| now < *until);
        let too_many = (self.all.len() + ROOM).saturating_sub(MOST);
        if too_many == 0 {
            return;
        }
        let mut all: Vec<_> = self.all.iter().map(|(session, (until, account))| (*account, Reverse(*until), *session)).collect();
        all.sort_unstable();
        // How many of the same account end later.
        let (mut place, mut before) = (0, None);
        let mut all: Vec<_> = all
            .into_iter()
            .map(|(account, until, session)| {
                place = if before == Some(account) { place + 1 } else { 0 };
                before = Some(account);
                (Reverse(place), until.0, session)
            })
            .collect();
        all.sort_unstable();
        all.iter().take(too_many).for_each(|(.., session)| _ = self.all.remove(session));
    }

    /// Reads what another process has written, writes these records behind it, and returns what was new in the file.
    fn exchange(&mut self, records: &[u8], now: u64) -> io::Result<Vec<u8>> {
        let Some(file) = self.file.clone() else { return Ok(Vec::new()) };
        lock(&file, libc::LOCK_EX)?;
        let result = self.exchange_with(&file, records, now);
        lock(&file, libc::LOCK_UN)?;
        result
    }

    fn exchange_with(&mut self, file: &File, records: &[u8], now: u64) -> io::Result<Vec<u8>> {
        let length = file.metadata()?.len();
        if length < self.read || record_before(file, self.read)? != self.last {
            // The other process has thrown out what nobody needs, and the file may have become longer again since.
            self.read = 0;
        }
        let mut bytes = vec![0; (length - self.read) as usize];
        file.read_exact_at(&mut bytes, self.read)?;
        let new = self.add(&bytes, now);
        // A process that was killed may have left a part of a record. The next one takes its place.
        self.read += (bytes.len() / RECORD * RECORD) as u64;
        file.write_all_at(records, self.read)?;
        self.read += records.len() as u64;
        if self.read > ((self.all.len() * 2 + SPARE) * RECORD) as u64 {
            self.tidy(file)?;
        }
        self.last = record_before(file, self.read)?;
        Ok(new)
    }

    /// Throws out what nobody needs. Each record moves towards the beginning, so none is missing at any time.
    fn tidy(&mut self, file: &File) -> io::Result<()> {
        let mut bytes = vec![0; self.read as usize];
        file.read_exact_at(&mut bytes, 0)?;
        let is_good = |record: &&[u8; RECORD]| self.all.contains_key(&read(record).0);
        let kept: Vec<u8> = bytes.as_chunks::<RECORD>().0.iter().filter(is_good).flatten().copied().collect();
        file.write_all_at(&kept, 0)?;
        file.set_len(kept.len() as u64)?;
        self.read = kept.len() as u64;
        Ok(())
    }

    /// The same as `exchange`, and the log hears when it does not work.
    fn note(&mut self, records: &[u8], now: u64) -> Vec<u8> {
        self.exchange(records, now).unwrap_or_else(|why| {
            note(
                &UNWRITTEN,
                &format!(
                    "The file sessions.ended beside the certificates cannot be used: {why}. After the next start, copies of cookies count \
                     again whose sessions were signed out. Check that the disk has room and that the file can be written."
                ),
            );
            Vec::new()
        })
    }
}

fn list() -> RwLockWriteGuard<'static, List> {
    LIST.write().unwrap_or_else(PoisonError::into_inner)
}

/// Opens the file before the first visitor comes. The workers have no right to do so.
pub fn open(path: &Path, now: u64) {
    let mut list = list();
    if list.file.is_some() {
        return;
    }
    match OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).open(path) {
        Ok(file) => {
            list.file = Some(Arc::new(file));
            // Other servers of the cluster may have named some already.
            let known: Vec<u8> = list.records(now);
            list.note(&known, now);
        }
        Err(why) => say::error!(
            "{} cannot be opened: {why}. After a restart, copies of cookies count again whose sessions were signed out. Check who may write \
             into this folder.",
            path.display()
        ),
    }
}

impl List {
    fn records(&self, now: u64) -> Vec<u8> {
        let good = self.all.iter().filter(|(_, (until, _))| now < *until);
        good.flat_map(|(session, (until, account))| record(*session, *until, *account)).collect()
    }
}

/// Whether this session was signed out, and the records that another process has added since the last look.
pub fn has(session: &[u8; 32], now: u64) -> (bool, Vec<u8>) {
    let mut new = Vec::new();
    if LOOKED.load(Relaxed) != now {
        LOOKED.store(now, Relaxed);
        let is_longer = |list: &List| list.file.as_ref().is_some_and(|file| file.metadata().is_ok_and(|about| about.len() != list.read));
        // Most of the time nobody has written, and then nobody has to wait.
        let has_news = is_longer(&LIST.read().unwrap_or_else(PoisonError::into_inner));
        if has_news {
            new = list().note(&[], now);
        }
    }
    (LIST.read().unwrap_or_else(PoisonError::into_inner).all.contains_key(session), new)
}

/// Notes that these sessions count no more. Returns what was new, also of what another process has added.
pub fn end(records: &[u8], now: u64) -> Vec<u8> {
    let mut list = list();
    let mut new = list.add(records, now);
    if !new.is_empty() {
        let others = list.note(&new, now);
        new.extend(others);
    }
    new
}

/// All of them, for a server of the cluster that was away.
pub fn all(now: u64) -> Vec<u8> {
    LIST.read().unwrap_or_else(PoisonError::into_inner).records(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, ops::Range, process};

    fn one(number: u64, until: u64, account: u64) -> [u8; RECORD] {
        let mut session = [0; 32];
        session[..8].copy_from_slice(&number.to_be_bytes());
        record(session, until, account)
    }

    fn knows(list: &List, number: u64) -> bool {
        list.all.contains_key(&read(&one(number, 0, 0)).0)
    }

    #[test]
    fn nobody_pushes_the_session_of_somebody_else_out() {
        let mut list = List::default();
        // Anna ends first of all, and is there before the others.
        list.add(&one(0, 50, 1), 10);
        list.add(&one(1, 15, 1), 10);
        for number in 2..MOST as u64 * 3 {
            list.add(&one(number, 100 + number, 7), 20);
        }
        assert!(knows(&list, 0) && !knows(&list, 1), "the second one was over by itself");
        assert!(list.all.len() <= MOST && list.all.len() >= MOST - ROOM);
        assert!(knows(&list, MOST as u64 * 3 - 1), "the newest one is there");
    }

    #[test]
    fn two_processes_share_a_file() {
        let path = env::temp_dir().join(format!("jetgate-ended-{}", process::id()));
        let open = || {
            let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).unwrap();
            let mut list = List { file: Some(Arc::new(file)), ..List::default() };
            list.exchange(&[], 10).unwrap();
            list
        };
        let end = |list: &mut List, number: u64, until: u64| {
            let new = list.add(&one(number, until, number), 10);
            list.exchange(&new, 10).unwrap();
        };
        let (mut before, mut next) = (open(), open());
        end(&mut before, 1, 100);
        end(&mut next, 2, 100);
        assert!(knows(&next, 1) && !knows(&before, 2));
        before.exchange(&[], 10).unwrap();
        assert!(knows(&before, 2));
        // A process is killed while it writes.
        fs::write(&path, [&fs::read(&path).unwrap()[..], &[1; 7]].concat()).unwrap();
        end(&mut before, 3, 100);
        assert!([1, 2, 3].iter().all(|number| knows(&open(), *number)));
        assert_eq!(fs::metadata(&path).unwrap().len(), 3 * RECORD as u64);
        // What is over goes out of the file, and the other process notices that it is shorter.
        (10..10 + 2 * SPARE as u64).for_each(|number| end(&mut before, number, 20));
        next.exchange(&[], 10).unwrap();
        before.make_room(30);
        end(&mut before, 4, 100);
        assert_eq!(fs::metadata(&path).unwrap().len(), 4 * RECORD as u64);
        end(&mut next, 5, 100);
        before.exchange(&[], 30).unwrap();
        assert!([1, 2, 3, 4, 5].iter().all(|number| knows(&before, *number) && knows(&next, *number)));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_file_that_was_tidied_and_is_long_again_is_read_from_the_beginning() {
        let path = env::temp_dir().join(format!("jetgate-tidied-{}", process::id()));
        let open = || {
            let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).unwrap();
            List { file: Some(Arc::new(file)), ..List::default() }
        };
        let end = |list: &mut List, numbers: Range<u64>, until: u64, now: u64| {
            let records: Vec<u8> = numbers.flat_map(|number| one(number, until, number)).collect();
            let new = list.add(&records, now);
            list.exchange(&new, now).unwrap();
        };
        let (mut before, mut next) = (open(), open());
        end(&mut before, 0..2 * SPARE as u64, 20, 10);
        // The next one throws out all that is over, and then more come than there were.
        next.exchange(&[], 30).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        end(&mut next, 5_000..5_000 + 3 * SPARE as u64, 100, 30);
        before.exchange(&[], 30).unwrap();
        assert!((5_000..5_000 + 3 * SPARE as u64).all(|number| knows(&before, number)));
        fs::remove_file(path).unwrap();
    }
}
