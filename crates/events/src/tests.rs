use super::*;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32};

const SMALL: Limits = Limits { bytes: 1 << 20, days: 0 };
const LARGE: Limits = Limits { bytes: 100 << 20, days: 0 };
const DAY: u64 = 86_400_000_000;

/// Drop waits at most one second. Before using the same files again the writer must have
/// finished syncing them and released the lock on the number file.
fn close(mut store: Store) {
    let writer = store.thread.take().unwrap();
    drop(store);
    writer.join().unwrap();
}

/// A folder of its own for each test, which goes away with it.
struct Place(PathBuf);

impl Place {
    fn new() -> Place {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let name = format!("events-{}-{}", std::process::id(), COUNT.fetch_add(1, Relaxed));
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Place(path)
    }

    fn store(&self) -> PathBuf {
        self.0.join("store")
    }

    fn files(&self, end: &str) -> Vec<PathBuf> {
        let all = fs::read_dir(self.store()).unwrap().map(|file| file.unwrap().path());
        let mut files: Vec<PathBuf> = all.filter(|path| path.extension().is_some_and(|found| found == end)).collect();
        files.sort();
        files
    }

    fn size(&self) -> u64 {
        [self.files("log"), self.files("index")].concat().iter().map(|path| fs::metadata(path).unwrap().len()).sum()
    }

    /// The same store in a folder of its own.
    fn copy(&self) -> Place {
        let copy = Place::new();
        fs::create_dir(copy.store()).unwrap();
        for file in fs::read_dir(self.store()).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), copy.store().join(file.file_name())).unwrap();
        }
        copy
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn note(store: &Store, texts: std::ops::Range<u64>) {
    for number in texts {
        assert_eq!(store.note(number as u8, format!("event {number}").as_bytes()), Some(number));
    }
}

/// Waits until all events are in files. `find` itself gives the disk no more than a second, and 16 MB may take longer on a busy machine.
fn written(store: &Store) {
    let state = lock(&store.shared.state);
    let next = state.next;
    let (state, _) = store.shared.written.wait_timeout_while(state, Duration::from_secs(60), |state| state.written < next).unwrap();
    assert!(state.written >= next, "{} of {next}", state.written);
}

fn is_there(store: &Store, number: u64) -> bool {
    let found = store.find(number);
    if let Some(event) = &found {
        assert_eq!((event.number, event.kind, &event.text), (number, number as u8, &format!("event {number}").into_bytes()));
    }
    found.is_some()
}

/// Events with times of our own, as the thread gets them.
fn batch(events: impl Iterator<Item = (u64, u64)>, text: &[u8]) -> Vec<u8> {
    let mut batch = vec![];
    events.for_each(|(number, time)| entry::push(&mut batch, number, time, 0, text));
    batch
}

fn open_files(place: &Place, limits: Limits) -> Files {
    Files::open(&place.store(), files::folder(&place.store()).unwrap(), limits, Some(1)).unwrap().0
}

#[test]
fn other_numbered_logs_do_not_repeat_or_renumber_events() {
    let place = Place::new();
    let store = Store::open(place.store(), LARGE).unwrap();
    note(&store, 1..2);
    written(&store);
    close(store);
    let extra = ["1.log", "001.log", "90.log"];
    for name in extra {
        fs::write(place.store().join(name), "other").unwrap();
    }
    let store = Store::open(place.store(), LARGE).unwrap();
    note(&store, 2..3);
    written(&store);
    let numbers = store.between(0, u64::MAX, 10).into_iter().map(|event| event.number).collect::<Vec<_>>();
    assert_eq!(numbers, [2, 1]);
    close(store);
    for name in extra {
        assert_eq!(fs::read(place.store().join(name)).unwrap(), b"other");
    }
}

#[test]
fn finds_events_at_once_and_after_a_restart() {
    let place = Place::new();
    let start = now();
    let store = Store::open(place.store(), LARGE).unwrap();
    note(&store, 1..1001);
    written(&store);
    assert!((1..1001).all(|number| is_there(&store, number)));
    assert!(store.find(0).is_none() && store.find(1001).is_none() && store.find(u64::MAX).is_none());
    close(store);
    let store = Store::open(place.store(), LARGE).unwrap();
    note(&store, 1001..1011);
    written(&store);
    assert!((1..1011).all(|number| is_there(&store, number)));

    let numbers = |events: Vec<Event>| events.iter().map(|event| event.number).collect::<Vec<_>>();
    assert_eq!(numbers(store.between(start, now(), 3)), [1010, 1009, 1008]);
    assert_eq!(numbers(store.between(0, u64::MAX, usize::MAX)), (1..1011).rev().collect::<Vec<_>>());
    let time = store.find(500).unwrap().time;
    assert!(store.between(time, time, 1000).iter().any(|event| event.number == 500));
    assert!(store.between(0, start - 1, 10).is_empty() && store.between(0, u64::MAX, 0).is_empty());
    assert_eq!(store.dropped(), 0);
}

#[test]
fn only_the_owner_reads_and_no_link_is_followed() {
    let place = Place::new();
    let store = Store::open(place.store(), LARGE).unwrap();
    note(&store, 1..2);
    written(&store);
    assert!(is_there(&store, 1));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&place.store()), 0o700);
    assert!(fs::read_dir(place.store()).unwrap().all(|file| mode(&file.unwrap().path()) == 0o600));
    assert_eq!(Store::open(place.store(), LARGE).err().unwrap().kind(), io::ErrorKind::ResourceBusy);
    close(store);

    let link = place.0.join("link");
    symlink(place.store(), &link).unwrap();
    assert!(Store::open(&link, LARGE).is_err());
    let (log, other) = (place.files("log").remove(0), place.0.join("other"));
    fs::rename(&log, &other).unwrap();
    symlink(&other, &log).unwrap();
    let before = fs::read(&other).unwrap();
    let store = Store::open(place.store(), LARGE).unwrap();
    assert!(!is_there(&store, 1) && store.note(0, b"new") == Some(2) && store.find(2).is_some());
    assert_eq!(fs::read(&other).unwrap(), before);
}

#[test]
fn a_temporarily_unreadable_index_does_not_hide_later_events() {
    let place = Place::new();
    let store = Store::open(place.store(), SMALL).unwrap();
    for number in 1..=4 {
        assert_eq!(store.note(0, &[0; LONGEST]), Some(number));
    }
    close(store);
    let index = place.files("index").pop().unwrap();
    let aside = place.0.join("aside");
    fs::rename(&index, &aside).unwrap();
    fs::create_dir(&index).unwrap();
    // Even without a number file the store must not reuse a number from the missing log.
    let (files, next) = Files::open(&place.store(), files::folder(&place.store()).unwrap(), SMALL, None).unwrap();
    assert!(next > 4 + u64::from(u32::MAX));
    drop(files);
    let store = Store::open(place.store(), SMALL).unwrap();
    note(&store, 5..6);
    close(store);

    fs::remove_dir(&index).unwrap();
    fs::rename(&aside, &index).unwrap();
    let store = Store::open(place.store(), SMALL).unwrap();
    assert!(is_there(&store, 5));
    let numbers: Vec<_> = store.between(0, u64::MAX, 5).iter().map(|event| event.number).collect();
    assert_eq!(numbers, [5, 4, 3, 2, 1]);
}

#[test]
fn the_space_limit_includes_the_header_of_each_new_index() {
    let place = Place::new();
    let mut files = open_files(&place, SMALL);
    // A file and its index take 65,537 bytes together.
    assert_eq!(files.append(&mut batch((1..=16).map(|n| (n, n * DAY)), &[0; 65_488])), 0);
    assert!(place.size() <= SMALL.bytes, "{} bytes", place.size());
}

#[test]
fn a_smaller_limit_applies_to_the_last_file_at_startup() {
    let place = Place::new();
    let store = Store::open(place.store(), LARGE).unwrap();
    for number in 1..=16 {
        assert_eq!(store.note(0, &[0; LONGEST]), Some(number));
    }
    close(store);
    assert_eq!(place.files("log").len(), 1);
    assert!(place.size() > SMALL.bytes);
    let store = Store::open(place.store(), SMALL).unwrap();
    assert_eq!(place.size(), 0);
    assert!(store.find(16).is_none());
    note(&store, 17..18);
    assert!(is_there(&store, 17));
}

#[test]
fn damaged_numbers_after_expiry_do_not_start_again_at_one() {
    let place = Place::new();
    let store = Store::open(place.store(), SMALL).unwrap();
    note(&store, 1..3);
    close(store);
    let mut files = open_files(&place, Limits { days: 1, ..SMALL });
    files.prune(now() + 2 * DAY, 0);
    drop(files);
    assert_eq!(place.size(), 0);
    let path = place.store().join("numbers");
    let saved = fs::read(&path).unwrap();
    for bad in [b"damaged file".as_slice(), b"short", b""] {
        fs::write(&path, bad).unwrap();
        let error = Store::open(place.store(), SMALL).err().expect("there is no safe next number");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&path).unwrap(), bad);
    }
    fs::write(path, saved).unwrap();
    let store = Store::open(place.store(), SMALL).unwrap();
    note(&store, 3..4);
}

#[test]
fn the_oldest_file_goes_when_the_space_is_used() {
    let place = Place::new();
    let mut files = open_files(&place, SMALL);
    for number in 0..200 {
        assert_eq!(files.append(&mut batch((1..101).map(|n| (number * 100 + n, n)), &[b'x'; 200])), 0);
        assert!(place.size() <= SMALL.bytes);
    }
    let parts = lock(&files.parts()).clone();
    assert!(parts.len() >= 3 && parts.len() == place.files("log").len() && parts.len() == place.files("index").len());
    assert!(files::find(&place.store(), &parts, 1).is_none());
    assert!((parts[0].first..20_001).all(|number| files::find(&place.store(), &parts, number).is_some()));
    drop(files);
    assert_eq!(*lock(&open_files(&place, SMALL).parts()), parts);
}

#[test]
fn files_go_after_their_days_even_when_no_more_events_arrive() {
    let place = Place::new();
    let mut files = open_files(&place, Limits { days: 3, ..LARGE });
    files.append(&mut batch((0..10).map(|n| (n + 1, 100 * DAY + n * DAY / 2)), b"twice a day"));
    let left = |files: &Files| lock(&files.parts()).iter().map(|part| part.first).collect::<Vec<_>>();
    // The first file was already too old when the last event came.
    assert_eq!(left(&files), [3, 5, 7, 9]);
    files.prune(105 * DAY, 0);
    assert_eq!(left(&files), [5, 7, 9]);
    files.prune(107 * DAY, 0);
    assert_eq!(left(&files), [9]);
    files.prune(200 * DAY, 0);
    assert!(left(&files).is_empty());
    assert!(place.files("log").is_empty() && place.files("index").is_empty());
    assert_eq!(files.append(&mut batch([(11, 200 * DAY)].into_iter(), b"back")), 0);
    assert_eq!(left(&files), [11]);
}

#[test]
fn a_file_covers_at_most_a_day_even_when_the_clock_goes_back() {
    for count in [1, 2] {
        let place = Place::new();
        let mut files = open_files(&place, Limits { days: 3, ..LARGE });
        for entries in [(1, 100 * DAY), (2, 90 * DAY)].chunks(count) {
            assert_eq!(files.append(&mut batch(entries.iter().copied(), b"text")), 0);
        }
        let parts = files.parts();
        let left = || lock(&parts).iter().map(|part| part.first).collect::<Vec<_>>();
        assert_eq!(left(), [1, 2]);
        files.prune(94 * DAY, 0);
        assert_eq!(left(), [1]);
    }
}

#[test]
fn a_clock_that_goes_back_hides_no_event() {
    let place = Place::new();
    let mut files = open_files(&place, LARGE);
    files.append(&mut batch([(1, 50), (2, 90), (3, 10), (7, 20), (9, 95)].into_iter(), b"text"));
    let parts = lock(&files.parts()).clone();
    let numbers = |from, to| files::between(&place.store(), &parts, from, to, 9).iter().map(|event| event.number).collect::<Vec<_>>();
    assert_eq!((numbers(10, 50), numbers(90, 95)), (vec![7, 3, 1], vec![9, 2]));
    let there = (1..11).filter(|number| files::find(&place.store(), &parts, *number).is_some());
    assert_eq!(there.collect::<Vec<_>>(), [1, 2, 3, 7, 9]);
}

#[test]
fn a_full_queue_counts_and_never_waits() {
    let place = Place::new();
    let store = Store::open(place.store(), LARGE).unwrap();
    // Without the list of files the thread cannot go on.
    let held = lock(&store.parts);
    let mut given = 0;
    while let Some(number) = store.note(0, &[b'x'; LONGEST]) {
        given += 1;
        assert_eq!(number, given);
    }
    assert!((QUEUE / LONGEST - 1..2 * QUEUE / LONGEST).contains(&(given as usize)), "{given}");
    assert_eq!(store.dropped(), 1);
    drop(held);
    written(&store);
    assert!((1..given + 1).all(|number| store.find(number).is_some()));
    assert_eq!(store.note(0, b"room again"), Some(given + 1));
    assert_eq!((store.note(0, &[0; LONGEST + 1]), store.dropped()), (None, 2));
}

#[test]
fn a_torn_end_is_cut_off_at_every_byte() {
    let place = Place::new();
    let store = Store::open(place.store(), LARGE).unwrap();
    note(&store, 1..21);
    // The last text looks like an event itself. It must not become one.
    let mut inner = batch([(1000, 1)].into_iter(), b"made up");
    entry::seal(&mut inner);
    let last = [b"text ".as_slice(), &inner, b" text"].concat();
    assert_eq!(store.note(0, &last), Some(21));
    close(store);
    let size = fs::metadata(&place.files("log")[0]).unwrap().len();
    for missing in 1..=(entry::HEAD + last.len()) as u64 {
        for index in ["whole", "shorter", "gone"] {
            let torn = place.copy();
            fs::File::options().write(true).open(&torn.files("log")[0]).unwrap().set_len(size - missing).unwrap();
            let path = torn.files("index").remove(0);
            match index {
                "shorter" => fs::File::options().write(true).open(path).unwrap().set_len(16 + 10 * 8 + 3).unwrap(),
                "gone" => fs::remove_file(path).unwrap(),
                _ => {}
            }
            let store = Store::open(torn.store(), LARGE).unwrap();
            assert!((1..21).all(|number| is_there(&store, number)) && store.find(21).is_none() && store.find(1000).is_none());
            assert_eq!(store.note(0, b"next"), Some(22));
            assert_eq!(store.find(22).unwrap().text, b"next");
        }
    }
}

#[test]
fn a_damaged_byte_costs_one_event() {
    let place = Place::new();
    let store = Store::open(place.store(), LARGE).unwrap();
    note(&store, 10..10);
    note(&store, 1..10);
    close(store);
    let long = entry::HEAD + "event 1".len();
    for byte in 0..long {
        for index in [true, false] {
            // The length is needed only when there is no index.
            if !index && (4..8).contains(&byte) {
                continue;
            }
            let damaged = place.copy();
            let log = damaged.files("log").remove(0);
            let mut bytes = fs::read(&log).unwrap();
            bytes[4 * long + byte] ^= 0x55;
            fs::write(&log, bytes).unwrap();
            if !index {
                fs::remove_file(&damaged.files("index")[0]).unwrap();
            }
            let store = Store::open(damaged.store(), LARGE).unwrap();
            assert!((1..10).all(|number| is_there(&store, number) == (number != 5)), "byte {byte}, index {index}");
            assert_eq!(store.between(0, u64::MAX, 100).len(), 8);
            assert_eq!(store.note(0, b"next"), Some(10));
        }
    }
}

#[test]
fn a_missing_index_or_file_of_numbers_is_made_anew() {
    let place = Place::new();
    let mut files = open_files(&place, SMALL);
    files.append(&mut batch((1..2001).map(|n| (n, n)), &[b'x'; 200]));
    let parts = lock(&files.parts()).clone();
    drop(files);
    assert!(parts.len() > 1);
    place.files("index").iter().for_each(|path| fs::remove_file(path).unwrap());
    fs::write(place.store().join("numbers"), b"damaged file").unwrap();
    let store = Store::open(place.store(), SMALL).unwrap();
    assert_eq!(*lock(&store.parts), parts);
    assert!((1..2001).all(|number| store.find(number).is_some()));
    assert!(store.note(0, b"next").unwrap() > 2000 + AHEAD);
}

fn child(name: &str, folder: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", &format!("tests::{name}"), "--ignored", "--nocapture"]).env("EVENTS_FOLDER", folder);
    command
}

#[test]
#[ignore = "runs as a process of its own"]
fn child_that_notes_until_it_is_killed() {
    let Some(folder) = std::env::var_os("EVENTS_FOLDER") else { return };
    let store = Store::open(folder, SMALL).unwrap();
    let mut out = std::io::stdout().lock();
    for count in 0u64.. {
        if let Some(number) = store.note(1, count.to_string().as_bytes()) {
            writeln!(out, "\nnumber {number} {count}").unwrap();
        }
    }
}

#[test]
fn no_number_is_given_twice_after_kill() {
    let place = Place::new();
    let begins = |path: &Path| path.file_stem().unwrap().to_str().unwrap().parse::<u64>().unwrap();
    let mut highest = 0;
    for _ in 0..5 {
        let mut child = child("child_that_notes_until_it_is_killed", &place.store()).stdout(Stdio::piped()).spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut given = vec![];
        let mut begun = None;
        while let Some(Ok(line)) = lines.next() {
            let Some(line) = line.strip_prefix("number ") else { continue };
            // The last line can be torn too.
            let Some((number, count)) = line.split_once(' ') else { continue };
            given.push((number.parse::<u64>().unwrap(), count.to_string()));
            // On a busy machine the thread that writes gets its turn late. A file that begins after these events shows that they are written.
            let since = begun.get_or_insert_with(Instant::now).elapsed();
            let is_written =
                || place.files("log").last().is_some_and(|path| given.get(200).is_some_and(|(number, _)| begins(path) > *number));
            if since > Duration::from_secs(20) || since > Duration::from_millis(150) && is_written() {
                child.kill().unwrap();
            }
        }
        let status = child.wait().unwrap();
        assert!(status.code().is_none(), "the writer exited before being killed: {status}");
        given.pop();
        assert!(given.len() > 100 && given[0].0 > highest && given.is_sorted_by(|a, b| a.0 < b.0));
        highest = given.last().unwrap().0;
        let store = Store::open(place.store(), SMALL).unwrap();
        let found = given.iter().filter(|(number, count)| store.find(*number).is_some_and(|event| event.text == count.as_bytes()));
        assert!(found.count() > 100);
        let next = store.note(1, b"between").unwrap();
        assert!(next > highest);
        highest = next;
        close(store);
    }
}

#[test]
#[ignore = "runs in a mount namespace of its own"]
fn child_on_a_small_disk() {
    let Some(folder) = std::env::var_os("EVENTS_FOLDER").map(PathBuf::from) else { return };
    let ballast = folder.with_file_name("ballast");
    fs::write(&ballast, vec![1; 1 << 20]).unwrap();
    let store = Store::open(&folder, LARGE).unwrap();
    let first = store.note(0, b"before").unwrap();
    assert!(store.find(first).is_some());
    let mut given = 0;
    while store.dropped() == 0 {
        given = store.note(0, &[b'x'; 10_000]).unwrap();
        store.find(given);
    }
    assert!(store.find(first).is_some() && store.find(given).is_none());
    fs::remove_file(ballast).unwrap();
    let again = store.note(0, b"room again").unwrap();
    assert!(store.find(again).is_some());
    close(store);
    let store = Store::open(&folder, LARGE).unwrap();
    assert!(store.find(first).is_some() && store.find(given).is_none() && store.find(again).is_some());
    println!("\nthe small disk is done");
}

#[test]
fn a_full_disk_loses_events_and_goes_on() {
    if !rustix::process::geteuid().is_root() {
        return eprintln!("left out: only root can mount a small disk");
    }
    let place = Place::new();
    let test = child("child_on_a_small_disk", &place.0.join("disk/store"));
    fs::create_dir(place.0.join("disk")).unwrap();
    let mut command = Command::new("unshare");
    command.args(["--mount", "sh", "-c", r#"mount -t tmpfs -o size=2m events "$0" && exec "$@""#]).arg(place.0.join("disk"));
    let run = command.arg(test.get_program()).args(test.get_args()).env("EVENTS_FOLDER", place.0.join("disk/store")).output().unwrap();
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(run.status.success() && out.contains("the small disk is done"), "{out}{}", String::from_utf8_lossy(&run.stderr));
}

#[test]
fn reads_while_events_are_written_and_files_go() {
    let place = Place::new();
    let store = Store::open(place.store(), SMALL).unwrap();
    let (ends, begun) = (AtomicBool::new(false), Instant::now());
    std::thread::scope(|scope| {
        let writers: Vec<_> =
            (0..2).map(|_| scope.spawn(|| (0..40_000).filter(|_| store.note(3, &[b'x'; 100]).is_some()).count())).collect();
        let readers: Vec<_> = (0..2)
            .map(|_| {
                scope.spawn(|| {
                    let mut found = 0;
                    // On a busy disk the writers may be done before there is anything to read.
                    while !ends.load(Relaxed) || found == 0 && begun.elapsed().as_secs() < 30 {
                        let newest = store.between(0, u64::MAX, 300);
                        assert!(newest.is_sorted_by(|a, b| a.number > b.number));
                        assert!(newest.iter().all(|event| event.kind == 3 && event.text == [b'x'; 100]));
                        for event in newest.iter().step_by(50) {
                            found += store.find(event.number).inspect(|again| assert_eq!(again, event)).is_some() as u32;
                        }
                    }
                    found
                })
            })
            .collect();
        let given: usize = writers.into_iter().map(|writer| writer.join().unwrap()).sum();
        // Each new file is synced, which takes a busy disk longer than the second that a reader waits.
        let last = (0..30).find_map(|_| store.find(given as u64)).map(|event| event.number);
        let first = store.find(1).map(|event| event.number);
        // The readers end before anything is asserted: a scope waits for them, also after a failure.
        ends.store(true, Relaxed);
        assert_eq!((last, first), (Some(given as u64), None), "{given} given, {} dropped", store.dropped());
        assert_eq!(given as u64 + store.dropped(), 80_000);
        assert!(readers.into_iter().all(|reader| reader.join().unwrap() > 0));
    });
}

#[test]
#[ignore = "a measurement, only roughly"]
fn speed() {
    let place = Place::new();
    let store = Store::open(place.store(), LARGE).unwrap();
    let start = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                (0..500_000).for_each(|_| {
                    while store.note(0, &[b'x'; 300]).is_none() {
                        std::thread::yield_now()
                    }
                })
            });
        }
    });
    assert!(store.find(2_000_000).is_some());
    let all = start.elapsed();
    println!("{:.0} events a second, {} times the queue was full", 2e6 / all.as_secs_f64(), store.dropped());
    let start = Instant::now();
    assert!((0..1000).all(|n| store.find(2_000_000 - n * 100).is_some()));
    println!("1,000 lookups {:?}", start.elapsed());
    let start = Instant::now();
    assert_eq!(store.between(0, now(), 100).len(), 100);
    println!("the newest 100 {:?}", start.elapsed());
    close(store);
    let start = Instant::now();
    drop(Store::open(place.store(), LARGE).unwrap());
    println!("opening and closing {:?}", start.elapsed());
}
