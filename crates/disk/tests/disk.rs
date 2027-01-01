//! The store against a model, with damage, beside a second server, and with many readers.

use disk::{Disk, Place, Seen};
use std::io::ErrorKind;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Barrier, Mutex};
use std::time::Instant;
use std::{env, fs, process, thread};

const SEGMENT: u64 = 64 << 10;

/// What an opening tells, in its order. A note has no place.
type Told = Vec<(Option<Place>, Vec<u8>)>;

/// A folder in memory, which goes with the test.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let memory = Path::new("/dev/shm");
        let base = if memory.is_dir() { memory.to_owned() } else { env::temp_dir() };
        let path = base.join(format!("disk-test-{}-{name}", process::id()));
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }

    /// Some of the files as they are now. While the store is open, that is what a crash leaves.
    fn copy(&self, name: &str, files: &[String]) -> Self {
        let copy = Self::new(name);
        fs::create_dir(&copy.0).unwrap();
        for file in files {
            fs::copy(self.0.join(file), copy.0.join(file)).unwrap();
        }
        copy
    }

    fn files(&self) -> Vec<String> {
        let names = fs::read_dir(&self.0).unwrap().map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<_> = names.collect();
        names.sort();
        names
    }

    fn size(&self) -> u64 {
        self.files().iter().map(|file| fs::metadata(self.0.join(file)).unwrap().len()).sum()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, end: u64) -> u64 {
        self.next() % end
    }

    fn bytes(&mut self, length: u64) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..length.div_ceil(8)).flat_map(|_| self.next().to_le_bytes()).collect();
        bytes.truncate(length as usize);
        bytes
    }

    /// A label from which the body can be made again.
    fn label(&mut self, body: u64) -> Vec<u8> {
        let more = self.below(300);
        [self.next().to_le_bytes().to_vec(), body.to_le_bytes().to_vec(), self.bytes(more)].concat()
    }
}

fn length(label: &[u8]) -> u64 {
    u64::from_le_bytes(label[8..16].try_into().unwrap())
}

fn body(label: &[u8]) -> Vec<u8> {
    Dice(u64::from_le_bytes(label[..8].try_into().unwrap())).bytes(length(label))
}

fn open(folder: &Folder, most: u64) -> (Disk, Told) {
    let mut told = Told::new();
    let mut seen = |seen: Seen<'_>| match seen {
        Seen::Record { place, label, bytes } => {
            assert_eq!(bytes, length(label));
            told.push((Some(place), label.to_vec()));
        }
        Seen::Note(text) => told.push((None, text.to_vec())),
    };
    let disk = Disk::open_with(&folder.0, most, SEGMENT, &mut seen).unwrap();
    (disk, told)
}

/// Writes a record with its body in three pieces.
fn put(disk: &Disk, dice: &mut Dice, length: u64) -> (Option<Place>, Vec<u8>) {
    let label = dice.label(length);
    let body = body(&label);
    let (one, two) = body.split_at(dice.below(length + 1) as usize);
    (Some(disk.write(&label, &[one, &[], two]).unwrap().unwrap()), label)
}

/// Whether the body still comes. If it does, it is the one that was written.
fn comes(disk: &Disk, place: Place, label: &[u8]) -> bool {
    disk.read(place).unwrap().is_some_and(|read| {
        assert!(read == body(label), "other bytes than were written");
        true
    })
}

fn same(told: &Told, written: &[(Option<Place>, Vec<u8>)]) -> bool {
    told.iter().map(|(place, text)| (place.is_some(), text)).eq(written.iter().map(|(place, text)| (place.is_some(), text)))
}

#[test]
fn a_record_stays_until_the_place_is_used_up() {
    let most = 1 << 20;
    let mut dice = Dice(1);
    let mut folder = Folder::new("model-0");
    let (mut disk, _) = open(&folder, most);
    let mut written = Told::new();
    let mut full = false;
    for step in 1..=30_000 {
        match dice.below(1000) {
            0..5 => {
                if dice.below(2) == 0 {
                    let crashed = folder.copy(&format!("model-{step}"), &folder.files());
                    drop(disk);
                    folder = crashed;
                } else {
                    drop(disk);
                }
                let (next, told) = open(&folder, most);
                disk = next;
                assert!(same(&told, &written[written.len() - told.len()..]), "step {step}");
                written = told;
            }
            5..50 => {
                let length = dice.below(200);
                written.push((None, dice.bytes(length)));
                disk.note(&written.last().unwrap().1).unwrap();
            }
            50..500 => {
                let most = if dice.below(10) == 0 { 50_000 } else { 3000 };
                let length = dice.below(most);
                written.push(put(&disk, &mut dice, length));
            }
            _ if written.is_empty() => {}
            _ => {
                let (place, label) = &written[dice.below(written.len() as u64) as usize];
                assert!(place.is_none_or(|place| comes(&disk, place, label) == disk.is_there(place)));
            }
        }
        let size = disk.size();
        assert!(size <= most && (!full || size > most - 2 * SEGMENT), "step {step}: {size} bytes");
        full |= size > most - SEGMENT;
        assert!(step % 100 > 0 || size == folder.size());
    }
    assert!(full);
}

#[test]
fn reopening_keeps_the_page_when_only_one_segment_fits() {
    let folder = Folder::new("reopen");
    let most = 1 << 20;
    let disk = Disk::open(&folder.0, most, &mut |_| ()).unwrap();
    let place = disk.write(b"page", &[b"body"]).unwrap().unwrap();
    assert_eq!(disk.read(place).unwrap().unwrap(), b"body");
    drop(disk);
    for _ in 0..2 {
        let mut records = Vec::new();
        let mut seen = |entry: Seen<'_>| {
            if let Seen::Record { place, .. } = entry {
                records.push(place);
            }
        };
        let disk = Disk::open(&folder.0, most, &mut seen).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(disk.read(records[0]).unwrap().unwrap(), b"body");
    }
}

#[test]
fn what_is_old_goes_within_a_quarter() {
    let most = 4 << 20;
    let mut dice = Dice(2);
    let folder = Folder::new("old");
    let (disk, _) = open(&folder, most);
    let written: Vec<_> = (0..4000).map(|_| put(&disk, &mut dice, 3000).0.unwrap()).collect();
    let there = written.into_iter().filter(|place| disk.is_there(*place));
    let (old, young): (Vec<_>, Vec<_>) = there.partition(|place| disk.is_old(*place));
    assert!(old.len() > 100 && young.len() > 600, "{} old, {} young", old.len(), young.len());
    let mut bytes = 0;
    let mut write_until = |end: u64| {
        while bytes < end {
            bytes += 3000 + 2 * (32 + put(&disk, &mut dice, 3000).1.len() as u64);
        }
    };
    write_until(most / 4 - 2 * SEGMENT);
    assert!(young.iter().all(|place| disk.is_there(*place)));
    write_until(most / 4);
    assert!(!old.iter().any(|place| disk.is_there(*place)));
}

#[test]
fn damage_costs_only_what_it_hits() {
    let mut dice = Dice(3);
    let whole = Folder::new("whole");
    let (disk, _) = open(&whole, 8 << 20);
    for _ in 0..250 {
        let length = dice.below(6000);
        put(&disk, &mut dice, length);
        disk.note(&length.to_le_bytes()).unwrap();
    }
    let files = whole.files();
    let each: Vec<Told> = files.iter().map(|file| open(&whole.copy("one", std::slice::from_ref(file)), 8 << 20).1).collect();
    assert!(files.len() > 8 && each.iter().map(Vec::len).sum::<usize>() == 500);
    for round in 0..600 {
        let copy = whole.copy("damaged", &files);
        let cut = round % 3 == 0;
        // Only the last file has no table yet.
        let hit = if cut { files.len() - 1 } else { dice.below(files.len() as u64) as usize };
        let path = copy.0.join(&files[hit]);
        let mut bytes = fs::read(&path).unwrap();
        if cut {
            bytes.truncate(dice.below(bytes.len() as u64) as usize);
        }
        let changes = [0, 1, 20][round % 3];
        for _ in 0..changes {
            // Often near the end, where the table is.
            let from = if dice.below(2) == 0 { 0 } else { bytes.len() as u64 * 9 / 10 };
            let at = from + dice.below(bytes.len() as u64 - from);
            bytes[at as usize] ^= 1 + dice.below(255) as u8;
        }
        fs::write(&path, &bytes).unwrap();

        let (disk, told) = open(&copy, 8 << 20);
        let mut told = told.into_iter().peekable();
        for (at, written) in each.iter().enumerate() {
            let (mut end, mut missing, mut broken) = (0, 0, 0);
            for (place, text) in written {
                end += 32 + text.len() + place.map_or(0, |_| length(text) as usize);
                match told.next_if(|(_, found)| found == text) {
                    Some((Some(place), _)) if !comes(&disk, place, text) => broken += 1,
                    Some(_) => assert!(missing == 0, "round {round}: a gap"),
                    None => missing += 1,
                }
                assert!(!cut || at != hit || (missing == 0) == (end <= bytes.len()), "round {round}");
            }
            assert!(at == hit || missing + broken == 0, "round {round}: a loss in another segment");
            assert!(changes != 1 || at == files.len() - 1 || (missing == 0 && broken <= 1), "round {round}");
        }
        assert!(told.next().is_none());
        let (place, label) = put(&disk, &mut dice, 2000);
        assert!(comes(&disk, place.unwrap(), &label));
        drop(disk);
        assert_eq!(open(&copy, 8 << 20).1.pop().unwrap().1, label);
    }
}

#[test]
fn two_servers_share_a_folder() {
    // If one was done long before the other, that one would have deleted everything that it wrote.
    let together = Barrier::new(2);
    let write = |disk: &Disk, seed| -> Told {
        let mut dice = Dice(seed);
        let write = |number| {
            if number % 20 == 0 {
                together.wait();
            }
            put(disk, &mut dice, 4000)
        };
        (0..600).map(write).collect()
    };
    let folder = Folder::new("two");
    for most in [8 << 20, 1 << 20] {
        let (one, _) = open(&folder, most);
        let (two, _) = open(&folder, most);
        let written = thread::scope(|scope| {
            let one = scope.spawn(|| write(&one, most));
            let two = scope.spawn(|| write(&two, most + 1));
            [one.join().unwrap(), two.join().unwrap()]
        });
        assert!(folder.size() <= most + 2 * SEGMENT, "{} bytes", folder.size());
        // Both are still open, so the last segment of each has no table.
        let (third, told) = open(&folder, most);
        for written in written {
            let found: Told = told.iter().filter(|one| written.iter().any(|other| other.1 == one.1)).cloned().collect();
            assert!(!found.is_empty());
            assert!(same(&found, &written[written.len() - found.len()..]));
            assert!(most == 1 << 20 || found.len() == written.len());
            assert!(found.iter().all(|(place, label)| comes(&third, place.unwrap(), label)));
        }
    }
}

#[test]
fn what_another_server_has_written_goes_on_request() {
    let folder = Folder::new("strangers");
    let mut dice = Dice(9);
    let (one, _) = open(&folder, 1 << 20);
    let mut own = vec![put(&one, &mut dice, 4000)];
    let (two, told) = open(&folder, 1 << 20);
    assert_eq!(told.len(), 1);
    for _ in 0..40 {
        // Each of them meets segments of the other when it begins one of its own.
        put(&two, &mut dice, 4000);
        own.push(put(&one, &mut dice, 4000));
    }
    drop(two);
    let before = folder.files().len();
    one.drop_others().unwrap();
    assert!(own.iter().all(|(place, label)| comes(&one, place.unwrap(), label)));
    own.push(put(&one, &mut dice, 4000));
    one.close();
    assert_eq!((folder.files().len() < before, one.size()), (true, folder.size()));
    assert!(same(&open(&folder, 1 << 20).1, &own));
}

#[test]
fn many_read_while_one_writes() {
    let folder = Folder::new("many");
    let (disk, _) = open(&folder, 1 << 20);
    let (done, last) = (AtomicBool::new(false), Mutex::new(Told::new()));
    thread::scope(|scope| {
        for reader in 0..8 {
            let (disk, done, last) = (&disk, &done, &last);
            scope.spawn(move || {
                let mut dice = Dice(100 + reader);
                let (mut read, mut gone) = (0, 0);
                while !done.load(Ordering::Relaxed) || read == 0 {
                    let some = {
                        let last = last.lock().unwrap();
                        if last.is_empty() {
                            continue;
                        }
                        last[dice.below(last.len() as u64) as usize].clone()
                    };
                    if comes(disk, some.0.unwrap(), &some.1) {
                        read += 1;
                    } else {
                        assert!(!disk.is_there(some.0.unwrap()));
                        gone += 1;
                    }
                }
                assert!(gone > 0);
            });
        }
        let mut dice = Dice(4);
        for number in 0..6000 {
            let length = dice.below(12_000);
            let record = put(&disk, &mut dice, length);
            let mut last = last.lock().unwrap();
            if last.len() < 300 { last.push(record) } else { last[number % 300] = record }
        }
        done.store(true, Ordering::Relaxed);
    });
}

#[test]
fn other_files_stay_as_they_are() {
    let folder = Folder::new("others");
    fs::create_dir(&folder.0).unwrap();
    let good = "0000000000000001-00000001-0000000000000001.records";
    let others = ["readme.txt", ".records", "1-1-1.records", &good.replace("01.", "0A."), &format!("{good}.old")];
    for name in others {
        fs::write(folder.0.join(name), name).unwrap();
    }
    fs::create_dir(folder.0.join(good)).unwrap();
    symlink("readme.txt", folder.0.join(good.replace("01-", "02-"))).unwrap();
    let before = folder.files();
    for _ in 0..3 {
        let (disk, _) = open(&folder, 256 << 10);
        let mut dice = Dice(5);
        (0..200).for_each(|_| drop(put(&disk, &mut dice, 3000)));
    }
    let after = folder.files();
    assert!(after.len() > before.len() && before.iter().all(|name| after.contains(name)));
    assert!(others.iter().all(|name| fs::read(folder.0.join(name)).unwrap() == name.as_bytes()));
}

#[test]
fn a_folder_that_cannot_be_used_is_named() {
    let folder = Folder::new("error");
    let text = |path: &Path| Disk::open(path, 1 << 20, &mut |_| ()).err().unwrap().to_string();
    fs::write(&folder.0, "a file").unwrap();
    let path = folder.0.display().to_string();
    assert!(text(&folder.0).starts_with(&format!("cannot make the folder {path}: ")));
    if cfg!(target_os = "linux") {
        let text = text(Path::new("/proc/self"));
        assert!(text.starts_with("cannot make the file /proc/self/0000000000000001-"), "{text}");
    }
    fs::remove_file(&folder.0).unwrap();
}

#[test]
fn the_folder_may_go_while_the_store_is_open() {
    let mut dice = Dice(6);
    let folder = Folder::new("gone");
    let (disk, _) = open(&folder, 1 << 20);
    let (first, label) = put(&disk, &mut dice, 100);
    fs::remove_dir_all(&folder.0).unwrap();
    fs::write(&folder.0, "in the way").unwrap();
    assert!(comes(&disk, first.unwrap(), &label));
    disk.close();
    assert!(disk.write(b"label", &[b"body"]).is_err() && disk.note(b"note").is_err());
    fs::remove_file(&folder.0).unwrap();
    let (next, label) = put(&disk, &mut dice, 100);
    assert!(comes(&disk, next.unwrap(), &label) && !disk.is_there(first.unwrap()));
}

#[test]
fn sizes_and_rights() {
    let folder = Folder::new("sizes");
    let mut told = 0;
    let disk = Disk::open(&folder.0, 1 << 20, &mut |_| told += 1).unwrap();
    // Two starts, the one of the table, its last sixteen bytes, and the label twice.
    let largest = vec![5; (1 << 20) - 3 * 32 - 16 - 2 * 10];
    let pieces: Vec<&[u8]> = largest.chunks(300).flat_map(|piece| [piece, &[]]).collect();
    let place = disk.write(&[1; 10], &pieces).unwrap().unwrap();
    assert_eq!(disk.read(place).unwrap().unwrap(), largest);
    assert_eq!(disk.write(&[1; 11], &[&largest]).unwrap(), None);
    assert_eq!(disk.note(&vec![0; 1 << 20]).unwrap_err().kind(), ErrorKind::InvalidInput);
    disk.close();
    assert_eq!(disk.size(), 1 << 20);
    // Both lengths may be zero.
    let place = disk.write(&[], &[]).unwrap().unwrap();
    assert_eq!(disk.read(place).unwrap().unwrap(), []);
    disk.note(&[]).unwrap();
    let rights = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!((rights(&folder.0), rights(&folder.0.join(&folder.files()[0]))), (0o700, 0o600));
}

#[test]
fn the_limit_includes_the_table_even_in_a_small_folder() {
    let folder = Folder::new("small");
    let disk = Disk::open(&folder.0, SEGMENT, &mut |_| ()).unwrap();
    let large = vec![1; SEGMENT as usize];
    assert_eq!(disk.write(b"a", &[&large]).unwrap(), None);
    let place = disk.write(b"a", &[b"small"]).unwrap().unwrap();
    disk.close();
    assert!(folder.size() <= SEGMENT);
    assert_eq!(disk.read(place).unwrap().unwrap(), b"small");
    drop(disk);
    let mut count = 0;
    let disk = Disk::open_with(&folder.0, SEGMENT, SEGMENT * 4, &mut |_| count += 1).unwrap();
    assert_eq!(count, 1);
    assert_eq!(disk.write(b"a", &[&large]).unwrap(), None);
    disk.resize(1, SEGMENT);
    assert_eq!(disk.write(b"", &[]).unwrap(), None);
    assert_eq!(disk.note(b"").unwrap_err().kind(), ErrorKind::InvalidInput);
}

#[test]
fn a_larger_segment_needs_room_of_its_own() {
    let folder = Folder::new("larger");
    let (disk, _) = open(&folder, 2 * SEGMENT);
    let body = vec![1; (3 * SEGMENT / 4) as usize];
    for _ in 0..2 {
        disk.write(b"a", &[&body]).unwrap().unwrap();
    }
    disk.resize(2 * SEGMENT, 2 * SEGMENT);
    let last = disk.write(b"a", &[&body]).unwrap().unwrap();
    disk.close();
    assert!(folder.size() <= 2 * SEGMENT);
    assert_eq!(disk.read(last).unwrap().unwrap(), body);
}

#[test]
fn another_size_counts_from_the_next_segment_on() {
    let folder = Folder::new("resize");
    let (disk, _) = open(&folder, 16 * SEGMENT);
    let mut dice = Dice(0x5e55);
    let written: Vec<_> = (0..900).map(|_| put(&disk, &mut dice, 1000).0.unwrap()).collect();
    assert!(disk.size() > 12 * SEGMENT);
    disk.resize(4 * SEGMENT, SEGMENT);
    let mut last = None;
    for _ in 0..SEGMENT / 1000 + 1 {
        last = put(&disk, &mut dice, 1000).0;
    }
    assert!(disk.size() <= 4 * SEGMENT && disk.size() == folder.size(), "{}", disk.size());
    let last = last.unwrap();
    assert!(disk.is_there(last) && !disk.is_there(written[0]) && written[0].segment() < disk.oldest());
    assert!((disk.oldest()..=last.segment()).count() <= 4);
}

#[test]
fn the_oldest_goes_on_request_and_then_all() {
    let folder = Folder::new("clear");
    let (disk, _) = open(&folder, 16 * SEGMENT);
    let (other, _) = open(&folder, 16 * SEGMENT);
    let mut dice = Dice(0xc1ea);
    for _ in 0..200 {
        put(&disk, &mut dice, 1000);
        put(&other, &mut dice, 1000);
    }
    let (first, count) = (disk.oldest(), folder.files().len());
    assert!(disk.drop_oldest().unwrap() && disk.oldest() > first && folder.files().len() == count - 1);
    while disk.drop_oldest().unwrap() {}
    // The one that is written now stays.
    let (last, label) = put(&disk, &mut dice, 1000);
    assert!(comes(&disk, last.unwrap(), &label));
    disk.clear().unwrap();
    assert_eq!((folder.files().len(), disk.size(), disk.is_there(last.unwrap())), (0, 0, false));
    // It goes on in an empty folder.
    let (next, label) = put(&disk, &mut dice, 1000);
    assert!(comes(&disk, next.unwrap(), &label));
}

#[test]
fn many_notes_at_once_are_all_there() {
    let folder = Folder::new("notes");
    let texts: Vec<Vec<u8>> = (0..500u32).map(|number| [&number.to_le_bytes()[..], &[7; 300]].concat()).collect();
    let (disk, _) = open(&folder, 16 * SEGMENT);
    disk.notes(&texts).unwrap();
    assert!(disk.notes(&[vec![0; SEGMENT as usize]]).is_err());
    disk.notes(&[[0u8; 0]; 0]).unwrap();
    // As after a crash: nothing was ended.
    let copy = folder.copy("notes-copy", &folder.files());
    let (_, told) = open(&copy, 16 * SEGMENT);
    let notes: Vec<_> = told.iter().filter(|(place, _)| place.is_none()).map(|(_, text)| text.clone()).collect();
    assert_eq!(notes, texts);
}

#[test]
fn many_starts_leave_no_heap_of_files() {
    let folder = Folder::new("heap");
    fs::create_dir(&folder.0).unwrap();
    for number in 1..=600 {
        fs::write(folder.0.join(format!("{number:016x}-00000001-0000000000000001.records")), "").unwrap();
    }
    let (disk, _) = open(&folder, 1 << 20);
    assert_eq!(folder.files().len(), 256);
    put(&disk, &mut Dice(7), 100);
    assert_eq!(folder.files().len(), 256);
}

/// By hand, as root and in the folder of the crate, with a disk of 2 MB that only this command sees:
/// `unshare -m sh -c 'mount -t tmpfs -o size=2m none /mnt && SMALL=/mnt cargo test -- --ignored full'`
#[test]
#[ignore = "needs a disk of 2 MB"]
fn a_full_disk_costs_only_the_new_records() {
    let small = PathBuf::from(env::var("SMALL").unwrap());
    fs::write(small.join("other"), vec![0; 500_000]).unwrap();
    let folder = Folder(small.join("store"));
    let (disk, _) = open(&folder, 64 << 20);
    let (mut dice, mut written, mut errors, mut files) = (Dice(8), Told::new(), 0, 0);
    while errors < 100 {
        let length = dice.below(9000);
        let label = dice.label(length);
        match disk.write(&label, &[&body(&label)]) {
            Ok(place) => written.push((place, label)),
            Err(error) => {
                assert_eq!(error.kind(), ErrorKind::StorageFull);
                errors += 1;
                files = files.max(folder.files().len() * usize::from(errors == 1));
            }
        }
    }
    println!("{} records, {} files at the first error, {} at the last", written.len(), files, folder.files().len());
    assert!(folder.files().len() <= files + 1);
    fs::remove_file(small.join("other")).unwrap();
    (0..50).for_each(|_| written.push(put(&disk, &mut dice, 2000)));
    assert!(written.iter().all(|(place, label)| comes(&disk, place.unwrap(), label)));
    drop(disk);
    let (disk, told) = open(&folder, 64 << 20);
    assert!(same(&told, &written));
    assert!(told.iter().all(|(place, label)| comes(&disk, place.unwrap(), label)));
}

/// On a dedicated machine: `JETGATE_MEASURE=1 cargo test --release -p disk -- --ignored --nocapture speed`
#[test]
#[ignore = "needs more than 4 GB of shared memory"]
fn speed() {
    const RECORDS: u32 = 200_000;
    let measure = std::env::var_os("JETGATE_MEASURE").is_some();
    for length in [500, 19_500] {
        let folder = Folder::new("speed");
        let (label, mut body) = ([7; 500], Dice(9).bytes(length));
        let count = |what: &str| {
            let (start, mut count) = (Instant::now(), 0);
            let disk = Disk::open(&folder.0, 8 << 30, &mut |_| count += 1).unwrap();
            assert_eq!(count, if what == "empty" { 0 } else { RECORDS }, "{what}");
            if measure {
                println!("{what}: {count} records in {:?}, {} files", start.elapsed(), folder.files().len());
            }
            disk
        };
        let disk = count("empty");
        let mega = |time: std::time::Duration| f64::from(RECORDS) * (length + 500) as f64 / 1e6 / time.as_secs_f64();
        let start = Instant::now();
        let mut places: Vec<_> = (0..RECORDS)
            .map(|number| {
                body[..4].copy_from_slice(&number.to_le_bytes());
                disk.write(&label, &[&body]).unwrap().unwrap()
            })
            .collect();
        let time = start.elapsed();
        if measure {
            println!("bodies of {length}: written in {:?} each, {:.0} MB/s", time / RECORDS, mega(time));
        }
        let mut dice = Dice(10);
        (1..places.len()).for_each(|at| places.swap(at, dice.below(at as u64 + 1) as usize));
        let start = Instant::now();
        for place in &places {
            let record = disk.read(*place).unwrap().unwrap();
            assert_eq!(record.len(), body.len());
            assert_eq!(&record[4..], &body[4..]);
        }
        let time = start.elapsed();
        if measure {
            println!("read in {:?} each, {:.0} MB/s", time / RECORDS, mega(time));
        }
        let start = Instant::now();
        assert!(places.iter().all(|place| disk.is_there(*place)));
        if measure {
            println!("is_there in {:?}", start.elapsed() / RECORDS);
        }
        drop(count("with a last segment that has no table"));
        drop(disk);
        drop(count("with all tables"));
        for file in folder.files() {
            let file = fs::OpenOptions::new().write(true).open(folder.0.join(file)).unwrap();
            file.set_len(file.metadata().unwrap().len() - 1).unwrap();
        }
        drop(count("without any table"));
    }
}
