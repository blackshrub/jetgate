use crate::{
    Error, History, Limits, Source,
    disk::{TROUBLE, Trouble},
};
use std::{
    collections::BTreeMap,
    fs::{self, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::TempDir;

/// What a file with a key begins with. There is no key in it.
const PEM: &str = "-----BEGIN PRIVATE KEY-----\nnot a key\n";
const PASSWORDS: &str = "# people\nanna:$2y$05$abcdefghijklmnopqrstuv\nben:{SHA}0DPiKuNIrrVmD8IUCuw1hQxNqZc=\n";

type Tree = BTreeMap<PathBuf, String>;

fn day(number: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs((20_000 + number) * 86_400)
}

/// In memory, because every step is synced.
fn folder() -> TempDir {
    tempfile::tempdir_in("/dev/shm").or_else(|_| tempfile::tempdir()).unwrap()
}

fn tree(folder: &Path) -> Tree {
    let mut all = Tree::new();
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let found = fs::symlink_metadata(&path).unwrap();
        if found.is_symlink() {
            all.insert(path.clone(), format!("-> {}", fs::read_link(&path).unwrap().display()));
        } else if found.is_dir() {
            all.extend(tree(&path));
        } else {
            let text = String::from_utf8_lossy(&fs::read(&path).unwrap()).into_owned();
            all.insert(path, format!("{:o} {text}", found.mode() & 0o7777));
        }
    }
    all
}

struct Site {
    all: TempDir,
    history: History,
}

impl Site {
    fn new() -> Self {
        let all = folder();
        fs::create_dir_all(all.path().join("etc/http.d")).unwrap();
        let history = History::open(&all.path().join("store"), &all.path().join("etc")).unwrap();
        Self { all, history }
    }

    fn at(&self, name: &str) -> PathBuf {
        self.all.path().join("etc").join(name)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.at(name), text).unwrap();
        fs::set_permissions(self.at(name), Permissions::from_mode(0o644)).unwrap();
    }

    /// As a server does it: the main file, and everything in `http.d`.
    fn sources(&self) -> Vec<PathBuf> {
        let mut all = vec![self.at("jetgate.conf")];
        all.extend(fs::read_dir(self.at("http.d")).into_iter().flatten().map(|entry| entry.unwrap().path()));
        all.retain(|path| !path.to_string_lossy().ends_with("jetgate-new"));
        all.sort();
        all
    }

    fn with<T>(&self, then: impl FnOnce(&[Source]) -> T) -> T {
        let paths = self.sources();
        let is_secret = |path: &Path| path.extension().is_some_and(|end| end == "key");
        then(&paths.iter().map(|path| Source { path, contents: None, is_secret: is_secret(path) }).collect::<Vec<_>>())
    }

    fn keep(&self, time: u64) -> crate::Result<crate::Kept> {
        self.with(|sources| self.history.keep(sources, day(time), "a test"))
    }

    fn restore(&self, number: u64) -> crate::Result<crate::Restored> {
        self.with(|sources| self.history.restore(number, sources, day(9), "a return"))
    }

    fn etc(&self) -> Tree {
        tree(&self.at(""))
    }

    fn store(&self, folder: &str) -> Tree {
        tree(&self.all.path().join("store").join(folder))
    }

    /// Nothing half, nothing left over, and everything can be read.
    fn check_store(&self) {
        let (changes, damaged) = self.history.list().unwrap();
        assert!(damaged.is_empty());
        for change in &changes {
            self.history.difference(changes[0].number, change.number).unwrap();
        }
        assert!(!self.all.path().join("store/return").exists());
    }
}

/// Two configurations that differ in every way: a file changed, one gone, one new, rights, a link and what it leads to.
fn two() -> (Site, Tree, Tree) {
    let site = Site::new();
    fs::create_dir(site.at("available")).unwrap();
    site.write("jetgate.conf", "workers 4;\ninclude http.d/*;\n");
    site.write("http.d/gone.conf", "server { listen 81; }\n");
    site.write("http.d/rights.conf", "server { listen 82; }\n");
    site.write("available/linked", "server { listen 83; }\n");
    symlink("../available/linked", site.at("http.d/linked")).unwrap();
    assert_eq!(site.keep(1).unwrap().number, 1);
    let old = site.etc();
    site.write("jetgate.conf", "workers 8;\ninclude http.d/*;\n");
    fs::remove_file(site.at("http.d/gone.conf")).unwrap();
    fs::set_permissions(site.at("http.d/rights.conf"), Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(site.at("http.d/linked")).unwrap();
    fs::remove_file(site.at("available/linked")).unwrap();
    site.write("http.d/new.conf", "server { listen 84; }\n");
    let new = site.etc();
    (site, old, new)
}

/// `false` when the work ended before the trouble came.
fn with_trouble(trouble: Trouble, work: impl FnOnce()) -> bool {
    TROUBLE.set(trouble);
    let result = catch_unwind(AssertUnwindSafe(work));
    let is_left = matches!(TROUBLE.replace(Trouble::None), Trouble::Crash(1..) | Trouble::Fail(_));
    assert!(result.is_ok() || matches!(trouble, Trouble::Crash(_)), "only a crash ends the work");
    result.is_err() || !is_left
}

#[test]
fn a_change_and_none() {
    let site = Site::new();
    site.write("jetgate.conf", "workers 4;\n");
    site.write("http.d/a.conf", "server { listen 80; }\n");
    assert_eq!(site.keep(1).unwrap(), crate::Kept { number: 1, is_new: true });
    assert_eq!(site.keep(2).unwrap(), crate::Kept { number: 1, is_new: false });
    site.write("jetgate.conf", "workers 8;\n");
    assert_eq!(site.keep(3).unwrap(), crate::Kept { number: 2, is_new: true });
    assert_eq!(site.store("objects").len(), 3, "the same contents are there once");
    let (changes, _) = site.history.list().unwrap();
    assert_eq!((changes[0].number, changes[0].time, changes[0].who.as_str(), changes[0].files.len()), (2, day(3), "a test", 2));
    let difference = site.history.difference(1, 2).unwrap();
    assert!(difference.ends_with("\tchange 2\n@@ -1 +1 @@\n-workers 4;\n+workers 8;\n"), "{difference}");
    assert!(matches!(site.history.difference(1, 7), Err(Error::Unknown(7))));
    assert_eq!(fs::metadata(site.all.path().join("store")).unwrap().mode() & 0o777, 0o700);
}

#[test]
fn what_the_server_read_is_kept() {
    let site = Site::new();
    site.write("jetgate.conf", "workers 8;\n");
    let path = site.at("jetgate.conf");
    let read = Source { path: &path, contents: Some(b"workers 4;\n"), is_secret: false };
    site.history.keep(&[read], day(1), "").unwrap();
    let preview = site.with(|sources| site.history.preview(1, sources)).unwrap();
    assert!(preview.ends_with("-workers 8;\n+workers 4;\n"), "{preview}");
}

#[test]
fn a_return_and_back_again() {
    let (site, old, new) = two();
    let restored = site.restore(1).unwrap();
    assert_eq!(site.etc(), old);
    assert_eq!((restored.before, restored.written.len(), restored.removed), (2, 5, vec![site.at("http.d/new.conf")]));
    assert_eq!(restored.different, [] as [PathBuf; 0]);
    assert_eq!(site.keep(4).unwrap().number, 3);
    site.restore(2).unwrap();
    let mut undone = site.etc();
    // What a link led to stays: the configuration did not name it.
    assert!(undone.remove(&site.at("available/linked")).is_some());
    assert_eq!(undone, new);
    site.check_store();
}

#[test]
fn a_file_that_is_not_read_now_stays() {
    let site = Site::new();
    site.write("jetgate.conf", "workers 4;\n");
    site.write("extra", "server { listen 80; }\n");
    let (main, extra) = (site.at("jetgate.conf"), site.at("extra"));
    let of = |path| Source { path, contents: None, is_secret: false };
    site.history.keep(&[of(&main), of(&extra)], day(1), "").unwrap();
    site.write("jetgate.conf", "workers 8;\n");
    let new = site.etc();
    let before = site.history.restore(1, &[of(&main)], day(2), "").unwrap().before;
    site.history.restore(before, &[of(&main), of(&extra)], day(3), "").unwrap();
    assert_eq!(site.etc(), new);
}

#[test]
fn no_secret_is_copied() {
    let site = Site::new();
    site.write("jetgate.conf", "workers 4;\n");
    site.write("http.d/a.key", "short secret");
    site.write("http.d/copy", "short secret");
    site.write("http.d/pem", PEM);
    site.write("http.d/people", PASSWORDS);
    site.keep(1).unwrap();
    site.write("jetgate.conf", "workers 8;\n");
    site.write("http.d/a.key", "other secret");
    site.write("http.d/people", &PASSWORDS.replace("anna", "carl"));
    let restored = site.restore(1).unwrap();
    assert_eq!(restored.different, [site.at("http.d/a.key"), site.at("http.d/people")]);
    assert_eq!(fs::read(site.at("http.d/a.key")).unwrap(), b"other secret");
    assert!(site.at("http.d/pem").exists());
    let shown = site.history.difference(1, 2).unwrap();
    assert!(shown.contains("a.key is different"), "{shown}");
    for text in site.store("").into_values().chain([shown]) {
        assert!(!["secret\0", "short secret", "other secret", "PRIVATE", "$2y$", "{SHA}"].iter().any(|part| text.contains(part)), "{text}");
    }
    // A key that came into a file of the configuration would be lost, so nothing is changed.
    site.write("http.d/b.conf", "server { listen 80; }\n");
    let number = site.keep(2).unwrap().number;
    site.write("http.d/b.conf", PEM);
    site.write("jetgate.conf", "workers 16;\n");
    let now = site.etc();
    assert!(matches!(site.restore(number), Err(Error::Secret(_))));
    // What was a secret at that change is never removed.
    site.write("http.d/b.conf", "server { listen 80; }\n");
    site.write("http.d/pem", "server { listen 85; }\n");
    site.restore(number).unwrap();
    assert!(site.at("http.d/pem").exists() && now.len() == site.etc().len());
}

#[test]
fn a_crash_at_every_moment() {
    let mut seen = [0, 0];
    for step in 0.. {
        let (site, old, new) = two();
        let is_hit = with_trouble(Trouble::Crash(step), || drop(site.restore(1)));
        // The program starts again.
        let history = History::open(&site.all.path().join("store"), &site.at("")).unwrap();
        history.finish().unwrap();
        let now = site.etc();
        assert!(now == old || now == new, "after step {step}: {now:#?}");
        seen[usize::from(now == old)] += 1;
        site.check_store();
        site.keep(5).unwrap();
        assert_eq!(site.store("new").len(), 0);
        site.restore(1).unwrap();
        assert_eq!(site.etc(), old);
        if !is_hit {
            break;
        }
    }
    assert!(seen[0] > 20 && seen[1] > 20, "{seen:?}");
}

#[test]
fn a_crash_while_a_return_is_completed() {
    for first in (0..).step_by(3) {
        for second in 0.. {
            let (site, old, new) = two();
            if !with_trouble(Trouble::Crash(first), || drop(site.restore(1))) {
                return;
            }
            let is_hit = with_trouble(Trouble::Crash(second), || drop(site.history.finish()));
            site.history.finish().unwrap();
            let now = site.etc();
            assert!(now == old || now == new, "after steps {first} and {second}: {now:#?}");
            site.check_store();
            if !is_hit {
                break;
            }
        }
    }
}

#[test]
fn a_step_that_fails() {
    for step in 0.. {
        let (site, old, new) = two();
        let mut result = None;
        let is_hit = with_trouble(Trouble::Fail(step), || result = Some(site.restore(1)));
        let is_open = site.all.path().join("store/return").exists();
        let now = site.etc();
        assert!(is_open || now == if result.unwrap().is_ok() { old.clone() } else { new.clone() }, "after step {step}: {now:#?}");
        site.history.finish().unwrap();
        let now = site.etc();
        assert!(now == old || now == new, "after step {step}: {now:#?}");
        site.check_store();
        if !is_hit {
            break;
        }
    }
}

#[test]
fn a_crash_while_a_change_is_kept() {
    for step in 0.. {
        let (site, _, _) = two();
        let is_hit = with_trouble(Trouble::Crash(step), || drop(site.keep(2)));
        site.check_store();
        assert_eq!(site.keep(3).unwrap().number, 2);
        assert_eq!((site.store("changes").len(), site.store("objects").len(), site.store("new").len()), (2, 6, 0));
        if !is_hit {
            break;
        }
    }
}

#[test]
fn a_file_changed_after_the_crash_stays() {
    let mut count = 0;
    for step in 0.. {
        let (site, ..) = two();
        let is_hit = with_trouble(Trouble::Crash(step), || drop(site.restore(1)));
        site.write("jetgate.conf", "workers 32;\n");
        if matches!(site.history.finish(), Err(Error::Changed(path)) if path == site.at("jetgate.conf")) {
            count += 1;
        }
        assert_eq!(fs::read(site.at("jetgate.conf")).unwrap(), b"workers 32;\n");
        assert!(!site.sources().is_empty() && site.etc().keys().all(|path| !path.ends_with("jetgate-new")));
        site.keep(5).unwrap();
        if !is_hit {
            break;
        }
    }
    assert!(count > 3, "{count}");
}

#[test]
fn a_folder_link_changes_the_location_even_when_the_text_stays_the_same() {
    let site = Site::new();
    site.write("http.d/a.conf", "workers 4;\n");
    symlink("http.d/a.conf", site.at("jetgate.conf")).unwrap();
    site.keep(1).unwrap();
    fs::rename(site.at("http.d"), site.at("available")).unwrap();
    symlink("available", site.at("http.d")).unwrap();
    site.keep(2).unwrap();

    let difference = site.history.difference(1, 2).unwrap();
    let moved = format!("{} -> {}", site.at("http.d/a.conf").display(), site.at("available/a.conf").display());
    assert!(difference.contains(&format!("Location of {}: {moved}", site.at("http.d/a.conf").display())), "{difference}");
    assert!(difference.contains(&format!("Target of {}: {moved}", site.at("jetgate.conf").display())), "{difference}");
}

#[test]
fn a_changed_link_in_the_middle_is_not_silently_restored() {
    let site = Site::new();
    for folder in ["first", "second"] {
        fs::create_dir(site.at(folder)).unwrap();
        site.write(&format!("{folder}/site.conf"), "workers 4;\n");
    }
    symlink("current/site.conf", site.at("jetgate.conf")).unwrap();
    symlink("first", site.at("current")).unwrap();
    site.keep(1).unwrap();
    fs::remove_file(site.at("current")).unwrap();
    symlink("second", site.at("current")).unwrap();
    site.keep(2).unwrap();
    let preview = site.with(|sources| site.history.preview(1, sources)).unwrap();
    assert!(!preview.contains("+++ /dev/null"), "{preview}");
    assert!(preview.contains("Target of"), "{preview}");
    assert!(preview.contains("Check the links"), "{preview}");
    site.write("first/site.conf", "workers 8;\n");
    let preview = site.with(|sources| site.history.preview(1, sources)).unwrap();
    assert!(preview.contains("-workers 8;\n+workers 4;\n") && !preview.contains("+++ /dev/null"), "{preview}");
    let restored = site.restore(1).unwrap();
    assert_eq!(restored.different, [site.at("jetgate.conf")]);
    assert!(restored.removed.is_empty());
    assert_eq!(fs::read_to_string(site.at("first/site.conf")).unwrap(), "workers 4;\n");
    assert_eq!(fs::canonicalize(site.at("jetgate.conf")).unwrap(), site.at("second/site.conf"));
}

#[test]
fn links_that_lead_elsewhere() {
    let site = Site::new();
    let elsewhere = site.all.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::write(elsewhere.join("a.conf"), "one\n").unwrap();
    site.write("jetgate.conf", "workers 4;\n");
    site.write("http.d/b.conf", "one\n");
    symlink(elsewhere.join("a.conf"), site.at("http.d/a.conf")).unwrap();
    site.keep(1).unwrap();
    fs::write(elsewhere.join("a.conf"), "two\n").unwrap();
    // Somebody puts a link where a file was. It is replaced, and what it leads to stays.
    fs::write(elsewhere.join("b.conf"), "two\n").unwrap();
    fs::remove_file(site.at("http.d/b.conf")).unwrap();
    symlink(elsewhere.join("b.conf"), site.at("http.d/b.conf")).unwrap();
    let restored = site.restore(1).unwrap();
    assert_eq!(restored.different, [elsewhere.canonicalize().unwrap().join("a.conf"), site.at("http.d/a.conf")]);
    assert_eq!(tree(&elsewhere).into_values().filter(|text| text.ends_with("two\n")).count(), 2);
    assert!(fs::symlink_metadata(site.at("http.d/b.conf")).unwrap().is_file());
    // A folder that became a link.
    site.write("http.d/b.conf", "three\n");
    let number = site.keep(2).unwrap().number;
    fs::rename(site.at("http.d"), site.at("old.d")).unwrap();
    symlink(&elsewhere, site.at("http.d")).unwrap();
    let before = tree(&elsewhere);
    assert!(matches!(site.restore(number), Err(Error::Link(_) | Error::Changed(_))));
    assert_eq!(tree(&elsewhere), before);
}

#[test]
fn a_folder_that_went() {
    let (site, old, _) = two();
    fs::remove_dir_all(site.at("http.d")).unwrap();
    site.restore(1).unwrap();
    assert_eq!(site.etc(), old);
}

#[test]
fn two_at_the_same_time() {
    let site = Site::new();
    site.write("jetgate.conf", "workers 0;\n");
    let path = site.at("jetgate.conf");
    std::thread::scope(|scope| {
        for thread in 0..4 {
            let (path, site) = (&path, &site);
            scope.spawn(move || {
                let history = History::open(&site.all.path().join("store"), &site.at("")).unwrap();
                for round in 0..20 {
                    let text = format!("workers {thread}{round};\n");
                    let source = Source { path, contents: Some(text.as_bytes()), is_secret: false };
                    assert!(history.keep(&[source], day(1), "one of four").unwrap().is_new);
                    if round % 5 == 0 {
                        history.restore(1, &[source], day(1), "one of four").unwrap();
                    }
                }
            });
        }
    });
    site.check_store();
    let numbers: Vec<_> = site.history.list().unwrap().0.iter().map(|change| change.number).collect();
    assert!(numbers.len() >= 80 && numbers.windows(2).all(|two| two[0] == two[1] + 1), "{numbers:?}");
}

#[test]
fn old_changes_go() {
    let mut site = Site::new();
    let keep = |site: &Site, number: u64, time| {
        site.write("jetgate.conf", &format!("{number:0100}"));
        assert_eq!(site.keep(time).unwrap().number, number);
        site.history.list().unwrap().0.iter().map(|change| change.number).collect::<Vec<_>>()
    };
    site.history.limits = Limits { changes: 8, ..crate::LIMITS };
    let all = (1..=10).map(|number| keep(&site, number, 1)).collect::<Vec<_>>().pop().unwrap();
    assert_eq!(all, [10, 9, 8, 7, 6, 5, 4, 3]);
    assert_eq!(keep(&site, 11, 200), [11, 10, 9, 8, 7], "the newest five stay, however old they are");
    site.history.limits = Limits { bytes: 650, ..crate::LIMITS };
    let all = (12..=20).map(|number| keep(&site, number, 201)).collect::<Vec<_>>().pop().unwrap();
    assert_eq!(all, [20, 19, 18, 17, 16, 15]);
    assert_eq!(site.store("objects").len(), 6);
}

#[test]
fn the_last_second_of_the_ninetieth_day_still_counts() {
    let site = Site::new();
    for number in 1..=7 {
        site.write("jetgate.conf", &number.to_string());
        let time = match number {
            1 => day(0) + Duration::from_millis(900),
            6 => day(90) + Duration::from_millis(100),
            7 => day(90) + Duration::from_secs(1),
            _ => day(number),
        };
        site.with(|sources| site.history.keep(sources, time, "test")).unwrap();
        if number >= 6 {
            let (changes, _) = site.history.list().unwrap();
            assert_eq!(changes.last().unwrap().number, number - 5);
        }
    }
}

#[test]
fn a_damaged_store() {
    let (site, _, new) = two();
    site.keep(2).unwrap();
    let store = site.all.path().join("store");
    for name in site.store("objects").into_keys() {
        fs::write(name, "damaged").unwrap();
    }
    assert!(matches!(site.restore(1), Err(Error::Broken(_))));
    assert_eq!(site.etc(), new);
    let text = fs::read_to_string(store.join("changes/2")).unwrap();
    fs::write(store.join("changes/2"), text.replace("a%20test", "a%20tent")).unwrap();
    assert_eq!(site.history.list().unwrap().1, [2]);
    assert_eq!(site.keep(3).unwrap().number, 3);
    assert_eq!(site.with(|sources| site.history.preview(3, sources)).unwrap(), "", "the contents are written again");
}

#[test]
fn a_difference_is_a_patch() {
    let folder = folder();
    let mut seed = 7_u64;
    let mut random = |below: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % below
    };
    for round in 0..300 {
        let mut text = |lines| (0..lines).fold(String::new(), |all, _| all + &format!("line {}\n", random(6)));
        let (mut old, mut new) = (text(round % 40), text(round % 37));
        if round % 3 == 0 {
            old = old.trim_end().to_owned();
            new = format!("{old}\n{new}");
        }
        let path = folder.path().join("text");
        fs::write(&path, &old).unwrap();
        let mut difference = String::new();
        crate::diff::unified(old.as_bytes(), new.as_bytes(), ("text", "text"), &mut difference);
        fs::write(folder.path().join("patch"), &difference).unwrap();
        if old != new {
            let result = Command::new("patch").args(["-s", "-F0", "text", "patch"]).current_dir(folder.path()).output().unwrap();
            assert!(result.status.success(), "{difference}\n{}", String::from_utf8_lossy(&result.stdout));
        }
        assert_eq!(fs::read_to_string(&path).unwrap_or_default(), new, "{difference}");
    }
}

/// Two small disks in memory, which only this test sees.
#[test]
fn a_full_disk() {
    let folder = folder();
    let (store, etc) = (folder.path().join("store"), folder.path().join("etc"));
    fs::create_dir(&store).unwrap();
    fs::create_dir(&etc).unwrap();
    let mut command = Command::new("unshare");
    command.arg("--mount").args((fs::metadata(&store).unwrap().uid() != 0).then_some("--map-root-user"));
    let script = r#"for disk in "$1" "$2"; do mount -t tmpfs -o size=256k none "$disk" || exit 1; done
        SMALL_DISKS="$1/history:$2" exec "$3" --exact tests::on_small_disks"#;
    command.args(["sh", "-c", script, "sh"]).arg(&store).arg(&etc).arg(std::env::current_exe().unwrap());
    let result = command.output().unwrap();
    let said = String::from_utf8_lossy(&result.stdout);
    assert!(said.contains("1 passed"), "{said}{}", String::from_utf8_lossy(&result.stderr));
}

/// `a_full_disk` runs it, and gives it the disks.
#[test]
fn on_small_disks() {
    let Ok(disks) = std::env::var("SMALL_DISKS") else { return };
    let (store, etc) = disks.split_once(':').unwrap();
    let (store, etc) = (Path::new(store), Path::new(etc));
    let history = History::open(store, etc).unwrap();
    let (main, other) = (etc.join("jetgate.conf"), etc.join("other"));
    let sources = [&main, &other].map(|path| Source { path, contents: None, is_secret: false });
    let write = |one: char, two: char| {
        fs::write(&main, one.to_string().repeat(20_000)).unwrap();
        fs::write(&other, two.to_string().repeat(60_000)).unwrap();
    };
    let fill = |folder: &Path| {
        let path = folder.join("filler");
        assert!(fs::write(&path, vec![0; 300_000]).is_err());
        path
    };
    write('a', 'b');
    history.keep(&sources, day(1), "").unwrap();
    write('c', 'd');
    let new = tree(etc);
    // The store is full: neither the change nor the return may leave anything behind.
    let filler = fill(store.parent().unwrap());
    assert!(matches!(history.keep(&sources, day(2), ""), Err(Error::Disk(..))));
    assert!(matches!(history.restore(1, &sources, day(2), ""), Err(Error::Disk(..))));
    assert_eq!((tree(etc), history.list().unwrap().0.len(), tree(&store.join("objects")).len()), (new.clone(), 1, 2));
    fs::remove_file(filler).unwrap();
    assert_eq!(history.keep(&sources, day(2), "").unwrap().number, 2);
    // The disk of the configuration is full.
    let filler = fill(etc);
    assert!(matches!(history.restore(1, &sources, day(3), ""), Err(Error::Disk(..))));
    fs::remove_file(filler).unwrap();
    assert_eq!(tree(etc), new);
    assert_eq!(history.finish().unwrap(), None);
    history.restore(1, &sources, day(3), "").unwrap();
    assert!(fs::read(&other).unwrap().starts_with(b"bbb"));
}
