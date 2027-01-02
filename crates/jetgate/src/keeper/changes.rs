//! Saves configurations and backups, shows what changed, and restores earlier configurations.
use super::apps;
use crate::{
    clock,
    commands::{Found, Place},
    rights, say,
};
use history::{Error, History, Number, Restored, Source};
use std::{
    fmt::Write,
    io::ErrorKind,
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::{SystemTime, UNIX_EPOCH},
};

/// The folder in the state folder. Servers with other configurations have a history of their own in it.
const STORE: &str = "history";
/// So many files stand in a line of the list.
const SHOWN: usize = 4;

/// What a configuration was read from.
#[derive(Default)]
pub struct Files {
    texts: Vec<(PathBuf, String)>,
    secrets: Vec<PathBuf>,
}

impl Files {
    /// `secrets` are those of the configuration that was made of it. A folder that is only shown has none.
    pub fn of(found: &Found, secrets: &[PathBuf]) -> Option<Self> {
        if found.shown.is_some() {
            return None;
        }
        let texts = found.checked.files().into_iter().map(|(path, text)| (path.to_owned(), text.to_owned())).collect();
        let mut files = Self { texts, secrets: Vec::new() };
        files.also(secrets, &found.base);
        Some(files)
    }

    fn also(&mut self, secrets: &[PathBuf], base: &Path) {
        self.secrets.extend(secrets.iter().map(|path| base.join(path)).filter(|path| path.is_file()));
    }

    fn sources(&self) -> Vec<Source<'_>> {
        let texts = self.texts.iter().map(|(path, text)| Source { path, contents: exact(text), is_secret: false });
        texts.chain(self.secrets.iter().map(|path| Source { path, contents: None, is_secret: true })).collect()
    }
}

/// The text of a file as it is on the disk. Signs that could not be read were replaced, and then the file itself counts.
fn exact(text: &str) -> Option<&[u8]> {
    (!text.contains(char::REPLACEMENT_CHARACTER)).then_some(text.as_bytes())
}

fn open(path: &Path) -> history::Result<History> {
    let folder = if path.is_dir() { path } else { path.parent().unwrap_or(path) };
    History::open(&apps::file(STORE, path), folder)
}

/// Completes a return that a crash interrupted. It comes before the configuration is read.
pub fn finish(path: &Path) {
    if !apps::file(STORE, path).is_dir() {
        return;
    }
    match open(path).and_then(|history| history.finish()) {
        Ok(None) => {}
        Ok(Some(number)) => say::info!("The return to change {number} had been interrupted, and is complete now."),
        Err(why) => say::warning!("The history of the configuration cannot be used: {why}"),
    }
}

/// The history of one configuration. It knows of the server only what it is told, so that a process without a server can use it too.
pub struct Changes {
    place: Place,
    /// Writes down the configuration that went live last.
    keeping: Option<JoinHandle<Option<Number>>>,
    /// The configuration in use. A backup of edits on disk may have a later number.
    active: Option<Number>,
}

/// Why a change could not be put back.
pub struct Failed {
    pub why: String,
    /// The server has tried the files and refused them, and they are gone again. What was true of the files on disk before is true again.
    pub is_undone: bool,
}

impl From<String> for Failed {
    fn from(why: String) -> Self {
        Self { why, is_undone: false }
    }
}

impl Changes {
    pub fn new(place: Place) -> Self {
        Self { place, keeping: None, active: None }
    }

    /// The same once the last change stands in it, for `allow` and `back`: the reload in them writes down the next one here.
    pub fn settled(&mut self) -> Self {
        self.settle();
        Self { place: self.place.clone(), keeping: None, active: self.active }
    }

    fn settle(&mut self) {
        if let Some(keeping) = self.keeping.take() {
            self.active = keeping.join().ok().flatten();
        }
    }

    /// A number on its own after "changes" can be the number of a change. Name the configuration instead.
    fn list_changes(&self) -> String {
        let path = self.place.path.to_string_lossy().replace('\'', "'\\''");
        format!("List the saved changes with\n  jetgate changes '{path}'\n")
    }

    pub fn number_of(&self, text: &str) -> Result<Number, String> {
        text.parse().map_err(|_| format!("\"{text}\" is not the number of a change. {}", self.list_changes()))
    }

    fn change_error(&self, why: Error) -> String {
        if matches!(why, Error::Unknown(_)) { format!("{why} {}", self.list_changes()) } else { format!("{why}\n") }
    }

    /// Writes down what is in use now. The disk may be slow, so nobody waits for it.
    pub fn keep(&mut self, files: Option<Files>, who: String) {
        let Some(files) = files else { return };
        self.active = None;
        let (path, time, before) = (self.place.path.clone(), SystemTime::now(), self.keeping.take());
        let work = move || {
            before.map(JoinHandle::join);
            let why = match open(&path).and_then(|history| history.keep(&files.sources(), time, &who)) {
                Ok(kept) => return Some(kept.number),
                Err(why) => why,
            };
            let cure = match &why {
                Error::Disk(_, _, error) if error.kind() == ErrorKind::PermissionDenied => {
                    " Start jetgate as root, or with JETGATE_STATE=FOLDER for a folder of its own."
                }
                _ => "",
            };
            say::warning!("The configuration is in use, but was not kept for \"jetgate back\": {why}{cure}");
            None
        };
        match thread::Builder::new().name("history".to_owned()).spawn(work) {
            Ok(keeping) => self.keeping = Some(keeping),
            Err(why) => say::warning!("The configuration is in use, but was not kept for \"jetgate back\": {why}"),
        }
    }

    /// The history, once the last change stands in it.
    fn history(&mut self) -> Result<History, String> {
        self.settle();
        if !apps::file(STORE, &self.place.path).is_dir() {
            return Err("No configuration has been kept yet.\n".to_owned());
        }
        finish(&self.place.path);
        open(&self.place.path).map_err(|why| format!("{why}\n"))
    }

    /// The files as they are now. Something may be wrong with them, so the secrets of the configuration in use count too:
    /// `also`, with paths that start at `base`.
    fn files_now(&self, also: &[PathBuf], base: &Path) -> Files {
        let found = self.place.read();
        let mut files = Files::of(&found, found.checked.secrets()).unwrap_or_default();
        files.also(also, base);
        files
    }

    /// A path as somebody in the folder of the configuration would write it.
    fn short<'p>(&self, path: &'p Path) -> std::path::Display<'p> {
        let folder = if self.place.path.is_dir() { Some(&*self.place.path) } else { self.place.path.parent() };
        folder.and_then(|folder| path.strip_prefix(folder).ok()).unwrap_or(path).display()
    }

    pub fn list(&mut self) -> Result<String, String> {
        let (changes, damaged) = self.history()?.list().map_err(|why| format!("{why}\n"))?;
        let wide = changes.iter().map(|change| change.who.chars().count()).max().unwrap_or(0).max(2);
        let mut said = format!("Change  Time (UTC)           {:wide$}  Files\n", "By");
        for change in &changes {
            let time = clock::iso(change.time.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64);
            let mut files: Vec<_> = change.changed.iter().take(SHOWN).map(|path| self.short(path).to_string()).collect();
            if change.changed.len() > SHOWN {
                files.push(format!("and {} more", change.changed.len() - SHOWN));
            }
            let (day, hour) = (&time[..10], &time[11..19]);
            let _ = writeln!(said, "{:>6}  {day} {hour}  {:wide$}  {}", change.number, change.who, files.join(", "));
        }
        for number in damaged {
            let _ = writeln!(said, "Change {number} is damaged and cannot be used.");
        }
        Ok(said)
    }

    /// What a change has altered.
    pub fn one(&mut self, number: &str) -> Result<String, String> {
        let (number, history) = (self.number_of(number)?, self.history()?);
        let (changes, _) = history.list().map_err(|why| format!("{why}\n"))?;
        let Some(at) = changes.iter().position(|change| change.number == number) else {
            return Err(self.change_error(Error::Unknown(number)));
        };
        let Some(before) = changes.get(at + 1) else {
            return Ok(format!("Change {number} is the oldest one that is kept, so there is none to compare it with.\n"));
        };
        history.difference(before.number, number).map_err(|why| self.change_error(why))
    }

    /// What `back` would alter.
    pub fn back_try(&mut self, number: &str, (also, base): (&[PathBuf], &Path)) -> Result<String, String> {
        let (number, history) = (self.number_of(number)?, self.history()?);
        let text = history.preview(number, &self.files_now(also, base).sources()).map_err(|why| self.change_error(why))?;
        Ok(if text.is_empty() { format!("Nothing would change: the files are as in change {number}.\n") } else { text })
    }

    /// Takes over the exception that somebody has just written, and says which change is the one before it.
    pub fn allow(&mut self, number: &str, who: &str, mut reload: impl FnMut(&str) -> Result<String, String>) -> Result<String, String> {
        let before = self.history().ok().and(self.active).map(|number| number.to_string());
        reload(&format!("{who}, allow {number}"))?;
        Ok(before.unwrap_or_default() + "\n")
    }

    /// Puts the files of a change back and has the server take them over with `reload`, or puts everything as it was.
    /// `server` is the number of the process that the next commands have to name.
    pub fn back(
        &mut self,
        number: Number,
        who: &str,
        server: u32,
        (also, base): (&[PathBuf], &Path),
        mut reload: impl FnMut(&str) -> Result<String, String>,
    ) -> Result<String, Failed> {
        let history = self.history()?;
        let (files, before) = (self.files_now(also, base), format!("{who}, before back {number}"));
        let restored = history.restore(number, &files.sources(), SystemTime::now(), &before).map_err(|why| {
            let cure = closed_to_us(&why, number);
            format!("{}The server goes on as before.\n{cure}", self.change_error(why))
        })?;
        let active = self.active.filter(|&previous| {
            previous == restored.before || history.list().is_ok_and(|(changes, _)| changes.iter().any(|change| change.number == previous))
        });
        match reload(&format!("{who}, back {number}")) {
            Ok(text) => Ok(is_back(number, active, &restored, server) + &text),
            Err(why) => Err(match history.undo(&restored) {
                Ok(()) => Failed {
                    why: format!(
                        "{why}The configuration of change {number} does not work now. All files are as before, and the server goes on as before.\n"
                    ),
                    is_undone: true,
                },
                Err(trouble) => {
                    let said = format!("{why}The server goes on as before, but the files are those of change {number}: {trouble}\n");
                    (said + &way_out(active, &restored, server)).into()
                }
            }),
        }
    }
}

/// What to say when the configuration of a change is in use again.
fn is_back(number: Number, active: Option<Number>, restored: &Restored, server: u32) -> String {
    let mut said = format!("The configuration from change {number} is now in use.\n");
    if let Some(previous) = active.filter(|&previous| previous != number) {
        let _ = writeln!(said, "To restore the previous running configuration, run jetgate back {previous} {server}");
    }
    if active != Some(restored.before) {
        let _ = writeln!(said, "To inspect the files saved before this change, run jetgate changes {} {server}", restored.before);
    }
    for path in &restored.different {
        let _ = writeln!(said, "{} is not as it was then, and was left as it is.", path.display());
    }
    said
}

/// What to do when the files of a change neither work nor could be taken away again.
fn way_out(active: Option<Number>, restored: &Restored, server: u32) -> String {
    match active {
        Some(previous) => format!("To restore the running configuration on disk, run jetgate back {previous} {server}\n"),
        None => format!("To inspect the saved files, run jetgate changes {} {server}\n", restored.before),
    }
}

/// What to do if the server may not write where the configuration is, because it does not run as root.
fn closed_to_us(why: &Error, number: Number) -> String {
    let Error::Disk(_, path, error) = why else { return String::new() };
    let Some(folder) = path.parent().filter(|_| error.kind() == ErrorKind::PermissionDenied) else { return String::new() };
    let (user, folder) = (rights::own_name(), folder.display());
    format!(
        "It runs as the user {user}, who may not write in {folder}. See what change {number} altered with \"jetgate changes {number}\", \
         write it into the files and type: jetgate reload\nOr let this user change them: chown -R {user}: {folder}\n"
    )
}
