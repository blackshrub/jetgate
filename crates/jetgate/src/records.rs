//! The log of the firewall: a record about each request that its rules find something in, without passwords and the like.
use crate::{
    clock, http,
    known::Known,
    later::{Job, Later},
    log::{self, Log},
    rights,
    runtime::here,
    say,
    setup::Setup,
};
use firewall::{
    audit::{self, About, Kind},
    engine::Inspection,
    program::Program,
};
use std::{
    fs::{DirBuilder, File},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};

/// The people of a server's group may read a log with addresses of visitors, and nobody else.
pub const MODE: u32 = 0o640;

/// Makes the files for records that get one each. They may take as long as the disk wants.
static APART: Later = Later::new("records", 5);

/// Where the records of a firewall go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Target {
    /// A place in the logs: for the records, or for a line about each that has a file of its own.
    pub log: Option<usize>,
    pub is_apart: bool,
}

impl Target {
    /// Finds the logs that a set of rules names in its files, and says which one cannot be written: a file for ModSecurity may name one
    /// that is not for this server, and the rules work as well without it. `open` gives a log its place.
    pub fn named(p: &Program, base: &Path, mut open: impl FnMut(PathBuf, u32) -> Result<Option<usize>, String>) -> (Self, Option<String>) {
        let audit = &p.settings.audit;
        let is_apart = folder(p).is_some();
        if !audit.is_possible {
            return Default::default();
        }
        let second = audit.second.as_ref().filter(|_| is_apart);
        let file = second.or(audit.file.as_ref()).filter(|file| !file.starts_with('|'));
        match file.map(|file| open(base.join(file), audit.file_mode)).transpose() {
            Ok(log) => (Self { log: log.flatten(), is_apart }, None),
            Err(why) => (Self { log: None, is_apart }, Some(why)),
        }
    }

    pub fn is_somewhere(self) -> bool {
        self.log.is_some() || self.is_apart
    }
}

/// Where a firewall keeps the files for single records, if it does.
pub fn folder(p: &Program) -> Option<&Path> {
    let audit = &p.settings.audit;
    audit.folder.as_deref().filter(|_| audit.is_possible && audit.kind == Kind::Concurrent).map(Path::new)
}

/// Says why such files cannot be made in a folder, if that is so. Whoever makes them has to ask.
pub fn check(folder: &Path) -> Option<String> {
    let error = log::can_create(&folder.join("record")).err()?;
    let (place, name) = (folder.display(), rights::own_name());
    let (why, cure) = match error.kind() {
        io::ErrorKind::NotFound => ("it is not there".to_owned(), format!("Make it with: install -d -o {name} -m 750 {place}")),
        io::ErrorKind::PermissionDenied => (format!("the user {name} may not write there"), format!("Let it with: chown {name} {place}")),
        _ => (error.to_string(), "Write another folder into SecAuditLogStorageDir".to_owned()),
    };
    Some(format!("The firewall cannot keep its records in {place}: {why}. {cure}"))
}

/// The place of the log with this path. If it is not there yet, it is opened.
pub fn place(path: PathBuf, mode: u32, logs: &mut Vec<Log>, before: Option<&[Log]>) -> Result<usize, String> {
    if let Some(place) = logs.iter().position(|log| log.path() == path) {
        return Ok(place);
    }
    let log = Log::open(path.clone(), config::value::Text(Vec::new()), mode, before).map_err(|e| log::trouble(&path, &e))?;
    logs.push(log);
    Ok(logs.len() - 1)
}

/// Writes a record about a request, if the rules have found something in it.
pub fn write(setup: &Rc<Setup>, p: &Program, t: &Inspection, known: &Known, target: Target) {
    if !target.is_somewhere() || !t.is_for_audit(p, known.status) {
        return;
    }
    let mut fields = http::Fields::new();
    let Some(r) = http::request_again(&known.head, &mut fields) else { return };
    let answer_headers: Vec<_> = http::lines(&known.answer_lines).collect();
    let (id, took) = (known.written_id(), here().now().saturating_sub(known.began));
    let about = About {
        id: &id,
        time: clock::since_1970().saturating_sub(took) / 1000,
        client: known.client,
        server: known.visitor.server,
        method: r.method,
        target: r.target,
        protocol: r.version,
        headers: r.headers,
        status: known.status,
        answer_headers: &answer_headers,
    };
    match target {
        Target { is_apart: true, log } => {
            let mut record = Vec::new();
            audit::write(p, t, &about, &mut record);
            let file = file_name(p, &about);
            let index = log.map(|log| {
                let line = audit::index(t, &about, p, &file.display().to_string(), &record);
                (setup.live.logs[log].file(), line)
            });
            let (folder_mode, file_mode) = (p.settings.audit.folder_mode, p.settings.audit.file_mode);
            let job: Job = Box::new(move || {
                if let Err(e) = write_apart(&file, folder_mode, file_mode, &record, index) {
                    complain(&format!("{} cannot be written: {e}", file.display()));
                }
            });
            if !APART.add(job) {
                complain("the disk is too slow for a file about each request");
            }
        }
        Target { log: Some(log), .. } => {
            setup.log_lines.add_with(log, &setup.live.logs[log], |lines| audit::write(p, t, &about, lines));
        }
        Target { .. } => return,
    }
    setup.tidy();
}

/// The name that ModSecurity gives such a file, `20261228/20261228-1350/20261228-135001-ID`, in the time of this place.
fn file_name(p: &Program, about: &About) -> PathBuf {
    let local = about.time.saturating_add_signed(clock::local_offset(about.time));
    let digits: String = clock::iso(local * 1000).chars().filter(char::is_ascii_digit).take(14).collect();
    let (day, rest) = digits.split_at(8);
    let folder = Path::new(p.settings.audit.folder.as_deref().unwrap_or_default());
    folder.join(day).join(format!("{day}-{}", &rest[..4])).join(format!("{day}-{rest}-{}", about.id))
}

fn write_apart(path: &Path, folder_mode: u32, file_mode: u32, record: &[u8], index: Option<(Arc<File>, Vec<u8>)>) -> io::Result<()> {
    if let Some(folder) = path.parent() {
        DirBuilder::new().recursive(true).mode(folder_mode).create(folder)?;
    }
    File::options().write(true).create_new(true).mode(file_mode).open(path)?.write_all(record)?;
    if let Some((log, line)) = index {
        (&*log).write_all(&line)?;
    }
    Ok(())
}

/// Says that a record is lost. Once a minute is enough.
fn complain(why: &str) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let (now, last) = (clock::now() / 60_000 + 1, LAST.load(Relaxed));
    if now != last && LAST.compare_exchange(last, now, Relaxed, Relaxed).is_ok() {
        say::error!("a record of the firewall is lost: {why}");
    }
}
