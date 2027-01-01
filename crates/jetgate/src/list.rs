//! What somebody gets who opens a folder without an index: a page that shows what is in it, or JSON for a program.
use crate::{
    careless, clock,
    exchange::fault,
    files::Origins,
    known::Known,
    later::Later,
    links::{self, Rule},
    route,
    setup::Live,
};
use config::{
    model::{self, Area, Links, List, Settings},
    pattern::Pattern,
};
use std::{
    fmt::Write as _,
    fs,
    io::{self, ErrorKind},
    net::IpAddr,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStringExt, fs::MetadataExt},
    },
    ptr,
    sync::Arc,
    time::Duration,
};

const PAGE: &str = include_str!("list.html");
/// Nobody reads more than this, and all of it is in memory at once.
const MOST: usize = 10_000;
/// A disk that needs longer than this does not answer any more.
const PATIENCE: Duration = Duration::from_secs(30);

/// Reading a folder waits for the disk, and a worker has other visitors.
static READER: Later = Later::new("folders", 0);

/// A list that is ready to be sent.
pub struct Made {
    pub kind: &'static [u8],
    pub text: String,
    /// There is more in the folder than the list says.
    pub is_cut: bool,
}

struct Thing {
    name: Vec<u8>,
    is_folder: bool,
    size: u64,
    /// When it was changed, in seconds since 1970.
    changed: u64,
}

/// What a visitor of a block may see and change below it. Other blocks may answer for some of its files and folders.
pub struct Reach {
    live: Arc<Live>,
    site: usize,
    /// The block, and the case of the site.
    number: usize,
    case: usize,
    /// What counts here, and what a visitor has shown to get in.
    settings: Arc<Settings>,
    given: [bool; 5],
    client: IpAddr,
}

impl Reach {
    pub fn of(known: &Known) -> Option<Self> {
        let (settings, live) = (known.area.settings.clone(), known.setup.live.clone());
        let site = live.config.sites.iter().position(|site| ptr::eq(site, known.site))?;
        let (number, case, client) = (known.area.block, known.site_case, known.client.ip());
        Some(Self { live, site, number, case, given: demands(&settings), settings, client })
    }

    fn block(&self, path: &[u8]) -> &Area {
        self.live.config.sites[self.site].find(path)
    }

    /// Whether the same block answers this path.
    pub fn is_own(&self, path: &[u8]) -> bool {
        self.block(path).number == self.number
    }

    /// Whether other blocks may answer for some of what is below this folder, whose path ends with a slash.
    pub fn is_shared_below(&self, path: &[u8]) -> bool {
        let is_below = |area: &&Arc<Area>| {
            let has = |own: &Vec<u8>| own.starts_with(path);
            !area.patterns.is_empty() || area.exact.keys().any(has) || area.starts.iter().any(|(own, ..)| has(own))
        };
        !self.settings.like_nginx && self.live.config.sites[self.site].areas().iter().any(is_below)
    }

    /// Whether a block that asks for something else opens as a drive below this folder, whose path ends with a slash. Then others change files there.
    pub fn is_changed_by_others(&self, path: &[u8]) -> bool {
        let is_drive = |area: &Area| area.settings.drive.is_some() || area.cases.iter().any(|case| case.settings.drive.is_some());
        let is_theirs = |block: &Area| block.number != self.number && is_drive(block) && !block.is_open_like(&self.settings);
        let is_near = |pattern: &Pattern| model::is_near(model::beginning(pattern.text()), path);
        let has = |area: &Arc<Area>| {
            let exact = area.exact.iter().filter(|(own, _)| own.starts_with(path)).map(|(_, &number)| number);
            let starts = area.starts.iter().filter(|(own, ..)| own.starts_with(path)).map(|&(_, number, _)| number);
            let patterns = area.patterns.iter().filter(|(pattern, _)| is_near(pattern)).map(|&(_, number)| number);
            exact.chain(starts).chain(patterns).any(|number| is_theirs(&area.below[number]))
        };
        !self.settings.like_nginx && self.live.config.sites[self.site].areas().into_iter().any(has)
    }

    /// Whether whoever may see the folder may see that this is in it. The path of a folder ends with a slash.
    pub fn sees(&self, path: &[u8]) -> bool {
        self.is_own(path) || self.settings.like_nginx || lets_in(&self.block(path).in_case(self.case).settings, self.client, self.given)
    }

    /// Whether whoever has got in here may have the content of this file. Another block has to ask for just the same.
    pub fn reads(&self, path: &[u8]) -> bool {
        self.is_own(path) || self.settings.like_nginx || self.block(path).is_open_like(&self.settings)
    }

    /// The same for doing something to it.
    pub fn changes(&self, path: &[u8], method: &[u8]) -> bool {
        let takes = |area: &Area| area.settings.drive.is_some_and(|drive| drive.takes(method));
        let block = self.block(path);
        self.is_own(path)
            || self.settings.like_nginx
            || block.is_open_like(&self.settings) && takes(block) && block.cases.iter().all(|case| takes(case))
    }
}

/// The list of the folder with this path, which lies at this place, or the status of the error that stands for it.
pub async fn of(known: &Known<'_>, path: Vec<u8>, place: Vec<u8>) -> Result<Made, u16> {
    if !matches!(known.method(), b"GET" | b"HEAD") {
        return Err(405);
    }
    let settings = &known.area.settings;
    let wants_json = || {
        !known.accepts(|kind| kind.eq_ignore_ascii_case(b"text/html")) && known.accepts(|kind| kind.to_ascii_lowercase().ends_with(b"json"))
    };
    let is_json = settings.list == List::Json || wants_json();
    let (links, from) = (settings.links, known.links_from(known.area));
    let reach = Reach::of(known).ok_or(500_u16)?;
    let shown = String::from_utf8_lossy(&place).into_owned();
    let own = Origins::of(&known.setup.config().read);
    let work = move || {
        let rule = (links != Links::Followed).then_some(Rule { links, from: &from });
        let is_open = |name: &[u8], is_folder: bool| {
            (is_folder || !careless::keeps(&reach.settings, name))
                && reach.sees(&[&path[..], name, if is_folder { b"/" } else { b"" }].concat())
        };
        read(&place, rule, &own, is_open).map(|(things, is_cut)| match is_json {
            true => Made { kind: b"application/json", text: json(&things), is_cut },
            false => Made { kind: b"text/html; charset=utf-8", text: page(&path, &things, is_cut), is_cut },
        })
    };
    let answer = READER.run(Some(PATIENCE), work).await.map_err(|_| 503_u16)?;
    answer.map_err(|e| {
        if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) {
            // It has gone since somebody has looked.
            return 404;
        }
        fault::say(format!("{shown} cannot be listed ({e}). The user of jetgate needs the right to read this folder"), known);
        if e.kind() == ErrorKind::PermissionDenied || e.raw_os_error() == Some(links::REFUSED) { 403 } else { 500 }
    })
}

/// What a block wants to see before it answers.
fn demands(settings: &Settings) -> [bool; 5] {
    [settings.login.is_some(), settings.token.is_some(), settings.sign_in.is_some(), settings.ask.is_some(), settings.signed.is_some()]
}

/// Whether a block lets in whoever has `given` this much for the folder. If it asks for more, its names are not for everybody.
fn lets_in(settings: &Settings, client: IpAddr, given: [bool; 5]) -> bool {
    let is_enough = demands(settings).into_iter().zip(given).all(|(is_asked, is_given)| is_given || !is_asked);
    is_enough && !settings.internal && route::says(&settings.access, client) != Some(false)
}

/// What is in a folder, folders first, and whether that is not all of it.
fn read(place: &[u8], rule: Option<Rule>, own: &Origins, is_open: impl Fn(&[u8], bool) -> bool) -> io::Result<(Vec<Thing>, bool)> {
    let folder = links::folder(place, rule)?;
    let mut things = Vec::new();
    // By its number it is this folder, whatever somebody has put at its place in the meantime.
    for entry in fs::read_dir(format!("/proc/self/fd/{}", folder.as_raw_fd()))? {
        let entry = entry?;
        let name = entry.file_name().into_vec();
        if name.starts_with(b".") {
            continue;
        }
        if things.len() == MOST {
            return Ok((sorted(things), true));
        }
        let about = entry.metadata().and_then(|about| match rule {
            _ if !about.is_symlink() => Ok(about),
            None => fs::metadata(entry.path()),
            Some(rule) => links::open(&[place, b"/", &name].concat(), rule).map(|(about, _)| about),
        });
        // Whatever cannot be opened is not shown: a link that leads nowhere or may not be followed, and what is neither file nor folder.
        if let Some(about) =
            about.ok().filter(|about| (about.is_dir() || about.is_file()) && !own.holds(about) && is_open(&name, about.is_dir()))
        {
            let changed = u64::try_from(about.mtime()).unwrap_or_default();
            things.push(Thing { name, is_folder: about.is_dir(), size: about.size(), changed });
        }
    }
    Ok((sorted(things), false))
}

fn sorted(mut things: Vec<Thing>) -> Vec<Thing> {
    things.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    things.sort_by_cached_key(|thing| (!thing.is_folder, thing.name.to_ascii_lowercase()));
    things
}

/// The form that programs know from nginx.
fn json(things: &[Thing]) -> String {
    let mut out = "[".to_owned();
    for (n, Thing { name, is_folder, size, changed }) in things.iter().enumerate() {
        let (name, changed) = (tokens::json::quote(&String::from_utf8_lossy(name)), clock::date(*changed));
        let kind = if *is_folder { "directory" } else { "file" };
        let comma = if n > 0 { "," } else { "" };
        let _ = write!(out, "{comma}\n{{\"name\":{name},\"type\":\"{kind}\",\"mtime\":\"{changed}\"");
        if !is_folder {
            let _ = write!(out, ",\"size\":{size}");
        }
        out.push('}');
    }
    out + "\n]\n"
}

fn page(path: &[u8], things: &[Thing], is_cut: bool) -> String {
    let mut rows = String::with_capacity(160 * things.len());
    if path != b"/" {
        rows.push_str("<li><a href=\"../\"><span>↑ Parent folder</span></a>\n");
    }
    for Thing { name, is_folder, size, changed } in things {
        let (tag, end) = if *is_folder { ("b", "/") } else { ("span", "") };
        rows.push_str("<li><a href=\"");
        link(name, &mut rows);
        let _ = write!(rows, "{end}\"><{tag}>");
        escape(name, &mut rows);
        let _ = write!(rows, "{end}</{tag}>");
        if !is_folder {
            let _ = write!(rows, " <span>{}</span>", short(*size));
        }
        // Without the day of the week and the seconds.
        let _ = writeln!(rows, " <span>{}</span></a>", clock::date(*changed).get(5..22).unwrap_or_default());
    }
    let (mut title, mut note) = (String::new(), "");
    escape(path, &mut title);
    if things.is_empty() {
        note = "<p>There are no files to show in this folder.</p>";
    } else if is_cut {
        note = "<p>This folder has more than 10,000 entries. This page shows 10,000 of them.</p>";
    }
    let end = if things.is_empty() { "" } else { "<footer>Times are in UTC.</footer>" };
    PAGE.replace("{path}", &title).replace("{note}", note).replace("{end}", end).replace("{rows}", &rows)
}

/// Writes a name so that a page shows it as it is. A brace would be a place to fill in.
fn escape(name: &[u8], out: &mut String) {
    for c in String::from_utf8_lossy(name).chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '{' => out.push_str("&#123;"),
            _ => out.push(c),
        }
    }
}

/// Writes a name as a link that begins at the folder. With a colon in it, it could be an address of another kind, such as `javascript:`.
fn link(name: &[u8], out: &mut String) {
    for &c in name {
        if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
            out.push(char::from(c));
        } else {
            let _ = write!(out, "%{c:02X}");
        }
    }
}

/// A size as people read it.
pub fn short(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "kB", "MB", "GB", "TB"];
    let (mut size, mut unit) = (bytes as f64, 0);
    // What would be rounded to 1000 is 1 of the next unit.
    while size >= 999.5 && unit + 1 < UNITS.len() {
        size /= 1000.0;
        unit += 1;
    }
    let digits = usize::from(unit > 0 && size < 9.95);
    format!("{size:.digits$} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_short() {
        let all = [(0, "0 B"), (999, "999 B"), (1000, "1.0 kB"), (9_949, "9.9 kB"), (9_950, "10 kB"), (999_499, "999 kB")];
        let large = [(999_500, "1.0 MB"), (23_400_000, "23 MB"), (4_700_000_000, "4.7 GB"), (5_000_000_000_000_000, "5000 TB")];
        for (bytes, text) in all.into_iter().chain(large) {
            assert_eq!(short(bytes), text);
        }
    }
}
