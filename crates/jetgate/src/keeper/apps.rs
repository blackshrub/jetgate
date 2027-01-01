//! The applications behind the server: how they are, and taking one out for a while.
use super::{Keeper, heir::Stage, how_long};
use crate::{
    application::{
        health::{self, Health, State},
        written,
    },
    certificates, clock, say, server,
};
use config::{
    model::{Config, Member},
    report::{count, quoted},
};
use std::{
    collections::BTreeSet,
    fmt::Write as _,
    fs, io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

/// An application in one of the groups.
struct Row<'a> {
    /// The number of the group. Two that have no name of their own may be called alike.
    number: usize,
    group: &'a str,
    address: String,
    about: &'a Member,
    health: Arc<Health>,
}

impl Row<'_> {
    /// How it is, for scripts.
    fn word(&self) -> &'static str {
        match self.health.state().0 {
            _ if self.about.down => "down",
            State::Well => "well",
            State::Out(_) => "out",
            State::Unsure => "unsure",
        }
    }

    /// Whether requests go there, and nothing speaks against it.
    fn can_answer(&self) -> bool {
        !self.about.down && !self.health.is_paused() && self.health.state().0 == State::Well
    }

    /// Its state in a word or two, and what else there is to say.
    fn state(&self, paused: Option<u64>) -> (&'static str, String) {
        let (state, since, why) = self.health.state();
        let checks = || if why.is_empty() { String::new() } else { format!(", and its checks fail: {why}") };
        match (paused, state) {
            _ if self.about.down => ("down", "the configuration says so".to_owned()),
            (Some(since), State::Out(None)) => ("paused", format!("for {}{}", ago(since), checks())),
            (Some(since), _) => ("paused", format!("for {}", ago(since))),
            (_, State::Out(None)) => ("left out", format!("for {}, until its checks pass: {why}", ago(since))),
            (_, State::Out(Some(left))) => ("left out", format!("for {} more: {why}", how_long(Duration::from_millis(left + 999)))),
            (_, State::Unsure) => ("unsure", format!("the next request finds out whether it is back: {why}")),
            (_, State::Well) if self.about.backup => ("well", "gets requests when no other can answer".to_owned()),
            (_, State::Well) => ("well", String::new()),
        }
    }
}

fn seconds() -> u64 {
    clock::since_1970() / 1000
}

/// How long ago something was that has happened so many seconds after 1970.
fn ago(since: u64) -> String {
    how_long(Duration::from_secs(seconds().saturating_sub(since)))
}

fn rows(config: &Config) -> Vec<Row<'_>> {
    let of_group = |group: &'_ config::model::Group| {
        let address = |about: &Member| written(&about.address);
        group.members.iter().map(|about| (address(about), Health::of(&group.name, &address(about)))).collect::<Vec<_>>()
    };
    let all = config.groups.iter().enumerate().flat_map(|(number, group)| {
        let found = group.members.iter().zip(of_group(group));
        found.map(move |(about, (address, health))| Row { number, group: &group.name, address, about, health })
    });
    all.collect()
}

/// Whether somebody in this group can answer, without this address.
fn can_answer(rows: &[Row], number: usize, without: &str) -> bool {
    rows.iter().any(|row| row.number == number && row.address != without && row.can_answer())
}

/// The folder that says for each configuration which applications are paused.
const PAUSED: &str = "paused";

/// Where a server with this configuration keeps something of this kind.
pub(super) fn file(kind: &str, config: &Path) -> PathBuf {
    let mut path = config.as_os_str().as_bytes();
    while path.len() > 1 && path.ends_with(b"/") {
        path = &path[..path.len() - 1];
    }
    let mut name = String::new();
    for &byte in path {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' => name.push(char::from(byte)),
            _ => _ = write!(name, "%{byte:02x}"),
        }
    }
    let folder = certificates::state().join(kind);
    let file = folder.join(&name);
    // Older versions included the final slash in the name. Keep using their file if it is the only one.
    if path != b"/" && matches!(file.try_exists(), Ok(false)) && config.is_dir() {
        name.push_str("%2f");
        let previous = folder.join(name);
        if previous.exists() {
            return previous;
        }
    }
    file
}

/// Goes on without the applications that were paused when the server ran last.
pub(super) fn remember(path: &Path, config: &Config) {
    let known: BTreeSet<String> = config.groups.iter().flat_map(|group| &group.members).map(|member| written(&member.address)).collect();
    let file = file(PAUSED, path);
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            say::warning!(
                "Cannot read {}: {e}. No pauses were restored. Check jetgate apps and pause the affected servers again.",
                file.display()
            );
            return;
        }
    };
    let paused = text.lines().filter_map(|line| line.rsplit_once(' '));
    for (address, since) in paused.filter(|(address, _)| known.contains(*address)) {
        if since == health::ENDED {
            health::end(address);
            continue;
        }
        let since = since.parse().unwrap_or_else(|_| seconds());
        health::pause(address, since);
        say::info!("{address} is still paused, for {} now. Send requests there again with: jetgate resume {address}", ago(since));
    }
}

fn save(path: &Path) -> Result<(), String> {
    let (file, paused) = (file(PAUSED, path), health::list());
    let result = if paused.is_empty() {
        fs::remove_file(&file).or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
    } else {
        // A configuration can itself end in .new. Its encoded absolute path always starts with %2f.
        let new = file.with_file_name(format!(".paused-{}", std::process::id()));
        let folder = file.parent().map_or(Ok(()), fs::create_dir_all);
        folder.and_then(|()| fs::write(&new, paused)).and_then(|()| fs::rename(&new, &file)).inspect_err(|_| {
            let _ = fs::remove_file(&new);
        })
    };
    result.map_err(|e| {
        format!("The saved pauses are out of date because {} cannot be written: {e}. Restore write access and run the command again before restarting.\n", file.display())
    })
}

impl Keeper {
    /// How many requests the servers before this one have said to be under way there: for an address, or for one in a group.
    fn held(&self, name: &str) -> u32 {
        self.older.iter().filter_map(|older| older.busy.get(name)).sum()
    }

    /// How many requests are under way for an application, also in the servers before this one.
    fn under_way(&self, row: &Row) -> u32 {
        row.health.busy() + self.held(&health::in_group(row.group, &row.address))
    }

    pub(super) fn apps(&self, json: bool) -> Result<String, String> {
        let rows = rows(&self.live.config);
        let mut lost: Vec<(usize, &str)> = rows.iter().map(|row| (row.number, row.group)).collect();
        lost.dedup();
        lost.retain(|(number, _)| !can_answer(&rows, *number, ""));
        if json {
            let out = self.apps_json(&rows);
            return if lost.is_empty() { Ok(out) } else { Err(out) };
        }
        let paused = health::paused();
        if rows.is_empty() {
            return Ok("No site here has an application behind it.\n".to_owned());
        }
        let width = |title: &str, length: &dyn Fn(&Row) -> usize| rows.iter().map(length).max().unwrap_or(0).max(title.len());
        // An application that stands alone has no group with a name.
        let is_alone = |row: &Row| row.group == row.address && rows.iter().filter(|other| other.number == row.number).count() == 1;
        let group = |row: &Row| if is_alone(row) { String::new() } else { row.group.to_owned() };
        let (first, second) = ("Application", "Group");
        let (long, wide) = (width(first, &|row| row.address.chars().count()), width(second, &|row| group(row).chars().count()));
        let mut out = format!("  {first:<long$}  {second:<wide$}  State     Requests\n");
        for row in &rows {
            let (state, more) = row.state(paused.get(&row.address).copied());
            let line = format!("  {:<long$}  {:<wide$}  {state:<8}  {:>8}  {more}", row.address, group(row), self.under_way(row));
            let _ = writeln!(out, "{}", line.trim_end());
        }
        if !paused.is_empty() {
            out += "\nSend requests to one that is paused again with: jetgate resume ADDRESS\n";
        }
        let mut lost: Vec<&str> = lost.into_iter().map(|(_, group)| group).collect();
        lost.dedup();
        if lost.is_empty() {
            return Ok(out);
        }
        Err(format!("{out}\nNobody can answer for {}, so visitors get an error there.\n", lost.join(", ")))
    }

    /// The same for scripts.
    fn apps_json(&self, rows: &[Row]) -> String {
        let paused = health::paused();
        let one = |row: &Row| {
            let (_, since, why) = row.health.state();
            let state = row.word();
            let number = |number: Option<u64>| number.map_or("null".to_owned(), |number| number.to_string());
            format!(
                "{{\"address\":{},\"group\":{},\"state\":\"{state}\",\"since\":{},\"why\":{},\"paused\":{},\"backup\":{},\"requests\":{}}}",
                quoted(&row.address),
                quoted(row.group),
                number(Some(since).filter(|since| *since > 0)),
                quoted(&why),
                number(paused.get(&row.address).copied()),
                row.about.backup,
                self.under_way(row)
            )
        };
        let all: Vec<String> = rows.iter().map(one).collect();
        format!("{{\"applications\":[{}]}}\n", all.join(","))
    }

    /// The same for `jetgate top`, one in a line. One in several groups has several lines.
    pub(super) fn apps_lines(&self) -> String {
        let line = |row: &Row| {
            let why = row.health.state().2.replace(|c: char| c.is_control(), " ");
            format!("application {} {} {why}\n", row.word(), row.address)
        };
        rows(&self.live.config).iter().map(line).collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// The whole address of the application that somebody means. Its port is enough if no other one has it.
    fn meant(&self, text: &str) -> Result<String, String> {
        let all: BTreeSet<String> = rows(&self.live.config).into_iter().map(|row| row.address).collect();
        if all.contains(text) {
            return Ok(text.to_owned());
        }
        let end = format!(":{text}");
        let mut fitting = all.iter().filter(|address| address.ends_with(&end));
        if let (Some(address), None) = (fitting.next(), fitting.next()) {
            return Ok(address.clone());
        }
        if all.is_empty() {
            return Err("No site here has an application behind it.\n".to_owned());
        }
        let list: String = all.iter().map(|address| format!("  {address}\n")).collect();
        Err(format!("No application here has the address {text}. These are there:\n{list}"))
    }

    /// Sends no new requests to an application until somebody says otherwise.
    pub(super) fn pause(&mut self, text: &str, is_forced: bool) -> Result<String, String> {
        let address = self.meant(text)?;
        if !health::paused().contains_key(&address) && !is_forced {
            let rows = rows(&self.live.config);
            let mut own = rows.iter().filter(|row| row.address == address && !row.about.down);
            if let Some(row) = own.find(|row| !can_answer(&rows, row.number, &address)) {
                let who = if row.group == address { String::new() } else { format!(" in the group {}", row.group) };
                return Err(format!(
                    "Nobody else{who} can answer now, so visitors would get an error. If that is right: jetgate pause {address} --force\n"
                ));
            }
        }
        health::pause(&address, seconds());
        // When all workers have heard it, none of them has chosen it without being counted.
        self.shared.tell_all(|_| {
            let address = address.clone();
            Box::new(move || server::let_go_here(&address))
        });
        self.older.iter_mut().for_each(|older| _ = older.busy.remove(&address));
        self.tell_older(&format!("pause {address}"));
        say::info!("{address} gets no requests any more, because somebody has said \"jetgate pause\"");
        let mut said = format!("{address} gets no new requests.");
        let busy = health::busy(&address);
        if busy > 0 {
            let _ = write!(said, " It still works on {}.", count(busy as usize, "request"));
        }
        said.push('\n');
        save(&self.place.path).map_err(|why| format!("{said}{why}"))?;
        Ok(said)
    }

    /// Ends what is still under way for one that is paused, also in the servers before this one. Nobody stays with it any more.
    pub(super) fn end_there(&mut self, text: &str) -> Result<String, String> {
        let address = self.meant(text)?;
        if !health::paused().contains_key(&address) {
            return Err(format!("{address} is not paused any more, so nothing has ended there. See how it is with: jetgate apps\n"));
        }
        let left = count((health::busy(&address) + self.held(&address)) as usize, "request");
        health::end(&address);
        self.shared.wake();
        self.tell_older(&format!("end {address}"));
        say::info!("{address} does not go on with what it had ({left}), because somebody has said \"jetgate pause --end\"");
        let said = format!("Ended there: {left}.\n");
        save(&self.place.path).map_err(|why| format!("{said}{why}"))?;
        Ok(said)
    }

    pub(super) fn resume(&mut self, text: &str) -> Result<String, String> {
        // It may be gone from the configuration since then.
        let address = if health::paused().contains_key(text) { text.to_owned() } else { self.meant(text)? };
        if !health::resume(&address) {
            // A previous resume may have taken effect but failed to update the file.
            save(&self.place.path)?;
            return Ok(format!("{address} was not paused. See how it is with: jetgate apps\n"));
        }
        self.tell_older(&format!("resume {address}"));
        say::info!("{address} gets requests again, because somebody has said \"jetgate resume\"");
        let mut said = format!("{address} gets requests again.\n");
        let rows = rows(&self.live.config);
        if let Some((State::Out(None), _, why)) = rows.iter().find(|row| row.address == address).map(|row| row.health.state()) {
            said = format!("{address} gets requests again as soon as its checks pass. At the moment they do not: {why}\n");
        }
        save(&self.place.path).map_err(|why| format!("{said}{why}"))?;
        Ok(said)
    }

    /// Whether an application can answer, for whoever waits for it. If not, this says why.
    pub(super) fn is_well(&self, text: &str) -> Result<String, String> {
        let address = self.meant(text)?;
        let rows = rows(&self.live.config);
        let bad = rows.iter().filter(|row| row.address == address).find(|row| !row.can_answer());
        let Some(bad) = bad else { return Ok("well\n".to_owned()) };
        let (state, more) = bad.state(health::paused().get(&address).copied());
        Ok(format!("{address} is {state}, {more}\n"))
    }

    /// How many requests are under way for one that is paused, and how many servers before this one have not said it yet.
    pub(super) fn busy(&self, text: &str) -> Result<String, String> {
        let address = self.meant(text)?;
        let silent = self.older.iter().filter(|older| !older.busy.contains_key(&address)).count();
        Ok(format!("{} {silent}\n", health::busy(&address) + self.held(&address)))
    }

    /// Nobody can say "resume" for what is not there any more.
    pub(super) fn forget_paused(&self, said: &mut String) {
        let known: BTreeSet<String> = rows(&self.live.config).into_iter().map(|row| row.address).collect();
        let gone: Vec<String> = health::paused().into_keys().filter(|address| !known.contains(address)).collect();
        for address in &gone {
            health::resume(address);
            self.tell_older(&format!("resume {address}"));
            let _ = writeln!(said, "{address} was paused. It is no longer in the configuration, so that is forgotten.");
        }
        if !gone.is_empty()
            && let Err(why) = save(&self.place.path)
        {
            *said += &why;
        }
    }

    /// Tells the server after this one how many requests are still under way here.
    pub(super) fn tell_busy(&mut self) {
        let Some(heir) = self.heir.as_mut().filter(|heir| heir.stage != Stage::Starting) else { return };
        // Somebody may wait for one that is paused, and has to hear that there are none too.
        let paused = health::paused().into_keys().map(|address| (health::busy(&address), address));
        let mut all: Vec<(u32, String)> = paused.collect();
        let groups = health::busy_in_groups();
        // Of the others, it only has to hear that when it knows of some.
        let is_over = |name: &str, told: u32| told > 0 && name.contains('\n') && !groups.contains_key(name);
        all.extend(heir.told_busy.iter().filter(|(name, told)| is_over(name, **told)).map(|(name, _)| (0, name.clone())));
        all.extend(groups.into_iter().map(|(name, busy)| (busy, name)));
        for (busy, name) in all {
            if heir.told_busy.get(&name) != Some(&busy) && heir.line.say_now(&format!("busy {name} {busy}")).is_ok() {
                heir.told_busy.insert(name, busy);
            }
        }
    }

    /// The server after this one has paused an application, or sends requests there again.
    pub(super) fn follow_pause(&mut self, address: &str, is_paused: bool) {
        if !is_paused {
            _ = health::resume(address);
            return;
        }
        health::pause(address, seconds());
        self.shared.tell_all(|_| {
            let address = address.to_owned();
            Box::new(move || server::let_go_here(&address))
        });
        if let Some(heir) = &mut self.heir {
            heir.told_busy.remove(address);
        }
        self.tell_busy();
    }
}
