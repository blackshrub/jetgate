//! `jetgate switch`: moves sites of the other web servers here, those that somebody ticks, and back again.
use super::{
    Changes, DOCS,
    around::{self, Care, Listener},
    asking,
    beside::{self, Beside},
    check, fail,
    found::{self, One, Source},
    give_up, go, inside, running,
    screen::{Row, Screen, Tick, put},
    signals,
};
use crate::{
    USUAL,
    http::{self, Head},
    rights,
};
use config::{report::count, tree};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::SocketAddr,
    os::unix::fs::{PermissionsExt, chown},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use tokens::json::quote;

/// What a move keeps for the way back. Root acts on it, so it does not lie with the state of the server: that folder belongs to the user
/// `jetgate` if systemd starts the server as this one.
pub const KEPT: &str = "/var/lib/jetgate-switch";

/// How long the new server has until each site answers as before.
const PATIENCE: Duration = Duration::from_secs(5);

/// What somebody wants, as it stands on the command line.
pub struct Wish<'a> {
    pub words: &'a [String],
    /// Every site that can move.
    pub all: bool,
    pub is_agreed: bool,
    pub json: bool,
}

pub fn run(wish: &Wish) -> bool {
    // SAFETY: this call only reads.
    if unsafe { libc::geteuid() } != 0 {
        fail("This reads the certificates of other servers and starts and stops them, so it needs root: sudo jetgate switch");
    }
    let screen = Screen::open();
    match wish.words {
        [word, service] if word == "copy" => return beside::copy(service),
        [word, service] if word == "follow" => return beside::follow(service),
        _ => {}
    }
    if wish.words == ["back"] {
        return back(&screen, wish.is_agreed);
    }
    let (sources, names) = wanted(wish.words);
    let has_files = names.len() < wish.words.len();
    if wish.json {
        println!("{}", json(&sources));
        return true;
    }
    println!("\n  {}  {}\n", screen.badge(" jetgate switch "), screen.quiet("Moves sites from other web servers. Ctrl+C ends it."));
    if sources.iter().all(|source| source.sites.is_empty()) {
        return nothing(&screen, &sources);
    }
    let mut rows = rows(&sources);
    if !names.is_empty() {
        select(&sources, &mut rows, &names).unwrap_or_else(|why| fail(why));
    } else if !wish.all && !has_files && screen.is_there() {
        let twins = twins(&sources, &rows);
        let (mut shown, places): (Vec<Row>, Vec<_>) = rows.into_iter().unzip();
        screen.tick("Which sites should jetgate take over?", &mut shown, |at| twins[at].clone());
        rows = shown.into_iter().zip(places).collect();
    } else if !wish.all && !has_files {
        list(&screen, &rows);
        screen.warn(
            "Nobody can choose here, so nothing was changed. Say it in one line: jetgate switch --all --yes, or with the names of sites",
        );
        return false;
    }
    let chosen: Vec<(usize, usize)> =
        rows.iter().filter(|(row, _)| row.tick == Tick::On).filter_map(|(_, (source, site))| Some((*source, (*site)?))).collect();
    if chosen.is_empty() {
        println!("  Nothing was changed.");
        return false;
    }
    move_them(&screen, &sources, &chosen, wish.is_agreed)
}

/// The servers that these words name with a file, or all of them, and the words that name a site.
pub fn wanted(words: &[String]) -> (Vec<Source>, Vec<&String>) {
    let (files, names): (Vec<&String>, Vec<&String>) = words.iter().partition(|word| word.contains('/') || Path::new(word).is_file());
    let files: Vec<_> = files
        .into_iter()
        .map(|file| {
            std::path::absolute(file)
                .unwrap_or_else(|why| fail(format_args!("Cannot locate {file}: {why}. Give the full path to the file.")))
        })
        .collect();
    let mut sources = found::all();
    if !files.is_empty() {
        let mut seen = BTreeSet::new();
        sources = files.iter().filter(|&file| seen.insert(file)).map(|file| of(&mut sources, file)).collect();
    }
    (sources, names)
}

/// The server with these files, or only the files if none runs with them.
fn of(sources: &mut Vec<Source>, file: &Path) -> Source {
    match sources.iter().position(|source| source.path == file) {
        Some(at) => sources.remove(at),
        None => found::of_file(file),
    }
}

/// Nobody has a site that could move.
pub fn nothing(screen: &Screen, sources: &[Source]) -> bool {
    for source in sources {
        let place = if source.path.as_os_str().is_empty() { String::new() } else { format!(" ({})", source.place()) };
        match &source.trouble {
            Some(why) => screen.warn(format_args!("{}{place}: {why}", source.name)),
            None => screen.note(format_args!("{}{place} has no site.", source.name)),
        }
    }
    if sources.is_empty() {
        println!("  No other web server runs here.");
        asleep(screen, sources);
        println!("\n  A new site: jetgate setup");
    } else {
        println!("\n  Nothing was changed.");
    }
    false
}

fn asleep(screen: &Screen, sources: &[Source]) {
    let holders: Vec<_> = sources.iter().filter_map(|source| source.holder.clone()).collect();
    for (name, path) in around::asleep(&holders) {
        println!("  {}", screen.quiet(format_args!("{name} is installed, but does not run. Its sites: jetgate switch {}", path.display())));
    }
}

type Placed = (Row, (usize, Option<usize>));

/// Every name given on the command line must have an unambiguous destination.
fn select(sources: &[Source], rows: &mut [Placed], wanted: &[&String]) -> Result<(), String> {
    let mut chosen = BTreeMap::new();
    for (row, place) in rows.iter_mut().filter(|(row, _)| row.tick != Tick::Title) {
        if !names_at(sources, *place).any(|one| wanted.iter().any(|name| *name == one)) {
            if row.tick != Tick::Never {
                row.tick = Tick::Off;
            }
            continue;
        }
        if row.tick == Tick::Never {
            return Err(format!("{} cannot move: {}. Correct the file or leave the site out of the command.", row.what, row.more));
        }
        row.tick = Tick::On;
        let server = &sources[place.0];
        for name in names_at(sources, *place) {
            if let Some(at) = chosen.insert(name, place.0)
                && at != place.0
            {
                let other = &sources[at];
                return Err(format!(
                    "{name} is in both {} ({}) and {} ({}). Run jetgate switch with one file path followed by the site name.",
                    other.name,
                    other.place(),
                    server.name,
                    server.place()
                ));
            }
        }
    }
    if let Some(name) = wanted.iter().find(|name| !chosen.contains_key(name.as_str())) {
        return Err(format!("No server here has a site with the name {name}. See all of them with: jetgate switch"));
    }
    Ok(())
}

/// What there is, as a list. Everything that can move is ticked, and of two sites with one name the one that visitors get today.
fn rows(sources: &[Source]) -> Vec<Placed> {
    let mut rows: Vec<Placed> = Vec::new();
    let mut known: BTreeMap<&str, &str> = BTreeMap::new();
    for (number, source) in sources.iter().enumerate() {
        let more = match &source.trouble {
            Some(why) => format!("cannot move: {why}"),
            None if source.is_beside => format!("{}, runs behind jetgate", source.place()),
            None => source.place(),
        };
        rows.push((Row { what: source.name.clone(), more, tick: Tick::Title }, (number, None)));
        for (at, site) in source.sites.iter().enumerate() {
            let twin = names(&site.names).find_map(|name| known.get(name).copied());
            let (tick, more) = match (&site.why, twin) {
                (Some(why), _) => (Tick::Never, why.clone()),
                (None, Some(other)) => (Tick::Off, format!("{}, also in {other}, which answers today", site.does)),
                (None, None) => (Tick::On, site.does.clone()),
            };
            names(&site.names).for_each(|name| _ = known.entry(name).or_insert(&source.name));
            rows.push((Row { what: shown(site), more, tick }, (number, Some(at))));
        }
    }
    rows
}

pub fn names(all: &str) -> impl Iterator<Item = &str> {
    all.split(", ").filter(|name| *name != "*")
}

fn names_at(sources: &[Source], (source, site): (usize, Option<usize>)) -> impl Iterator<Item = &str> {
    site.into_iter().flat_map(move |site| names(&sources[source].sites[site].names))
}

/// The names of a site as people say them.
pub fn shown(site: &One) -> String {
    match site.names.strip_suffix(", *") {
        Some(named) => format!("{named} and all other names"),
        None if site.names == "*" => "all other names".to_owned(),
        None => site.names.clone(),
    }
}

/// For each line those with the same name in another server: only one of them can have it here.
fn twins(sources: &[Source], rows: &[Placed]) -> Vec<Vec<usize>> {
    let same = |one: &Placed, other: &Placed| {
        one.1.0 != other.1.0 && names_at(sources, one.1).any(|name| names_at(sources, other.1).any(|other| other == name))
    };
    rows.iter().map(|row| (0..rows.len()).filter(|&other| same(row, &rows[other]) && rows[other].0.tick != Tick::Title).collect()).collect()
}

fn list(screen: &Screen, rows: &[Placed]) {
    let width = rows.iter().filter(|(row, _)| row.tick != Tick::Title).map(|(row, _)| row.what.chars().count()).max().unwrap_or(0);
    for (Row { what, more, tick }, _) in rows {
        match tick {
            Tick::Title => println!("  {}  {}", screen.bold(what), screen.quiet(more)),
            Tick::Never => println!("    {what:<width$}   cannot move: {more}"),
            _ => println!("    {what:<width$}   {more}"),
        }
    }
    println!();
}

fn json(sources: &[Source]) -> String {
    let text = |text: &str| quote(text);
    let site = |site: &One| {
        let why = site.why.as_deref().map_or_else(|| "null".to_owned(), text);
        format!(
            "{{\"names\":[{}],\"does\":{},\"can_move\":{},\"why_not\":{why}}}",
            names(&site.names).map(text).collect::<Vec<_>>().join(","),
            text(&site.does),
            site.piece.is_some()
        )
    };
    let all = sources.iter().map(|source| {
        let (sites, trouble) = (
            source.sites.iter().map(site).collect::<Vec<_>>().join(","),
            source.trouble.as_deref().map_or_else(|| "null".to_owned(), text),
        );
        format!(
            "{{\"server\":{},\"file\":{},\"runs\":{},\"why_not\":{trouble},\"sites\":[{sites}]}}",
            text(&source.name),
            text(&source.place()),
            source.holder.is_some()
        )
    });
    format!("[{}]", all.collect::<Vec<_>>().join(","))
}

/// The network listeners in the site report. A local socket has no port.
fn listeners(site: &One) -> Vec<(&str, u16)> {
    let mut all = Vec::new();
    let parts = site.piece.iter().flat_map(|piece| &piece.parts);
    for word in parts.flat_map(|(ports, _)| ports.split_whitespace()) {
        let pair = match word {
            "https" => ("https", 443),
            "http" => ("http", 80),
            _ => {
                let Some((kind, port)) = word.split_once(':') else { continue };
                let Ok(port) = port.parse() else { continue };
                (kind, port)
            }
        };
        if !all.contains(&pair) {
            all.push(pair);
        }
    }
    // Visitors who come without encryption are sent on from port 80.
    if all.contains(&("https", 443)) && !all.contains(&("http", 80)) {
        all.push(("http", 80));
    }
    all
}

fn ports(site: &One) -> Vec<u16> {
    listeners(site).into_iter().map(|(_, port)| port).collect()
}

/// What happens to a server whose ports are needed.
enum Fate<'a> {
    Stops(&'a Source, String),
    /// It goes on with the rest, behind this one.
    Beside(&'a Source, String, Vec<&'a One>),
    /// It runs behind this one already, and keeps fewer sites.
    Less(&'a Source, String, Vec<&'a One>),
}

impl Fate<'_> {
    /// The service that has to let go of its ports.
    fn stops(&self) -> Option<&String> {
        match self {
            Self::Stops(_, service) | Self::Beside(_, service, _) => Some(service),
            Self::Less(..) => None,
        }
    }

    fn rest(&self) -> Option<(&Source, &String, &[&One])> {
        match self {
            Self::Stops(..) => None,
            Self::Beside(source, service, rest) | Self::Less(source, service, rest) => Some((source, service, rest)),
        }
    }
}

/// A selection refers to the sites as they were shown, including those that stay behind.
fn unchanged(before: &Source, now: &Source) -> Result<(), String> {
    let file = before.place();
    if let Some(why) = now.trouble.as_ref().or(before.trouble.as_ref()) {
        return Err(format!("Cannot list the sites of {file}: {why}. Correct the file and run jetgate switch again."));
    }
    let same = |(one, other): (&One, &One)| {
        one.names == other.names
            && one.why == other.why
            && match (&one.piece, &other.piece) {
                (Some(a), Some(b)) => a.parts == b.parts && a.text() == b.text(),
                (None, None) => true,
                _ => false,
            }
    };
    fn service(source: &Source) -> Option<&str> {
        source.holder.as_ref()?.service.as_deref()
    }
    if before.is_beside != now.is_beside
        || service(before) != service(now)
        || before.sites.len() != now.sites.len()
        || !before.sites.iter().zip(&now.sites).all(same)
        || tree::write(&before.shared) != tree::write(&now.shared)
    {
        return Err(format!(
            "The configuration of {file} changed after the sites were listed. Run jetgate switch again to see the new list."
        ));
    }
    Ok(())
}

fn listed(sources: &[Source], source: &Source) -> Result<(usize, String), String> {
    let known = sources.iter().position(|one| one.path == source.path && !one.path.as_os_str().is_empty());
    let holder = source.holder.as_ref();
    let (Some(number), Some(service)) = (known, holder.and_then(|holder| holder.service.clone())) else {
        let process = holder.map_or(0, |holder| holder.process);
        return Err(format!(
            "{} has the ports that these sites need (process {process}), and jetgate cannot move its sites.\n  Stop it first, then come back with: jetgate switch",
            source.name
        ));
    };
    unchanged(&sources[number], source)?;
    Ok((number, service))
}

fn move_them(screen: &Screen, sources: &[Source], chosen: &[(usize, usize)], is_agreed: bool) -> bool {
    let care = Care::find();
    let is_chosen = |source: usize, site: usize| chosen.contains(&(source, site));
    let sites: Vec<(&Source, &One)> = chosen.iter().map(|&(source, site)| (&sources[source], &sources[source].sites[site])).collect();
    let needed: Vec<u16> = sites.iter().flat_map(|(_, site)| ports(site)).collect();

    let mut fates = Vec::new();
    let is_touched = |source: &Source| {
        let has_port = source.holder.as_ref().is_some_and(|one| one.ports.iter().any(|port| needed.contains(port)));
        has_port || (source.is_beside && sites.iter().any(|(from, _)| from.path == source.path))
    };
    for source in found::all().into_iter().filter(is_touched) {
        let (number, service) = match listed(sources, &source) {
            Ok(pair) => pair,
            Err(why) => {
                screen.warn(why);
                println!("\n  Nothing was changed.");
                return false;
            }
        };
        let source = &sources[number];
        let rest: Vec<&One> =
            source.sites.iter().enumerate().filter(|(at, site)| !site.ends && !is_chosen(number, *at)).map(|(_, site)| site).collect();
        if rest.is_empty() {
            fates.push(Fate::Stops(source, service));
            continue;
        }
        if source.is_beside {
            fates.push(Fate::Less(source, service, rest));
            continue;
        }
        if let Err(why) = beside::can(source, &rest, &needed, care) {
            let stay = rest.iter().map(|site| shown(site)).collect::<Vec<_>>().join(", ");
            screen.warn(format_args!("{} cannot go on with the rest of its sites ({stay}) behind jetgate: {why}.", source.name));
            println!("  Move all of its sites, or none.\n\n  Nothing was changed.");
            return false;
        }
        fates.push(Fate::Beside(source, service, rest));
    }
    if care == Care::Nobody && !fates.is_empty() {
        screen.warn("Nothing on this machine starts and stops services, so this has to be done by hand.");
        println!("  Write the sites with: jetgate convert FILE\n  How to go on: {DOCS}switching/");
        return false;
    }

    say(screen, &sites, &fates);
    if !is_agreed && !screen.is_there() {
        screen.warn("Nobody can agree here, so nothing was changed. To do it without a question, add --yes");
        return false;
    }
    if !is_agreed && !screen.agree("Go ahead?", "Yes", "No. Nothing is changed") {
        println!("  Nothing was changed.");
        return false;
    }
    println!();

    // How each site answers until now.
    let staying = fates.iter().filter_map(Fate::rest).flat_map(|(source, _, rest)| rest.iter().map(move |site| (source, *site)));
    let open = around::listeners();
    let asked: Vec<Asked> = sites.iter().copied().chain(staying).flat_map(|(source, site)| Asked::all(source, site, &open)).collect();
    // Someone may have edited a file while the question was on the screen or a site was slow to answer.
    for (number, source) in sources.iter().enumerate() {
        if !is_touched(source) && !chosen.iter().any(|&(at, _)| at == number) {
            continue;
        }
        let now = source.holder.clone().map_or_else(|| found::of_file(&source.path), found::of_server);
        if let Err(why) = unchanged(source, &now) {
            screen.warn(why);
            println!("\n  Nothing was changed.");
            return false;
        }
    }
    signals::during_a_move();
    let mut record = Record::read();
    let mut changes = Changes::default();
    let written = write(&sites, &mut changes);
    let mut made: Vec<Beside> = Vec::new();
    let ready = written.and_then(|files| {
        let mut taken = record.names();
        taken.extend(sites.iter().flat_map(|(_, site)| names(&site.names)).map(str::to_owned));
        for (source, service, rest) in fates.iter().filter_map(Fate::rest) {
            made.extend(beside::prepare(source, service, rest, &mut taken, &mut changes)?);
        }
        for fate in &fates {
            if let Fate::Stops(source, service) = fate {
                if source.is_beside {
                    changes.write(&beside::hands_on(service), "")?;
                    record.beside.retain(|one| one != service);
                }
                record.stopped.push(service.clone());
            }
        }
        check(screen, &files)?;
        // The way back must be on disk before any service stops. Undo it with the files if the move fails.
        let folder = Path::new(USUAL).join("sites");
        record.made.extend(changes.made.iter().filter(|path| path.is_file() && path.starts_with(&folder)).cloned());
        for (source, site) in &sites {
            let service = source.holder.as_ref().and_then(|holder| holder.service.clone()).unwrap_or_default();
            record.moved.push((service, site.names.clone()));
        }
        record.beside.extend(made.iter().map(Beside::service));
        record.write(&Record::path(), &mut changes)?;
        go_on()?;
        Ok(files)
    });
    let files = match ready {
        Ok(files) => files,
        Err(why) => {
            let is_done = give_up(screen, changes, &why);
            made.into_iter().for_each(Beside::undo);
            return is_done;
        }
    };
    screen.done("Written", format_args!("{} in {USUAL}/sites", count(files.len(), "file")));

    let stopped: Vec<&String> = fates.iter().filter_map(Fate::stops).collect();
    let was_running = running().is_some();
    let take_over = || {
        for service in &stopped {
            care.stop(service)?;
            go_on()?;
        }
        for beside in &made {
            beside.start(care)?;
            go_on()?;
        }
        if !go(screen, care) {
            return Err("jetgate has not taken the sites over".to_owned());
        }
        let worse = worse(&asked);
        if signals::is_settled() { if worse.is_empty() { Ok(()) } else { Err(worse.join("\n")) } } else { go_on() }
    };
    if let Err(why) = take_over() {
        signals::during_the_way_back();
        screen.warn(why);
        changes.undo();
        made.into_iter().for_each(Beside::undo);
        if was_running {
            let _ = running().map(|server| server.ask("reload"));
        } else {
            let _ = care.stop("jetgate").and_then(|()| care.forget("jetgate"));
        }
        for service in stopped {
            let _ = care.stop(service);
            match care.start(service) {
                Ok(()) => screen.done("Back", format_args!("{} answers again, and nothing was changed", around::proper(service))),
                Err(why) => screen.warn(format_args!("{service} has to be started by hand: {why}")),
            }
        }
        return false;
    }
    let compared: BTreeSet<&str> = asked.iter().filter(|one| one.is_fine_before()).map(|one| one.site).collect();
    match compared.len() {
        0 => {}
        1 => screen.done("Compared", "1 site answers as before"),
        number => screen.done("Compared", format_args!("{number} sites answer as before")),
    }
    for fate in &fates {
        if let Fate::Stops(source, service) = fate {
            if source.is_beside {
                beside::forget(service);
                let _ = fs::remove_file(beside::hands_on(service));
            }
            if let Err(why) = care.forget(service) {
                screen.warn(format_args!("{service} would come back with the next start of this machine: {why}"));
            }
        }
    }
    put(&format!("\n  {} jetgate now.\n\n", screen.strong(format_args!("{} on", count(sites.len(), "site")))));
    for (what, how) in [
        ("Go back", "jetgate switch back"),
        ("Look at them", "jetgate status, jetgate certificates"),
        ("Firewall", "jetgate why. Take out \"rules watch\" when it lists nobody who is welcome"),
    ] {
        put(&format!("  {}{how}\n", screen.quiet(format_args!("{what:<14}"))));
    }
    put(&format!("  {}{DOCS}switching/\n\n", screen.quiet(format_args!("{:<14}", "Read more"))));
    true
}

/// Each step of a move looks whether somebody has stopped it meanwhile.
fn go_on() -> Result<(), String> {
    if signals::is_stopped() { Err("The move was stopped before it was complete.".to_owned()) } else { Ok(()) }
}

/// Says what is about to happen.
fn say(screen: &Screen, sites: &[(&Source, &One)], fates: &[Fate]) {
    println!("\n  {}", screen.bold(format_args!("Move {} to jetgate", count(sites.len(), "site"))));
    let width = sites.iter().map(|(_, site)| shown(site).chars().count()).max().unwrap_or(0).min(44);
    for (source, site) in sites.iter().take(12) {
        println!("      {:<width$}   {}", shown(site), screen.quiet(format_args!("from {}", source.name)));
    }
    if sites.len() > 12 {
        println!("      and {} more", sites.len() - 12);
    }
    let stops: Vec<&str> =
        fates.iter().filter_map(|fate| if let Fate::Stops(source, _) = fate { Some(&*source.name) } else { None }).collect();
    println!();
    if !stops.is_empty() {
        println!("  Stop {}, then start jetgate", stops.join(" and "));
    }
    let copies = fates.iter().filter_map(|fate| if let Fate::Stops(source, _) = fate { source.copies.as_ref() } else { None });
    if let Some(ports) = copies.filter_map(|files| files.own_page.as_ref()).next() {
        println!("  Its own page{ports} ends with it. From then on each site is a file in {USUAL}/sites");
    }
    for (service, names) in proved_by_dns(sites) {
        screen.warn(format_args!("The certificate of {names} was renewed through {service}. Say so to jetgate as well before it expires:"));
        println!("  {DOCS}switching/#nginx-proxy-manager");
    }
    for (source, _, rest) in fates.iter().filter_map(Fate::rest) {
        let stay = rest.iter().map(|site| shown(site)).collect::<Vec<_>>().join(", ");
        println!("  Keep {} for {stay}. jetgate has the ports, and hands these on to it", source.name);
    }
    if fates.is_empty() {
        println!("  Start jetgate, or have it take them over");
    } else {
        println!(
            "  {}",
            screen.quiet("For a moment nobody gets an answer. If a site then answers worse than before, all of it is taken back.")
        );
    }
    println!("  {}", screen.quiet("The files of the other servers stay as they are. The way back, at any time: jetgate switch back"));
}

/// The DNS services that have proved names in a container, and nobody asks them after the move.
fn proved_by_dns(sites: &[(&Source, &One)]) -> BTreeMap<String, String> {
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for (source, site) in sites {
        let (Some(files), Some(piece)) = (&source.copies, &site.piece) else { continue };
        let text = piece.text();
        for (_, service) in files.by_dns.iter().filter(|(folder, _)| text.contains(&**folder)) {
            let names = found.entry(service.clone()).or_default();
            names.push_str(if names.is_empty() { "" } else { ", " });
            names.push_str(&shown(site));
        }
    }
    found
}

/// A setting for the whole server stays in the file that supplies it, even if we are writing that file again.
fn shared_settings(main: &Path, shared: &Path, prefix: &str, incoming: &[tree::Line]) -> Vec<tree::Line> {
    let global = |line: &tree::Line| matches!(line.name(), "user" | "dns" | "docker");
    if !shared.exists() && !incoming.iter().any(global) {
        return incoming.to_vec();
    }
    let active = config::report::check(main);
    let mut written = Vec::new();
    for line in active.lines.iter().filter(|line| global(line)) {
        let from = active.sources.path(line.at().file);
        if from == shared || matches!((from.canonicalize(), shared.canonicalize()), (Ok(a), Ok(b)) if a == b) {
            let mut kept = line.clone();
            // The generated heading goes back at the top, once.
            if kept.remarks.first().is_some_and(|text| text.starts_with(prefix.trim_start_matches("# "))) {
                kept.remarks.remove(0);
            }
            written.push(kept);
        }
    }
    written.extend(incoming.iter().filter(|line| !global(line) || !active.lines.iter().any(|old| old.name() == line.name())).cloned());
    written
}

/// A folder and the file that starts its configuration describe the same installation.
/// Names like "container shop" keep their meaning.
fn shared_place(place: &str) -> PathBuf {
    let path = Path::new(place);
    if !path.is_absolute() {
        return path.to_owned();
    }
    let main = config::report::main_file(path);
    main.canonicalize().unwrap_or(main)
}

/// A glob reads files by name. Two blocks of the same site can straddle another site with a matching pattern.
fn site_files(piece: &config::apart::Piece) -> Vec<(String, String)> {
    let stem = piece.file();
    if stem.len() <= 250 && !names(&piece.names).any(|name| name.starts_with('~')) {
        return vec![(format!("{stem}.conf"), piece.text())];
    }
    // The lines come from the single converted file, before blocks were grouped by site.
    // Leave room in 255 bytes for the position and the ending.
    let stem = if stem.len() > 238 {
        // The sites of two servers may start on the same line and differ only in the part we leave out.
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut hash = DefaultHasher::new();
        stem.hash(&mut hash);
        let mut end = 238 - 17;
        while !stem.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}-{:016x}", &stem[..end], hash.finish())
    } else {
        stem
    };
    piece
        .lines
        .iter()
        .map(|line| {
            let file = format!("~{:010}-{stem}.conf", line.at().line);
            let text = format!("# From {}\n{}", piece.at, tree::write(std::slice::from_ref(line)));
            (file, text)
        })
        .collect()
}

/// Two installations of the same program can have different groups of applications.
/// Look for the earlier file of this source even when somebody has taken out a file before it.
fn shared_file(folder: &Path, source: &Source, prefix: &str, place: &Path) -> io::Result<PathBuf> {
    let program = source.name.to_lowercase().replace(|c: char| !c.is_ascii_alphanumeric(), "-");
    let stem = format!("shared-{program}");
    let mut used = BTreeSet::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let file = entry.file_name();
        let Some(end) = file.to_str().and_then(|s| s.strip_suffix(".conf")?.strip_prefix(&stem)) else { continue };
        if !end.is_empty() && !end.strip_prefix('-').is_some_and(|n| n.parse::<usize>().is_ok()) {
            continue;
        }
        let path = entry.path();
        let text = fs::read_to_string(&path)?;
        if text.lines().next().and_then(|line| line.strip_prefix(prefix)).is_some_and(|from| shared_place(from) == place) {
            return Ok(path);
        }
        used.insert(path);
    }
    let mut path = folder.join(format!("{stem}.conf"));
    let mut number = 2;
    while used.contains(&path) {
        path = folder.join(format!("{stem}-{number}.conf"));
        number += 1;
    }
    Ok(path)
}

/// Writes a file for each site, and one for what several of them use.
fn write(sites: &[(&Source, &One)], changes: &mut Changes) -> Result<Vec<PathBuf>, String> {
    changes.main(true)?;
    let folder = Path::new(USUAL).join("sites");
    let mut files = Vec::new();
    let mut written = BTreeSet::new();
    for (source, site) in sites {
        let Some(piece) = &site.piece else { continue };
        let prefix = format!("# What several sites of {} use, from ", source.name);
        let place = shared_place(&source.place());
        let heading = format!("{prefix}{}\n", place.display());
        if !source.shared.is_empty() && !written.contains(&heading) {
            let shared = shared_file(&folder, source, &prefix, &place).map_err(|why| {
                format!(
                    "Cannot find the settings of {} in {}: {why}. Check the files there before moving these sites.",
                    source.place(),
                    folder.display()
                )
            })?;
            let lines = shared_settings(Path::new(USUAL), &shared, &prefix, &source.shared);
            if !lines.is_empty() {
                let text = with_files(source, tree::write(&lines), changes)?;
                changes.write(&shared, &format!("{heading}{text}"))?;
                files.push(shared);
            }
            written.insert(heading);
        }
        for (file, text) in site_files(piece) {
            let file = folder.join(file);
            if file.exists() {
                return Err(format!("{} is there already. Take its site out of this move, or rename the file.", file.display()));
            }
            let text = with_files(source, text, changes)?;
            changes.file(&file, &text)?;
            files.push(file);
        }
    }
    Ok(files)
}

/// The text of a site with the files of a container in the place where they stay, and these files.
fn with_files(source: &Source, text: String, changes: &mut Changes) -> Result<String, String> {
    let Some(files) = &source.copies else { return Ok(text) };
    let look = files.look.display().to_string();
    let mut text = files.with_places(&text).replace(&files.main.display().to_string(), &source.place());
    for folder in inside::WRITTEN {
        let before = format!("{look}{folder}/");
        if text.contains(&before) {
            changes.folder(Path::new(folder), 0o755)?;
            text = text.replace(&before, &format!("{folder}/"));
        }
    }
    let text = text.replace(&look, &files.to.display().to_string());
    for path in files.copied.iter().filter(|path| text.contains(&files.to.join(path).display().to_string())) {
        let from = files.look.join(path);
        let own = fs::read_to_string(&from).map_err(|why| format!("Cannot copy /{} from the container: {why}", path.display()))?;
        changes.secret(&files.to.join(path), &own)?;
        if files.passwords.contains(path) {
            open_to_workers(&files.to, path).map_err(|why| format!("Nobody but root can read {}: {why}", files.to.join(path).display()))?;
        }
    }
    Ok(text)
}

/// Lets the workers read a list of passwords. They look into it with each login, and a key they never see.
fn open_to_workers(folder: &Path, path: &Path) -> io::Result<()> {
    let group = rights::usual_group();
    let open = |path: &Path, mode: u32| {
        chown(path, None, group)?;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    };
    let file = folder.join(path);
    open(&file, 0o640)?;
    file.ancestors().skip(1).take_while(|one| one.starts_with(folder)).try_for_each(|one| open(one, 0o750))
}

/// How a site answered on one port before the move.
struct Asked<'a> {
    server: &'a str,
    site: &'a str,
    host: String,
    /// Where it is reached on this machine.
    to: SocketAddr,
    port: u16,
    is_encrypted: bool,
    before: Option<u16>,
}

pub fn web_ports(site: &One) -> Vec<(bool, u16)> {
    // A site left with its previous server may have no details in the report.
    if site.piece.is_none() {
        return vec![(false, 80), (true, 443)];
    }
    listeners(site)
        .into_iter()
        .filter_map(|(kind, port)| match kind {
            "http" => Some((false, port)),
            "https" => Some((true, port)),
            _ => None,
        })
        .collect()
}

/// A name with which a visitor reaches a site.
pub fn host(site: &One) -> String {
    let first = names(&site.names).find(|name| !name.starts_with('~')).unwrap_or("localhost");
    let host = first.split(':').next().unwrap_or(first).replace('*', "www");
    host.strip_prefix('.').map_or_else(|| host.clone(), str::to_owned)
}

impl<'a> Asked<'a> {
    /// Each port of a site, asked now.
    fn all(source: &'a Source, site: &'a One, open: &[Listener]) -> Vec<Self> {
        if source.is_for_the_rest(site) {
            return Vec::new();
        }
        let ask = |(is_encrypted, port)| {
            let to = asking::reached(open, port);
            let mut one = Self { server: &source.name, site: &site.names, host: host(site), to, port, is_encrypted, before: None };
            one.before = one.look();
            one
        };
        web_ports(site).into_iter().map(ask).collect()
    }

    fn is_fine_before(&self) -> bool {
        self.before.is_some_and(|status| status < 500)
    }

    /// The status with which it answers on this machine.
    fn look(&self) -> Option<u16> {
        let authority = match (self.is_encrypted, self.port) {
            (false, 80) | (true, 443) => self.host.clone(),
            _ => format!("{}:{}", self.host, self.port),
        };
        let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: jetgate switch\r\nConnection: close\r\n\r\n");
        let name = self.is_encrypted.then_some(&*self.host);
        let status = |answer: &mut Vec<u8>, _| match http::final_status(answer) {
            Head::Ok(status) => Some(Some(status)),
            Head::Bad => Some(None),
            Head::Partial => None,
        };
        asking::ask(self.to, PATIENCE, b"", name, request.as_bytes(), status).flatten()
    }
}

/// The sites that answered before, and do not now.
fn worse(asked: &[Asked]) -> Vec<String> {
    let start = Instant::now();
    loop {
        let compare = |one: &Asked| {
            let before = one.before.filter(|_| one.is_fine_before())?;
            let now = one.look();
            let is_fine = now.is_some_and(|now| now / 100 == before / 100);
            let now = now.map_or_else(|| "not at all".to_owned(), |now| format!("with {now}"));
            (!is_fine).then(|| format!("{} answers {now} on port {}, and with {before} from {}.", one.site, one.port, one.server))
        };
        let worse: Vec<String> = asked.iter().take_while(|_| !signals::is_stopped()).filter_map(compare).collect();
        if worse.is_empty() || start.elapsed() > PATIENCE {
            return worse;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// What was changed, for the way back.
#[derive(Default)]
pub struct Record {
    pub made: Vec<PathBuf>,
    pub stopped: Vec<String>,
    pub beside: Vec<String>,
    /// The service and the names of each site.
    pub moved: Vec<(String, String)>,
}

impl Record {
    fn path() -> PathBuf {
        Path::new(KEPT).join("moved")
    }

    /// Whether a site of this service has moved, also when it has got one more name since then.
    pub fn has(&self, service: &str, site: &str) -> bool {
        self.moved
            .iter()
            .any(|(from, moved)| from == service && (moved == site || names(moved).any(|one| names(site).any(|name| name == one))))
    }

    /// All names that have moved.
    pub fn names(&self) -> BTreeSet<String> {
        self.moved.iter().flat_map(|(_, moved)| names(moved)).map(str::to_owned).collect()
    }

    pub fn read() -> Self {
        Self::load(&Self::path()).unwrap_or_else(|why| fail(why))
    }

    fn load(path: &Path) -> Result<Self, String> {
        let mut record = Self::default();
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(record),
            Err(why) => {
                return Err(format!("Cannot read {}: {why}. Check the saved file and its permissions before continuing.", path.display()));
            }
        };
        let incomplete = |line: usize| {
            format!(
                "{}:{line}: The list of moved sites is incomplete or unreadable. Restore the file from the last successful move and try again.",
                path.display()
            )
        };
        // Every entry we write ends with a newline. A partial last entry can name a different file or service.
        if !text.ends_with('\n') {
            return Err(incomplete(text.lines().count().max(1)));
        }
        for (number, line) in text.lines().enumerate() {
            match line.split_once(' ').filter(|(_, value)| !value.trim().is_empty()) {
                Some(("made", path)) => record.made.push(path.into()),
                Some(("stopped", service)) => record.stopped.push(service.to_owned()),
                Some(("beside", service)) => record.beside.push(service.to_owned()),
                Some(("moved", site)) => {
                    let (service, site) = site.split_once(' ').unwrap_or(("", site));
                    if site.trim().is_empty() {
                        return Err(incomplete(number + 1));
                    }
                    record.moved.push((service.to_owned(), site.to_owned()));
                }
                _ => return Err(incomplete(number + 1)),
            }
        }
        // A move can recreate a site file that was removed after an earlier move.
        record.made.sort_unstable();
        record.made.dedup();
        Ok(record)
    }

    fn write(&self, path: &Path, changes: &mut Changes) -> Result<(), String> {
        let made = self.made.iter().map(|path| format!("made {}\n", path.display()));
        let stopped = self.stopped.iter().map(|service| format!("stopped {service}\n"));
        let beside = self.beside.iter().map(|service| format!("beside {service}\n"));
        let moved = self.moved.iter().map(|(service, site)| format!("moved {service} {site}\n"));
        let text: String = made.chain(stopped).chain(beside).chain(moved).collect();
        if let Some(folder) = path.parent() {
            changes.folder(folder, 0o700)?;
        }
        changes.write(path, &text).map_err(|why| format!("{why}\nCheck the state folder and free space before moving sites."))
    }
}

/// Everything as it was before the first move.
fn back(screen: &Screen, is_agreed: bool) -> bool {
    println!("\n  {}  {}\n", screen.badge(" jetgate switch back "), screen.quiet("The other servers answer again."));
    let record = Record::read();
    if record.stopped.is_empty() && record.beside.is_empty() && record.made.is_empty() {
        println!("  Nothing has been moved here with \"jetgate switch\", so there is nothing to take back.");
        return false;
    }
    let care = Care::find();
    let services: Vec<&String> = record.stopped.iter().chain(&record.beside).collect();
    let names: Vec<&str> = services.iter().map(|service| around::proper(service)).collect();
    let made: Vec<&PathBuf> = record.made.iter().filter(|path| path.is_file()).collect();
    let folder = Path::new(USUAL).join("sites");
    let others = fs::read_dir(&folder).into_iter().flatten().flatten().filter(|entry| {
        let path = entry.path();
        path.extension().is_some_and(|ending| ending == "conf") && !record.made.contains(&path)
    });
    let others = others.count();
    println!("  Take {} out of {}", count(made.len(), "file"), folder.display());
    println!("  {}", screen.quiet(format_args!("They are kept in {}", kept().display())));
    println!("  Start {} again, now and whenever this machine starts", names.join(" and "));
    if others > 0 {
        println!(
            "  {}",
            screen.quiet(format_args!(
                "jetgate has {} besides these, which nobody serves then. They stay in the folder.",
                count(others, "file")
            ))
        );
    }
    if !is_agreed && !screen.is_there() {
        screen.warn("Nobody can agree here, so nothing was changed. To do it without a question, add --yes");
        return false;
    }
    if !is_agreed && !screen.agree("Go back?", "Yes", "No. Nothing is changed") {
        println!("  Nothing was changed.");
        return false;
    }
    println!();
    signals::during_the_way_back();
    if let Err(why) = keep_sites(&made, &kept()) {
        screen
            .warn(format_args!("{why}\nThe sites are still in place. Check the files and free space, then run jetgate switch back again."));
        return false;
    }
    if let Err(why) = care.stop("jetgate").and_then(|()| care.forget("jetgate")) {
        screen.warn(format_args!("jetgate does not stop: {why}"));
        return false;
    }
    let mut is_fine = true;
    for path in made {
        if let Err(why) = fs::remove_file(path) {
            is_fine = false;
            screen.warn(format_args!(
                "{} was saved but could not be removed: {why}. Check its permissions and run jetgate switch back again.",
                path.display()
            ));
        }
    }
    for service in &record.beside {
        beside::forget(service);
    }
    for container in record.stopped.iter().filter_map(|service| service.strip_prefix(inside::SERVICE)) {
        let _ = fs::remove_dir_all(inside::kept(container));
    }
    for service in services {
        match care.stop(service).and_then(|()| care.start(service)) {
            Ok(()) => screen.done("Back", format_args!("{} answers again", around::proper(service))),
            Err(why) => {
                is_fine = false;
                screen.warn(format_args!("{service} has not started: {why}\n{}", care.said(service).trim_end()));
            }
        }
    }
    if is_fine {
        if let Err(why) = fs::remove_file(Record::path()) {
            screen.warn(format_args!("The previous servers are back. Remove the old record {} by hand: {why}", Record::path().display()));
            return false;
        }
        put("\n  To move them once more: jetgate switch\n\n");
    }
    is_fine
}

fn kept() -> PathBuf {
    Path::new(KEPT).join("sites")
}

/// Save every site before stopping the server or removing any of its files.
fn keep_sites(made: &[&PathBuf], keep: &Path) -> Result<(), String> {
    if made.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(keep).map_err(|why| format!("Cannot create {}: {why}", keep.display()))?;
    // A failed copy, for instance on a full disk, must leave the previous copies intact.
    let pending = keep.join(format!(".saving-{}", std::process::id()));
    fs::create_dir(&pending).map_err(|why| format!("Cannot create {}: {why}", pending.display()))?;
    let save = || {
        for path in made {
            let name = path.file_name().unwrap_or_default();
            let to = keep.join(name);
            if to.is_dir() {
                return Err(format!("Cannot save {}. Move the directory {} out of the way.", path.display(), to.display()));
            }
            fs::copy(path, pending.join(name)).map_err(|why| format!("Cannot save {} in {}: {why}", path.display(), to.display()))?;
        }
        for path in made {
            let name = path.file_name().unwrap_or_default();
            let to = keep.join(name);
            fs::rename(pending.join(name), &to).map_err(|why| format!("Cannot save {} in {}: {why}", path.display(), to.display()))?;
        }
        Ok(())
    };
    let result = save();
    let _ = fs::remove_dir_all(&pending);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{Ipv4Addr, TcpListener},
        sync::Arc,
    };

    fn answer(mut stream: impl Read + Write, reply: &[u8]) -> String {
        let mut input = BufReader::new(&mut stream);
        let mut line = String::new();
        let mut host = String::new();
        loop {
            line.clear();
            assert_ne!(input.read_line(&mut line).unwrap(), 0);
            if let Some(name) = line.strip_prefix("Host: ") {
                host = name.trim_end().to_owned();
            }
            if line == "\r\n" {
                break;
            }
        }
        stream.write_all(reply).unwrap();
        stream.flush().unwrap();
        host
    }

    fn asked(is_encrypted: bool, reply: &'static [u8]) -> (Option<u16>, String, u16) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let to = listener.local_addr().unwrap();
        let port = to.port();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(PATIENCE)).unwrap();
            if is_encrypted {
                let folder = std::env::temp_dir().join(format!("jetgate-switch-tls-{}-{port}", std::process::id()));
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
                let authority = ::certificates::Authority::open(&folder, "test", now).unwrap();
                let leaf = authority.give(&["shop.test".to_owned()], now).unwrap();
                fs::remove_dir_all(folder).unwrap();
                let builder = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
                let config = builder
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(leaf.chain, leaf.key)
                    .unwrap();
                let session = rustls::ServerConnection::new(Arc::new(config)).unwrap();
                answer(rustls::StreamOwned::new(session, stream), reply)
            } else {
                answer(stream, reply)
            }
        });
        let site = Asked { server: "old", site: "shop.test", host: "shop.test".to_owned(), to, port, is_encrypted, before: None };
        let status = site.look();
        (status, server.join().unwrap(), port)
    }

    fn on(listeners: &str) -> One {
        let name = "shop.test".to_owned();
        let piece = config::apart::Piece {
            name: name.clone(),
            names: name.clone(),
            parts: vec![(listeners.to_owned(), String::new())],
            at: String::new(),
            lines: Vec::new(),
        };
        One { names: name, piece: Some(piece), ..One::default() }
    }

    fn source(name: &str) -> Source {
        let path = PathBuf::from(format!("/etc/{name}/sites.conf"));
        let holder = around::Holder {
            name: name.to_owned(),
            process: 1,
            ports: vec![80],
            path: Some(path.clone()),
            service: Some(name.to_owned()),
            container: None,
        };
        Source { name: name.to_owned(), path, holder: Some(holder), sites: vec![on("http")], ..Source::default() }
    }

    #[test]
    fn a_named_move_cannot_silently_leave_a_requested_site_behind() {
        let mut server = source("nginx");
        server.sites.push(One { names: "old.test".to_owned(), why: Some("unknown directive at line 7".to_owned()), ..One::default() });
        let all = [server];
        let mut list = rows(&all);
        let why = select(&all, &mut list, &[&"shop.test".into(), &"old.test".into()]).unwrap_err();
        assert!(why.contains("old.test") && why.contains("line 7"), "{why}");
        let why = select(&all, &mut list, &[&"absent.test".into()]).unwrap_err();
        assert!(why.contains("absent.test") && why.contains("jetgate switch"), "{why}");
        select(&all, &mut list, &[&"shop.test".into()]).unwrap();
        assert!(list[1].0.tick == Tick::On && list[2].0.tick == Tick::Never);
    }

    #[test]
    fn a_named_move_does_not_choose_both_servers_for_an_alias() {
        let mut other = source("Caddy");
        other.sites[0].names = "other.test, shop.test".into();
        let all = [source("nginx"), other];
        let mut list = rows(&all);
        let why = select(&all, &mut list, &[&"shop.test".into()]).unwrap_err();
        assert!(why.contains("shop.test") && why.contains("nginx") && why.contains("Caddy"), "{why}");
        select(&all, &mut list, &[&"other.test".into()]).unwrap();
        assert!(list[1].0.tick == Tick::Off && list[3].0.tick == Tick::On);
    }

    #[test]
    fn an_unreadable_list_is_not_a_server_with_no_sites_left() {
        let mut server = source("nginx");
        server.sites.clear();
        server.trouble = Some("file is not readable".to_owned());
        let why = listed(&[source("nginx")], &server).unwrap_err();
        assert!(why.contains("not readable") && why.contains("sites.conf"), "{why}");
    }

    #[test]
    fn an_alias_that_is_a_pattern_keeps_the_order_in_the_original_file() {
        let mut z = on("http").piece.unwrap();
        let mut a = on("http").piece.unwrap();
        assert_eq!(site_files(&a)[0].0, "shop.test.conf");
        let mut sources = tree::Sources::default();
        let number =
            sources.add(Path::new("jetgate.conf"), "first { respond 201 }\nsecond { respond 202 }\nthird { respond 203 }\n".into());
        let mut blocks = tree::parse(&sources, number).unwrap();
        a.name = "a".repeat(251);
        a.lines = vec![blocks[0].clone()];
        let long_name = site_files(&a)[0].0.clone();
        assert!(long_name.len() <= 255);
        a.name.replace_range(250.., "b");
        assert_ne!(site_files(&a)[0].0, long_name);
        z.name = "z".repeat(245);
        z.names = r"z.example, ~^.*\.shop\.test$".into();
        a.name = "a.example".into();
        a.names = r"a.example, ~^www\..*$".into();
        a.lines = vec![blocks.remove(1)];
        z.lines = blocks;
        let mut files = site_files(&z);
        files.extend(site_files(&a));
        files.sort();
        assert_eq!(files.len(), 3);
        for ((name, text), status) in files.iter().zip(["201", "202", "203"]) {
            assert!(name.len() <= 255);
            assert!(text.contains(status), "{name}: {text}");
        }
    }

    #[test]
    fn a_changed_site_list_invalidates_the_selection() {
        let before = [source("nginx")];
        let mut current = source("nginx");
        assert_eq!(listed(&before, &current).unwrap(), (0, "nginx".to_owned()));
        current.sites[0].names = "new.test".to_owned();
        let why = listed(&before, &current).unwrap_err();
        assert!(why.contains("sites.conf") && why.contains("jetgate switch"), "{why}");
        current.sites[0] = on("https");
        assert!(listed(&before, &current).is_err());
        current.sites[0] = on("http");
        current.shared.push(tree::Line::new(Default::default(), ["workers", "2"]));
        assert!(listed(&before, &current).is_err());
        current.shared.clear();
        assert!(listed(&before, &current).is_ok());
    }

    #[test]
    fn a_local_socket_does_not_take_port_80_away_from_another_server() {
        assert!(ports(&on("socket")).is_empty());
        assert!(ports(&on("")).is_empty());
        assert_eq!(ports(&on("tcp:9000 tls:9443 udp:5353")), [9000, 9443, 5353]);
        assert_eq!(ports(&on("https")), [443, 80]);
    }

    #[test]
    fn only_web_ports_receive_a_page_request_during_a_move() {
        assert!(web_ports(&on("tcp:9000 tls:9443 udp:5353 socket")).is_empty());
        assert!(web_ports(&on("")).is_empty());
        assert_eq!(web_ports(&on("https")), [(true, 443), (false, 80)]);
        assert_eq!(web_ports(&on("https http https")), [(true, 443), (false, 80)]);
        assert_eq!(web_ports(&on("http:8080 https:8443")), [(false, 8080), (true, 8443)]);
        let mut left = on("");
        left.piece = None;
        assert_eq!(web_ports(&left), [(false, 80), (true, 443)]);
    }

    #[test]
    fn the_request_during_a_move_names_the_nonstandard_port() {
        for encrypted in [false, true] {
            let (status, host, port) = asked(encrypted, b"HTTP/1.1 204 No Content\r\n\r\n");
            assert_eq!(status, Some(204));
            assert_eq!(host, format!("shop.test:{port}"));
        }
    }

    #[test]
    fn a_move_compares_the_page_after_early_hints() {
        let response = b"HTTP/1.1 103 Early Hints\r\nLink: </site.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(asked(false, response).0, Some(200));
    }

    #[test]
    fn a_move_sees_the_final_status_over_tls() {
        let response = b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(asked(true, response).0, Some(503));
    }

    #[test]
    fn only_the_files_in_the_configuration_can_supply_dns() {
        let folder = std::env::temp_dir().join(format!("jetgate-switch-dns-{}", std::process::id()));
        let sites = folder.join("sites");
        fs::create_dir_all(&sites).unwrap();
        let main = folder.join("jetgate.conf");
        let new = sites.join("shared-nginx.conf");
        let old = sites.join("old.conf.bak");
        fs::write(&main, "include sites/*.conf\n").unwrap();
        fs::write(&old, "dns 192.0.2.1\n").unwrap();
        let prefix = "# What several sites of nginx use, from ";
        let incoming = config::report::check_text("sample", "dns 192.0.2.2\n".to_owned(), "").lines;
        let text = || tree::write(&shared_settings(&main, &new, prefix, &incoming));
        assert_eq!(text(), "dns 192.0.2.2\n");
        fs::write(&new, format!("{prefix}/etc/nginx\n# Local resolver\ndns 192.0.2.3\n")).unwrap();
        assert_eq!(text(), "# Local resolver\ndns 192.0.2.3\n");
        fs::write(&main, "include sites/old.conf.bak\n").unwrap();
        assert!(text().is_empty());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn two_installations_keep_their_own_shared_settings() {
        let folder = std::env::temp_dir().join(format!("jetgate-switch-shared-{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        let nginx = source("nginx");
        let prefix = "# What several sites of nginx use, from ";
        let path = |from: &str| shared_file(&folder, &nginx, prefix, &shared_place(from)).unwrap();
        let west = "/west/nginx.conf";
        let east = "/east/nginx.conf";
        let first = folder.join("shared-nginx.conf");
        let second = folder.join("shared-nginx-2.conf");
        assert_eq!(path(west), first);
        fs::write(&first, format!("{prefix}{west}\nworkers 2\n")).unwrap();
        assert_eq!(path(east), second);
        fs::write(&second, format!("{prefix}{east}\nworkers 4\n")).unwrap();
        assert_eq!(path(west), first);
        fs::remove_file(&first).unwrap();
        assert_eq!(path(east), second);
        fs::write(&first, "workers 1\n").unwrap();
        assert_eq!(path(west), folder.join("shared-nginx-3.conf"));
        let main = folder.join("nginx.conf");
        fs::write(&main, "events {}\n").unwrap();
        fs::write(&first, format!("{prefix}{}\nworkers 2\n", folder.display())).unwrap();
        assert_eq!(path(main.to_str().unwrap()), first);
        fs::write(&first, format!("{prefix}{}\nworkers 2\n", main.display())).unwrap();
        assert_eq!(path(folder.to_str().unwrap()), first);
        let linked = folder.join("linked.conf");
        std::os::unix::fs::symlink(&main, &linked).unwrap();
        assert_eq!(path(linked.to_str().unwrap()), first);
        let nested = folder.join("other");
        fs::create_dir_all(nested.join("conf")).unwrap();
        std::os::unix::fs::symlink(&main, nested.join("conf/nginx.conf")).unwrap();
        assert_eq!(path(nested.to_str().unwrap()), first);
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn reversing_a_move_also_restores_its_record() {
        let folder = std::env::temp_dir().join(format!("jetgate-switch-undo-{}", std::process::id()));
        let file = folder.join("switched");
        let mut record = Record::default();
        record.moved.push(("old".to_owned(), "one.test".to_owned()));
        let mut first = Changes::default();
        record.write(&file, &mut first).unwrap();
        record.moved.push(("old".to_owned(), "two.test".to_owned()));
        let mut next = Changes::default();
        record.write(&file, &mut next).unwrap();
        assert!(Record::load(&file).unwrap().has("old", "two.test"));
        next.undo();
        let previous = Record::load(&file).unwrap();
        first.undo();
        assert!(previous.has("old", "one.test"));
        assert!(!previous.has("old", "two.test"));
        assert!(!file.exists());
    }

    #[test]
    fn an_unreadable_move_record_is_different_from_a_first_move() {
        let folder = std::env::temp_dir().join(format!("jetgate-switch-state-{}", std::process::id()));
        let record = folder.join("switched");
        assert!(Record::load(&record).unwrap().made.is_empty());
        fs::create_dir_all(&record).unwrap();
        let result = Record::load(&record);
        fs::remove_dir_all(folder).unwrap();
        assert!(result.is_err_and(|why| why.contains("switched")));
    }

    #[test]
    fn an_incomplete_move_record_cannot_be_used_to_switch_back() {
        let file = std::env::temp_dir().join(format!("jetgate-switch-incomplete-{}", std::process::id()));
        for text in ["", "made /sites/a.conf\nstopped old", "stopped old\nmade \n", "stopped old\nbesi\n", "moved old \n"] {
            fs::write(&file, text).unwrap();
            let result = Record::load(&file);
            fs::remove_file(&file).unwrap();
            let line = text.lines().count().max(1);
            assert!(result.is_err_and(|why| why.contains(&format!("{}:{line}:", file.display()))), "{text:?}");
        }
        fs::write(&file, "made /sites/a.conf\nstopped old\nmoved one.test\nmoved  two.test\n").unwrap();
        let names = Record::load(&file).unwrap().names();
        fs::remove_file(&file).unwrap();
        assert!(names.contains("one.test") && names.contains("two.test"));
    }

    #[test]
    fn a_recreated_site_file_is_moved_back_only_once() {
        let file = std::env::temp_dir().join(format!("jetgate-switch-again-{}", std::process::id()));
        fs::write(&file, "made /sites/a.conf\nmade /sites/b.conf\nmade /sites/a.conf\n").unwrap();
        let record = Record::load(&file).unwrap();
        fs::remove_file(file).unwrap();
        assert_eq!(record.made, [PathBuf::from("/sites/a.conf"), PathBuf::from("/sites/b.conf")]);
    }

    #[test]
    fn a_failed_backup_leaves_all_sites_in_place() {
        let folder = std::env::temp_dir().join(format!("jetgate-switch-sites-{}", std::process::id()));
        let keep = folder.join("kept");
        let first = folder.join("first.conf");
        let second = folder.join("second.conf");
        fs::create_dir_all(keep.join("second.conf")).unwrap();
        let previous = keep.join("first.conf");
        fs::write(&previous, "previous").unwrap();
        fs::write(&first, "one").unwrap();
        fs::write(&second, "two").unwrap();
        let why = keep_sites(&[&first, &second], &keep).unwrap_err();
        assert!(why.contains("second.conf"), "{why}");
        assert_eq!(fs::read_to_string(&previous).unwrap(), "previous");
        fs::remove_dir(keep.join("second.conf")).unwrap();
        fs::remove_file(&second).unwrap();
        assert!(keep_sites(&[&first, &second], &keep).is_err());
        assert_eq!(fs::read_to_string(&previous).unwrap(), "previous");
        assert_eq!(fs::read_dir(&keep).unwrap().count(), 1);
        fs::write(&second, "two").unwrap();
        keep_sites(&[&first, &second], &keep).unwrap();
        assert_eq!(fs::read_to_string(keep.join("first.conf")).unwrap(), "one");
        assert_eq!(fs::read_to_string(keep.join("second.conf")).unwrap(), "two");
        let left = [fs::read_to_string(first).ok(), fs::read_to_string(second).ok()];
        fs::remove_dir_all(folder).unwrap();
        assert_eq!(left, [Some("one".to_owned()), Some("two".to_owned())]);
    }
}
