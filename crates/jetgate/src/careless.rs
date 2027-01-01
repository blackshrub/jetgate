//! What people leave behind in the folder of a site, and lines that open more than they meant. Such files stay closed, and `jetgate check`
//! tells about the rest.
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use config::{
    model::{Answer, Area, Certificate, Checked, Config, Guard, Settings, Site, To, Users},
    tree::At,
    value::{Piece, Text, Value},
};

use crate::{certificates, rights, setup};

/// The endings of copies of a database, of keys and of configurations.
const SECRET: [&[u8]; 11] = [b"sql", b"sqlite", b"dump", b"key", b"pem", b"p12", b"pfx", b"ppk", b"jks", b"kdbx", b"conf"];
/// The endings of files that somebody has put aside.
const ASIDE: [&[u8]; 8] = [b"bak", b"backup", b"bkp", b"old", b"orig", b"save", b"swp", b"swo"];
/// The endings of what a program has made smaller.
const PACKED: [&[u8]; 17] =
    [b"gz", b"br", b"zip", b"xz", b"bz2", b"zst", b"7z", b"rar", b"lz", b"lz4", b"lzma", b"lzo", b"z", b"tar", b"tgz", b"tbz2", b"txz"];
/// The names of private keys as `ssh-keygen` makes them.
const KEYS: [&[u8]; 6] = [b"id_rsa", b"id_dsa", b"id_ecdsa", b"id_ed25519", b"id_ecdsa_sk", b"id_ed25519_sk"];
/// So many names `jetgate check` looks at, so deep, and names so many of them.
const MOST_NAMES: usize = 10_000;
const DEEPEST: usize = 2;
const NAMED: usize = 3;

fn last(path: &[u8]) -> &[u8] {
    path.rsplit(|&c| c == b'/').next().unwrap_or_default()
}

fn ends(name: &[u8], end: &[u8]) -> bool {
    name.len() > end.len() && name[name.len() - end.len()..].eq_ignore_ascii_case(end)
}

/// Whether the source of a program lies at this path, and no page.
pub fn is_script(path: &[u8]) -> bool {
    [&b".php"[..], b".phtml", b".phps", b".pht", b".php3", b".php4", b".php5", b".php7", b".php8", b".phar", b".inc"]
        .iter()
        .any(|end| ends(path, end))
}

/// Whether a name looks like something that nobody wants to show: a backup, a key, a copy of a database. Neither packing it nor a number
/// or a date behind it changes that, in whatever order: server.key.1.gz
pub fn is_leftover(path: &[u8]) -> bool {
    let whole = last(path);
    if whole.len() > 9 && whole[..9].eq_ignore_ascii_case(b"wp-config") && !is_script(whole) {
        return true;
    }
    let mut name = whole;
    loop {
        // Editors mark the copies that they make themselves.
        if matches!(name, [.., b'~' | b'#']) || KEYS.contains(&name) || name.len() < whole.len() && is_script(name) {
            return true;
        }
        let (dot, mut small) = (name.iter().rposition(|&c| c == b'.'), [0; 16]);
        let ending = dot.and_then(|dot| small.get_mut(..name.len() - dot - 1).map(|small| (small, &name[dot + 1..])));
        let ending: &[u8] = ending.map_or(&[], |(small, ending)| {
            small.copy_from_slice(ending);
            small.make_ascii_lowercase();
            small
        });
        // config.php_old
        let mark = ending.rsplit(|c| matches!(c, b'-' | b'_')).next().unwrap_or_default();
        if SECRET.contains(&ending) || ASIDE.contains(&mark) {
            return true;
        }
        let bare = match dot {
            Some(dot) if PACKED.contains(&ending) => &name[..dot],
            // As a text or a copy, a program shows its source.
            Some(dot) if matches!(ending, b"txt" | b"copy" | b"tmp" | b"temp" | b"new") && is_script(&name[..dot]) => return true,
            // One number at a time, because some belong to the name: id_ed25519.1
            _ => without(without(name, |c| c.is_ascii_digit()), |c| matches!(c, b'.' | b'-' | b'_')),
        };
        if bare.is_empty() || bare.len() == name.len() {
            return false;
        }
        name = bare;
    }
}

/// A name without those at its end that are of this kind.
fn without(name: &[u8], is_one: impl Fn(u8) -> bool) -> &[u8] {
    &name[..name.iter().rposition(|&c| !is_one(c)).map_or(0, |at| at + 1)]
}

/// Whether a path leads into a folder that visitors may fill, as nearly every application calls it. No program belongs there.
pub fn is_uploaded(path: &[u8]) -> bool {
    let mut names: Vec<&[u8]> = path.split(|&c| c == b'/').collect();
    names.pop();
    let is = |name: &[u8], word: &str| name.eq_ignore_ascii_case(word.as_bytes());
    // Drupal has a folder for each of its sites, as in `/sites/default/files/`.
    names.iter().any(|name| is(name, "uploads") || is(name, "upload"))
        || names.windows(3).any(|names| is(names[0], "sites") && is(names[2], "files"))
}

/// Whether this block keeps the file at this path to itself. A file that the configuration names is meant to be sent, but not what a value
/// of the request makes of its name.
pub fn keeps(settings: &Settings, path: &[u8]) -> bool {
    let is_named = settings.root.as_ref().is_some_and(|root| root.is_file && root.root.as_fixed().is_some());
    if settings.guard == Guard::Off || settings.drive.is_some() || is_named {
        return false;
    }
    // Behind a password somebody may share just these files. The source of a program is a mistake there too.
    is_script(path) || settings.guard == Guard::On && !settings.is_asked() && is_leftover(path)
}

/// What somebody should know about each block, and about the files that belong to it.
pub fn notes(config: &Config, base: &Path, sources: &[PathBuf]) -> Vec<(At, String)> {
    let mut all: Vec<_> = state(&certificates::state()).map(|text| (At::default(), text)).into_iter().collect();
    let is_moved = config.sites.iter().any(|site| site.area.settings.guard == Guard::Scripts);
    if is_moved && config.sites.iter().any(|site| site.area.settings.watch) {
        let text = "the firewall only watches, because this file is one of another server: it writes down what it would refuse, and lets it \
                    through. \"jetgate switch\" makes files of jetgate out of it. Write \"rules on\" there once the log shows no request of a \
                    real visitor";
        all.push((At::default(), text.to_owned()));
    }
    let mut folders = HashSet::new();
    for (site, area) in setup::blocks(config) {
        all.extend(folder(site, area, base, &mut folders).into_iter().map(|text| (area.at, text)));
        if !is_moved {
            all.extend(lines(site, area).into_iter().map(|text| (area.at, text)));
        }
    }
    all.extend(open_passwords(config));
    all.extend(files(config, base, sources).into_iter().map(|text| (At::default(), text)));
    let mut seen = HashSet::new();
    all.retain(|note| seen.insert(note.clone()));
    all
}

/// Whether visitors write this value with their request.
fn is_theirs(value: &Value) -> bool {
    use Value::{Cookie, Field, Group, Header, HeaderLines, MarkedQuery, Path, Query, RawPath, Uri};
    matches!(value, Header(_) | HeaderLines(_) | Cookie(_) | Field(_) | Query | MarkedQuery | Path | RawPath | Uri | Group(_))
}

fn begins_with_theirs(text: &Text) -> bool {
    matches!(text.0.first(), Some(Piece::Value(value)) if is_theirs(value) && !matches!(value, Value::Path | Value::RawPath | Value::Uri))
}

/// Lines that open more than people think.
fn lines(site: &Site, area: &Area) -> Vec<String> {
    let (settings, mut all) = (&area.settings, Vec::new());
    match &area.answer {
        Answer::Respond(respond) if (300..400).contains(&respond.status) && respond.text.as_ref().is_some_and(begins_with_theirs) => {
            all.push(
                "visitors choose with their request where this leads, so a link to your site can end on a false one. Write the address itself, \
                 or begin with a path of this site"
                    .to_owned(),
            );
        }
        Answer::App(app) => {
            let takes_all = site.names.iter().any(|name| name.contains('*') || name.starts_with(':') || name.ends_with("://"));
            let is_host = matches!(&app.to, To::Text(text) if matches!(text.0.first(), Some(Piece::Value(Value::Host))));
            if is_host && takes_all {
                all.push(
                    "visitors choose with their request which address this leads to. Name the hosts of this site, or write the address itself"
                        .to_owned(),
                );
            }
            if app.tls && settings.app_certificate == Some(Checked::No) {
                all.push(
                    "nobody checks here whether this is the right application, so somebody between the two could read and change everything. \
                     Name the authority of its certificate: app-certificate /etc/ssl/own-ca.pem"
                        .to_owned(),
                );
            }
            if settings.is_upload_chosen && settings.upload == 0 && !settings.is_asked() {
                all.push(
                    "everybody can fill the disk here, because uploads have no limit. Write the largest that you expect, for example: \
                     upload 100MB"
                        .to_owned(),
                );
            }
        }
        _ => {}
    }
    if settings.rules.is_none() && matches!(area.answer, Answer::App(_) | Answer::Files) && site.area.number == area.number {
        all.push(
            "the firewall is off here, so attacks reach the application unseen. If it refuses something that it should not, take out that one \
             rule for that one path, and write: rules on"
                .to_owned(),
        );
    } else if settings.watch && site.area.number == area.number {
        all.push(
            "the firewall only watches here: it writes down what it would refuse, and lets it through. Once the log shows no request of a real \
             visitor, write: rules on"
                .to_owned(),
        );
    }
    all
}

/// Looks for files that belong to somewhere else.
fn folder(site: &Site, area: &Area, base: &Path, seen: &mut HashSet<PathBuf>) -> Vec<String> {
    let settings = &area.settings;
    let root = settings.root.as_ref().filter(|root| !root.is_file && area.answer == Answer::Files && settings.drive.is_none());
    let Some(folder) = root.and_then(|root| root.root.as_fixed()).map(|folder| base.join(folder)) else { return Vec::new() };
    if settings.is_asked() || !seen.insert(folder.clone()) {
        return Vec::new();
    }
    let (mut left, mut scripts) = (Vec::new(), false);
    look(&folder, DEEPEST, &mut 0, &mut |path| {
        let name = path.as_os_str().as_encoded_bytes();
        if is_script(name) {
            scripts = true;
        } else if is_leftover(name) {
            left.push(path.strip_prefix(&folder).unwrap_or(path).display().to_string());
        }
    });
    let mut all = Vec::new();
    if !left.is_empty() {
        left.sort_unstable();
        let more = left.len().saturating_sub(NAMED);
        let more = if more > 0 { format!(" and {more} more") } else { String::new() };
        left.truncate(NAMED);
        let then = match settings.guard {
            Guard::On => "Visitors get 404 for them. Move them to another folder, or send them all the same with: guard-files off",
            _ => "Visitors can get them. Move them to another folder",
        };
        all.push(format!(
            "{} holds what looks like backups, keys or copies of a database: {}{more}. {then}",
            folder.display(),
            left.join(", ")
        ));
    }
    let has_php = || site.areas().iter().any(|area| matches!(&area.answer, Answer::App(app) if app.fcgi().is_some()));
    if scripts && settings.guard == Guard::On && !has_php() {
        all.push(format!(
            "{} holds PHP scripts, and no line says who runs them, so visitors get 404 for them. Add this to the site: php /run/php/php-fpm.sock",
            folder.display()
        ));
    }
    all
}

fn look(folder: &Path, deep: usize, count: &mut usize, each: &mut dyn FnMut(&Path)) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        *count += 1;
        // Names with a dot in front are never sent.
        if *count > MOST_NAMES || entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        match entry.file_type() {
            Ok(kind) if kind.is_dir() && deep > 1 => look(&entry.path(), deep - 1, count, each),
            Ok(kind) if !kind.is_dir() => each(&entry.path()),
            _ => {}
        }
    }
}

/// Sites that ask for a password where everybody on the way can read it.
fn open_passwords(config: &Config) -> Vec<(At, String)> {
    let is_far = |address: &config::model::Address| match address {
        config::model::Address::Ip(ip, _) => !ip.to_canonical().is_loopback(),
        config::model::Address::Name(name, _) => name != "localhost",
        config::model::Address::Unix(_) => false,
    };
    // Another server in front may have taken TLS away.
    let plain = config.listeners.iter().filter(|listener| !listener.tls && !listener.proxy && is_far(&listener.address));
    let reached: HashSet<usize> = plain.flat_map(|listener| listener.hosts.all()).map(|target| target.site).collect();
    let mut all = Vec::new();
    for site in reached.into_iter().map(|number| &config.sites[number]) {
        let Some(name) = site.names.iter().find_map(|name| name.strip_prefix("http://")).filter(|name| is_public(name)) else { continue };
        let asks = |area: &&&std::sync::Arc<Area>| area.settings.login.is_some() && area.settings.trust.is_empty();
        if let Some(area) = site.areas().iter().find(asks) {
            let text = match site.names.iter().any(|name| !name.contains("://")) {
                true => format!("Take out \"http://{name}\": visitors who come that way are then sent to https://"),
                false => format!("Write \"{name}\" without http://, and jetgate gets a certificate by itself"),
            };
            all.push((
                area.at,
                format!("names and passwords cross the network readable here, because this site answers over http://. {text}"),
            ));
        }
    }
    all
}

/// Whether a certificate can be had for this name.
fn is_public(name: &str) -> bool {
    let bare = name.split([':', '/']).next().unwrap_or_default();
    let ending = bare.rsplit('.').next().unwrap_or_default();
    bare.contains('.')
        && bare.parse::<std::net::IpAddr>().is_err()
        && !["localhost", "local", "internal", "lan", "home", "test"].contains(&ending)
}

/// Passwords whose hashes are so quick to make that whoever has the file finds most of them.
pub fn weak(path: &Path, text: &[u8]) -> Option<String> {
    let is_weak = |hash: &str| {
        let cost = hash.strip_prefix("$2").and_then(|rest| rest.get(2..4)).and_then(|cost| cost.parse::<u32>().ok());
        ["{SHA}", "{SSHA}", "$apr1$", "$1$"].iter().any(|start| hash.starts_with(start)) || cost.is_some_and(|cost| cost < 8)
    };
    let text = String::from_utf8_lossy(text);
    let names: Vec<_> = text.lines().filter_map(|line| line.trim().split_once(':').filter(|(_, hash)| is_weak(hash))).collect();
    let ((name, _), file) = (names.first()?, path.display());
    Some(format!(
        "{file}: whoever gets hold of this file finds {} of its passwords quickly, because their hashes are of an old kind, that of {name:?} \
         among them. Make a new one for each with: htpasswd -B {file} {name:?}",
        names.len()
    ))
}

/// The folder in which the server keeps what it needs after a restart, if somebody else can change what lies there.
pub fn state(folder: &Path) -> Option<String> {
    let about = fs::metadata(folder).ok()?;
    let (user, place) = (about.uid(), folder.display());
    let what = "the keys and certificates of this server";
    if user != 0 && !rights::is_own(user) {
        let (name, own) = (rights::user_name(user), rights::own_name());
        return Some(format!("{place} belongs to the user {name}, who can replace {what} there. Change that with: chown -R {own} {place}"));
    }
    let is_open = about.permissions().mode() & 0o002 != 0;
    is_open.then(|| format!("every user of this machine can replace {what} in {place}. Close it with: chmod o-w {place}"))
}

/// Files that other users of this machine may read or change.
fn files(config: &Config, base: &Path, sources: &[PathBuf]) -> Vec<String> {
    let mut secret = BTreeMap::new();
    for site in &config.sites {
        if let Certificate::Files(pairs) = &site.tls.certificate {
            pairs.iter().for_each(|pair| _ = secret.insert(base.join(&pair.key), "600"));
        }
    }
    for (_, area) in setup::blocks(config) {
        if let Some(Users::File(file)) = area.settings.login.as_ref().map(|login| &login.users) {
            secret.insert(base.join(file), "640");
        }
    }
    let judge = |(path, right): (&PathBuf, &&str)| {
        let mode = fs::metadata(path).ok()?.permissions().mode();
        let (what, path) = (if mode & 0o002 != 0 { "change" } else { "read" }, path.display());
        (mode & 0o006 != 0).then(|| format!("every user of this machine can {what} {path}. Close it with: chmod {right} {path}"))
    };
    let is_open = |path: &&PathBuf| fs::metadata(path).is_ok_and(|about| about.permissions().mode() & 0o002 != 0);
    let change = |path: &PathBuf| {
        let path = path.display();
        format!("every user of this machine can change {path}, and with it what this server does. Close it with: chmod o-w {path}")
    };
    secret.iter().filter_map(judge).chain(sources.iter().filter(is_open).map(change)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_left_behind_is_known_by_its_name() {
        let left = "dump.sql a/dump.SQL.gz site.sqlite index.php~ index.html.bak wp-config.php.bak wp-config.txt wp-config-old id_rsa x/id_ed25519 \
                    server.key fullchain.pem a.p12 jetgate.conf config.php.txt index.php.zip x.old .bak";
        let good = "index.html sql bold a.bakery shop.css id_rsa.pub key.js photo.jpg release.zip a.tar.gz wp-config.php index.php readme.txt \
                    x.old/ old/a.html conference.html";
        left.split_whitespace().for_each(|name| assert!(is_leftover(name.as_bytes()), "{name}"));
        good.split_whitespace().for_each(|name| assert!(!is_leftover(name.as_bytes()), "{name}"));
    }

    #[test]
    fn scripts_and_folders_for_uploads_are_known() {
        ["a.php", "/x/B.PHP", "/a.phtml"].iter().for_each(|path| assert!(is_script(path.as_bytes()), "{path}"));
        ["/.php.html", "/php", "/a.php/"].iter().for_each(|path| assert!(!is_script(path.as_bytes()), "{path}"));
        ["/wp-content/uploads/2026/a.php", "/Upload/a.php", "/sites/default/files/a.php"]
            .iter()
            .for_each(|path| assert!(is_uploaded(path.as_bytes()), "{path}"));
        ["/uploads.php", "/upload", "/reuploads/a.php", "/sites/files/a.php", "/sites/default/files.php"]
            .iter()
            .for_each(|path| assert!(!is_uploaded(path.as_bytes()), "{path}"));
    }
}
