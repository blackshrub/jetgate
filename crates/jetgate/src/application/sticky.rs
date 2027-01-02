//! Visitors who stay with the application that answered them first. A cookie says which one it was, as a hash that only this server and
//! the others of its cluster can make, so nobody learns an address from it or can try whether a guess is right.
use super::{Busy, Group, Member, Tried, group_of};
use crate::{
    certificates, clock,
    http::{Names, Response},
    known::Known,
    say, signin,
};
use aws_lc_rs::{hmac, rand};
use config::model::{App, Config};
use std::{
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::{self, ErrorKind, Write as _},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process,
    rc::Rc,
    sync::OnceLock,
    time::Duration,
};

const FILE: &str = "sticky.key";
type Secret = [u8; 32];

pub struct Sticky {
    /// Of the cookie.
    name: String,
    time: Option<Duration>,
    /// What the cookie says for each member.
    values: Vec<String>,
}

/// The key of a server without a cluster. All workers have the same, and it is in a file, so the next start has it too.
fn own_key() -> &'static hmac::Key {
    static KEY: OnceLock<hmac::Key> = OnceLock::new();
    KEY.get_or_init(|| {
        let path = certificates::state().join(FILE);
        let secret = kept(&path).unwrap_or_else(|e| {
            say::warning!(
                "After the next start, visitors of a group with \"sticky\" may get another application, because the key for their cookies \
                 cannot be kept in {}: {e}. Start jetgate as root, or with JETGATE_STATE=FOLDER for a folder of its own.",
                path.display()
            );
            random()
        });
        hmac::Key::new(hmac::HMAC_SHA256, &secret)
    })
}

/// Makes that key if a group needs it, as long as somebody may write the file. The workers may not.
pub fn prepare(config: &Config) {
    if config.cluster.is_none() && config.groups.iter().any(|group| group.sticky.is_some()) {
        own_key();
    }
}

fn random() -> Secret {
    let mut secret = Secret::default();
    // It fails only on a system that has no random numbers at all, and TLS does not start there either.
    rand::fill(&mut secret).expect("the system gives random numbers");
    secret
}

/// The key in this file. If there is none yet, a new one is put there.
fn kept(path: &Path) -> io::Result<Secret> {
    let read = || {
        let wrong = "there is something else in it. Take the file away, and there will be a new one";
        Secret::try_from(fs::read(path)?).map_err(|_| io::Error::new(ErrorKind::InvalidData, wrong))
    };
    match read() {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        done => return done,
    }
    path.parent().map_or(Ok(()), fs::create_dir_all)?;
    // Nobody ever sees half a key, and of two servers that start together, one makes it for both.
    let new = path.with_extension(format!("new-{}", process::id()));
    let _ = fs::remove_file(&new);
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    let made = file.write_all(&random()).and_then(|()| file.sync_all()).and_then(|()| fs::hard_link(&new, path));
    let _ = fs::remove_file(&new);
    made.or_else(|e| if e.kind() == ErrorKind::AlreadyExists { Ok(()) } else { Err(e) })?;
    read()
}

impl Sticky {
    /// `shared` is the key of the cluster, with which every server of it has the same cookie for an address.
    pub(super) fn new(name: &str, time: Option<Duration>, members: &[Rc<Member>], shared: Option<&hmac::Key>) -> Self {
        let key = match shared {
            Some(key) => key,
            None => own_key(),
        };
        let value = |member: &Rc<Member>| {
            let tag = hmac::sign(key, member.name.as_bytes());
            tag.as_ref()[..8].iter().fold(String::new(), |mut value, byte| {
                let _ = write!(value, "{byte:02x}");
                value
            })
        };
        Self { name: name.to_owned(), time, values: members.iter().map(value).collect() }
    }
}

impl Group {
    /// The one that has answered this visitor before.
    pub fn own(&self, known: &Known) -> Option<usize> {
        let sticky = self.sticky.as_ref()?;
        let value = known.cookie(&sticky.name)?;
        sticky.values.iter().position(|own| own.as_bytes() == value)
    }

    /// Whether it still answers its own visitors. One that is paused does, until they are done or somebody ends that.
    pub(super) fn answers_its_own(&self, own: usize, tried: &Tried) -> bool {
        let member = &self.members[own];
        !member.is_down && !member.health.is_ended() && !tried.contains(own) && member.health.is_open(clock::now())
    }

    /// Its own one, if that has room.
    pub(super) fn take(&self, own: usize) -> Option<(usize, Busy)> {
        let member = &self.members[own];
        let busy = Busy::new(member)?;
        member.health.takes(clock::now(), member.pause).then_some((own, busy))
    }

    /// The line that lets a visitor stay with this member. Empty if nothing is to be said: they have the cookie, or it names one that
    /// only has no room at the moment, and they come back to it.
    pub fn cookie(&self, known: &Known, own: Option<usize>, number: usize, tried: &Tried) -> Vec<u8> {
        let Some(Sticky { name, time, values }) = &self.sticky else { return Vec::new() };
        if own.is_some_and(|own| values[own] == values[number] || self.answers_its_own(own, tried)) {
            return Vec::new();
        }
        let mut line = format!("set-cookie: {name}={}; Path=/; HttpOnly; SameSite=Lax", values[number]);
        if let Some(time) = time {
            let _ = write!(line, "; Max-Age={}", time.as_secs());
        }
        line.push_str(if known.is_secure() { "; Secure\r\n" } else { "\r\n" });
        line.into_bytes()
    }
}

/// What an application gets as `cookie` in place of the visitor's own line. The cookie of this server is not in it, because nobody else
/// can use it. Nothing if the line goes on as it came.
pub fn cookies_for(known: &Known, app: &App, replaced: &Names) -> Option<Vec<u8>> {
    let name = &group_of(known, app)?.sticky.as_ref()?.name;
    if replaced.has(b"cookie") {
        return None;
    }
    known.cookie(name)?;
    let is_ours = |pair: &&[u8]| pair.strip_prefix(name.as_bytes()).is_some_and(|rest| rest.starts_with(b"="));
    let pairs = known.header(b"cookie").flat_map(|line| line.split(|&c| c == b';')).map(<[u8]>::trim_ascii);
    let others: Vec<&[u8]> = pairs.filter(|pair| !pair.is_empty() && !is_ours(pair) && !signin::is_own(pair)).collect();
    Some(others.join(&b"; "[..]))
}

/// Whether a cache on the way may give this answer to others.
pub fn is_shared(r: &Response) -> bool {
    let is_so = |word: &[u8]| {
        let word = word.trim_ascii();
        word.eq_ignore_ascii_case(b"public") || word.get(..9).is_some_and(|start| start.eq_ignore_ascii_case(b"s-maxage="))
    };
    r.header(b"cache-control").is_some_and(|how| how.split(|&c| c == b',').any(is_so))
}
