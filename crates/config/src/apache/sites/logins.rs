//! Names and passwords: `AuthType` with its lines, and who may log in.
use super::{
    At, Line, Sites, last, make,
    sections::{Ask, Who},
    word,
};
use plain::named;
use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
};

/// The lines that say how somebody logs in. Each of them is inherited by itself.
pub(super) const NAMES: &str = " authtype authname authuserfile authgroupfile authbasicprovider ";

/// What our lines cannot say, and what to write instead.
pub(super) const MIXED: &str = "mixes logins with addresses or variables in a way that this version cannot write";
pub(super) const UNMIXED: &str =
    "Put the addresses and the login into one <RequireAll> if both have to be right, or into one <RequireAny> if one of them is enough";

/// Those lines as they hold for some addresses.
pub(super) type How<'a> = BTreeMap<&'a str, &'a Line>;

#[derive(Clone, PartialEq)]
pub(super) enum Name {
    User(String),
    /// With the place of its line, because the file with the groups may be named in another section.
    Group(String, At),
}

/// Somebody has to log in.
#[derive(Clone, PartialEq)]
pub(super) struct Login {
    /// The only ones who get in. Without a list it is everybody in the file.
    pub(super) names: Option<Vec<Name>>,
    /// The right address is enough as well.
    is_instead: bool,
    /// The methods that need it, if there are others.
    pub(super) methods: Option<Ask>,
    at: At,
}

impl Login {
    /// `Require valid-user`, `Require user a b` or `Require group g`.
    pub(super) fn new(at: At, what: &str, names: &[&str]) -> Self {
        let name = |name: &&str| if what == "user" { Name::User((*name).to_owned()) } else { Name::Group((*name).to_owned(), at) };
        Self { names: (what != "valid-user").then(|| names.iter().map(name).collect()), is_instead: false, methods: None, at }
    }

    fn or(self, other: Self) -> Self {
        let names = self.names.zip(other.names).map(|(one, two)| [one, two].concat());
        Self { names, is_instead: false, methods: None, at: self.at }
    }

    /// Two lists have to be the same: who is in a group is only known later.
    fn and(self, other: Self) -> Option<Self> {
        if self.methods != other.methods {
            return None;
        }
        match (&self.names, &other.names) {
            (None, _) => Some(other),
            (_, None) => Some(self),
            (one, two) => (one == two).then_some(self),
        }
    }
}

impl Who {
    pub(super) fn mixed() -> Self {
        let mut who = Self::nobody();
        who.is_mixed = true;
        who
    }

    fn with(mut self, login: Login, is_instead: bool) -> Self {
        self.login = Some(Login { is_instead, ..login });
        self
    }

    /// Whether one is enough, the right address or a login.
    pub(super) fn is_either(&self) -> bool {
        self.login.as_ref().is_some_and(|login| login.is_instead)
    }

    /// The addresses and the login, if one of them is enough.
    fn split(mut self) -> Option<(Self, Option<Login>)> {
        let Some(login) = self.login.take() else { return Some((self, None)) };
        if login.is_instead {
            return Some((self, Some(login)));
        }
        (self == Self::default()).then(|| (Self::nobody(), Some(login)))
    }

    /// Those that one of the two lets in, where somebody may log in.
    pub(super) fn or_login(self, other: Self) -> Self {
        let everybody = Self::default();
        if self == everybody || other == everybody {
            return everybody;
        }
        if [&self, &other].into_iter().filter_map(|who| who.login.as_ref()).any(|login| login.methods.is_some()) {
            return Self::mixed();
        }
        let (Some((one, login)), Some((two, other))) = (self.split(), other.split()) else { return Self::mixed() };
        let who = one.or(two);
        let login = match (login, other) {
            (Some(one), Some(two)) => one.or(two),
            (Some(login), None) | (None, Some(login)) => login,
            (None, None) => return who,
        };
        match who {
            who if who == Self::default() => who,
            who if who.is_nobody() => Self::default().with(login, false),
            who if who.has_conditions() => Self::mixed(),
            who => who.with(login, true),
        }
    }

    /// Those that both let in, where somebody has to log in.
    pub(super) fn and_login(mut self, mut other: Self) -> Self {
        if self == Self::default() || other == Self::default() {
            return if self == Self::default() { other } else { self };
        }
        if self.is_either() || other.is_either() {
            return Self::mixed();
        }
        let login = match (self.login.take(), other.login.take()) {
            (Some(one), Some(two)) => one.and(two),
            (one, two) => one.or(two),
        };
        login.map_or_else(Self::mixed, |login| self.and(other).with(login, false))
    }
}

/// Whether a line has this one word.
pub(super) fn is(line: &Line, value: &str) -> bool {
    matches!(&line.words[..], [_, one] if one.text.eq_ignore_ascii_case(value))
}

impl<'a> Sites<'a> {
    /// Our line for a login. Where nobody could check one, nobody gets in.
    pub(super) fn login(&mut self, login: &Login, how: &How<'a>, from: &Line) -> Line {
        match self.login_words(login, how) {
            Some(words) => make(from, "login", words),
            None => make(from, "deny", vec![word(&from.words[0], "all")]),
        }
    }

    fn login_words(&mut self, login: &Login, how: &How<'a>) -> Option<Vec<super::Word>> {
        let Some(kind) = how.get("authtype").copied().filter(|line| !is(line, "none")) else {
            let text = "somebody has to log in here, but no line AuthType says how, and then Apache lets in nobody".to_owned();
            return self.no(login.at, text, "Write beside it: AuthType Basic, AuthName \"Staff\" and AuthUserFile /etc/apache2/users");
        };
        if !is(kind, "basic") {
            let text = format!("\"{}\" is another way to log in, and jetgate only asks with Basic", self.shown(kind));
            return self.no(kind.at(), text, "Write AuthType Basic, and make a new file for it with: htpasswd -c /etc/apache2/users alice");
        }
        if let Some(line) = how.get("authbasicprovider").copied().filter(|line| !is(line, "file")) {
            let text = format!("\"{}\" does not take the passwords from a file, and jetgate only does that", self.shown(line));
            return self.no(line.at(), text, "Write AuthBasicProvider file, and make the file with: htpasswd -c /etc/apache2/users alice");
        }
        let Some(line) = how.get("authuserfile").copied() else {
            let text = "somebody has to log in here, but no line AuthUserFile names the file with the passwords".to_owned();
            return self.no(login.at, text, "Write it beside AuthType, such as: AuthUserFile /etc/apache2/users");
        };
        let file = self.file_of(line)?;
        if !self.named(line, || named::is_file(&file)) {
            let (at, text) = (line.at(), format!("there is no file {}", file.display()));
            let fix = format!("Make it with: htpasswd -c {} alice", file.display());
            // Lines of a file `.htaccess` go by the rules for such files.
            if self.sources.access.contains(&at.file) {
                return self.no(at, text, &fix);
            }
            // The file may belong to the owner of one site, who shall keep nobody else from starting. The login stays, and nobody passes it
            // until the file is there.
            let text = format!("{text}, so nobody can log in here. {fix}");
            self.sources.close(at, &text);
            self.once(at, text, None);
        }
        let place = &line.words[1];
        let mut words = vec![word(place, file.display().to_string())];
        words.extend(how.get("authname").and_then(|line| line.words.get(1)).cloned());
        if let Some(names) = &login.names {
            let mut all = Vec::new();
            for name in names {
                match name {
                    Name::User(name) => all.push(name.clone()),
                    Name::Group(group, at) => all.extend(self.members(group, *at, how)?),
                }
            }
            let mut known = HashSet::new();
            words.push(word(place, "for"));
            words.extend(all.iter().filter(|name| known.insert(*name)).map(|name| word(place, name.as_str())));
        }
        Some(words)
    }

    /// Who is in a group. It may have several lines in its file.
    fn members(&mut self, group: &str, at: At, how: &How<'a>) -> Option<Vec<String>> {
        let Some(line) = how.get("authgroupfile").copied() else {
            let text = format!("no line AuthGroupFile names the file that says who is in the group {group}");
            return self.no(at, text, "Write it beside AuthUserFile, such as: AuthGroupFile /etc/apache2/groups");
        };
        let file = self.file_of(line)?;
        let text = match self.named(line, || named::read_to_string(&file)) {
            // A line goes on after a backslash at its end.
            Ok(text) => text.replace("\\\n", ""),
            Err(error) => {
                let text = format!("{} cannot be read: {error}", file.display());
                return self.no(line.at(), text, "Write a line into it for each group, such as: admins: alice bob");
            }
        };
        let lines = text.lines().filter_map(|line| line.trim().split_once(':')).filter(|(name, _)| *name == group);
        let names: Vec<_> = lines.flat_map(|(_, names)| names.split_whitespace()).map(str::to_owned).collect();
        if names.is_empty() || names.iter().any(|name| name.contains(['"', '\''])) {
            let text = format!("{} has no names for the group {group} that can be read", file.display());
            return self.no(at, text, &format!("Write a line into it such as: {group}: alice bob"));
        }
        Some(names)
    }

    /// Does something with the file that this line names. It may be a line of a site, and not one of the server.
    fn named<T>(&self, line: &Line, what: impl FnOnce() -> T) -> T {
        if self.sources.access.contains(&line.at().file) { named::of_site(what) } else { what() }
    }

    /// The whole path of a file, or nothing after a problem. Many sections may go by the same line, and it is said once.
    fn file_of(&mut self, line: &Line) -> Option<PathBuf> {
        let name = line.words.get(1)?;
        let is_whole = name.text.starts_with('/') || last(self.main, "serverroot").is_some();
        if !is_whole && !self.is_new(&format!("{:?} folder", name.at)) {
            return None;
        }
        let file = PathBuf::from(&self.path(name).text);
        is_whole.then_some(file)
    }

    fn no<T>(&mut self, at: At, text: String, fix: &str) -> Option<T> {
        self.once(at, text, Some(fix));
        None
    }
}
