//! The newest rules of the firewall: found, fetched, checked, unpacked and tried out. What their project has not signed never reaches the disk.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod archive;
mod key;
pub mod own;
mod signature;
pub mod state;
mod trial;
pub mod update;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use certificates::Client;
use firewall::{program, source};
use std::{
    fmt,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    str::FromStr,
    time::{SystemTime, UNIX_EPOCH},
};

pub use signature::Key;

use state::DAY;

/// Bytes of a release as it is fetched, and of its signature.
const MOST: usize = 10 << 20;
const MOST_SIGNATURE: usize = 64 << 10;

/// The rules that a server renews by itself.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Set {
    #[default]
    Owasp,
    /// Those of the engine, with its model.
    Engine,
}

impl Set {
    pub const ALL: [Self; 2] = [Self::Owasp, Self::Engine];

    /// How messages call them.
    pub fn name(self) -> &'static str {
        match self {
            Self::Owasp => "OWASP rules",
            Self::Engine => "engine rules",
        }
    }

    /// How scripts call them.
    pub fn word(self) -> &'static str {
        match self {
            Self::Owasp => "owasp",
            Self::Engine => "engine",
        }
    }

    /// The folder with the versions that were fetched, among the files that the server keeps.
    pub fn folder(self) -> &'static str {
        match self {
            Self::Owasp => "rules",
            Self::Engine => "engine",
        }
    }

    /// Who is asked for newer ones.
    pub fn host(self) -> &'static str {
        match self {
            Self::Owasp => "github.com",
            Self::Engine => "jetgate.io",
        }
    }

    /// So many seconds lie between two questions. The answer of our own server is a line.
    pub fn pause(self) -> u64 {
        match self {
            Self::Owasp => DAY,
            Self::Engine => 15 * 60,
        }
    }

    /// The file that the firewall loads. It is ours, and leads to all the others.
    fn start(self) -> &'static str {
        match self {
            Self::Owasp => source::OWASP,
            Self::Engine => source::ENGINE,
        }
    }

    /// The same file in the program.
    pub fn built_in(self) -> PathBuf {
        match self {
            Self::Owasp => source::owasp(),
            Self::Engine => source::engine(),
        }
    }

    /// The version of the rules in the program.
    pub fn in_program(self) -> Option<Version> {
        Version::of(&self.built_in())
    }

    /// The file that the firewall loads for a version. No version stands for the rules in the program.
    pub fn file(self, folder: &Path, version: Option<Version>) -> PathBuf {
        version.map_or_else(|| self.built_in(), |version| folder.join(version.to_string()).join(self.start()))
    }
}

/// A version of the rules, such as 4.32.0. Of the engine, the first number tells what the program has to know: it only takes those with its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u16; 3]);

impl Version {
    /// The version of the rules that this file leads to, which can also be one in the program.
    pub fn of(start: &Path) -> Option<Self> {
        Self::line(start)?.split(' ').next()?.parse().ok()
    }

    /// Whether these rules close a hole that is used already, so that their trial is a short one.
    pub(crate) fn is_urgent(start: &Path) -> bool {
        start.ends_with(source::ENGINE) && Self::line(start).is_some_and(|line| line.ends_with(" urgent"))
    }

    /// What the rules say about their version.
    fn line(start: &Path) -> Option<String> {
        let (file, word) = if start.ends_with(source::ENGINE) {
            (start.to_owned(), "# jetgate engine ver.")
        } else {
            (start.with_file_name("crs-setup.conf.example"), "# OWASP CRS ver.")
        };
        let text = source::read(&file).ok()?;
        String::from_utf8_lossy(&text).lines().find_map(|line| line.strip_prefix(word)).map(|line| line.trim().to_owned())
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let numbers: Result<Vec<u16>, _> = text.split('.').map(str::parse).collect();
        let numbers = numbers.ok().and_then(|numbers| numbers.try_into().ok());
        numbers.map(Self).ok_or_else(|| format!("{text:?} is no version of the rules, such as 4.32.0."))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        let [major, minor, patch] = self.0;
        write!(out, "{major}.{minor}.{patch}")
    }
}

/// Where new rules come from, and who has to sign them. The addresses have no slash at the end.
pub enum Source {
    /// The releases of a project on GitHub.
    Owasp { releases: String, key: Key },
    /// Our own server. For each first number of a version it has a folder with the archives, their signatures, and a file for each group of
    /// servers, such as `newest-3`, which holds a version. So a new one never reaches all servers at once.
    Engine { folder: String, keys: own::Keys, group: u8 },
}

impl Source {
    /// The project itself.
    pub fn of(set: Set) -> Self {
        match set {
            Set::Owasp => {
                Self::Owasp { releases: "https://github.com/coreruleset/coreruleset/releases".to_owned(), key: Key::of_the_project() }
            }
            Set::Engine => {
                let mut random = [0];
                // Without a random number it is the group that waits the longest.
                let group = SystemRandom::new().fill(&mut random).map_or(own::GROUPS - 1, |()| random[0] % own::GROUPS);
                Self::Engine { folder: "https://jetgate.io/engine".to_owned(), keys: own::Keys::of_the_project(), group }
            }
        }
    }

    /// The newest release, if it is newer than the version in use. A new major version is not taken: it may need other settings, or another program.
    pub fn newest(&self, client: &Client, used: Version) -> Result<Option<Version>, String> {
        let version: Version = match self {
            Self::Owasp { releases, .. } => {
                let address = client.leads_to(&format!("{releases}/latest"))?;
                let version: Version = address.rsplit_once("/v").map_or("", |(_, version)| version).parse()?;
                // Whoever answers for the project could hold a server at rules with a known gap. A server of ours may ask as another group after a
                // restart, so there an older one is all right.
                if version.0[0] == used.0[0] && version < used {
                    return Err(format!("{releases}/latest names {version} as the newest version, which is older than {used}."));
                }
                version
            }
            Self::Engine { folder, group, .. } => {
                let text = client.download(&format!("{folder}/{}/newest-{group}", used.0[0]), MOST_SIGNATURE)?;
                String::from_utf8_lossy(&text).trim_end().parse()?
            }
        };
        Ok(Some(version).filter(|version| version.0[0] == used.0[0] && *version > used))
    }

    /// Fetches a release. Without the right signature it is refused.
    pub fn fetch(&self, client: &Client, version: Version) -> Result<Rules, String> {
        let (address, ending) = match self {
            Self::Owasp { releases, .. } => (format!("{releases}/download/v{version}/coreruleset-{version}-minimal.tar.gz"), "asc"),
            Self::Engine { folder, .. } => (format!("{folder}/{}/jetgate-engine-{version}.tar.gz", version.0[0]), "sig"),
        };
        let packed = client.download(&address, MOST)?;
        let signature = client.download(&format!("{address}.{ending}"), MOST_SIGNATURE);
        let signature = signature.map_err(|error| format!("The rules have no signature. {error}"))?;
        // The name of the folder is signed as well, so nobody can pass off an old release as a new one.
        match self {
            Self::Owasp { key, .. } => {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs());
                key.check(&packed, &String::from_utf8_lossy(&signature), now)?;
                Ok(Rules(Set::Owasp, archive::unpack(&packed, &format!("coreruleset-{version}"), &["crs-setup.conf.example", "LICENSE"])?))
            }
            Self::Engine { keys, .. } => {
                keys.check(&packed, &signature)?;
                Ok(Rules(Set::Engine, archive::unpack(&packed, &format!("jetgate-engine-{version}"), &own::FILES)?))
            }
        }
    }
}

/// The files of a release, by their names in its folder.
pub struct Rules(Set, Vec<(String, Vec<u8>)>);

impl Rules {
    /// Makes a folder of them that is not there yet, and gives back the file in it that the firewall loads. The firewall has loaded
    /// it once by then. If it cannot, there is no folder, and it says why.
    pub fn store(&self, folder: &Path) -> Result<PathBuf, Vec<String>> {
        let mut new = folder.as_os_str().to_owned();
        new.push(".new");
        let new = PathBuf::from(new);
        let failed = |error: io::Error| vec![format!("The rules cannot be written to {}: {error}.", folder.display())];
        let start = new.join(self.0.start());
        // The signature says who has made them. Rules of the OWASP project that start programs or read other files are refused all the same.
        let load = || {
            let program = if self.0 == Set::Owasp { program::load_foreign(&start) } else { program::load(&start) };
            program.map_err(|errors| errors.iter().map(ToString::to_string).collect())
        };
        let stored = self
            .write(&new)
            .map_err(failed)
            .and_then(|()| load())
            .and_then(|_| fs::rename(&new, folder).and_then(|()| sync(folder.parent().unwrap_or(folder))).map_err(failed));
        if stored.is_err() {
            let _ = fs::remove_dir_all(&new);
        }
        stored.map(|()| folder.join(self.0.start()))
    }

    fn write(&self, folder: &Path) -> io::Result<()> {
        // What an earlier try has left behind.
        if folder.exists() {
            fs::remove_dir_all(folder)?;
        }
        fs::create_dir_all(folder.join("rules"))?;
        // The releases of the OWASP project do not have this file.
        let start = (self.0.start().to_owned(), source::read(&self.0.built_in())?);
        let start = (self.0 == Set::Owasp).then_some(&start);
        for (name, text) in self.1.iter().chain(start) {
            let mut file = File::create(folder.join(name))?;
            file.write_all(text)?;
            file.sync_all()?;
        }
        sync(&folder.join("rules"))?;
        sync(folder)
    }
}

/// Makes sure that the names in a folder survive a power cut.
fn sync(folder: &Path) -> io::Result<()> {
    File::open(folder)?.sync_all()
}
