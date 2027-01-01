//! The newest OWASP Core Rule Set: found, fetched, checked, unpacked and tried out. What its project has not signed never reaches the disk.
#![forbid(unsafe_code)]

mod archive;
mod key;
mod signature;
pub mod state;
mod trial;
pub mod update;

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

/// Bytes of a release as it is fetched, and of its signature.
const MOST: usize = 10 << 20;
const MOST_SIGNATURE: usize = 64 << 10;
/// The file that the firewall loads. It is ours, and leads to all the others.
const START: &str = "jetgate.conf";

/// A version of the rules, such as 4.32.0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version([u16; 3]);

impl Version {
    /// The version of the rules that this file leads to, which can also be `source::built_in()`.
    pub fn of(start: &Path) -> Option<Self> {
        let text = source::read(&start.with_file_name("crs-setup.conf.example")).ok()?;
        String::from_utf8_lossy(&text).lines().find_map(|line| line.strip_prefix("# OWASP CRS ver."))?.trim().parse().ok()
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

/// Where new rules come from, and who has to sign them.
pub struct Source {
    /// The address of the releases, without a slash at the end.
    pub releases: String,
    pub key: Key,
}

impl Default for Source {
    /// The project itself.
    fn default() -> Self {
        Self { releases: "https://github.com/coreruleset/coreruleset/releases".to_owned(), key: Key::of_the_project() }
    }
}

impl Source {
    /// The newest release, if it is newer than the version in use. A new major version is not taken: it may need other settings.
    pub fn newest(&self, client: &Client, used: Version) -> Result<Option<Version>, String> {
        let releases = &self.releases;
        let address = client.leads_to(&format!("{releases}/latest"))?;
        let version: Version = address.rsplit_once("/v").map_or("", |(_, version)| version).parse()?;
        // Whoever answers for the project could hold a server at rules with a known gap.
        if version.0[0] == used.0[0] && version < used {
            return Err(format!("{releases}/latest names {version} as the newest version, which is older than {used}."));
        }
        Ok(Some(version).filter(|version| version.0[0] == used.0[0] && *version > used))
    }

    /// Fetches a release. Without the right signature it is refused.
    pub fn fetch(&self, client: &Client, version: Version) -> Result<Rules, String> {
        let address = format!("{}/download/v{version}/coreruleset-{version}-minimal.tar.gz", self.releases);
        let packed = client.download(&address, MOST)?;
        let signature = client.download(&format!("{address}.asc"), MOST_SIGNATURE);
        let signature = signature.map_err(|error| format!("The rules have no signature. {error}"))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs());
        self.key.check(&packed, &String::from_utf8_lossy(&signature), now)?;
        // The name of the folder is signed as well, so nobody can pass off an old release as a new one.
        Ok(Rules(archive::unpack(&packed, &format!("coreruleset-{version}"))?))
    }
}

/// The files of a release, by their names in its folder.
pub struct Rules(Vec<(String, Vec<u8>)>);

impl Rules {
    /// Makes a folder of them that is not there yet, and gives back the file in it that the firewall loads. The firewall has loaded
    /// it once by then. If it cannot, there is no folder, and it says why.
    pub fn store(&self, folder: &Path) -> Result<PathBuf, Vec<String>> {
        let mut new = folder.as_os_str().to_owned();
        new.push(".new");
        let new = PathBuf::from(new);
        let failed = |error: io::Error| vec![format!("The rules cannot be written to {}: {error}.", folder.display())];
        // The signature says who has made them. Rules that start programs or read other files are refused all the same.
        let load = || program::load_foreign(&new.join(START)).map_err(|errors| errors.iter().map(ToString::to_string).collect());
        let stored = self
            .write(&new)
            .map_err(failed)
            .and_then(|()| load())
            .and_then(|_| fs::rename(&new, folder).and_then(|()| sync(folder.parent().unwrap_or(folder))).map_err(failed));
        if stored.is_err() {
            let _ = fs::remove_dir_all(&new);
        }
        stored.map(|()| folder.join(START))
    }

    fn write(&self, folder: &Path) -> io::Result<()> {
        // What an earlier try has left behind.
        if folder.exists() {
            fs::remove_dir_all(folder)?;
        }
        fs::create_dir_all(folder.join("rules"))?;
        let start = (START.to_owned(), source::read(&source::built_in())?);
        for (name, text) in self.0.iter().chain([&start]) {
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
