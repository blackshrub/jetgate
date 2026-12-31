//! Which version of the rules is in use, which one was before it, and since when the new one is on trial.
use crate::{Set, Version, sync};
use std::{
    fmt,
    fs::{self, File},
    io::{self, ErrorKind, Write},
    path::Path,
    str::FromStr,
};

/// Beside this file there is a folder for each version, made by `Rules::store`.
const FILE: &str = "state";
/// In seconds.
pub(crate) const DAY: u64 = 24 * 60 * 60;
/// New rules only watch for so many seconds at most, and until both have agreed for so many.
const TRIAL: [u64; 2] = [7 * DAY, DAY];
/// The same for rules that close a hole which is used already.
const URGENT: [u64; 2] = [60 * 60, 10 * 60];

/// What is known about the versions. No version stands for the rules in the program, and times are in seconds since 1970.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    pub used: Option<Version>,
    /// Until the trial is over, these rules have the last word.
    pub before: Option<Version>,
    /// Since when the version in use is on trial.
    pub trial: Option<u64>,
    /// The trial is a short one.
    pub is_urgent: bool,
    /// When the last request came that only the new rules refused.
    pub disagreed: Option<u64>,
    /// How many such requests came during the trial.
    pub disagreements: u64,
    /// These are not taken again.
    pub refused: Vec<Version>,
    /// When the project was last asked for a newer version.
    pub asked: Option<u64>,
    /// When it was last said that nothing can be fetched.
    pub said: Option<u64>,
    /// Nobody asks for newer versions, because somebody has turned that off with a command.
    pub is_off: bool,
}

impl State {
    /// Reads what a folder says. If it says nothing that can be understood, the rules in the program hold, and a message tells why.
    pub fn read(set: Set, folder: &Path, messages: &mut Vec<String>) -> Self {
        let file = folder.join(FILE);
        let state = match fs::read_to_string(&file) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Self::default(),
            text => text.map_err(|error| error.to_string()).and_then(|text| text.parse::<Self>()),
        };
        state.map(|state| state.since(set.in_program())).unwrap_or_else(|error| {
            let (file, name) = (file.display(), set.name());
            messages.push(format!("The {name} in the program are used, because {file} cannot be read: {error}. Remove this file."));
            Self::default()
        })
    }

    /// Without the versions that the rules in the program have caught up with, which happens with a new program.
    fn since(mut self, built_in: Option<Version>) -> Self {
        let is_newer = |version: &Version| Some(*version) > built_in;
        self.before = self.before.filter(is_newer);
        self.refused.retain(is_newer);
        if self.used.filter(is_newer).is_none() {
            self.go_back();
        }
        self
    }

    /// The rules before are in use again.
    pub fn go_back(&mut self) {
        self.used = self.before.take();
        self.end_trial();
    }

    /// The rules before are in use again, and those in use now are not taken a second time.
    pub fn refuse(&mut self) {
        self.refused.extend(self.used);
        self.go_back();
    }

    /// A newer version is in use, on trial at first.
    pub fn begin_trial(&mut self, version: Version, now: u64, is_urgent: bool) {
        self.before = self.used.replace(version);
        self.end_trial();
        (self.trial, self.is_urgent) = (Some(now), is_urgent);
    }

    /// The version in use has the last word.
    pub fn end_trial(&mut self) {
        (self.trial, self.is_urgent, self.disagreed, self.disagreements) = (None, false, None, 0);
    }

    /// How long a trial takes at most, and after the last request that only the new rules refused.
    fn times(&self) -> [u64; 2] {
        if self.is_urgent { URGENT } else { TRIAL }
    }

    /// When the trial ends if both agree from now on.
    pub fn trial_end(&self) -> Option<u64> {
        let last = self.trial.max(self.disagreed)?;
        self.trial_until().map(|until| until.min(last + self.times()[1]))
    }

    /// When the trial of the version in use ends at the latest, if there is one.
    pub fn trial_until(&self) -> Option<u64> {
        self.trial.filter(|_| self.used.is_some()).map(|since| since + self.times()[0])
    }

    /// Writes it down. There is always a whole file, also after a power cut.
    pub fn write(&self, folder: &Path) -> io::Result<()> {
        fs::create_dir_all(folder)?;
        let new = folder.join("state.new");
        let mut file = File::create(&new)?;
        file.write_all(self.to_string().as_bytes())?;
        file.sync_all()?;
        fs::rename(&new, folder.join(FILE))?;
        sync(folder)
    }
}

/// A line for each value, such as "used 4.33.0".
impl fmt::Display for State {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        let versions = [("used", self.used), ("before", self.before)].into_iter().chain(self.refused.iter().map(|&v| ("refused", Some(v))));
        for (word, version) in versions {
            version.map_or(Ok(()), |version| writeln!(out, "{word} {version}"))?;
        }
        let count = Some(self.disagreements).filter(|count| *count > 0);
        let times =
            [("trial", self.trial), ("disagreed", self.disagreed), ("disagreements", count), ("asked", self.asked), ("said", self.said)];
        for (word, number) in times {
            number.map_or(Ok(()), |number| writeln!(out, "{word} {number}"))?;
        }
        let words = [("urgent yes", self.is_urgent), ("asks off", self.is_off)];
        words.into_iter().filter(|(_, is_so)| *is_so).try_for_each(|(line, _)| writeln!(out, "{line}"))
    }
}

impl FromStr for State {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let mut state = Self::default();
        for (number, line) in text.lines().enumerate() {
            let (word, value) = line.split_once(' ').unwrap_or_default();
            // Until the year 2106.
            let (version, time) = (value.parse().ok(), value.parse::<u32>().ok().map(u64::from));
            match (word, version, time) {
                ("used", Some(_), _) => state.used = version,
                ("before", Some(_), _) => state.before = version,
                ("refused", Some(version), _) => state.refused.push(version),
                ("trial", _, Some(_)) => state.trial = time,
                ("disagreed", _, Some(_)) => state.disagreed = time,
                ("disagreements", _, Some(count)) => state.disagreements = count,
                ("asked", _, Some(_)) => state.asked = time,
                ("said", _, Some(_)) => state.said = time,
                ("urgent", ..) if value == "yes" => state.is_urgent = true,
                ("asks", ..) if value == "off" => state.is_off = true,
                _ => return Err(format!("line {} is {line:?}", number + 1)),
            }
        }
        Ok(state)
    }
}
