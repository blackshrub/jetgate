//! New rules come by themselves: their project is asked again and again, what it has is tried out, and then the server has it on trial.
use crate::{
    Set, Source, Version,
    state::{DAY, State},
    trial::{self, No},
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use certificates::Client;
use std::{
    fs,
    path::{Path, PathBuf},
};

const HOUR: u64 = 60 * 60;

/// The time in seconds.
#[derive(Clone, Copy)]
pub struct Now {
    pub since_1970: u64,
    pub since_start: u64,
}

/// The rules that the server has loaded.
#[derive(Clone, Default)]
pub struct Loaded {
    pub set: Set,
    pub state: State,
    /// The version that was to be used and cannot be loaded. The state is then the one without it.
    pub failed: Option<Version>,
}

impl Loaded {
    /// What is written down in the folder, without the version that cannot be loaded.
    pub fn known(&self, folder: &Path) -> Result<State, String> {
        let mut damage = Vec::new();
        let mut state = State::read(self.set, folder, &mut damage);
        if state.used.is_some() && state.used == self.failed {
            state.refuse();
        }
        damage.pop().map_or(Ok(state), Err)
    }
}

/// What somebody wants with a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wish {
    /// To ask for newer rules at once.
    Now,
    /// To use the rules before again.
    Back,
    /// To ask no more.
    Off,
    /// To ask again as before.
    On,
}

/// Looks after the rules of a server.
pub struct Updates {
    pub loaded: Loaded,
    /// Here is the state, and a folder for each version.
    pub folder: PathBuf,
    pub source: Source,
    pub client: Client,
    /// The server asks nobody before it has run for so many seconds.
    pub wait: u64,
    /// Until then nothing more is said about a state that cannot be written, in seconds since the start.
    pub quiet: u64,
    /// A newer version that is not urgent, so it waits until the trial of the one in use is over and is not fetched again before that.
    pub usual: Option<Version>,
}

/// How long a server waits after its start before it asks: each server has a time of its own, and a project that is asked once a day hears nothing
/// in the first hour.
pub fn first_wait(set: Set) -> u64 {
    let mut random = [0; 8];
    // Without a random number it is the shortest time.
    let _ = SystemRandom::new().fill(&mut random);
    let least = HOUR.min(set.pause() / 10);
    least + u64::from_ne_bytes(random) % (set.pause() - least)
}

impl Updates {
    /// Does what is due. `refused` is how many requests only the new rules have refused since the last time. True if the server has to
    /// load the rules anew.
    pub fn look(&mut self, now: Now, refused: u64, say: &mut dyn FnMut(String)) -> bool {
        let (mut damage, today) = (Vec::new(), Some(now.since_1970));
        let mut state = State::read(self.loaded.set, &self.folder, &mut damage);
        // The server has said so when it loaded the rules.
        if !damage.is_empty() {
            return false;
        }
        if state.used.is_some() && state.used == self.loaded.failed {
            state.refuse();
            if !self.keep(&state, now, say) {
                return false;
            }
        }
        let kind = |state: &State| (state.used, state.trial.is_some());
        if kind(&state) != kind(&self.loaded.state) {
            // The time of a trial counts from when the server has the new rules.
            if state.trial.is_some() {
                state.trial = today;
                self.keep(&state, now, say);
            }
            return true;
        }
        if state.trial.is_some() {
            if self.go_on(&mut state, now, refused, say) {
                return true;
            }
            // Only the engine has urgent versions, and the trial of one is short.
            if state.is_urgent || self.loaded.set != Set::Engine {
                return false;
            }
        }
        // A time that is still to come was written down with a wrong clock.
        let is_due = state.asked.is_none_or(|asked| asked > now.since_1970 || asked + self.loaded.set.pause() <= now.since_1970);
        now.since_start >= self.wait && !state.is_off && is_due && self.ask(state, now, say)
    }

    /// Does what somebody wants with a command, and says how that went. The next look finds what has changed.
    pub fn obey(&mut self, wish: Wish, now: Now, say: &mut dyn FnMut(String)) -> Result<String, String> {
        let (mut state, name) = (self.loaded.known(&self.folder)?, self.loaded.set.name());
        // Whoever asks hears the reason, also if it was said a short time ago.
        (state.said, self.quiet) = (None, 0);
        let mut said = String::new();
        let mut say = |text: String| {
            said.clone_from(&text);
            say(text);
        };
        let (is_done, text) = match (wish, state.used) {
            (Wish::Now, Some(version)) if state.trial.is_some() => {
                let but = if self.loaded.set == Set::Engine { ", unless it is urgent" } else { "" };
                return Err(format!(
                    "The {name} {version} are on trial. A newer version has to wait until that is over{but}. To leave them, say: jetgate rules back"
                ));
            }
            (Wish::Now, _) => {
                let refused: Vec<_> = state.refused.iter().map(Version::to_string).collect();
                let is_new = self.ask(state, now, &mut say);
                if !said.is_empty() {
                    return if is_new { Ok(said) } else { Err(said) };
                }
                let but = if refused.is_empty() { String::new() } else { format!(" These are not taken: {}.", refused.join(", ")) };
                return Ok(format!("There are no newer {name} than those in use.{but}"));
            }
            (Wish::Back, None) => return Err(format!("The {name} in the program are in use already, so nothing changes.")),
            (Wish::Back, Some(version)) => {
                state.refuse();
                let before = state.used.map_or("in the program".to_owned(), |before| before.to_string());
                let text = format!("The {name} {before} are in use again, and the version {version} is not taken any more.");
                (self.keep(&state, now, &mut say), text)
            }
            (Wish::Off, _) => {
                state.is_off = true;
                let text = format!("Nobody is asked for newer {name} any more. Those in use stay. To begin again, say: jetgate rules on");
                (self.keep(&state, now, &mut say), text)
            }
            (Wish::On, _) => {
                state.is_off = false;
                let often = if self.loaded.set.pause() == DAY { "once a day" } else { "every 15 minutes" };
                (self.keep(&state, now, &mut say), format!("Newer {name} are asked for {often} from now on."))
            }
        };
        if is_done {
            say(text);
            Ok(said)
        } else {
            Err(said)
        }
    }

    /// Goes on with the trial. True if it is over.
    fn go_on(&mut self, state: &mut State, now: Now, refused: u64, say: &mut dyn FnMut(String)) -> bool {
        let (known, today) = (state.clone(), Some(now.since_1970));
        // The clock may have been wrong.
        (state.trial, state.disagreed) = (state.trial.min(today), state.disagreed.min(today));
        if refused > 0 {
            state.disagreed = today;
            state.disagreements = state.disagreements.saturating_add(refused).min(u32::MAX.into());
        }
        let count = state.disagreements;
        let is_over = state.trial_end() <= today;
        if is_over {
            state.end_trial();
        }
        if *state != known && !self.keep(state, now, say) {
            return false;
        }
        if let (true, Some(version)) = (is_over, state.used) {
            let how = match count {
                0 => "agreed with the rules before them on every request.".to_owned(),
                1 => "were alone in refusing 1 request: look for \"on trial\" in this log.".to_owned(),
                _ => format!("were alone in refusing {count} requests: look for \"on trial\" in this log."),
            };
            say(format!("The {} {version} have the last word from now on. On trial they {how}", self.loaded.set.name()));
        }
        is_over
    }

    /// Asks for a newer version and tries it out. During a trial only an urgent one counts. True if the server is to use it.
    fn ask(&mut self, mut state: State, now: Now, say: &mut dyn FnMut(String)) -> bool {
        let (today, set) = (now.since_1970, self.loaded.set);
        let name = set.name();
        // Written down first, so that a server that starts again and again does not ask each time.
        state.asked = Some(today);
        if !self.keep(&state, now, say) {
            return false;
        }
        match self.newer(&state) {
            Ok(Some((version, file))) if state.trial.is_some() && !Version::is_urgent(&file) => {
                self.usual = Some(version);
                // This removes what was fetched.
                self.keep(&state, now, say);
                false
            }
            Ok(Some((version, file))) => {
                // The new version takes the place of one on trial. The rules before both keep the last word.
                let on_trial = state.trial.is_some().then(|| state.clone());
                if on_trial.is_some() {
                    state.go_back();
                }
                let result = trial::check(&file, &set.file(&self.folder, state.used));
                if let (Err(_), Some(known)) = (&result, on_trial) {
                    state = known;
                }
                state.said = None;
                match &result {
                    Ok(()) => state.begin_trial(version, today, Version::is_urgent(&file)),
                    Err(No::Wrong(_)) => state.refused.push(version),
                    // The next question tries them again.
                    Err(No::Slow(_)) => {}
                }
                if !self.keep(&state, now, say) {
                    return false;
                }
                say(match &result {
                    Ok(()) => {
                        let long = if state.is_urgent { "10 minutes and at most an hour" } else { "a day and at most a week" };
                        format!(
                            "The {name} {version} are on trial from now on: for at least {long} the rules before them have the last word."
                        )
                    }
                    Err(No::Wrong(why)) => format!("The {name} {version} are not used, because {why}"),
                    Err(No::Slow(why)) => {
                        let next = if set.pause() == DAY { "a day" } else { "15 minutes" };
                        format!("The {name} {version} are not used yet, because {why}. The next try is in {next}.")
                    }
                });
                result.is_ok()
            }
            Ok(None) => {
                if state.said.take().is_some() {
                    self.keep(&state, now, say);
                }
                false
            }
            Err(why) => {
                if state.said.is_none_or(|said| said > today || said + 7 * DAY <= today) {
                    state.said = Some(today);
                    self.keep(&state, now, say);
                    let next = match (state.is_off, set.pause() == DAY) {
                        (true, _) => "",
                        (_, true) => " The next try is in a day.",
                        _ => " The next try is in 15 minutes.",
                    };
                    say(format!("New {name} cannot be fetched, so those in use stay.{next} {why}"));
                }
                false
            }
        }
    }

    /// A newer version, if there is one that was not refused, and the file that the firewall loads for it.
    fn newer(&self, state: &State) -> Result<Option<(Version, PathBuf)>, String> {
        let Some(used) = state.used.or_else(|| self.loaded.set.in_program()) else { return Ok(None) };
        let newest = self.source.newest(&self.client, used)?;
        let has_to_wait = |version: &Version| state.trial.is_some() && self.usual == Some(*version);
        let Some(version) = newest.filter(|version| !state.refused.contains(version) && !has_to_wait(version)) else { return Ok(None) };
        let rules = self.source.fetch(&self.client, version)?;
        let file = rules.store(&self.folder.join(version.to_string())).map_err(|errors| errors.join(" "))?;
        Ok(Some((version, file)))
    }

    /// Writes the state down and removes the versions that it does not name.
    fn keep(&mut self, state: &State, now: Now, say: &mut dyn FnMut(String)) -> bool {
        if let Err(error) = state.write(&self.folder) {
            if now.since_start >= self.quiet {
                self.quiet = now.since_start + DAY;
                let (name, folder) = (self.loaded.set.name(), self.folder.display());
                say(format!("The {name} stay as they are, because {folder} cannot be written: {error}."));
            }
            return false;
        }
        for entry in fs::read_dir(&self.folder).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let version = name.to_str().and_then(|name| name.trim_end_matches(".new").parse::<Version>().ok());
            if version.is_some() && version != state.used && version != state.before {
                // What cannot be removed now is removed the next time.
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        true
    }
}
