//! Tells somebody that a trouble has begun, once, and that it is over, once.
//!
//! What is told stands in a file, so a restart repeats nothing. A message is marked there before it leaves: if the server ends in the
//! middle of a try, nobody knows whether it has arrived. It is then not sent again, and a line for the log says so.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod mail;
mod message;
mod way;

#[cfg(test)]
mod tests;

pub use message::{Message, Note, State, clean};
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    mem::take,
    os::unix::fs::OpenOptionsExt,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread::{self, JoinHandle},
};
use tokens::json::{Value, quote};
pub use way::{Failure, Way};

/// Seconds that a trouble has to last before it is told, and to be over before that is told.
const LASTS: u64 = 30;
/// So many messages go to one address within so many seconds. The rest is one message.
const MOST: usize = 10;
const WINDOW: u64 = 600;
/// Seconds before the next try, after each one that has failed.
const PAUSES: [u64; 4] = [60, 300, 900, 3600];
const LONGEST_PAUSE: u64 = 86_400;
/// Changes in one message. The others are counted.
const NOTES: usize = 200;
/// So many things without an end are remembered.
const ONCE: usize = 100;

/// Seconds since 1970.
pub type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

pub struct Alerts {
    server: String,
    clock: Clock,
    list: Mutex<List>,
    /// Whoever writes the file holds this, and only then looks at the list. So the last one to write has the newest list.
    file: Mutex<Kept>,
}

struct Kept {
    path: PathBuf,
    is_broken: bool,
}

#[derive(Default)]
struct List {
    troubles: Vec<Trouble>,
    queues: Vec<Queue>,
    /// The number of the next message.
    next: u64,
    is_changed: bool,
    /// Lines for the log.
    said: Vec<String>,
}

struct Trouble {
    key: String,
    text: String,
    see: String,
    since: u64,
    over: Option<u64>,
    is_told: bool,
    /// It has no end.
    is_once: bool,
}

/// What one address is still to get.
#[derive(Default)]
struct Queue {
    to: String,
    /// When the last messages arrived.
    sent: Vec<u64>,
    waiting: VecDeque<Message>,
}

impl Alerts {
    /// Goes on with what stands in the file. Only one process may do so at a time: the one before has to have ended its tries.
    pub fn open(path: impl Into<PathBuf>, server: &str, clock: Clock) -> Self {
        let (path, server) = (path.into(), clean(server));
        let mut list = List::default();
        match fs::read(&path) {
            Ok(bytes) => list.read(&String::from_utf8_lossy(&bytes), &server, &path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => list.said.push(format!("{} cannot be read, so a trouble may be told a second time: {error}.", path.display())),
        }
        Self { server, clock, list: Mutex::new(list), file: Mutex::new(Kept { path, is_broken: false }) }
    }

    fn list(&self) -> MutexGuard<'_, List> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A trouble is there. It may be said as often as one likes. `see` is the command that shows more. This never waits for a disk or a
    /// network.
    pub fn begins(&self, key: &str, text: &str, see: &str) {
        self.add(key, text, see, false);
    }

    /// Something has happened that has no end. The same key is told only once.
    pub fn once(&self, key: &str, text: &str, see: &str) {
        self.add(key, text, see, true);
    }

    fn add(&self, key: &str, text: &str, see: &str, is_once: bool) {
        let (now, mut list) = ((self.clock)(), self.list());
        if let Some(known) = list.troubles.iter_mut().rfind(|trouble| trouble.key == key)
            && known.over.is_none_or(|end| now.saturating_sub(end) < LASTS)
        {
            let was_over = known.over.take().is_some();
            list.is_changed |= was_over;
            return;
        }
        let (key, text, see) = (key.to_string(), clean(text), message::command(see));
        list.troubles.push(Trouble { key, text, see, since: now, over: None, is_told: false, is_once });
        list.is_changed = true;
    }

    /// The trouble is over, if there was one. It may be said as often as one likes.
    pub fn ends(&self, key: &str) {
        let (now, mut list) = ((self.clock)(), self.list());
        let known = list.troubles.iter_mut().find(|trouble| trouble.key == key && trouble.over.is_none() && !trouble.is_once);
        if let Some(trouble) = known {
            trouble.over = Some(now);
            list.is_changed = true;
        }
    }

    /// Forgets without a message the troubles of things that are gone, for example after a change of the configuration.
    pub fn keep(&self, is_there: impl Fn(&str) -> bool) {
        let mut list = self.list();
        let before = list.troubles.len();
        list.troubles.retain(|trouble| trouble.is_once || is_there(&trouble.key));
        list.is_changed |= list.troubles.len() < before;
    }

    /// Lines for the log since the last call: what did not arrive, and what is wrong with the file.
    pub fn said(&self) -> Vec<String> {
        take(&mut self.list().said)
    }

    /// The messages that are to leave now to these addresses, at most one for each. They count as under way until `done`.
    /// A message waiting for its first delivery can leave when the address has room, even if the clock has gone back.
    pub fn due(&self, to: &[&str]) -> Vec<Message> {
        let now = (self.clock)();
        let mut list = self.list();
        list.lead_to(to);
        list.settle(now, &self.server);
        let messages = list.hand_out(now);
        drop(list);
        self.save();
        messages
    }

    /// What has become of a message.
    pub fn done(&self, message: &Message, result: Result<(), Failure>) {
        self.list().done(message, result, (self.clock)());
        self.save();
    }

    /// Sends what is due, each message in a thread of its own, and waits for none of them. To be called about once a second.
    pub fn round(self: &Arc<Self>, ways: &[Arc<Way>]) -> Vec<JoinHandle<()>> {
        let names: Vec<_> = ways.iter().map(|way| way.name()).collect();
        let send = |message: Message| {
            let way = ways.iter().find(|way| way.name() == message.to)?.clone();
            let (alerts, sent) = (self.clone(), message.clone());
            let work = move || {
                let result = catch_unwind(AssertUnwindSafe(|| way.send(&sent)));
                let broken = |_| Err(Failure::Again { why: "The program made a mistake.".to_string(), wait: None });
                alerts.done(&sent, result.unwrap_or_else(broken));
            };
            let thread = thread::Builder::new().name("alert".to_string()).spawn(work);
            thread.map_err(|error| self.done(&message, Err(Failure::Again { why: format!("No thread: {error}."), wait: None }))).ok()
        };
        self.due(&names).into_iter().filter_map(send).collect()
    }

    fn save(&self) {
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        let mut list = self.list();
        if !take(&mut list.is_changed) {
            return;
        }
        let text = list.write();
        drop(list);
        let result = write(&file.path, &text);
        let mut list = self.list();
        // A full disk is a trouble to tell, so the messages leave all the same.
        if let Err(error) = &result {
            list.is_changed = true;
            if !file.is_broken {
                let path = file.path.display();
                list.said.push(format!("{path} cannot be written, so after a restart a trouble may be told a second time: {error}."));
            }
        }
        file.is_broken = result.is_err();
    }
}

impl List {
    fn lead_to(&mut self, to: &[&str]) {
        let (kept, gone): (Vec<_>, Vec<_>) = take(&mut self.queues).into_iter().partition(|queue| to.contains(&queue.to.as_str()));
        self.queues = kept;
        for queue in gone {
            self.is_changed = true;
            for message in queue.waiting.iter().filter(|message| !message.sending) {
                self.said.push(format!(
                    "The configuration no longer names {}, so it does not get this message: {}",
                    queue.to,
                    message.title()
                ));
            }
        }
        for name in to {
            if !self.queues.iter().any(|queue| queue.to == *name) {
                self.queues.push(Queue { to: name.to_string(), ..Queue::default() });
                self.is_changed = true;
            }
        }
    }

    /// Makes one message of everything that has lasted long enough.
    fn settle(&mut self, now: u64, server: &str) {
        let before = self.troubles.len();
        for trouble in &mut self.troubles {
            // The clock may have been set back.
            let since = trouble.since.min(now);
            let over = trouble.over.map(|over| over.clamp(since, now));
            self.is_changed |= (since, over) != (trouble.since, trouble.over);
            (trouble.since, trouble.over) = (since, over);
        }
        let lasted = |trouble: &Trouble| trouble.is_once || trouble.over.unwrap_or(now) - trouble.since >= LASTS;
        let is_over = |trouble: &Trouble| trouble.over.is_some_and(|over| now - over >= LASTS);
        // Too short to be a trouble, or over before there was anybody to tell.
        let has_nobody = self.queues.is_empty();
        self.troubles.retain(|trouble| trouble.is_told || !is_over(trouble) || (lasted(trouble) && !has_nobody));
        self.is_changed |= self.troubles.len() < before;
        if has_nobody {
            return;
        }
        // When the next change of a trouble came, and whether it has lasted long enough.
        let change = |trouble: &Trouble| match (trouble.is_told, trouble.over) {
            (false, over) if lasted(trouble) || over.is_none() => Some((trouble.since, lasted(trouble))),
            (true, Some(over)) => Some((over, is_over(trouble))),
            _ => None,
        };
        let changes: Vec<_> = self.troubles.iter().filter_map(change).collect();
        let Some(first) = changes.iter().filter(|(_, is_ripe)| *is_ripe).map(|(at, _)| *at).min() else { return };
        // What came shortly after the first one goes into the same message.
        if changes.iter().any(|(at, is_ripe)| !is_ripe && *at <= first + LASTS) {
            return;
        }
        let mut notes = Vec::new();
        for trouble in &mut self.troubles {
            let mut note = |state, until| {
                let (key, text, see) = (trouble.key.clone(), trouble.text.clone(), trouble.see.clone());
                notes.push(Note { state, key, text, see, since: trouble.since, until });
            };
            if !trouble.is_told && lasted(trouble) {
                note(if trouble.is_once { State::Once } else { State::Begins }, None);
                trouble.is_told = true;
            }
            if trouble.is_told && is_over(trouble) {
                note(State::Ends, trouble.over);
            }
        }
        self.troubles.retain(|trouble| !(trouble.is_told && is_over(trouble)));
        let mut too_many = self.troubles.iter().filter(|trouble| trouble.is_once).count().saturating_sub(ONCE);
        self.troubles.retain(|trouble| {
            let goes = trouble.is_once && too_many > 0;
            too_many -= usize::from(goes);
            !goes
        });
        for queue in &mut self.queues {
            let mut message = Message::new(&queue.to, server, (self.next, now), notes.clone());
            message.limit();
            queue.waiting.push_back(message);
            self.next += 1;
        }
        self.is_changed = true;
    }

    fn hand_out(&mut self, now: u64) -> Vec<Message> {
        let mut out = Vec::new();
        for queue in &mut self.queues {
            // A restart must not start the same waiting period again after the clock went back.
            queue.sent.retain_mut(|at| {
                let keep = now.saturating_sub(*at) < WINDOW;
                self.is_changed |= !keep || *at > now;
                *at = now.min(*at);
                keep
            });
            let is_full = queue.sent.len() >= MOST;
            if is_full || queue.waiting.len() > MOST {
                self.is_changed |= queue.join();
            }
            let Some(first) = queue.waiting.front_mut().filter(|first| !is_full && !first.sending) else { continue };
            if first.tries != 0 && first.next > now + LONGEST_PAUSE {
                first.next = now + LONGEST_PAUSE;
                self.is_changed = true;
            }
            // Only a retry has a deadline. A new message carries its creation time.
            if first.tries == 0 || first.next <= now {
                first.sending = true;
                self.is_changed = true;
                out.push(first.clone());
            }
        }
        out
    }

    fn done(&mut self, message: &Message, result: Result<(), Failure>, now: u64) {
        let queue = self.queues.iter_mut().find(|queue| queue.to == message.to);
        let known = queue.and_then(|queue| Some((queue.waiting.iter().position(|waiting| waiting.id == message.id)?, queue)));
        let Some((at, queue)) = known else {
            if !matches!(result, Ok(())) {
                self.said.push(format!(
                    "The configuration no longer names {}, and it did not get this message: {}",
                    message.to,
                    message.title()
                ));
            }
            return;
        };
        self.is_changed = true;
        let waiting = &mut queue.waiting[at];
        waiting.sending = false;
        match result {
            Ok(()) => queue.sent.push(now),
            Err(Failure::Stopped) => return,
            Err(Failure::Unsure) => self.said.push(unsure(message)),
            Err(Failure::Again { why, wait }) => {
                waiting.tries += 1;
                if let Some(pause) = PAUSES.get(waiting.tries - 1) {
                    waiting.next = now + wait.unwrap_or(0).clamp(*pause, LONGEST_PAUSE);
                    return;
                }
                let (to, tries, title) = (&message.to, waiting.tries, message.title());
                self.said.push(format!("A message did not reach {to} in {tries} tries. {why} The message: {title}"));
            }
        }
        queue.waiting.remove(at);
    }

    /// The file: one object in each line. A message belongs to the address above it, a note to the message above it.
    fn write(&self) -> String {
        let mut out = format!("{{\"next\":{}}}\n", self.next);
        let number = |number: Option<u64>| number.map_or("null".to_string(), |number| number.to_string());
        let what = |key: &str, text: &str, see: &str| format!("{},\"text\":{},\"see\":{}", quote(key), quote(text), quote(see));
        for trouble in &self.troubles {
            let (what, over) = (what(&trouble.key, &trouble.text, &trouble.see), number(trouble.over));
            let (since, told, once) = (trouble.since, trouble.is_told, trouble.is_once);
            out.push_str(&format!("{{\"trouble\":{what},\"since\":{since},\"over\":{over},\"told\":{told},\"once\":{once}}}\n"));
        }
        for queue in &self.queues {
            out.push_str(&format!("{{\"to\":{},\"sent\":{:?}}}\n", quote(&queue.to), queue.sent));
            for message in &queue.waiting {
                let Message { id, at, left_out, held, tries, next, sending, .. } = message;
                out.push_str(&format!("{{\"message\":{id},\"at\":{at},\"left_out\":{left_out},\"held\":{held},"));
                out.push_str(&format!("\"tries\":{tries},\"due\":{next},\"sending\":{sending}}}\n"));
                for note in &message.notes {
                    let (what, until) = (what(&note.key, &note.text, &note.see), number(note.until));
                    let (state, since) = (note.state.word(), note.since);
                    out.push_str(&format!("{{\"note\":{what},\"state\":\"{state}\",\"since\":{since},\"until\":{until}}}\n"));
                }
            }
        }
        out
    }

    fn read(&mut self, text: &str, server: &str, path: &Path) {
        let broken =
            text.lines().filter(|line| Value::read(line.as_bytes()).and_then(|line| self.read_line(&line, server)).is_none()).count();
        if broken > 0 {
            let path = path.display();
            self.said.push(format!("{broken} lines of {path} cannot be read, so a trouble may be told a second time or not at all."));
        }
        for queue in &mut self.queues {
            let lost = queue.waiting.iter().filter(|message| message.sending);
            self.said.extend(lost.map(unsure));
            queue.waiting.retain(|message| !message.sending);
        }
    }

    fn read_line(&mut self, line: &Value, server: &str) -> Option<()> {
        let number = |name| line.get(name).number();
        let text = |name| line.get(name).text().map(str::to_string);
        let is = |name| *line.get(name) == Value::Bool(true);
        if let Some(next) = number("next") {
            self.next = next;
        } else if let Some(key) = text("trouble") {
            let (text, see, since, over) = (text("text")?, text("see")?, number("since")?, number("over"));
            self.troubles.push(Trouble { key, text, see, since, over, is_told: is("told"), is_once: is("once") });
        } else if let Some(to) = text("to") {
            let sent = line.get("sent").list().iter().filter_map(Value::number).collect();
            self.queues.push(Queue { to, sent, waiting: VecDeque::new() });
        } else if let Some(id) = number("message") {
            let queue = self.queues.last_mut()?;
            let mut message = Message::new(&queue.to, server, (id, number("at")?), Vec::new());
            (message.left_out, message.held, message.next) = (number("left_out")?, number("held")?, number("due")?);
            (message.tries, message.sending) = (number("tries")? as usize, is("sending"));
            queue.waiting.push_back(message);
        } else {
            let (key, state) = (text("note")?, text("state")?);
            let state = [State::Begins, State::Ends, State::Once].into_iter().find(|known| known.word() == state)?;
            let note = Note { state, key, text: text("text")?, see: text("see")?, since: number("since")?, until: number("until") };
            self.queues.last_mut()?.waiting.back_mut()?.notes.push(note);
        }
        Some(())
    }
}

impl Queue {
    /// Makes one message of all that nobody has tried to send yet. True if there were several.
    fn join(&mut self) -> bool {
        let Some(at) = self.waiting.iter().position(|message| message.tries == 0 && !message.sending) else { return false };
        let rest = self.waiting.split_off(at + 1);
        let first = &mut self.waiting[at];
        let is_more = !rest.is_empty();
        for message in rest {
            first.notes.extend(message.notes);
            first.left_out += message.left_out;
            first.held += message.held;
        }
        first.limit();
        is_more
    }
}

impl Message {
    fn limit(&mut self) {
        self.left_out += self.notes.len().saturating_sub(NOTES) as u64;
        self.notes.truncate(NOTES);
    }
}

fn unsure(message: &Message) -> String {
    let (to, title) = (&message.to, message.title());
    format!("The server ended while a message was on its way to {to}. It may not have arrived, and it is not sent again: {title}")
}

/// Writes a new file and puts it in the place of the old one, so one whole file is always there.
fn write(path: &Path, text: &str) -> io::Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    let _ = fs::remove_file(&new);
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    File::open(path.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.sync_all()
}
