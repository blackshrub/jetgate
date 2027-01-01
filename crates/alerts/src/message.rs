//! What a person or a program reads about a trouble.
use certificates::day;
use tokens::json::quote;

/// Letters of one sentence.
const LONGEST: usize = 300;
/// Of the list in one message, in the units that Telegram counts. It takes 4096 in all.
const ROOM: usize = 3000;
const LIMIT: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    Begins,
    Ends,
    /// Something that happens and has no end, such as a new version.
    Once,
}

impl State {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Begins => "begins",
            Self::Ends => "ends",
            Self::Once => "once",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub state: State,
    pub key: String,
    pub text: String,
    /// The command that shows more.
    pub see: String,
    /// Seconds since 1970, like all times here.
    pub since: u64,
    pub until: Option<u64>,
}

impl Note {
    fn when(&self) -> String {
        match (self.state, self.until) {
            (State::Once, _) => time(self.since),
            (_, Some(until)) => format!("from {} to {}", time(self.since), time(until)),
            (_, None) => format!("since {}", time(self.since)),
        }
    }

    fn json(&self) -> String {
        let until = self.until.map(|until| format!(",\"until\":\"{}\"", iso(until))).unwrap_or_default();
        let (key, text) = (quote(&self.key), quote(&self.text));
        format!("\"state\":\"{}\",\"key\":{key},\"text\":{text},\"since\":\"{}\"{until}", self.state.word(), iso(self.since))
    }
}

/// One message to one address.
#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    /// The name of the way that it takes.
    pub to: String,
    pub server: String,
    pub id: u64,
    pub at: u64,
    pub notes: Vec<Note>,
    /// So many more had no place in the list.
    pub left_out: u64,
    /// So many messages are together in this one, because there were too many.
    pub held: u64,
    pub(crate) tries: usize,
    pub(crate) next: u64,
    pub(crate) sending: bool,
}

impl Message {
    pub(crate) fn new(to: &str, server: &str, (id, at): (u64, u64), notes: Vec<Note>) -> Self {
        let (to, server) = (to.to_string(), server.to_string());
        Self { to, server, id, at, notes, left_out: 0, held: 1, tries: 0, next: at, sending: false }
    }

    /// A message that only shows that the way to an address works.
    pub fn test(server: &str, now: u64) -> Self {
        let (key, text) = ("test".to_string(), "This is a test.".to_string());
        let note = Note { state: State::Once, key, text, see: String::new(), since: now, until: None };
        Self::new("", &clean(server), (0, now), vec![note])
    }

    /// The whole message in one line.
    pub fn title(&self) -> String {
        let count = |state| self.notes.iter().filter(|note| note.state == state).count();
        let what = match self.notes.as_slice() {
            [note] if self.left_out == 0 && note.state == State::Ends => format!("Over: {}", note.text),
            [note] if self.left_out == 0 => note.text.clone(),
            notes if self.left_out > 0 => format!("{} changes", notes.len() as u64 + self.left_out),
            _ => {
                let parts = [(count(State::Begins), "new"), (count(State::Ends), "over"), (count(State::Once), "for information")];
                let parts = parts.iter().filter(|(count, _)| *count > 0).map(|(count, what)| format!("{count} {what}"));
                format!("Troubles: {}", parts.collect::<Vec<_>>().join(", "))
            }
        };
        format!("{}: {what}", self.server)
    }

    /// The message for a person. No line of it holds anything that ends a line.
    pub fn text(&self) -> String {
        let mut out = self.title();
        if let ([note], 0) = (self.notes.as_slice(), self.left_out) {
            let when = note.when();
            out.push_str(&format!("\n{}{}.", when[..1].to_uppercase(), &when[1..]));
        } else {
            let (mut room, mut listed) = (ROOM, 0);
            for note in &self.notes {
                let over = if note.state == State::Ends { "Over: " } else { "" };
                let line = format!("\n- {over}{} ({})", note.text, note.when());
                let Some(left) = room.checked_sub(line.encode_utf16().count()) else { break };
                (room, listed) = (left, listed + 1);
                out.push_str(&line);
            }
            let rest = (self.notes.len() - listed) as u64 + self.left_out;
            if rest > 0 {
                out.push_str(&format!("\nAnd {rest} more."));
            }
        }
        if self.held > 1 {
            out.push_str(&format!("\n{} messages were held back and are together in this one.", self.held));
        }
        // Only whole commands are useful. A shorter one may still fit after a long one did not.
        let mut room = LIMIT.saturating_sub(out.encode_utf16().count());
        let mut commands: Vec<&str> = Vec::new();
        for note in &self.notes {
            let command = note.see.as_str();
            if command.is_empty() || commands.contains(&command) {
                continue;
            }
            let separator = if commands.is_empty() { "\nTo see more: " } else { ", " };
            let Some(left) = room.checked_sub(separator.len() + command.encode_utf16().count()) else { continue };
            room = left;
            commands.push(command);
            out.push_str(separator);
            out.push_str(command);
            if commands.len() == 5 {
                break;
            }
        }
        out
    }

    /// The message for a program. The first change stands at the top, the others in `more`. It is the same at every try.
    pub fn json(&self) -> String {
        let mut notes = self.notes.iter().map(Note::json);
        let mut out = format!("{{{},\"server\":{}", notes.next().unwrap_or_default(), quote(&self.server));
        let more: Vec<_> = notes.map(|note| format!("{{{note}}}")).collect();
        if !more.is_empty() {
            out.push_str(&format!(",\"more\":[{}]", more.join(",")));
        }
        if self.left_out > 0 {
            out.push_str(&format!(",\"left_out\":{}", self.left_out));
        }
        out.push('}');
        out
    }
}

/// One line without control characters and without signs that turn the direction of the text.
fn line(text: &str) -> String {
    let hidden = |letter: char| {
        letter.is_control() || matches!(letter, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
    };
    text.trim().chars().map(|letter| if hidden(letter) { ' ' } else { letter }).collect()
}

/// Keep a command whole. The message checks how much room remains after the list of changes.
pub(super) fn command(text: &str) -> String {
    if text.trim().encode_utf16().nth(LIMIT).is_some() {
        return String::new();
    }
    line(text)
}

/// A short sentence on one line.
pub fn clean(text: &str) -> String {
    let line = line(text);
    match line.char_indices().nth(LONGEST) {
        Some((at, _)) => format!("{}...", &line[..at]),
        None => line,
    }
}

pub(crate) fn clock(at: u64) -> String {
    format!("{:02}:{:02}:{:02}", at / 3600 % 24, at / 60 % 60, at % 60)
}

fn time(at: u64) -> String {
    format!("{} {} UTC", day(at), clock(at))
}

fn iso(at: u64) -> String {
    format!("{}T{}Z", day(at), clock(at))
}
