//! Reads pages with includes (server-side includes): commands in comments, such as `<!--#include virtual="/menu.html" -->`.
//!
//! It does no input or output. [`Page::next`] goes through a page in steps, and the server carries them out: it fetches what
//! a page includes, and limits how deep pages include each other.
#![forbid(unsafe_code)]

mod words;

use std::{cell::Cell, collections::HashMap, io::BufRead, mem, ops::Range, rc::Rc};
use words::{Command, Known};

const OPENING: &[u8] = b"<!--#";
const END: &[u8] = b"-->";

/// How deep conditions stand in each other at most, and brackets in one condition.
const DEEPEST: usize = 32;

/// Bytes that the variables of a page hold together at most, with their names.
const MOST_HELD: usize = 1024 * 1024;

/// A longer `timefmt` is refused, because the server writes it out for every date.
const LONGEST_FORMAT: usize = 256;

const LACKS: &str = "the command lacks an attribute";
const LONG: &str = "a value is too long";

/// How much a page may ask for. It may come from anybody.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Commands that are carried out. All others behind them do nothing.
    pub commands: usize,
    /// Bytes in a value, in a block, and in what `echo` writes.
    pub value: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { commands: 1000, value: 64 * 1024 }
    }
}

/// What only the server knows.
pub trait Values {
    /// A variable, by the name that the page writes, such as `DOCUMENT_URI` or `document_uri`.
    fn get(&self, name: &str) -> Option<Vec<u8>>;

    /// The time now. `format` has signs such as `%H`. It comes from the page and may hold anything.
    fn time(&self, format: &str, is_local: bool) -> Vec<u8>;

    /// Whether a pattern of the page fits a text. What its groups find can be variables from then on. Who cannot tell says why: with
    /// "no", a condition with `!=` would hold.
    fn is_match(&mut self, _pattern: &[u8], _text: &[u8]) -> Result<bool, &'static str> {
        Ok(false)
    }
}

/// What the server does next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Send this part of the page.
    Text(Range<usize>),
    /// Send this.
    Said(Vec<u8>),
    /// Fetch something and send it.
    Include {
        /// An address, or a file beside the page. Variables are filled in, so a visitor may have chosen a part of it.
        target: Vec<u8>,
        is_file: bool,
        /// A page to go through instead, when the answer is empty or a mistake.
        stub: Option<Vec<u8>>,
        /// Do not send the answer, but hand it to [`Page::set`] under this name.
        set: Option<String>,
        /// Take the next step only when the answer is there. Always so with `set`.
        wait: bool,
    },
    /// A command could not be carried out. `why` is for the log, `shown` for the visitor.
    Failed { why: &'static str, shown: Vec<u8> },
}

/// The variables that a page sets. Upper and lower case make no difference in their names.
#[derive(Clone, Debug, Default)]
pub struct Variables {
    values: HashMap<String, Vec<u8>>,
    held: usize,
    /// Bytes that conditions have compared so far. A copy counts on together with these.
    compared: Rc<Cell<usize>>,
}

impl Variables {
    /// None of them, for a part that does not know these. What it compares counts together with them.
    #[must_use]
    pub fn without_values(&self) -> Self {
        Self { compared: self.compared.clone(), ..Self::default() }
    }

    fn get(&self, name: &str) -> Option<&[u8]> {
        self.values.get(&name.to_ascii_lowercase()).map(Vec::as_slice)
    }

    fn set(&mut self, name: &str, value: Vec<u8>) -> Result<(), &'static str> {
        let name = name.to_ascii_lowercase();
        let before = self.values.get(&name).map_or(0, |value| name.len() + value.len());
        let held = self.held - before + name.len() + value.len();
        if held > MOST_HELD {
            return Err("the variables of the page are too large together");
        }
        self.held = held;
        self.values.insert(name, value);
        Ok(())
    }
}

/// A condition that is open.
#[derive(Default)]
struct Level {
    /// The part that is read now is sent.
    counts: bool,
    /// One of its parts has been chosen.
    is_decided: bool,
    has_else: bool,
}

/// A page on its way from the first byte to the last.
pub struct Page<'a> {
    /// What the page has set so far. The pages that it includes share it: move it there with [`mem::take`], and back.
    pub variables: Variables,
    text: &'a [u8],
    limits: Limits,
    at: usize,
    levels: Vec<Level>,
    /// Conditions that are open inside of a part that is not sent.
    skipped: usize,
    blocks: HashMap<&'a [u8], Range<usize>>,
    /// The rest of the page has been searched for `endblock` in vain.
    lacks_endblock: bool,
    error_text: Vec<u8>,
    time_format: String,
    /// Commands that may still be carried out.
    left: usize,
    is_told_of_limit: bool,
}

impl<'a> Page<'a> {
    pub fn new(text: &'a [u8], limits: Limits) -> Self {
        Self {
            variables: Variables::default(),
            text,
            limits,
            at: 0,
            levels: Vec::new(),
            skipped: 0,
            blocks: HashMap::new(),
            lacks_endblock: false,
            error_text: Vec::new(),
            time_format: "%A, %d-%b-%Y %H:%M:%S %Z".to_owned(),
            left: limits.commands,
            is_told_of_limit: false,
        }
    }

    /// Keeps a value under a name, as the command `set` does. The mistake is for the log.
    pub fn set(&mut self, name: &str, value: Vec<u8>) -> Result<(), &'static str> {
        if value.len() > self.limits.value {
            return Err(LONG);
        }
        self.variables.set(name, value)
    }

    /// What a visitor gets to see in place of something that fails. Nothing, unless the page has a text for it.
    pub fn mistake(&self) -> &[u8] {
        &self.error_text
    }

    /// The next step, or `None` at the end of the page.
    pub fn next(&mut self, values: &mut dyn Values) -> Option<Step> {
        while self.at < self.text.len() {
            let start = self.at;
            let words = self.command_behind(start);
            let end = words.map_or(self.text.len(), |words| words - OPENING.len());
            if start < end {
                self.at = end;
                if self.counts() {
                    return Some(Step::Text(start..end));
                }
            } else if let Some(words) = words {
                let (command, end) = self.read(words);
                self.at = end;
                let step = self.step(&command, values);
                if step.is_some() {
                    return step;
                }
            }
        }
        None
    }

    /// Whether the part of the page that is read now is sent.
    fn counts(&self) -> bool {
        self.skipped == 0 && self.levels.last().is_none_or(|level| level.counts)
    }

    /// Where the words of the next command begin. An opening without an end is text.
    fn command_behind(&self, from: usize) -> Option<usize> {
        let words = behind(self.text, from, OPENING)?;
        behind(self.text, words, END).map(|_| words)
    }

    /// The command whose words begin here, and where the page goes on. One that cannot be read ends at the first `-->`.
    fn read(&self, words: usize) -> (Command<'a>, usize) {
        let text = self.text;
        let (command, length) = Command::read(&text[words..]);
        let end = length.map(|length| words + length).or_else(|| behind(text, words, END));
        (command, end.unwrap_or(text.len()))
    }

    fn step(&mut self, command: &Command<'a>, values: &mut dyn Values) -> Option<Step> {
        let is_condition = matches!(command.name, "if" | "elif" | "else" | "endif");
        if !self.counts() {
            // Only the end of what is not sent matters here.
            let is_inside = self.skipped > 0;
            match command.name {
                "if" => self.skipped += 1,
                "endif" if is_inside => self.skipped -= 1,
                _ => {}
            }
            if is_inside || !is_condition || command.name == "if" {
                return None;
            }
        }

        let is_over = self.left == 0;
        self.left = self.left.saturating_sub(1);
        let done = match command.name {
            _ if is_condition => self.condition(command, (!is_over).then_some(values)).map(|()| None),
            // The text of a block stays out of the page in any case.
            name if is_over && name != "block" => Ok(None),
            _ => self.carry_out(command, values),
        };
        let why = match done {
            _ if is_over && mem::replace(&mut self.is_told_of_limit, true) => return None,
            _ if is_over => "the page has too many commands, and the rest of them do nothing",
            Ok(step) => return step,
            Err(why) => why,
        };
        Some(Step::Failed { why, shown: self.error_text.clone() })
    }

    /// Carries out `if`, `elif`, `else` and `endif`. Without `values` no further condition holds, and neither does one with a mistake.
    fn condition(&mut self, command: &Command, values: Option<&mut dyn Values>) -> Result<(), &'static str> {
        let mut level = if command.name != "if" {
            self.levels.pop().ok_or(r#"there is no "if" before the command"#)?
        } else if self.levels.len() < DEEPEST {
            Level::default()
        } else {
            self.skipped = 1;
            return Err("conditions stand in each other more than 32 deep");
        };
        let is_else = command.name == "else";
        let holds = match command.name {
            "endif" => return command.pick([]).map(|[]| ()),
            _ if level.has_else => Err(r#"only "endif" can follow "else""#),
            _ if level.is_decided => Ok(false),
            "else" => command.pick([]).map(|[]| true),
            _ => command.condition().and_then(|text| {
                // Nobody looks at it any more, or it has too much to compare, and what a visitor sends can be the reason for both. Then
                // `else` must not show its part either.
                let Some(values) = values else {
                    level.is_decided = true;
                    return Ok(false);
                };
                words::check(&text, self.known(values))?;
                let holds = words::holds(&text, self.known(values));
                level.is_decided = holds.is_err();
                holds
            }),
        };
        level.counts = holds == Ok(true);
        level.is_decided |= level.counts;
        level.has_else |= is_else;
        self.levels.push(level);
        holds.map(|_| ())
    }

    /// Carries out all other commands.
    fn carry_out(&mut self, command: &Command<'a>, values: &mut dyn Values) -> Result<Option<Step>, &'static str> {
        match command.name {
            "include" => return self.include(command, values).map(Some),
            "echo" => return self.echo(command, values),
            "set" => {
                let [Some(name), Some(value)] = command.pick(["var", "value"])? else { return Err(LACKS) };
                let value = self.known(values).fill(value)?;
                self.set(variable(name)?, value)?;
            }
            "config" => self.config(command, values)?,
            "block" => {
                let [Some(name)] = command.pick(["name"])? else { return Err(LACKS) };
                let start = self.at;
                let (end, behind) = self.block_end().ok_or(r#""block" has no "endblock""#)?;
                self.at = behind;
                if end - start > self.limits.value {
                    return Err(LONG);
                }
                self.blocks.entry(name).or_insert(start..end);
            }
            "comment" => {}
            "endblock" => return Err(r#""endblock" has no "block""#),
            "exec" => return Err(r#""exec" is refused: a page cannot start programs"#),
            "printenv" => return Err(r#""printenv" is refused: it would show every variable to visitors"#),
            "fsize" | "flastmod" => return Err(r#""fsize" and "flastmod" are not supported"#),
            _ => return Err("there is no such command"),
        }
        Ok(None)
    }

    fn include(&self, command: &Command, values: &mut dyn Values) -> Result<Step, &'static str> {
        let [address, file, wait, set, stub] = command.pick(["virtual", "file", "wait", "set", "stub"])?;
        let ((Some(target), None) | (None, Some(target))) = (address, file) else {
            return Err(r#""include" needs one address, "virtual" or "file""#);
        };
        let target = self.known(values).fill(target)?;
        if target.is_empty() {
            return Err(r#"the address of "include" is empty"#);
        }
        let wait = match wait.map(<[u8]>::to_ascii_lowercase).as_deref() {
            None | Some(b"no") => false,
            Some(b"yes") => true,
            Some(_) => return Err(r#""wait" is "yes" or "no""#),
        };
        let set = set.map(variable).transpose()?.map(str::to_owned);
        let stub = match stub {
            None => None,
            Some(name) => {
                let block = self.blocks.get(name).ok_or(r#""stub" names a block that does not stand before it"#)?;
                Some(self.text[block.clone()].to_vec())
            }
        };
        Ok(Step::Include { target, is_file: file.is_some(), stub, wait: wait || set.is_some(), set })
    }

    fn echo(&self, command: &Command, values: &mut dyn Values) -> Result<Option<Step>, &'static str> {
        let [Some(name), default, encoding] = command.pick(["var", "default", "encoding"])? else { return Err(LACKS) };
        let encode: fn(&[u8]) -> Vec<u8> = match encoding.map(<[u8]>::to_ascii_lowercase).as_deref() {
            None | Some(b"entity") => words::as_entities,
            Some(b"url") => words::as_address,
            Some(b"none") => <[u8]>::to_vec,
            Some(_) => return Err(r#""encoding" is "entity", "url" or "none""#),
        };
        let known = self.known(values);
        let said = match (known.get(variable(name)?), default) {
            (Some(value), _) => encode(&value),
            (None, Some(default)) => encode(&known.fill(default)?),
            (None, None) => b"(none)".to_vec(),
        };
        if said.len() > self.limits.value {
            return Err(LONG);
        }
        Ok((!said.is_empty()).then_some(Step::Said(said)))
    }

    fn config(&mut self, command: &Command, values: &mut dyn Values) -> Result<(), &'static str> {
        let [error_text, time_format, size_format] = command.pick(["errmsg", "timefmt", "sizefmt"])?;
        if error_text.or(time_format).or(size_format).is_none() {
            return Err(LACKS);
        }
        if let Some(text) = error_text {
            self.error_text = self.known(values).plain(text)?;
        }
        if let Some(format) = time_format {
            let format = String::from_utf8(self.known(values).plain(format)?).ok();
            let format = format.filter(|format| format.len() <= LONGEST_FORMAT);
            self.time_format = format.ok_or(r#""timefmt" is a text of at most 256 bytes"#)?;
        }
        match size_format {
            None | Some(b"bytes" | b"abbrev") => Ok(()),
            Some(_) => Err(r#""sizefmt" is "bytes" or "abbrev""#),
        }
    }

    /// Where the block that begins here ends, and where the page goes on behind it.
    fn block_end(&mut self) -> Option<(usize, usize)> {
        let mut at = self.at;
        while !self.lacks_endblock {
            let Some(words) = self.command_behind(at) else {
                self.lacks_endblock = true;
                break;
            };
            let (command, end) = self.read(words);
            if command.name == "endblock" {
                return Some((words - OPENING.len(), end));
            }
            at = end;
        }
        None
    }

    fn known<'k>(&'k self, values: &'k mut dyn Values) -> Known<'k> {
        Known { set: &self.variables, time_format: &self.time_format, longest: self.limits.value, values }
    }
}

fn variable(name: &[u8]) -> Result<&str, &'static str> {
    std::str::from_utf8(name).ok().filter(|name| !name.is_empty()).ok_or("a variable needs a name")
}

/// Where the first `mark` behind a place ends. Its last sign is what the fast search of the standard library looks for.
fn behind(text: &[u8], from: usize, mark: &[u8]) -> Option<usize> {
    let (last, start) = mark.split_last()?;
    let mut at = from;
    loop {
        let read = (&text[at..]).skip_until(*last).ok()?;
        at += read;
        if read == 0 || text[at - 1] != *last {
            return None;
        }
        if text[from..at - 1].ends_with(start) {
            return Some(at);
        }
    }
}
