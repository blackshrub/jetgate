//! Questions in a terminal: a line to write, or a list to choose from with the arrow keys. An answered question becomes one line.
use std::{
    env,
    fmt::Display,
    fs::File,
    io::{self, IsTerminal, Read, Write},
    mem,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
    process, ptr, thread,
    time::{Duration, Instant},
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// Keep the text within this many terminal columns, including the optional ending.
pub fn clipped(text: &str, columns: usize, ending: &str) -> String {
    if text.width() <= columns {
        return text.to_owned();
    }
    let ending = if ending.width() <= columns { ending } else { "" };
    let mut remaining = columns - ending.width();
    for (at, letter) in text.char_indices() {
        let Some(left) = remaining.checked_sub(letter.width().unwrap_or(0)) else {
            return text[..at].to_owned() + ending;
        };
        remaining = left;
    }
    text.to_owned()
}

/// Align the next column even when one letter takes two cells or shares a cell with the previous one.
pub fn column(text: &str, columns: usize, ending: &str) -> String {
    let mut shown = clipped(text, columns, ending);
    shown.extend(std::iter::repeat_n(' ', columns.saturating_sub(shown.width())));
    shown
}

/// How wide the names in front of answers are.
const NAMES: usize = 13;
/// Between two pictures of something that turns.
const TURN: Duration = Duration::from_millis(100);

pub struct Screen {
    /// Where keys come from, if somebody is there to press them.
    keys: Option<File>,
    has_colors: bool,
    /// The terminal can move its cursor.
    is_able: bool,
    signs: &'static Signs,
}

struct Signs {
    done: &'static str,
    ask: &'static str,
    warn: &'static str,
    here: &'static str,
    turning: &'static [&'static str],
}

const USUAL: Signs = Signs {
    done: "✓", ask: "?", warn: "!", here: "›", turning: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
};
/// For a terminal that has only few letters.
const FEW: Signs = Signs { done: "*", ask: "?", warn: "!", here: ">", turning: &["-", "\\", "|", "/"] };

/// One line of a list: what it is, and what there is to know about it.
pub struct Choice {
    pub what: String,
    pub more: String,
}

/// The picker reads one digit at a time and needs one line for each choice.
/// A numbered list can show longer labels in full and accept a number like 10.
fn can_pick(all: &[Choice], columns: usize, rows: usize) -> bool {
    let room = columns.saturating_sub(5);
    all.len() < 10 && all.len() < rows && all.iter().all(|one| one.what.width() <= room)
}

/// A line of a list in which somebody ticks what they want.
pub struct Row {
    pub what: String,
    pub more: String,
    pub tick: Tick,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tick {
    /// The name of those below it.
    Title,
    On,
    Off,
    /// It is only shown, with the reason.
    Never,
}

enum Key {
    Up,
    Down,
    Space,
    All,
    Number(usize),
    Enter,
    End,
    Other,
}

/// A read may end in the middle of an arrow key or contain the next key as well.
#[derive(Default)]
enum Prefix {
    #[default]
    None,
    Escape,
    Sequence,
}

impl Prefix {
    fn quit(&mut self, keys: &[u8]) -> bool {
        for &key in keys {
            *self = match (&*self, key) {
                (_, 3 | 4) | (Self::None, b'q') => return true,
                (_, 0x1b) => Self::Escape,
                (Self::Escape, b'[' | b'O') | (Self::Sequence, b' '..=b'?') => Self::Sequence,
                _ => Self::None,
            };
        }
        keys.is_empty()
    }
}

/// A terminal that gives each key at once. It gets its old state back at the end.
struct Raw(RawFd, libc::termios);

impl Raw {
    fn new(keys: &File) -> io::Result<Self> {
        let number = keys.as_raw_fd();
        // SAFETY: the call fills it, or it is not used.
        let mut state: libc::termios = unsafe { mem::zeroed() };
        // SAFETY: the descriptor is open, and the state belongs to us.
        if unsafe { libc::tcgetattr(number, &raw mut state) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let raw = Self(number, state);
        state.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
        // SAFETY: as above.
        unsafe { libc::tcsetattr(number, libc::TCSANOW, &raw const state) };
        Ok(raw)
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        // SAFETY: this is the state from before, and the file outlives this.
        unsafe { libc::tcsetattr(self.0, libc::TCSANOW, &raw const self.1) };
    }
}

/// The whole terminal for one picture. What it has shown before comes back at the end.
struct Whole;

impl Whole {
    fn new() -> Self {
        put("\x1b[?1049h\x1b[?25l");
        Self
    }
}

impl Drop for Whole {
    fn drop(&mut self) {
        put("\x1b[?25h\x1b[?1049l");
    }
}

/// Signals that end this program wait until the terminal is as before. Then they do what they always do.
struct Held(libc::sigset_t);

impl Held {
    const ALL: [i32; 4] = [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT];

    fn new() -> Self {
        // SAFETY: all zeros is a set, and both sets belong to us.
        unsafe {
            let (mut all, mut before) = (mem::zeroed(), mem::zeroed());
            libc::sigemptyset(&raw mut all);
            Self::ALL.iter().for_each(|signal| _ = libc::sigaddset(&raw mut all, *signal));
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const all, &raw mut before);
            Self(before)
        }
    }

    fn has_come(&self) -> bool {
        // SAFETY: as above.
        unsafe {
            let mut waiting = mem::zeroed();
            libc::sigpending(&raw mut waiting);
            Self::ALL.iter().any(|signal| libc::sigismember(&raw const waiting, *signal) == 1)
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        // SAFETY: this is the set from before.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &raw const self.0, ptr::null_mut()) };
    }
}

/// Writes all of it at once, so that nobody sees half a picture. A terminal that is gone does not end this program, as `println` would.
pub fn put(text: &str) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes()).and_then(|()| out.flush());
}

impl Screen {
    pub fn open() -> Self {
        let out = io::stdout().is_terminal();
        let own = || {
            // SAFETY: the descriptor is open as long as this program runs, and the copy has its own.
            let input = unsafe { BorrowedFd::borrow_raw(libc::STDIN_FILENO) };
            input.try_clone_to_owned().map(File::from)
        };
        // "curl ... | sudo sh" has the script where the keys would be.
        let keys = if io::stdin().is_terminal() { own() } else { File::open("/dev/tty") };
        let kind = env::var("TERM").unwrap_or_default();
        let is_able = out && !matches!(&*kind, "" | "dumb");
        Self {
            keys: keys.ok().filter(|keys| out && keys.is_terminal()),
            has_colors: is_able && env::var_os("NO_COLOR").is_none_or(|text| text.is_empty()),
            is_able,
            signs: if kind == "linux" || !is_able { &FEW } else { &USUAL },
        }
    }

    /// Whether somebody can answer.
    pub fn is_there(&self) -> bool {
        self.keys.is_some()
    }

    fn paint(&self, how: &str, text: impl Display) -> String {
        if self.has_colors { format!("\x1b[{how}m{text}\x1b[0m") } else { text.to_string() }
    }

    pub fn bold(&self, text: impl Display) -> String {
        self.paint("1", text)
    }

    pub fn quiet(&self, text: impl Display) -> String {
        self.paint("2", text)
    }

    pub fn strong(&self, text: impl Display) -> String {
        self.paint("1;36", text)
    }

    /// The name of the program, in its colors.
    pub fn badge(&self, text: impl Display) -> String {
        self.paint("1;38;5;232;48;5;220", text)
    }

    /// For what is wrong. The words say so too.
    pub fn alarm(&self, text: impl Display) -> String {
        self.paint("1;31", text)
    }

    /// Something that is settled.
    pub fn done(&self, what: &str, how: impl Display) {
        put(&format!("  {} {what:<NAMES$}{how}\n", self.paint("32", self.signs.done)));
    }

    /// Something that is as it should be, in one piece.
    pub fn good(&self, text: impl Display) {
        put(&format!("  {} {text}\n", self.paint("32", self.signs.done)));
    }

    /// Something to know about the line before.
    pub fn note(&self, text: impl Display) {
        text.to_string().lines().for_each(|line| put(&format!("    {:<NAMES$}{}\n", "", self.quiet(line))));
    }

    /// Something that somebody has to look at.
    pub fn warn(&self, text: impl Display) {
        for (number, line) in text.to_string().lines().enumerate() {
            let sign = if number == 0 { self.paint("1;33", self.signs.warn) } else { " ".to_owned() };
            put(&format!("  {sign} {line}\n"));
        }
    }

    /// Asks for a line, until `check` takes it. Without a word, the suggestion counts.
    pub fn write<T>(&self, name: &str, question: &str, more: &str, usual: &str, check: impl Fn(&str) -> Result<(T, String), String>) -> T {
        self.question(question);
        let mut rows = self.rows(question, 4);
        for line in more.lines() {
            println!("    {}", self.quiet(line));
            rows += self.rows(line, 4);
        }
        loop {
            let hint = if usual.is_empty() { String::new() } else { self.quiet(format!("({usual}) ")) };
            print!("  {} {hint}", self.strong(self.signs.here));
            let _ = io::stdout().flush();
            let line = self.line();
            let said = if line.trim().is_empty() { usual } else { line.trim() };
            rows += self.rows(&line, 4 + if usual.is_empty() { 0 } else { usual.width() + 3 });
            match check(said) {
                Ok((value, shown)) => {
                    self.forget(rows);
                    self.done(name, shown);
                    return value;
                }
                Err(why) => {
                    println!("    {}", self.paint("33", &why));
                    rows += self.rows(&why, 4);
                }
            }
        }
    }

    /// Lets somebody choose one of these, and returns its place.
    pub fn choose(&self, name: &str, question: &str, all: &[Choice]) -> usize {
        self.question(question);
        let (width, height) = self.size();
        let left = height.saturating_sub(self.rows(question, 4));
        let raw =
            self.keys.as_ref().filter(|_| self.is_able && can_pick(all, width, left)).and_then(|keys| Some((Raw::new(keys).ok()?, keys)));
        let chosen = match raw {
            Some((raw, keys)) => {
                print!("\x1b[?25l");
                let chosen = self.pick(keys, all);
                print!("\x1b[?25h");
                drop(raw);
                self.forget(all.len());
                chosen.unwrap_or_else(|| self.leave())
            }
            None => self.number(all),
        };
        self.forget(self.rows(question, 4));
        if !name.is_empty() {
            self.done(name, &all[chosen].what);
        }
        chosen
    }

    fn pick(&self, mut keys: &File, all: &[Choice]) -> Option<usize> {
        let room = self.columns().saturating_sub(5);
        let width = all.iter().map(|one| one.what.width()).max().unwrap_or(0).min(room);
        let mut at = 0;
        loop {
            for (number, Choice { what, more }) in all.iter().enumerate() {
                // A line that goes on in the next one would be in the way later.
                let what = column(what, width, "");
                let more = clipped(&format!("   {more}"), room - width, "");
                let (sign, what) = match number == at {
                    true => (self.strong(self.signs.here), self.strong(what)),
                    false => (" ".to_owned(), what),
                };
                println!("  {sign} {what}{}", self.quiet(more));
            }
            let _ = io::stdout().flush();
            match key(&mut keys) {
                Key::Up => at = at.checked_sub(1).unwrap_or(all.len() - 1),
                Key::Down => at = (at + 1) % all.len(),
                Key::Number(number) if (1..=all.len()).contains(&number) => at = number - 1,
                Key::Enter => return Some(at),
                Key::End => return None,
                Key::Number(_) | Key::Space | Key::All | Key::Other => {}
            }
            self.forget(all.len());
        }
    }

    /// Lets somebody tick as many of these as they want. `twins` says which others go off when one goes on.
    pub fn tick(&self, question: &str, rows: &mut [Row], twins: impl Fn(usize) -> Vec<usize>) {
        self.question(question);
        let raw = self.keys.as_ref().filter(|_| self.is_able).and_then(|keys| Some((Raw::new(keys).ok()?, keys)));
        match raw {
            Some((raw, keys)) => {
                print!("\x1b[?25l");
                let is_done = self.pick_many(keys, rows, twins);
                print!("\x1b[?25h");
                drop(raw);
                if !is_done {
                    self.leave();
                }
            }
            None => self.numbers(rows, twins),
        }
        self.forget(self.rows(question, 4));
    }

    fn pick_many(&self, mut keys: &File, rows: &mut [Row], twins: impl Fn(usize) -> Vec<usize>) -> bool {
        let longest = rows.iter().filter(|row| row.tick != Tick::Title).map(|row| row.what.width()).max().unwrap_or(0).min(44);
        let can = |row: &Row| matches!(row.tick, Tick::On | Tick::Off);
        let (mut at, mut top, mut page) = (rows.iter().position(can).unwrap_or(0), 0, 0);
        loop {
            // A list that is longer than the terminal moves with the cursor.
            let (columns, lines) = self.size();
            let width = longest.min(columns / 2).min(columns.saturating_sub(11));
            let space = |row: &Row| columns.saturating_sub(if row.tick == Tick::Title { 6 } else { 11 });
            let name_width = |row: &Row| if row.tick == Tick::Title { space(row).min(row.what.width()) } else { width };
            let room = |row: &Row| space(row).saturating_sub(name_width(row));
            let short = |row: &Row| row.what.width() > name_width(row) || row.more.width() > room(row);
            let compact = lines == 1 || lines == 2 && columns < 40;
            let detail = rows.get(at).filter(|row| lines == 1 || short(row));
            // Leave one row for the selection and one for the keys.
            let per_page = lines.saturating_sub(2).max(1);
            let wrapped = match detail {
                // The name and the reason share one line with the tick, or take turns on the line above it.
                Some(row) if lines == 1 => detail_rows(row, columns.saturating_sub(5).max(2), 1, 0, 0),
                Some(row) if compact => detail_rows(row, columns, 1, 0, 0),
                Some(row) => detail_rows(row, columns, per_page, name_width(row), space(row)),
                None => vec![""],
            };
            let pages = wrapped.len().div_ceil(per_page);
            page = page.min(pages - 1);
            let shown = if lines == 1 || detail.is_none() && lines == 2 {
                &[][..]
            } else {
                &wrapped[page * per_page..((page + 1) * per_page).min(wrapped.len())]
            };
            let used = shown.len();
            let print_detail = || {
                for line in shown {
                    println!("{}", self.quiet(line));
                }
            };
            let available = lines.saturating_sub(used + 1);
            let height = lines.saturating_sub(7).clamp(3, rows.len().max(3)).min(available.max(1));
            top = first_row(top, at, rows.len(), height);
            let mut reveal = rows.len() > height;
            // With room for just one site the title above it may never appear.
            let visit_title = |row: &Row| short(row) || rows.len() > height;
            // When even one site and the reason fill the terminal, keep the marker below the text.
            if available == 0 {
                print_detail();
            }
            for (number, row) in rows.iter().enumerate().skip(top).take(height) {
                reveal |= short(row);
                let more = if number == at && detail.is_some() {
                    page_number(page, pages, space(row))
                } else {
                    clipped(&row.more, room(row), "…")
                };
                if compact && available == 0 {
                    let label = if lines == 1 { wrapped[page] } else { &more };
                    let tick = match row.tick {
                        Tick::On => "[x]",
                        Tick::Off => "[ ]",
                        Tick::Never => " - ",
                        Tick::Title => "   ",
                    };
                    let item = clipped(&format!("{}{tick} {label}", self.signs.here), columns, "…");
                    print!("{}", self.strong(&item));
                    let keys = selection_keys(columns.saturating_sub(item.width() + 1));
                    if !keys.is_empty() {
                        print!(" {}", self.quiet(keys));
                    }
                    continue;
                }
                let left = space(row).saturating_sub(more.width());
                let span = name_width(row).min(left);
                let what = if row.tick == Tick::Title { clipped(&row.what, span, "…") } else { column(&row.what, span, "…") };
                let sign = if number == at { self.strong(self.signs.here) } else { " ".to_owned() };
                match row.tick {
                    Tick::Title => print!("  {sign} {}  {}", self.bold(&what), self.quiet(more)),
                    Tick::On if number == at => {
                        print!("  {sign} {} {}   {}", self.strong("[x]"), self.strong(what), self.quiet(more))
                    }
                    Tick::On => print!("  {sign} {} {what}   {}", self.strong("[x]"), self.quiet(more)),
                    Tick::Off if number == at => print!("  {sign} [ ] {}   {}", self.strong(what), self.quiet(more)),
                    Tick::Off => print!("  {sign} [ ] {what}   {}", self.quiet(more)),
                    Tick::Never => print!("  {sign}  -  {}   {}", self.quiet(what), self.quiet(more)),
                }
                // A newline after the last available row would scroll the first line of the reason away.
                if available > 0 {
                    println!();
                } else {
                    // In a two-line window the explanation needs the other line.
                    let keys = selection_keys(left.saturating_sub(span + 2));
                    if !keys.is_empty() {
                        print!("  {}", self.quiet(keys));
                    }
                }
            }
            let (on, all) = (rows.iter().filter(|row| row.tick == Tick::On).count(), rows.iter().filter(|row| can(row)).count());
            let below = rows.len().saturating_sub(top + height);
            let hidden = if below > 0 { format!(", {below} more below") } else { String::new() };
            let summary = format!("    {on} of {all} ticked{hidden}");
            if available > 0 {
                print_detail();
            }
            let mut printed = used + if available > 0 { rows.len().min(height) } else { 0 };
            let summary_rows = summary.width().div_ceil(columns);
            if printed + summary_rows < lines {
                println!("{summary}");
                printed += summary_rows;
            }
            if available > 0 {
                print!("{}", self.quiet(selection_keys(columns)));
            }
            let clear = || {
                if printed == 0 && self.is_able {
                    print!("\r\x1b[J");
                } else {
                    self.forget(printed);
                }
            };
            let _ = io::stdout().flush();
            match key(&mut keys) {
                Key::Up if page > 0 => page -= 1,
                Key::Down if page + 1 < pages => page += 1,
                Key::Up => {
                    // Read the preceding row from its last page when moving backwards.
                    page = usize::MAX;
                    at = step(rows, reveal, at, false, visit_title);
                }
                Key::Down => {
                    page = 0;
                    at = step(rows, reveal, at, true, visit_title);
                }
                Key::Space => turn(rows, at, &twins),
                Key::All => {
                    // Names shared by two servers cannot both be ticked. Keep the chosen one.
                    let mut added = false;
                    for number in 0..rows.len() {
                        if rows[number].tick == Tick::Off && twins(number).iter().all(|&twin| rows[twin].tick != Tick::On) {
                            rows[number].tick = Tick::On;
                            added = true;
                        }
                    }
                    if !added {
                        for row in rows.iter_mut().filter(|row| row.tick == Tick::On) {
                            row.tick = Tick::Off;
                        }
                    }
                }
                Key::Enter => {
                    clear();
                    return true;
                }
                Key::End => {
                    println!();
                    return false;
                }
                Key::Number(_) | Key::Other => {}
            }
            clear();
        }
    }

    /// The same for a terminal that can only write lines.
    fn numbers(&self, rows: &mut [Row], twins: impl Fn(usize) -> Vec<usize>) {
        loop {
            for (number, row) in rows.iter().enumerate() {
                match row.tick {
                    Tick::Title => println!("    {}  {}", row.what, row.more),
                    Tick::Never => println!("     -       {}   {}", row.what, row.more),
                    _ => println!("    [{}] {:>3}  {}   {}", if row.tick == Tick::On { "x" } else { " " }, number + 1, row.what, row.more),
                }
            }
            print!("  {} Write a number to change its tick, or press Enter to go on: ", self.signs.here);
            let _ = io::stdout().flush();
            let said = self.line();
            if said.trim().is_empty() {
                return;
            }
            for number in said.split([' ', ',']).filter_map(|word| word.parse::<usize>().ok()) {
                if number > 0 && rows.get(number - 1).is_some_and(|row| matches!(row.tick, Tick::On | Tick::Off)) {
                    turn(rows, number - 1, &twins);
                }
            }
        }
    }

    /// The same for a terminal that can only write lines.
    fn number(&self, all: &[Choice]) -> usize {
        let mut rows = 0;
        for (at, Choice { what, more }) in all.iter().enumerate() {
            let option = format!("    {}  {what}   {more}", at + 1);
            println!("{option}");
            rows += self.rows(&option, 0);
        }
        loop {
            print!("  {} (1) ", self.signs.here);
            let _ = io::stdout().flush();
            let line = self.line();
            rows += self.rows(&line, 8);
            let word = line.trim();
            let number = if word.is_empty() { Some(1) } else { word.parse::<usize>().ok() };
            if let Some(n) = number.filter(|n| (1..=all.len()).contains(n)) {
                self.forget(rows);
                return n - 1;
            }
            let why = format!("    Write a number from 1 to {}.", all.len());
            println!("{why}");
            rows += self.rows(&why, 0);
        }
    }

    pub fn agree(&self, question: &str, yes: &str, no: &str) -> bool {
        let choice = |text: &str| {
            let (what, more) = text.split_once(". ").unwrap_or((text, ""));
            Choice { what: what.to_owned(), more: more.to_owned() }
        };
        println!();
        self.choose("", question, &[choice(yes), choice(no)]) == 0
    }

    /// Shows what it works on, for as long as that takes.
    pub fn during<T>(&self, text: impl Display, work: impl FnOnce() -> T) -> T {
        if self.is_able {
            println!("  {} {text}", self.strong(self.signs.turning[0]));
        }
        let made = work();
        self.forget(1);
        made
    }

    /// Looks again and again until something is there, or the time is over.
    pub fn wait<T>(&self, text: &str, most: Duration, mut look: impl FnMut() -> Option<T>) -> Option<T> {
        let since = Instant::now();
        for turn in 0.. {
            // Not at each turn: the answer may cost somebody something.
            if turn % 5 == 0
                && let Some(found) = look()
            {
                self.forget(usize::from(turn > 0));
                return Some(found);
            }
            if since.elapsed() > most {
                break;
            }
            if self.is_able {
                self.forget(usize::from(turn > 0));
                println!("  {} {text}", self.strong(self.signs.turning[turn % self.signs.turning.len()]));
            }
            thread::sleep(TURN);
        }
        self.forget(1);
        None
    }

    fn question(&self, text: &str) {
        println!("  {} {}", self.strong(self.signs.ask), self.bold(text));
    }

    fn line(&self) -> String {
        let (mut line, mut byte) = (Vec::new(), [0]);
        let Some(mut keys) = self.keys.as_ref() else { self.leave() };
        loop {
            match keys.read(&mut byte) {
                Ok(1) if byte[0] == b'\n' => return String::from_utf8_lossy(&line).into_owned(),
                Ok(1) => line.push(byte[0]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                _ => self.leave(),
            }
        }
    }

    /// Somebody does not want to go on.
    fn leave(&self) -> ! {
        println!("\n  Nothing was changed. Come back at any time with: jetgate setup");
        process::exit(130)
    }

    /// Takes the last lines away again.
    fn forget(&self, rows: usize) {
        if self.is_able && rows > 0 {
            print!("\x1b[{rows}A\r\x1b[J");
        }
    }

    /// How many lines of the terminal a text takes that begins this far from the left.
    fn rows(&self, text: &str, from: usize) -> usize {
        (text.width() + from).max(1).div_ceil(self.columns())
    }

    fn columns(&self) -> usize {
        self.size().0
    }

    /// How many signs fit into a line, and how many lines there are.
    pub fn size(&self) -> (usize, usize) {
        // SAFETY: the call only writes what belongs to us, and nothing if it does not work.
        let size = unsafe {
            let mut size: libc::winsize = mem::zeroed();
            libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut size);
            size
        };
        let or = |number: u16, usual| if number == 0 { usual } else { number.into() };
        (or(size.ws_col, 80), or(size.ws_row, 24))
    }

    /// Whether a picture can change in place, and somebody can end it.
    pub fn can_watch(&self) -> bool {
        self.is_able && self.is_there()
    }

    /// Shows a picture that changes, each in place of the one before, until `q` or Ctrl+C. Then the terminal shows again what it had.
    /// The picture gets to know whether it is time for new numbers, and how many signs and lines it may have.
    pub fn watch<E>(&self, every: Duration, mut picture: impl FnMut(bool, (usize, usize)) -> Result<Vec<String>, E>) -> Result<(), E> {
        let Some(mut keys) = self.keys.as_ref() else { return Ok(()) };
        // The last one of these goes first.
        let held = Held::new();
        let _raw = Raw::new(keys);
        let _whole = Whole::new();
        let mut prefix = Prefix::default();
        let (mut next, mut shown) = (Instant::now(), (0, 0));
        while !held.has_come() {
            let (size, is_due) = (self.size(), Instant::now() >= next);
            if is_due {
                next = Instant::now() + every;
            }
            if is_due || size != shown {
                // The last sign of a line stays free: some terminals would begin a new line there.
                let lines = picture(is_due, (size.0.saturating_sub(1), size.1))?;
                let lines: Vec<_> = lines.into_iter().take(size.1).map(|line| line + "\x1b[K").collect();
                put(&format!("\x1b[?2026h\x1b[H{}\x1b[J\x1b[?2026l", lines.join("\r\n")));
                shown = size;
            }
            let mut poll = libc::pollfd { fd: keys.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let time = next.saturating_duration_since(Instant::now()).min(TURN).as_millis() as i32;
            // SAFETY: it is one descriptor, which is open, and belongs to us.
            if unsafe { libc::poll(&raw mut poll, 1, time) } > 0 {
                let mut bytes = [0; 32];
                let length = keys.read(&mut bytes).unwrap_or(0);
                if prefix.quit(&bytes[..length]) {
                    break;
                }
            }
        }
        Ok(())
    }
}

fn selection_keys(columns: usize) -> &'static str {
    [
        "    Arrows move. Space ticks. A selects all or none. Enter continues.",
        "Up/Dn  Space tick  A all/none  Enter",
        "Up/Dn Space A Enter",
        "Space Enter",
        "Enter",
    ]
    .into_iter()
    .find(|text| text.len() <= columns)
    .unwrap_or("")
}

fn page_number(page: usize, pages: usize, space: usize) -> String {
    if pages > 1 {
        let counter = format!("{}/{pages}", page + 1);
        if counter.len() <= space {
            return counter;
        }
    }
    String::new()
}

/// A page number can shorten a name that would fit on its own. Show that name in full with the message.
fn detail_rows(row: &Row, columns: usize, per_page: usize, width: usize, space: usize) -> Vec<&str> {
    let more = wrapped_rows(&row.more, columns);
    let pages = more.len().div_ceil(per_page);
    let counter = if pages > 1 { 2 * pages.to_string().len() + 1 } else { 0 };
    if row.what.width() <= width.min(space.saturating_sub(counter)) {
        return more;
    }
    let mut lines = wrapped_rows(&row.what, columns);
    if !row.more.is_empty() {
        lines.extend(more);
    }
    lines
}

/// A double-width letter with only one cell left starts the next line.
fn wrapped_rows(text: &str, width: usize) -> Vec<&str> {
    let mut lines = Vec::new();
    let (mut start, mut used) = (0, 0);
    for (at, c) in text.char_indices() {
        let cells = c.width().unwrap_or(0);
        if c == '\n' || (used > 0 && used + cells > width) {
            lines.push(&text[start..at]);
            start = at + usize::from(c == '\n');
            used = 0;
        }
        used += cells;
    }
    lines.push(&text[start..]);
    lines
}

/// Leave room above and below the cursor when the terminal has enough lines.
fn first_row(top: usize, at: usize, count: usize, height: usize) -> usize {
    top.min(at.saturating_sub(2)).max((at + 2.min(height)).saturating_sub(height)).min(count.saturating_sub(height))
}

fn step(rows: &[Row], reveal: bool, from: usize, is_down: bool, visit_title: impl Fn(&Row) -> bool) -> usize {
    let count = rows.len();
    let next = |n: usize| if is_down { (n + 1) % count } else { (n + count - 1) % count };
    // On a small screen, let the reader reach the reason a site cannot move.
    std::iter::successors(Some(next(from)), |&n| Some(next(n)))
        .take(count)
        .find(|&n| match rows[n].tick {
            // Two servers can have the same name. The clipped part says which container or file this is.
            Tick::Title => visit_title(&rows[n]) || (reveal && rows.get(n + 1).is_none_or(|row| row.tick == Tick::Title)),
            Tick::Never => reveal,
            _ => true,
        })
        .unwrap_or(from)
}

fn turn(rows: &mut [Row], at: usize, twins: &impl Fn(usize) -> Vec<usize>) {
    match rows[at].tick {
        Tick::Title | Tick::Never => return,
        Tick::On => {
            rows[at].tick = Tick::Off;
            return;
        }
        Tick::Off => rows[at].tick = Tick::On,
    }
    for twin in twins(at) {
        if rows[twin].tick == Tick::On {
            rows[twin].tick = Tick::Off;
        }
    }
}

fn key(keys: &mut &File) -> Key {
    let mut byte = [0];
    let mut next = || keys.read(&mut byte).ok().filter(|&length| length == 1).map(|_| byte[0]);
    match next() {
        // The arrows are three bytes, and come together.
        Some(0x1b) => match (next(), next()) {
            (Some(b'[' | b'O'), Some(b'A')) => Key::Up,
            (Some(b'[' | b'O'), Some(b'B')) => Key::Down,
            _ => Key::Other,
        },
        Some(b'k') => Key::Up,
        Some(b'j' | b'\t') => Key::Down,
        Some(b'\r' | b'\n') => Key::Enter,
        Some(b' ' | b'x') => Key::Space,
        Some(b'a' | b'A') => Key::All,
        Some(digit @ b'1'..=b'9') => Key::Number(usize::from(digit - b'0')),
        // Ctrl+C and Ctrl+D
        Some(3 | 4 | b'q') | None => Key::End,
        Some(_) => Key::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::OwnedFd;

    #[test]
    fn every_choice_keeps_its_whole_number_and_address() {
        let mut choices: Vec<_> = (1..=10).map(|i| Choice { what: format!("Port {i}"), more: String::new() }).collect();
        assert!(can_pick(&choices[..9], 80, 10));
        assert!(!can_pick(&choices[..9], 80, 9));
        assert!(!can_pick(&choices, 80, 24));
        choices[0].what = "192.168.10.1:8080".to_owned();
        assert!(!can_pick(&choices[..1], 20, 24));
        assert!(can_pick(&choices[..1], 32, 24));
    }

    #[test]
    fn names_and_rows_use_terminal_columns() {
        let screen = Screen { keys: None, has_colors: false, is_able: false, signs: &FEW };
        let last = screen.columns() - 1;
        assert_eq!(screen.rows("e\u{301}", last), 1);
        assert_eq!(screen.rows("茶", last), 2);
        assert_eq!(column("東京", 4, "…"), "東京");
        assert_eq!(column("cafe\u{301}", 5, "…"), "cafe\u{301} ");
        assert_eq!(column("東京駅", 4, "…"), "東… ");
        assert_eq!(clipped("e\u{301}té", 1, ""), "e\u{301}");
        assert_eq!(clipped("東京", 1, ""), "");
        assert_eq!(clipped("東京", 0, "…"), "");
    }

    fn row(what: &str, tick: Tick) -> Row {
        Row { what: what.to_owned(), more: String::new(), tick }
    }

    fn pick(rows: &mut [Row], keys: &[u8], twins: impl Fn(usize) -> Vec<usize>) {
        let (input, mut output) = io::pipe().unwrap();
        output.write_all(keys).unwrap();
        drop(output);
        let screen = Screen { keys: None, has_colors: false, is_able: false, signs: &FEW };
        assert!(screen.pick_many(&File::from(OwnedFd::from(input)), rows, twins));
    }

    #[test]
    fn all_can_be_cleared_when_two_servers_share_a_name() {
        let mut rows = [row("shared.example", Tick::Off), row("shared.example", Tick::On), row("shop.example", Tick::Off)];
        let twins = |at| match at {
            0 => vec![1],
            1 => vec![0],
            _ => Vec::new(),
        };
        pick(&mut rows, b"a\n", twins);
        assert!(rows[0].tick == Tick::Off && rows[1].tick == Tick::On && rows[2].tick == Tick::On);
        pick(&mut rows, b"A\n", twins);
        assert!(rows.iter().all(|row| row.tick == Tick::Off));
        pick(&mut rows, b"a\n", twins);
        assert!(rows[0].tick == Tick::On && rows[1].tick == Tick::Off && rows[2].tick == Tick::On);
    }

    #[test]
    fn quit_after_an_arrow_works_in_the_same_read_and_across_reads() {
        for keys in [b"\x1b[Aq".as_slice(), b"\x1b[B\x03", b"\x1b[1;2C\x04"] {
            for at in 1..keys.len() {
                let mut prefix = Prefix::default();
                assert!(!prefix.quit(&keys[..at]));
                assert!(prefix.quit(&keys[at..]));
            }
            assert!(Prefix::default().quit(keys));
        }
        assert!(!Prefix::default().quit(b"\x1bOq"));
    }

    #[test]
    fn a_reason_can_take_all_but_one_row() {
        assert_eq!(
            wrapped_rows("Cannot read the file /x漢/sites/example.conf:123", 24),
            ["Cannot read the file /x", "漢/sites/example.conf:12", "3"]
        );
        assert_eq!(wrapped_rows("1234\none", 4), ["1234", "one"]);
        assert_eq!(wrapped_rows("ab漢", 4), ["ab漢"]);
        let text = "Cannot read the configuration for this site. See /etc/jetgate/sites/shop.example.org/shop.conf:17";
        let mut site = row("shop.example", Tick::On);
        site.more = text.into();
        assert_eq!(detail_rows(&site, 24, 3, 12, 13)[0], "shop.example");
        assert_eq!(detail_rows(&site, 24, 5, 12, 13).concat(), text);
        assert_eq!(detail_rows(&site, 32, 3, 12, 21).concat(), text);
        let lines = wrapped_rows(text, 24);
        assert_eq!(lines.chunks(3).count(), 2);
        assert_eq!(lines.concat(), text);
        assert_eq!(first_row(0, 2, 4, 1), 2);
        assert_eq!(first_row(2, 0, 4, 1), 0);
    }

    #[test]
    fn the_keys_fit_on_the_last_line() {
        assert_eq!(page_number(0, 2, 2), "");
        assert_eq!(page_number(0, 2, 3), "1/2");
        assert_eq!(page_number(9, 10, 4), "");
        assert!(selection_keys(40).contains("all/none"));
        for columns in 1..=120 {
            let keys = selection_keys(columns);
            assert!(keys.len() <= columns);
            if columns >= 20 {
                assert!(keys.contains("Space") && keys.contains("Enter"));
            }
        }
    }

    #[test]
    fn a_short_screen_keeps_the_cursor_still_and_shows_why_a_site_cannot_move() {
        let top = first_row(0, 2, 5, 3);
        assert_eq!(first_row(top, 2, 5, 3), top);
        let mut rows = [row("Server", Tick::Title), row("shop", Tick::Off), row("docs", Tick::Never), row("news", Tick::Never)];
        assert_eq!(step(&rows, false, 1, true, |_| false), 1);
        assert_eq!(step(&rows, true, 1, true, |_| false), 2);
        let at = step(&rows, true, 1, false, |_| false);
        assert_eq!(at, 3);
        assert_eq!(first_row(0, at, rows.len(), 3), 1);
        turn(&mut rows, at, &|_| Vec::new());
        assert!(rows[at].tick == Tick::Never);
        assert_eq!(step(&rows, true, at, true, |_| false), 1);

        let mut rows = [row("Unreadable", Tick::Title), row("Server", Tick::Title), row("shop", Tick::On), row("docs", Tick::On)];
        assert_eq!(step(&rows, true, 2, false, |_| false), 0);
        rows[1].more = "container storefront-production-west".into();
        assert_eq!(step(&rows, true, 2, false, |row| row.more.width() > 24), 1);
        assert_eq!(first_row(1, 0, rows.len(), 3), 0);
        assert_eq!(step(&rows, true, 0, true, |_| false), 2);
        assert_eq!(step(&rows, false, 2, false, |_| false), 3);
        turn(&mut rows, 0, &|_| Vec::new());
        assert!(rows[0].tick == Tick::Title && rows[2].tick == Tick::On);
    }

    #[test]
    fn space_leaves_the_title_alone_when_no_site_can_move() {
        let mut rows = [row("Server", Tick::Title), row("shop.example", Tick::Never)];
        pick(&mut rows, b" \n", |_| Vec::new());
        assert!(rows[0].tick == Tick::Title && rows[1].tick == Tick::Never);
    }
}
