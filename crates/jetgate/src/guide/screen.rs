//! Questions in a terminal: a line to write, or a list to choose from with the arrow keys. An answered question becomes one line.
use std::{
    env,
    fmt::Display,
    fs::File,
    io::{self, IsTerminal, Read, Write},
    mem,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
    process, thread,
    time::{Duration, Instant},
};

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

enum Key {
    Up,
    Down,
    Number(usize),
    Enter,
    End,
    Other,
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

    /// Something that is settled.
    pub fn done(&self, what: &str, how: impl Display) {
        println!("  {} {what:<NAMES$}{how}", self.paint("32", self.signs.done));
    }

    /// Something to know about the line before.
    pub fn note(&self, text: impl Display) {
        text.to_string().lines().for_each(|line| println!("    {:<NAMES$}{}", "", self.quiet(line)));
    }

    /// Something that somebody has to look at.
    pub fn warn(&self, text: impl Display) {
        for (number, line) in text.to_string().lines().enumerate() {
            let sign = if number == 0 { self.paint("1;33", self.signs.warn) } else { " ".to_owned() };
            println!("  {sign} {line}");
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
            rows += self.rows(&line, 5 + if usual.is_empty() { 0 } else { usual.chars().count() + 3 });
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
        let raw = self.keys.as_ref().filter(|_| self.is_able).and_then(|keys| Some((Raw::new(keys).ok()?, keys)));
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
        let width = all.iter().map(|one| one.what.chars().count()).max().unwrap_or(0);
        let (mut at, columns) = (0, self.columns());
        loop {
            for (number, Choice { what, more }) in all.iter().enumerate() {
                // A line that goes on in the next one would be in the way later.
                let line: String = format!("{what:<width$}   {more}").chars().take(columns.saturating_sub(5)).collect();
                let (what, more) = line.split_at(line.char_indices().nth(width).map_or(line.len(), |(at, _)| at));
                let (sign, what) = match number == at {
                    true => (self.strong(self.signs.here), self.strong(what)),
                    false => (" ".to_owned(), what.to_owned()),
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
                Key::Number(_) | Key::Other => {}
            }
            self.forget(all.len());
        }
    }

    /// The same for a terminal that can only write lines.
    fn number(&self, all: &[Choice]) -> usize {
        all.iter().enumerate().for_each(|(number, Choice { what, more })| println!("    {}  {what}   {more}", number + 1));
        loop {
            print!("  {} (1) ", self.signs.here);
            let _ = io::stdout().flush();
            match self.line().trim() {
                "" => return 0,
                word => match word.parse::<usize>() {
                    Ok(number) if (1..=all.len()).contains(&number) => return number - 1,
                    _ => println!("    Write a number from 1 to {}.", all.len()),
                },
            }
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
        (text.chars().count() + from).max(1).div_ceil(self.columns())
    }

    fn columns(&self) -> usize {
        // SAFETY: the call only writes what belongs to us, and nothing if it does not work.
        let size = unsafe {
            let mut size: libc::winsize = mem::zeroed();
            libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut size);
            size
        };
        if size.ws_col == 0 { 80 } else { size.ws_col.into() }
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
        Some(digit @ b'1'..=b'9') => Key::Number(usize::from(digit - b'0')),
        // Ctrl+C and Ctrl+D
        Some(3 | 4 | b'q') | None => Key::End,
        Some(_) => Key::Other,
    }
}
