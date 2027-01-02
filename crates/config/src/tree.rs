//! The form of a configuration before anybody knows what it means: lines of words, and blocks of lines. Files of other servers are
//! turned into the same form, so there is one place where a line gets its meaning.
use crate::{
    glob::{self, Broken},
    secret,
};
use plain::named::{self, From};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap, HashSet},
    fmt::{self, Write},
    io::ErrorKind,
    iter,
    path::{Path, PathBuf},
};

/// How deep blocks may lie in each other.
const DEEP: usize = 24;

/// Where something was written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct At {
    pub file: u32,
    pub line: u32,
    /// In bytes, from zero.
    pub column: u32,
    pub length: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Word {
    pub text: String,
    pub at: At,
    pub quoted: bool,
    /// A comma follows.
    pub comma: bool,
}

impl Word {
    /// A value's offset is in the decoded word. The column for a correction is in the file.
    pub(crate) fn part(&self, sources: Option<&Sources>, offset: usize, length: usize) -> At {
        let mut at = At { length: length as u32, ..self.at };
        at.column += u32::from(self.quoted);
        if self.quoted
            && let Some(sources) = sources
            && (self.at.length as usize > self.text.len() + 2 || self.text.contains('\n'))
        {
            let rest = sources.text(at.file).splitn(at.line as usize, '\n').last().unwrap_or_default();
            let mut raw = rest.bytes().skip(self.at.column as usize).peekable();
            let quote = raw.next();
            for byte in self.text.bytes().take(offset) {
                if raw.next() == Some(b'\\') && raw.peek().is_some_and(|&next| Some(next) == quote || next == b'\\') {
                    raw.next();
                    at.column += 1;
                }
                if byte == b'\n' {
                    at.line += 1;
                    at.column = 0;
                } else {
                    at.column += 1;
                }
            }
        } else {
            at.column += offset as u32;
        }
        at
    }
}

#[derive(Clone, Debug, Default)]
pub struct Line {
    pub words: Vec<Word>,
    pub block: Option<Vec<Line>>,
    /// The remarks right before it.
    pub remarks: Vec<String>,
}

impl Line {
    pub fn at(&self) -> At {
        self.words.first().map(|word| word.at).unwrap_or_default()
    }

    pub fn name(&self) -> &str {
        self.words.first().map_or("", |word| &word.text)
    }

    /// A line that says the same as another one did in other words.
    pub fn new(at: At, words: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let words = words.into_iter().map(|text| Word { text: text.into(), at, quoted: false, comma: false });
        Self { words: words.collect(), block: None, remarks: Vec::new() }
    }

    pub fn with_block(mut self, block: Vec<Self>) -> Self {
        self.block = Some(block);
        self
    }
}

/// The files that were read, to show where a problem lies.
#[derive(Clone, Default)]
pub struct Sources {
    files: Vec<(PathBuf, String)>,
    /// Where the lines of each file begin, once somebody has asked.
    starts: RefCell<HashMap<u32, Vec<usize>>>,
    /// What somebody does without, although it decided who gets in.
    left_out: RefCell<Vec<Problem>>,
    /// Where files were looked for. One that comes there later is read the next time.
    sought: RefCell<BTreeSet<PathBuf>>,
    /// The folders that cannot be listed.
    broken: RefCell<Vec<Problem>>,
    /// The files `.htaccess` among these files.
    pub(crate) access: HashSet<u32>,
    /// What nobody gets because a file about it cannot be used.
    closed: RefCell<Vec<String>>,
}

/// Something that is wrong, or only worth knowing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub at: At,
    pub text: String,
    /// What has to be done about it.
    pub fix: Fix,
    /// The other place that has to do with it.
    pub see: Option<At>,
}

/// What somebody has to do about a problem.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Fix {
    /// It is only good to know.
    #[default]
    Nothing,
    /// The marked text should be this.
    Here(String),
    /// The whole line should be this.
    Line(String),
    /// This is missing, and here is where it belongs.
    Add(String, String),
    /// The line may stay for nginx, and this server can do without it.
    Skip,
    /// Everything else, in a sentence.
    Do(String),
}

impl Problem {
    /// Nobody should have to ask "and now?", so what has to be done belongs to every problem.
    pub fn new(at: At, text: impl Into<String>, fix: Fix) -> Self {
        Self { at, text: text.into(), fix, see: None }
    }

    /// Something that is good to know, and no mistake.
    pub fn note(at: At, text: impl Into<String>) -> Self {
        Self::new(at, text, Fix::Nothing)
    }

    pub fn see(self, other: At) -> Self {
        Self { see: Some(other), ..self }
    }
}

impl Sources {
    pub fn read(&mut self, path: &Path) -> Result<u32, String> {
        self.read_of(path, From::Server)
    }

    pub(crate) fn read_of(&mut self, path: &Path, from: From) -> Result<u32, String> {
        let text = from.read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Ok(self.add(path, String::from_utf8_lossy(&text).into_owned()))
    }

    pub fn add(&mut self, path: &Path, text: String) -> u32 {
        self.files.push((path.to_owned(), text));
        self.files.len() as u32 - 1
    }

    pub fn text(&self, file: u32) -> &str {
        self.files.get(file as usize).map_or("", |(_, text)| text)
    }

    /// The line of this place without its end. Each message shows one, and a long file can have a message for each of its lines.
    pub fn line(&self, at: At) -> &str {
        self.find_line(at).unwrap_or("")
    }

    fn find_line(&self, at: At) -> Option<&str> {
        let (text, mut starts) = (self.text(at.file), self.starts.borrow_mut());
        let starts = starts.entry(at.file).or_insert_with(|| {
            let ends = text.bytes().enumerate().filter(|(_, byte)| *byte == b'\n');
            iter::once(0).chain(ends.map(|(end, _)| end + 1)).collect()
        });
        let start = *starts.get((at.line as usize).checked_sub(1)?)?;
        text[start..].lines().next()
    }

    pub fn path(&self, file: u32) -> &Path {
        self.files.get(file as usize).map_or(Path::new(""), |(path, _)| path)
    }

    /// The files that a line names, perhaps with stars.
    pub fn find(&self, at: At, base: &Path, pattern: &str) -> Vec<PathBuf> {
        self.seek(base, pattern);
        let (found, broken) = glob::find(base, pattern);
        self.cannot_list(at, broken);
        found
    }

    /// Files may be missing that nobody knows of, and then something would be open that a line in one of them closes.
    pub(crate) fn cannot_list(&self, at: At, broken: Vec<Broken>) {
        for Broken { folder, why, is_of_other } in broken {
            let text = format!("cannot list the files in {}: {why}", folder.display());
            // This says nothing about the folder, and the next time it may be there.
            let is_short = named::has_too_many(&why) || why.kind() == ErrorKind::OutOfMemory;
            if named::is_closed(&why) || (is_of_other && !is_short) {
                // Patterns like /home/*/sites/*.conf go through the folders of many people. None of them keeps the others from starting.
                self.left_out.borrow_mut().push(Problem::note(at, text));
                continue;
            }
            let fix = if named::has_too_many(&why) {
                "Allow more open files, with LimitNOFILE in the service or with fs.file-max for the whole machine".to_owned()
            } else {
                format!("See what is wrong with it: ls -la {}", folder.display())
            };
            self.broken.borrow_mut().push(Problem::new(at, text, Fix::Do(fix)));
        }
    }

    /// What there is to say about folders that cannot be listed, once.
    pub(crate) fn broken(&self) -> Vec<Problem> {
        self.broken.take()
    }

    pub fn seek(&self, base: &Path, pattern: &str) {
        self.sought.borrow_mut().extend(std::path::absolute(base.join(pattern)));
    }

    pub fn sought(&self) -> impl Iterator<Item = PathBuf> {
        self.sought.borrow().clone().into_iter()
    }

    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.files.iter().map(|(path, _)| &**path)
    }

    /// Says what nobody gets, and why. A start tells it, because nobody has asked for a check then.
    pub(crate) fn close(&self, at: At, text: &str) {
        let text = format!("{}: {}", self.place(at), self.hide(at, text));
        let mut closed = self.closed.borrow_mut();
        if !closed.contains(&text) {
            closed.push(text);
        }
    }

    /// What is closed, so that the other sites can answer.
    pub fn closed(&self) -> Vec<String> {
        self.closed.borrow().iter().map(|text| format!("{text}. Then run: jetgate reload")).collect()
    }

    /// Somebody does without this line of another server.
    pub fn leave_out(&self, line: &Line, instead: &str) {
        if is_gate(line) {
            let (at, start) = (line.at(), line.at().column as usize);
            // As it was written, because readers change the case.
            let written = self.line(at).get(start..start + at.length as usize).and_then(|text| text.split_whitespace().next());
            let name = written.unwrap_or(line.name()).trim_matches(['<', '>']);
            let text = format!("\"{name}\" is left out, so it keeps nobody out any more. If this is not for everybody, use {instead}");
            self.left_out.borrow_mut().push(Problem::note(line.at(), text));
        }
    }

    /// What there is to say about the lines that were left out, once.
    pub fn left_out(&self) -> Vec<Problem> {
        self.left_out.take()
    }

    /// `file:line`
    pub fn place(&self, at: At) -> String {
        format!("{}:{}", self.path(at.file).display(), at.line)
    }

    /// A text about the line at this place, without the passwords and keys that stand there.
    pub fn hide(&self, at: At, text: &str) -> String {
        secret::hide_in(text, self.line(at))
    }

    /// What to do about a problem, and how the line looks then. Secrets are hidden in both.
    pub fn advice(&self, problem: &Problem) -> (String, String) {
        let at = problem.at;
        let (line, start, end) = secret::mark(self.line(at), at.column as usize, (at.column + at.length) as usize);
        let hide = |text: &str| self.hide(at, text);
        match &problem.fix {
            Fix::Nothing => <_>::default(),
            Fix::Do(text) => (hide(text), String::new()),
            Fix::Add(place, text) => (format!("Add this {place}:"), hide(text)),
            Fix::Line(text) => ("Write this instead:".to_owned(), hide(text.trim())),
            Fix::Skip => {
                // Behind a "{" the remark would count for the first line of the block.
                let whole =
                    if line.trim_end().ends_with('{') { format!("# {SKIP}\n{}", line.trim()) } else { format!("{} # {SKIP}", line.trim()) };
                ("If you can do without it, write this instead. nginx can still read it:".to_owned(), whole)
            }
            Fix::Here(text) => {
                let text = hide(text);
                let (Some(before), Some(after)) = (line.get(..start), line.get(end..)) else {
                    return ("Write this instead:".to_owned(), text);
                };
                if line.len() > 160 && !text.is_empty() {
                    return ("Write this instead of the marked text:".to_owned(), text);
                }
                // The space before a word goes with it.
                let before = if text.is_empty() { before.trim_end() } else { before };
                if text.is_empty() && before.is_empty() && after.trim().is_empty() {
                    return ("Remove the marked text.".to_owned(), String::new());
                }
                ("Write this instead:".to_owned(), format!("{before}{text}{after}").trim().to_owned())
            }
        }
    }

    /// Shows a problem with the line it lies in, points at the word, and says what to do. Secrets in the line are hidden.
    pub fn show(&self, problem: &Problem) -> impl fmt::Display + use<> {
        let at = problem.at;
        let mut out = String::new();
        let (todo, right) = self.advice(problem);
        let empty = " ".repeat(at.line.to_string().len());
        let mut left = String::new();
        if self.files.is_empty() || at.line == 0 {
            out.push_str(&problem.text);
        } else {
            let _ = write!(out, "{}:{}: {}", self.place(at), at.column + 1, self.hide(at, &problem.text));
            if let Some(line) = self.find_line(at) {
                let start = (at.column as usize).min(line.len());
                let end = (start + at.length.max(1) as usize).min(line.len().max(start + 1));
                let (line, start, end) = secret::mark(line, start, end);
                // A long line is shown around the word.
                let from = floor(&line, if start > 100 { start - 40 } else { 0 });
                let to = floor(&line, (from + 160).min(line.len()));
                let shown = line[from..to].replace('\t', " ");
                let before = line.get(from..start).map_or(0, |text| text.chars().count());
                let marks = line.get(start..end.min(to)).map_or(1, |text| text.chars().count().max(1));
                let _ = write!(out, "\n  {} | {shown}\n  {empty} | {}{}", at.line, " ".repeat(before), "^".repeat(marks));
                left = " ".repeat(shown.len() - shown.trim_start().len());
            }
        }
        if !todo.is_empty() {
            let _ = write!(out, "\n  {todo}");
        }
        // What is right stands below what is wrong, so that both can be compared.
        for line in right.lines() {
            let _ = write!(out, "\n  {empty} | {left}{line}");
        }
        if let Some(other) = problem.see {
            let _ = write!(out, "\n  The other one: {}", self.place(other));
        }
        out
    }
}

/// Written as a remark in a file of nginx, it leaves out the next line, or the one it stands behind.
pub const SKIP: &str = "jetgate: skip";

/// Whether a line of another server decides who gets in. Without it a path is open, so nobody leaves it out unnoticed.
pub fn is_gate(line: &Line) -> bool {
    const NAMES: &str = " allow deny satisfy internal limit_except valid_referers ssl_verify_client js_access require requireall requireany \
         requirenone order limitexcept sslverifyclient sslrequire block ";
    // These only say more about others.
    const HARMLESS: &str = " auth_delay auth_request_set authname ";
    let name = line.name().to_ascii_lowercase();
    let is_in = |list: &str| list.contains(&format!(" {name} "));
    let refuses = |word: &Word| matches!(&*word.text, "deny" | "auth" | "reject" | "tarpit" | "silent-drop" | "401" | "403" | "444");
    is_in(NAMES)
        || (name.starts_with("auth") || name.starts_with("secure_link") || name.contains("access_by_lua")) && !is_in(HARMLESS)
        || matches!(&*name, "return" | "http-request" | "tcp-request") && line.words.iter().skip(1).take(2).any(refuses)
        || line.block.iter().flatten().any(is_gate)
}

/// What to do about such a line that cannot be read here. The other text names lines of the same server that can.
pub fn without(line: &Line, instead: &str) -> Fix {
    match is_gate(line) {
        true => {
            Fix::Do(format!("Without this line everybody gets in. Use {instead}. If everybody may come here, write \"# {SKIP}\" above it."))
        }
        false => Fix::Skip,
    }
}

fn floor(line: &str, mut at: usize) -> usize {
    while !line.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// A block can fit on one line. A continued Apache comment may hide its opening brace.
/// Skip braces inside quotes, variables and comments.
pub(crate) fn has_block(text: &str) -> bool {
    let mut reader = Reader::new(text, 0);
    loop {
        match reader.next() {
            Ok(Token::Open | Token::Close) => return true,
            Ok(Token::End) | Err(_) => return false,
            _ => {}
        }
    }
}

/// Reads our own language.
pub fn parse(sources: &Sources, file: u32) -> Result<Vec<Line>, Problem> {
    let mut reader = Reader::new(sources.text(file), file);
    // The lines of each open block, and the line that opened it.
    let mut open: Vec<(Vec<Line>, Line)> = Vec::new();
    let mut lines = Vec::new();
    let (mut line, mut remarks) = (Line::default(), Vec::new());
    let mut ends = Ends::default();
    loop {
        let token = reader.next()?;
        let at = reader.token_at;
        match token {
            Token::Word(word) => {
                if line.words.is_empty() {
                    line.remarks = std::mem::take(&mut remarks);
                }
                line.words.push(word);
            }
            Token::Comma => match line.words.last_mut() {
                Some(word) => word.comma = true,
                None => return Err(Problem::new(at, "nothing stands before this comma", Fix::Here(String::new()))),
            },
            Token::Remark(text) => remarks.push(text),
            Token::Open => {
                if line.words.is_empty() {
                    // Some people write the "{" into the next line.
                    match lines
                        .pop_if(|last: &mut Line| last.block.is_none() && last.words.last().is_some_and(|word| word.at.line + 1 == at.line))
                    {
                        Some(last) => line = last,
                        None => {
                            let fix = if open.is_empty() { "example.com {" } else { "/path/* {" };
                            let text = "nothing stands before this \"{\", so nobody knows whose block it is";
                            return Err(Problem::new(at, text, Fix::Here(fix.to_owned())));
                        }
                    }
                }
                if open.len() >= DEEP {
                    let fix = Fix::Do(format!("Write it with fewer blocks. {DEEP} in each other are possible."));
                    return Err(Problem::new(at, "too many blocks in each other", fix));
                }
                open.push((std::mem::take(&mut lines), std::mem::take(&mut line)));
            }
            Token::EndOfLine | Token::Close | Token::End => {
                // A list may go on after a comma.
                if token == Token::EndOfLine && line.words.last().is_some_and(|word| word.comma) {
                    continue;
                }
                if !line.words.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                if token == Token::Close {
                    let Some((outer, mut opener)) = open.pop() else { return Err(ends.too_many(at)) };
                    ends.close(sources, opener.at(), at);
                    opener.block = Some(std::mem::replace(&mut lines, outer));
                    lines.push(opener);
                } else if token == Token::End {
                    return match open.last() {
                        Some((_, opener)) => Err(ends.missing(sources, opener.at())),
                        None => Ok(lines),
                    };
                }
            }
        }
    }
}

#[derive(Debug)]
enum Token {
    Word(Word),
    Comma,
    Remark(String),
    Open,
    Close,
    EndOfLine,
    End,
}

impl PartialEq for Token {
    fn eq(&self, other: &Self) -> bool {
        std::mem::discriminant(self) == std::mem::discriminant(other)
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    line: u32,
    line_start: usize,
    file: u32,
    token_at: At,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str, file: u32) -> Self {
        Self { text, at: 0, line: 1, line_start: 0, file, token_at: At::default() }
    }

    fn next(&mut self) -> Result<Token, Problem> {
        let bytes = self.text.as_bytes();
        while let Some(&byte) = bytes.get(self.at) {
            let start = self.at;
            // What this token is, how long it is, or nothing if there is more to skip.
            let ends_here = |at: usize| matches!(bytes.get(at), None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';'));
            let token = match byte {
                b' ' | b'\t' | b'\r' => None,
                b'\\' if matches!(self.text[start + 1..].trim_start_matches(['\r', ' ', '\t']).as_bytes().first(), Some(b'\n')) => {
                    self.at += self.text[start..].find('\n').unwrap_or(0) + 1;
                    (self.line, self.line_start) = (self.line + 1, self.at);
                    continue;
                }
                b'\n' | b';' => Some(Token::EndOfLine),
                b',' => Some(Token::Comma),
                b'{' if ends_here(start + 1) || bytes[start + 1] == b'}' => Some(Token::Open),
                b'}' if ends_here(start + 1) => Some(Token::Close),
                b'#' => {
                    let end = self.text[start..].find('\n').map_or(self.text.len(), |n| start + n);
                    self.at = end;
                    self.token_at = self.place(start);
                    return Ok(Token::Remark(self.text[start + 1..end].trim().to_owned()));
                }
                _ => return self.word(),
            };
            self.at += 1;
            let line = self.line;
            self.token_at = self.place(start);
            if byte == b'\n' {
                (self.line, self.line_start) = (line + 1, self.at);
            }
            if let Some(token) = token {
                return Ok(token);
            }
        }
        Ok(Token::End)
    }

    fn place(&self, start: usize) -> At {
        At { file: self.file, line: self.line, column: (start - self.line_start) as u32, length: (self.at - start) as u32 }
    }

    fn word(&mut self) -> Result<Token, Problem> {
        let bytes = self.text.as_bytes();
        let start = self.at;
        let mut text = Vec::new();
        let quote = Some(bytes[start]).filter(|quote| matches!(quote, b'"' | b'\''));
        if let Some(quote) = quote {
            let (line, line_start) = (self.line, self.line_start);
            self.at += 1;
            loop {
                let Some(&byte) = bytes.get(self.at) else {
                    let at = At { file: self.file, line, column: (start - line_start) as u32, length: 1 };
                    let end = self.text[start..].find(['\n', '\r', ';']).map_or(self.text.len(), |end| start + end);
                    let at = At { length: (end - start) as u32, ..at };
                    let right = format!("{}{}", &self.text[start..end], char::from(quote));
                    return Err(Problem::new(at, "this quotation mark is never closed", Fix::Here(right)));
                };
                self.at += 1;
                match byte {
                    b'\\' if bytes.get(self.at).is_some_and(|&next| next == quote || next == b'\\') => {
                        text.push(bytes[self.at]);
                        self.at += 1;
                    }
                    b'\n' => {
                        text.push(byte);
                        (self.line, self.line_start) = (self.line + 1, self.at);
                    }
                    _ if byte == quote => break,
                    _ => text.push(byte),
                }
            }
            self.token_at = At { file: self.file, line, column: (start - line_start) as u32, length: (self.at - start) as u32 };
            if !matches!(bytes.get(self.at), None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';' | b',' | b'}')) {
                let right = format!("{} ", &self.text[start..self.at]);
                return Err(Problem::new(self.token_at, "a space is missing after this quotation", Fix::Here(right)));
            }
        } else {
            while let Some(&byte) = bytes.get(self.at) {
                let after = bytes.get(self.at + 1);
                let is_last = matches!(after, None | Some(b' ' | b'\t' | b'\r' | b'\n'));
                match byte {
                    b' ' | b'\t' | b'\r' | b'\n' => break,
                    b',' | b';' if is_last => break,
                    b'}' if is_last && !holds_open_brace(&bytes[start..self.at]) => break,
                    _ => self.at += 1,
                }
            }
            text.extend_from_slice(&bytes[start..self.at]);
            self.token_at = self.place(start);
        }
        let text = String::from_utf8_lossy(&text).into_owned();
        Ok(Token::Word(Word { text, at: self.token_at, quoted: quote.is_some(), comma: false }))
    }
}

/// Whether a closing brace would belong to the word itself, as in `{host}`.
fn holds_open_brace(word: &[u8]) -> bool {
    word.iter().filter(|&&byte| byte == b'{').count() > word.iter().filter(|&&byte| byte == b'}').count()
}

/// Writes lines the way they are read.
pub fn write(lines: &[Line]) -> String {
    let mut out = String::new();
    write_lines(lines, 0, &mut out);
    out
}

fn write_lines(lines: &[Line], depth: usize, out: &mut String) {
    for (number, line) in lines.iter().enumerate() {
        // Air around blocks, and before a remark.
        let before = number.checked_sub(1).map(|n| &lines[n]);
        let indent = "    ".repeat(depth);
        // `else` stands behind the brace that ends the block before it.
        let goes_on = line.name() == "else" && line.remarks.is_empty() && before.is_some_and(|before| before.block.is_some());
        if goes_on {
            out.pop();
            out.push(' ');
        } else if before.is_some_and(|before| before.block.is_some() || line.block.is_some() || !line.remarks.is_empty()) {
            out.push('\n');
        }
        for remark in &line.remarks {
            let _ = writeln!(out, "{}", format!("{indent}# {remark}").trim_end());
        }
        if !goes_on {
            out.push_str(&indent);
        }
        for (n, word) in line.words.iter().enumerate() {
            if n > 0 {
                out.push(' ');
            }
            // A text that is the same for everybody has to say with quotes that it is meant.
            let is_key = match (line.name(), n) {
                ("limit", 2..) => line.words[n - 1].text == "per" && word.text != "client",
                ("pick", 2) => line.words[1].text == "by",
                ("cache-key", 1) => word.text != "off",
                // The address of a page, unless it is "as" or what stands behind it.
                ("errors", 2..) => is_alone(&word.text) && word.text != "as" && line.words[n - 1].text != "as",
                _ => false,
            };
            if is_key && !word.text.contains('{') {
                write_quoted(&word.text, out);
            } else {
                write_word(word, n == 0, out);
            }
            if word.comma {
                out.push(',');
            }
        }
        match &line.block {
            Some(block) if block.is_empty() => out.push_str(" {}\n"),
            Some(block) => {
                out.push_str(" {\n");
                write_lines(block, depth + 1, out);
                let _ = writeln!(out, "{indent}}}");
            }
            None => out.push('\n'),
        }
    }
}

/// A value in a condition. One that would be a word of the condition itself gets quotes.
pub(crate) fn as_value(word: Word) -> Word {
    Word { quoted: word.quoted || matches!(&*word.text, "and" | "not" | "or"), ..word }
}

/// Whether this is a word such as `syslog`, and no path, address, value or number.
pub(crate) fn is_alone(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic()) && text.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
}

/// Whether this is a value that would be a word of the language, or a pattern, without its quotes.
pub(crate) fn is_told_apart(word: &Word) -> bool {
    let words = ["and", "default", "else", "none", "not", "off", "ok", "on", "or", "owasp", "renew", "update", "watch", "with"];
    word.quoted && (words.contains(&&*word.text) || word.text.starts_with(['~', '=']))
}

pub(crate) fn write_word(word: &Word, is_first: bool, out: &mut String) {
    let text = &word.text;
    if is_told_apart(word) {
        return write_quoted(text, out);
    }
    // A pattern at the start of a line in a table has its quotes behind its sign.
    if is_first && !word.quoted && text.starts_with('~') && text.contains([' ', '\t', '"']) {
        let sign = if text.starts_with("~*") { "~*" } else { "~" };
        out.push_str(sign);
        out.push(' ');
        return write_quoted(&text[sign.len()..], out);
    }
    // In the middle of a line every word with a quotation mark gets quotes, because that is easier to read.
    if is_one_word(text) && (is_first || !text.contains('"')) { out.push_str(text) } else { write_quoted(text, out) }
}

/// Whether the reader takes this text without quotes as one word, and as nothing else. This is the other side of [`Reader::next`].
fn is_one_word(text: &str) -> bool {
    let bytes = text.as_bytes();
    let (Some(first), Some(last)) = (bytes.first(), bytes.last()) else { return false };
    let is_sign = match first {
        b'#' | b'"' | b'\'' | b',' | b';' => true,
        b'{' => matches!(bytes.get(1), None | Some(b';' | b'}')),
        b'}' => matches!(bytes.get(1), None | Some(b';')),
        _ => false,
    };
    let ends_early = match last {
        b',' | b';' | b'\\' => true,
        b'}' => !holds_open_brace(&bytes[..bytes.len() - 1]),
        _ => false,
    };
    !is_sign && !ends_early && !text.contains([' ', '\t', '\n', '\r'])
}

fn write_quoted(text: &str, out: &mut String) {
    out.push('"');
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        // A backslash is itself, except before a quotation mark or another backslash.
        if c == '"' || c == '\\' && matches!(rest.peek(), None | Some('"' | '\\')) {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
}

/// How many letters differ between two words, for suggestions.
pub fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut corner = std::mem::replace(&mut row[0], i + 1);
        for (j, &y) in b.iter().enumerate() {
            let up = row[j + 1];
            row[j + 1] = (corner + usize::from(x != y)).min(up + 1).min(row[j] + 1);
            corner = up;
        }
    }
    row[b.len()]
}

/// The word that was probably meant.
pub fn nearest<'a>(word: &str, all: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    // Letters are left out more often than they are mistaken for others. Of two that are equally near, the first is taken.
    let has_all = |long: &str, short: &str| {
        let mut letters = long.chars();
        short.chars().all(|letter| letters.any(|c| c == letter))
    };
    let is_odd = |known: &str| !has_all(known, word) && !has_all(word, known);
    let near = all.into_iter().map(|known| (distance(word, known), known)).min_by_key(|&(far, known)| (far, is_odd(known)))?;
    (near.0 <= 1 + word.len() / 4 && near.0 < near.1.len()).then_some(near.1)
}

/// Names that lie in no order, in one, so that everybody reads the same advice.
pub fn sorted<V>(all: &HashMap<String, V>) -> Vec<&str> {
    let mut all: Vec<&str> = all.keys().map(String::as_str).collect();
    all.sort_unstable();
    all
}

/// Remembers where blocks end, to say later which "}" is missing or too much.
#[derive(Default)]
pub struct Ends {
    /// The block that ended last, and where.
    last: Option<(At, At)>,
    /// A block whose "}" stands further left than its head: probably the end of another one.
    odd: Option<(At, At)>,
}

impl Ends {
    pub fn close(&mut self, sources: &Sources, head: At, end: At) {
        self.last = Some((head, end));
        let left = |at: At| {
            let line = sources.line(at);
            line.len() - line.trim_start().len()
        };
        if head.line != end.line && left(end) < left(head) && self.odd.is_none() {
            self.odd = Some((head, end));
        }
    }

    pub fn too_many(&self, at: At) -> Problem {
        let fix = match self.last {
            Some((head, end)) => format!("Delete it. The block that begins in line {} has ended in line {} already.", head.line, end.line),
            None => "Delete it.".to_owned(),
        };
        Problem::new(at, "this \"}\" closes nothing", Fix::Do(fix))
    }

    /// `head` is the innermost block that is open at the end of the file.
    pub fn missing(&self, sources: &Sources, head: At) -> Problem {
        let (head, place) = match self.odd {
            Some((head, end)) => (head, format!("before line {}", end.line)),
            None => (head, "after its last line".to_owned()),
        };
        let line = sources.line(head);
        let whole = At { column: (line.len() - line.trim_start().len()) as u32, length: line.trim().len() as u32, ..head };
        Problem::new(whole, "this block has no end", Fix::Add(place, "}".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<Vec<Line>, String> {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("a.conf"), text.to_owned());
        parse(&sources, file).map_err(|problem| sources.show(&problem).to_string())
    }

    fn plain(lines: &[Line]) -> String {
        let one = |line: &Line| {
            let words: Vec<_> = line.words.iter().map(|w| format!("{}{}", w.text, if w.comma { "," } else { "" })).collect();
            let block = line.block.as_ref().map_or(String::new(), |block| format!("[{}]", plain(block)));
            words.join("|") + &block
        };
        lines.iter().map(one).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn lines_that_keep_others_out_are_known() {
        let is_one = |text: &str| is_gate(&read(text).unwrap()[0]);
        for text in [
            "auth_pam staff",
            "auth_basic staff",
            "deny all",
            "AuthLDAPURL ldap://a.test",
            "Require group staff",
            "access_by_lua_file a.lua",
            "return 403",
            "http-request deny if bad",
            "tcp-request connection reject",
            "if ($a) { return 403 }",
            "location /a { proxy_pass http://a.test\nlocation /b { deny all } }",
        ] {
            assert!(is_one(text), "{text}");
        }
        for text in [
            "auth_delay 5s",
            "random_index on",
            "return 200 ok",
            "http-request set-header X 1",
            "location /a { root /b }",
            "server_name auth.test",
        ] {
            assert!(!is_one(text), "{text}");
        }
    }

    /// Whatever a word holds, and wherever it stands, the reader gets it back. A file of another server can have any text in quotes.
    #[test]
    fn every_word_is_read_as_it_was_written() {
        let signs = ["a", "{", "}", "#", ";", ",", "\"", "'", "\\", " ", "\t", "\n", "\r", "~", "é"];
        let word = |text: String| Word { text, at: At::default(), quoted: true, comma: false };
        for number in 0..signs.len().pow(4) {
            let text: String = (0..4).map(|place| signs[number / signs.len().pow(place) % signs.len()]).collect();
            for text in [&text[..], text.trim_start_matches('a')] {
                let line = |words| Line { words, block: None, remarks: Vec::new() };
                let lines =
                    [line(vec![word(text.to_owned()), word("1".to_owned())]), line(vec![word("set".to_owned()), word(text.to_owned())])];
                let written = write(&lines);
                let found = read(&written).unwrap_or_else(|problem| panic!("{text:?} was written as\n{written}{problem}"));
                let found: Vec<Vec<_>> = found.iter().map(|line| line.words.iter().map(|word| &*word.text).collect()).collect();
                assert_eq!(found, [[text, "1"], ["set", text]], "{written}");
            }
        }
    }

    #[test]
    fn reads_lines_and_blocks() {
        for (text, expected) in [
            ("a.org { files /var/www }", "a.org[files|/var/www]"),
            ("a.org, b.org {\n\tfiles /srv;\n}\n", "a.org,|b.org[files|/srv]"),
            ("a 1,\n  2 # why\nb", "a|1,|2 b"),
            ("a \"x y\" 'z \"w\"' \"\"", "a|x y|z \"w\"|"),
            ("a b\\\n  c", "a|b\\ c"),
            ("a b \\\n  c", "a|b|c"),
            ("r https://{host}{uri}", "r|https://{host}{uri}"),
            ("x { r {host} }", "x[r|{host}]"),
            ("x { r a}", "x[r|a]"),
            ("x {}", "x[]"),
            ("p ~ ^/a{2}$ \"\\d\\\\\"", "p|~|^/a{2}$|\\d\\"),
            ("h a:b;c d;", "h|a:b;c|d"),
        ] {
            let lines = read(text).unwrap();
            assert_eq!(plain(&lines), expected, "{text}");
            // What is written reads the same again.
            assert_eq!(plain(&read(&write(&lines)).unwrap()), expected, "{}", write(&lines));
        }
    }

    #[test]
    fn finds_the_word_that_was_meant() {
        let known = ["files", "app", "redirect", "certificate"];
        assert_eq!(nearest("flies", known), Some("files"));
        assert_eq!(nearest("certficate", known), Some("certificate"));
        assert_eq!(nearest("gzip", known), None);
        assert_eq!((distance("abc", "abc"), distance("abc", "acb"), distance("", "ab")), (0, 2, 2));
    }
}
