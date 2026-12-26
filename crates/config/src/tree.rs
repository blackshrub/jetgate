//! The form of a configuration before anybody knows what it means: lines of words, and blocks of lines. Files of other servers are
//! turned into the same form, so there is one place where a line gets its meaning.
use std::{
    fmt::{self, Write},
    fs,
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
#[derive(Default)]
pub struct Sources(Vec<(PathBuf, String)>);

/// Something that is wrong, or only worth knowing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    pub at: At,
    pub text: String,
}

impl Problem {
    pub fn new(at: At, text: impl Into<String>) -> Self {
        Self { at, text: text.into() }
    }
}

impl Sources {
    pub fn read(&mut self, path: &Path) -> Result<u32, String> {
        let text = fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Ok(self.add(path, String::from_utf8_lossy(&text).into_owned()))
    }

    pub fn add(&mut self, path: &Path, text: String) -> u32 {
        self.0.push((path.to_owned(), text));
        self.0.len() as u32 - 1
    }

    pub fn text(&self, file: u32) -> &str {
        self.0.get(file as usize).map_or("", |(_, text)| text)
    }

    pub fn path(&self, file: u32) -> &Path {
        self.0.get(file as usize).map_or(Path::new(""), |(path, _)| path)
    }

    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.0.iter().map(|(path, _)| &**path)
    }

    /// `file:line`
    pub fn place(&self, at: At) -> String {
        format!("{}:{}", self.path(at.file).display(), at.line)
    }

    /// Shows a problem with the line it lies in, and points at the word.
    pub fn show(&self, problem: &Problem) -> impl fmt::Display + use<> {
        let at = problem.at;
        let mut out = String::new();
        if self.0.is_empty() || at.line == 0 {
            return problem.text.clone();
        }
        let _ = write!(out, "{}:{}: {}", self.place(at), at.column + 1, problem.text);
        if let Some(line) = self.text(at.file).lines().nth(at.line as usize - 1) {
            let start = (at.column as usize).min(line.len());
            let end = (start + at.length.max(1) as usize).min(line.len().max(start + 1));
            // A long line is shown around the word.
            let from = floor(line, if start > 100 { start - 40 } else { 0 });
            let to = floor(line, (from + 160).min(line.len()));
            let shown = line[from..to].replace('\t', " ");
            let before = line.get(from..start).map_or(0, |text| text.chars().count());
            let marks = line.get(start..end.min(to)).map_or(1, |text| text.chars().count().max(1));
            let _ = write!(out, "\n    {shown}\n    {}{}", " ".repeat(before), "^".repeat(marks));
        }
        out
    }
}

fn floor(line: &str, mut at: usize) -> usize {
    while !line.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// Reads our own language.
pub fn parse(sources: &Sources, file: u32) -> Result<Vec<Line>, Problem> {
    let mut reader = Reader { text: sources.text(file), at: 0, line: 1, line_start: 0, file, token_at: At::default() };
    // The lines of each open block, and the line that opened it.
    let mut open: Vec<(Vec<Line>, Line)> = Vec::new();
    let mut lines = Vec::new();
    let (mut line, mut remarks) = (Line::default(), Vec::new());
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
                None => return Err(Problem::new(at, "a comma without anything before it")),
            },
            Token::Remark(text) => remarks.push(text),
            Token::Open => {
                if line.words.is_empty() {
                    return Err(Problem::new(at, "a block needs a name before the \"{\""));
                }
                if open.len() >= DEEP {
                    return Err(Problem::new(at, "too many blocks in each other"));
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
                    let Some((outer, mut opener)) = open.pop() else {
                        return Err(Problem::new(at, "this \"}\" closes nothing"));
                    };
                    opener.block = Some(std::mem::replace(&mut lines, outer));
                    lines.push(opener);
                } else if token == Token::End {
                    return match open.last() {
                        Some((_, opener)) => Err(Problem::new(opener.at(), "this block is never closed with a \"}\"")),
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

impl Reader<'_> {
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
                    return Err(Problem::new(at, "this quotation mark is never closed"));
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
                return Err(Problem::new(self.token_at, "a space is missing after this quotation"));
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
        if before.is_some_and(|before| before.block.is_some() || line.block.is_some() || !line.remarks.is_empty()) {
            out.push('\n');
        }
        let indent = "    ".repeat(depth);
        for remark in &line.remarks {
            let _ = writeln!(out, "{}", format!("{indent}# {remark}").trim_end());
        }
        out.push_str(&indent);
        for (n, word) in line.words.iter().enumerate() {
            if n > 0 {
                out.push(' ');
            }
            write_word(word, n == 0, out);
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

fn write_word(word: &Word, is_first: bool, out: &mut String) {
    let text = &word.text;
    let special = text.is_empty()
        || text.contains([' ', '\t', '\n', '\r', '"'])
        || text.starts_with(['#', '\'', ','])
        || text.ends_with([',', ';', '\\'])
        || matches!(&**text, "{" | "}")
        || text.ends_with('}') && !holds_open_brace(&text.as_bytes()[..text.len() - 1]);
    if !special || is_first && !text.contains(' ') && !text.is_empty() {
        return out.push_str(text);
    }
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
    let near = all.into_iter().map(|known| (distance(word, known), known)).min()?;
    (near.0 <= 1 + word.len() / 4 && near.0 < near.1.len()).then_some(near.1)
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
    fn points_at_mistakes() {
        for (text, expected) in [
            ("a {\n b", "a.conf:1:1: this block is never closed with a \"}\"\n    a {\n    ^"),
            ("a\n  }", "a.conf:2:3: this \"}\" closes nothing\n      }\n      ^"),
            ("a \"b", "a.conf:1:3: this quotation mark is never closed\n    a \"b\n      ^"),
            ("a \"b\"c", "a.conf:1:3: a space is missing after this quotation\n    a \"b\"c\n      ^^^"),
            ("{", "a.conf:1:1: a block needs a name before the \"{\"\n    {\n    ^"),
        ] {
            assert_eq!(read(text).unwrap_err(), expected);
        }
        assert!(read(&"a {\n".repeat(100)).is_err());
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
