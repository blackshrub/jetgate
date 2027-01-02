//! Configurations of Caddy: their words, their blocks, and what they import.
use crate::{
    load,
    nginx::Translated,
    tree::{At, Ends, Fix, Line, Problem, Sources, Word},
};
use plain::named;
use std::{collections::HashMap, env, ops::Range, path::Path};

pub mod sites;

/// The file that Caddy begins with.
pub const MAIN: &str = "Caddyfile";

/// So many imports inside of one another are a circle.
const DEEPEST: u8 = 50;

/// Caddy goes by the name of the file as well.
pub fn is_caddyfile(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    name.starts_with("caddyfile") || name.ends_with(".caddyfile")
}

/// Reads a file with everything that it imports, and says it in our language.
pub fn read(sources: &mut Sources, path: &Path, without: &[At]) -> Result<Translated, Problem> {
    let (mut blocks, said) = blocks(sources, path)?;
    blocks.retain(|block| !without.contains(&block.at()));
    Ok(sites::translate(sources, &blocks, said))
}

/// The sites of a file, each with its addresses as words, and among them the settings and the named routes.
pub(crate) fn blocks(sources: &mut Sources, path: &Path) -> Result<(Vec<Line>, Translated), Problem> {
    let mut reader = Reader { sources, snippets: HashMap::new(), rest: Vec::new(), ends: Ends::default(), said: Translated::default() };
    reader.rest = reader.file(path, At::default())?;
    reader.rest.reverse();
    Ok((reader.blocks()?, reader.said))
}

/// A letter and its place. What comes from the environment stands where its name does.
struct Letter {
    /// None is a variable without a value.
    letter: Option<char>,
    at: At,
}

/// Fills in the variables of the environment. Caddy does that before anything else, so a value may be half a line.
fn letters(text: &str, file: u32) -> Vec<Letter> {
    let mut letters = Vec::with_capacity(text.len());
    let (mut at, mut line, mut start) = (0, 1, 0);
    while let Some(letter) = text[at..].chars().next() {
        let place = |length: usize| At { file, line, column: (at - start) as u32, length: length as u32 };
        let inside = text[at..].strip_prefix("{$").and_then(|rest| rest.split('\n').next()?.split_once('}'));
        if let Some((inside, _)) = inside.filter(|(inside, _)| !inside.is_empty()) {
            let length = inside.len() + "{$}".len();
            let (name, usual) = inside.split_once(':').map_or((inside, None), |(name, usual)| (name, Some(usual)));
            match env::var(name).ok().or_else(|| usual.map(str::to_owned)) {
                Some(value) => letters.extend(value.chars().map(|letter| Letter { letter: Some(letter), at: place(length) })),
                None => letters.push(Letter { letter: None, at: place(length) }),
            }
            at += length;
            continue;
        }
        // Some editors on Windows begin a file with this.
        if letter != '\u{feff}' {
            letters.push(Letter { letter: Some(letter), at: place(letter.len_utf8()) });
        }
        at += letter.len_utf8();
        if letter == '\n' {
            (line, start) = (line + 1, at);
        }
    }
    letters
}

/// From the first letter to the last one in the same line.
fn span(letters: &[Letter]) -> At {
    let first = letters.first().map(|letter| letter.at).unwrap_or_default();
    let last = letters.iter().rev().map(|letter| letter.at).find(|at| at.line == first.line).unwrap_or(first);
    At { length: last.column + last.length - first.column, ..first }
}

#[derive(Clone)]
struct Token {
    word: Word,
    /// It is the first one of its line.
    starts: bool,
    /// How many imports it came through.
    depth: u8,
}

impl Token {
    /// Whether it is this brace, and no text that looks like one.
    fn is(&self, brace: &str) -> bool {
        !self.word.quoted && self.word.text == brace
    }
}

/// Splits a file into its words, and collects the variables without a value.
fn split(letters: &[Letter], unset: &mut Vec<At>) -> Result<Vec<Token>, Problem> {
    let is = |at: usize, wanted: char| letters.get(at).is_some_and(|letter| letter.letter == Some(wanted));
    let is_space = |at: usize| letters.get(at).is_none_or(|letter| letter.letter.is_some_and(char::is_whitespace));
    let is_end = |at: usize| is(at, '\n') || is(at, '\r') && is(at + 1, '\n');
    let (mut tokens, mut at, mut starts) = (Vec::new(), 0, true);
    while let Some(first) = letters.get(at) {
        let from = at;
        let mut word = Word::default();
        match first.letter {
            Some('\n') => (at, starts) = (at + 1, true),
            // The line goes on below.
            Some('\\') if is_end(at + 1) => at += if is(at + 1, '\n') { 2 } else { 3 },
            Some(space) if space.is_whitespace() => at += 1,
            Some('#') => {
                at += letters[at..].iter().take_while(|letter| letter.letter != Some('\n')).count();
                continue;
            }
            Some(quote @ ('"' | '`')) => {
                (at, word.quoted) = (at + 1, true);
                while !is(at, quote) {
                    if at >= letters.len() {
                        let fix = Fix::Do(format!("Write {quote} behind the text"));
                        return Err(Problem::new(span(&letters[from..]), "this quote is never closed", fix));
                    }
                    // A backslash goes only in front of a quote, and two of them stay two.
                    if quote == '"' && is(at, '\\') && (is(at + 1, '"') || is(at + 1, '\\')) {
                        word.text.extend(is(at + 1, '\\').then_some('\\'));
                        at += 1;
                    }
                    word.text.extend(letters[at].letter);
                    at += 1;
                }
                at += 1;
            }
            _ => {
                if let Some((text, end)) = heredoc(letters, at)? {
                    (word.text, word.quoted, at) = (text, true, end);
                }
                while !word.quoted && !is_space(at) && !(is(at, '\\') && is_end(at + 1)) {
                    if is(at, '\\') && (is_space(at + 1) || is(at + 1, '<')) {
                        at += 1;
                        continue;
                    }
                    if is(at, '\\') && is(at + 1, '\\') {
                        word.text.push('\\');
                        at += 1;
                    }
                    word.text.extend(letters[at].letter);
                    at += 1;
                }
            }
        }
        unset.extend(letters[from..at].iter().filter(|letter| letter.letter.is_none()).map(|letter| letter.at));
        if word.quoted || !word.text.is_empty() {
            word.at = span(&letters[from..at]);
            tokens.push(Token { word, starts, depth: 0 });
            starts = false;
        }
    }
    Ok(tokens)
}

/// A text of many lines between `<<END` and `END`, and where it stops.
fn heredoc(letters: &[Letter], at: usize) -> Result<Option<(String, usize)>, Problem> {
    let text = |letters: &[Letter]| letters.iter().filter_map(|letter| letter.letter).collect::<String>();
    let until = |from: usize, is_end: fn(char) -> bool| {
        letters[from..].iter().position(|letter| letter.letter.is_some_and(is_end)).map_or(letters.len(), |end| from + end)
    };
    let name_ends = until(at, char::is_whitespace);
    let first = text(&letters[at..name_ends]);
    let Some(name) = first.strip_prefix("<<") else { return Ok(None) };
    let mut from = until(at, |letter| letter == '\n');
    if !matches!(&*text(&letters[name_ends..from]), "" | "\r") {
        return Ok(None);
    }
    let here = span(&letters[at..name_ends]);
    if name.is_empty() || !name.chars().all(|letter| letter.is_ascii_alphanumeric() || matches!(letter, '-' | '_')) {
        let fix = Fix::Do("Write <<END, the text below it, and END in a line of its own".to_owned());
        return Err(Problem::new(here, "the text of many lines has no name that can end it", fix));
    }
    let mut lines = Vec::new();
    while from < letters.len() {
        let end = until(from + 1, |letter| letter == '\n');
        let line = &letters[from + 1..end];
        let indent = line.iter().take_while(|letter| letter.letter.is_some_and(char::is_whitespace)).count();
        if !text(&line[indent..]).starts_with(name) {
            lines.push(line);
            from = end;
            continue;
        }
        // Every line loses as much at its start as the last one has.
        let (margin, mut out) = (text(&line[..indent]), Vec::new());
        for line in lines {
            let whole = text(line).replace('\r', "");
            match whole.strip_prefix(&*margin) {
                Some(rest) => out.push(rest.to_owned()),
                None if whole.is_empty() => out.push(whole),
                None => {
                    let fix = Fix::Do(format!("Begin it with the same spaces or tabs as the line with {name} at the end"));
                    return Err(Problem::new(span(line), "this line stands further to the left than the end of the text", fix));
                }
            }
        }
        return Ok(Some((out.join("\n"), from + 1 + indent + name.len())));
    }
    Err(Problem::new(here, "this text never ends", Fix::Do(format!("Write {name} in a line of its own below it"))))
}

/// Which values of an import a word stands for: `{args[0]}` is the first, `{args[1:]}` are all others.
fn values(text: &str, count: usize) -> Option<Range<usize>> {
    let inside = text.strip_prefix("{args[")?.strip_suffix("]}")?;
    let number = |text: &str, usual| if text.is_empty() { Some(usual) } else { text.parse::<u16>().ok().map(usize::from) };
    let (from, to) = match inside.split_once(':') {
        Some((from, to)) => (number(from, 0)?, number(to, count)?),
        None => (number(inside, count)?, number(inside, count)? + 1),
    };
    (from <= to && to <= count).then_some(from..to)
}

/// Puts the values of an import into a word, also in the old form `{args.0}`.
fn fill(word: &mut Word, args: &[Word]) -> Result<(), Problem> {
    let (mut done, mut rest) = (String::new(), &*word.text);
    while let Some((before, (number, after))) = rest.split_once("{args").and_then(|(before, rest)| Some((before, rest.split_once('}')?))) {
        let Some(value) = number.trim_matches(['.', '[', ']']).parse::<usize>().ok().and_then(|number| args.get(number)) else {
            let text =
                format!("{{args{number}}} asks for a value that the import does not give: it has {}, and they count from 0", args.len());
            return Err(Problem::new(word.at, text, Fix::Do("Write the value behind the name in the line with import".to_owned())));
        };
        done.push_str(before);
        done.push_str(&value.text);
        rest = after;
    }
    done.push_str(rest);
    word.text = done;
    Ok(())
}

fn is_snippet(name: &str) -> bool {
    name.len() > 2 && name.starts_with('(') && name.ends_with(')')
}

struct Reader<'a> {
    sources: &'a mut Sources,
    snippets: HashMap<String, Vec<Token>>,
    /// What is still to be read, the next word last.
    rest: Vec<Token>,
    ends: Ends,
    said: Translated,
}

impl Reader<'_> {
    fn file(&mut self, path: &Path, from: At) -> Result<Vec<Token>, Problem> {
        let file = self.sources.read(path).map_err(|why| load::cannot_read(from, path, why))?;
        let (text, mut unset) = (self.sources.text(file), Vec::new());
        let tokens = split(&letters(text, file), &mut unset)?;
        for at in unset {
            let line = text.lines().nth(at.line as usize - 1).and_then(|line| line.get(at.column as usize..)).unwrap_or_default();
            let name = line.trim_start_matches("{$").split('}').next().unwrap_or_default();
            let fix = format!("Start jetgate with a value for it, or write one here: {{${name}:value}}. {{${name}:}} may be empty");
            self.said.problems.push(Problem::new(at, format!("the variable {name} has no value here"), Fix::Do(fix)));
        }
        Ok(tokens)
    }

    /// The next word. Where an import stands, that is the first one of what it brings.
    fn next(&mut self) -> Result<Option<Token>, Problem> {
        while let Some(token) = self.rest.pop() {
            if !token.starts || token.word.text != "import" {
                return Ok(Some(token));
            }
            self.import(&token)?;
        }
        Ok(None)
    }

    fn same_line(&mut self) -> Option<Token> {
        self.rest.pop_if(|token| !token.starts)
    }

    /// Everything up to the brace that closes a block, as it is written.
    fn raw(&mut self, head: At) -> Result<Vec<Token>, Problem> {
        let (mut depth, mut tokens) = (1, Vec::new());
        while let Some(token) = self.rest.pop() {
            depth += i32::from(token.is("{")) - i32::from(token.is("}"));
            if depth == 0 {
                return Ok(tokens);
            }
            tokens.push(token);
        }
        Err(self.ends.missing(self.sources, head))
    }

    fn import(&mut self, import: &Token) -> Result<(), Problem> {
        let at = import.word.at;
        if import.depth == DEEPEST {
            let fix = Fix::Do("Take out the import that leads back to where it stands".to_owned());
            return Err(Problem::new(at, "the imports lead in a circle", fix));
        }
        let (mut args, mut block) = (Vec::new(), Vec::new());
        while let Some(token) = self.same_line() {
            if token.is("{") {
                block = self.raw(at)?;
                break;
            }
            args.push(token.word);
        }
        if args.is_empty() {
            let fix = Fix::Do("Write the name of a file or of a snippet behind it".to_owned());
            return Err(Problem::new(at, "\"import\" does not say what to import", fix));
        }
        let name = args.remove(0);
        let new = match self.snippets.get(&name.text) {
            Some(tokens) => tokens.clone(),
            None => self.files(&name, at)?,
        };
        let (mut tokens, mut braces, mut is_inside) = (Vec::with_capacity(new.len()), 0, false);
        for mut token in new {
            token.depth = import.depth + 1;
            if braces == 0 && token.starts {
                is_inside = is_snippet(&token.word.text);
            }
            braces += i32::from(token.is("{")) - i32::from(token.is("}"));
            if is_inside {
                // A snippet gets its values when it is imported itself.
                tokens.push(token);
            } else if token.is("{block}") {
                tokens.extend(block.iter().cloned());
            } else if let Some(range) = values(&token.word.text, args.len()) {
                let words = args[range].iter().enumerate();
                tokens.extend(words.map(|(at, word)| Token { word: word.clone(), starts: token.starts && at == 0, ..token }));
            } else {
                fill(&mut token.word, &args)?;
                tokens.push(token);
            }
        }
        self.rest.extend(tokens.into_iter().rev());
        Ok(())
    }

    /// The words of the files that an import names, seen from the file that it stands in.
    fn files(&mut self, name: &Word, import: At) -> Result<Vec<Token>, Problem> {
        let folder = self.sources.path(import.file).parent().unwrap_or(Path::new("")).to_owned();
        if !name.text.contains(['*', '?', '[']) {
            let path = folder.join(&name.text);
            if !named::is_file(&path) {
                let text = format!("there is no file and no snippet named {}", name.text);
                let fix = "Correct the name. A snippet has to stand above the first line that imports it";
                return Err(Problem::new(name.at, text, Fix::Do(fix.to_owned())));
            }
            return self.file(&path, name.at);
        }
        let files = self.sources.find(name.at, &folder, &name.text);
        if files.is_empty() {
            self.said.notes.push(Problem::note(name.at, format!("no file matches {}, so nothing is imported here", name.text)));
        }
        let mut tokens = Vec::new();
        for path in files {
            tokens.extend(self.file(&path, name.at)?);
        }
        Ok(tokens)
    }

    /// All sites, each with its addresses as words. The settings of the server have only their brace.
    fn blocks(&mut self) -> Result<Vec<Line>, Problem> {
        let mut blocks = Vec::<Line>::new();
        while let Some(token) = self.next()? {
            let (mut names, brace) = self.names(token)?;
            let head = names.first().or(brace.as_ref()).map(|word| word.at).unwrap_or_default();
            if names.len() == 1 && is_snippet(&names[0].text) {
                if brace.is_none() {
                    let fix = Fix::Do(format!("Write {} {{ in this line, and }} behind its last one", names[0].text));
                    return Err(Problem::new(head, "a snippet needs braces", fix));
                }
                let tokens = self.raw(head)?;
                let name = names[0].text.trim_matches(['(', ')']).to_owned();
                if self.snippets.insert(name, tokens).is_some() {
                    let text = format!("there are two snippets named {}", names[0].text);
                    return Err(Problem::new(head, text, Fix::Do("Give one of them another name".to_owned())));
                }
                continue;
            }
            let block = self.block(brace.is_some().then_some(head))?;
            names.extend(brace.filter(|_| names.is_empty()));
            blocks.push(Line { words: names, block: Some(block), remarks: Vec::new() });
        }
        Ok(blocks)
    }

    /// The addresses in front of a block, and its brace. A file with only one site can do without braces.
    fn names(&mut self, first: Token) -> Result<(Vec<Word>, Option<Word>), Problem> {
        let (mut names, mut next, mut comma) = (Vec::<Word>::new(), Some(first), None);
        while let Some(mut token) = next {
            let at = token.word.at;
            if token.is("{") && comma.is_none() {
                return Ok((names, Some(token.word)));
            }
            if token.is("{") {
                break;
            }
            if token.is("}") {
                return Err(self.ends.too_many(at));
            }
            if token.starts && !names.is_empty() && comma.is_none() {
                self.rest.push(token);
                return Ok((names, None));
            }
            if token.word.text.starts_with('@') {
                let fix = Fix::Do("Write it into the braces of a site".to_owned());
                return Err(Problem::new(at, "a matcher stands outside of all sites", fix));
            }
            let text = token.word.text.trim_end_matches(',');
            if text.contains(',') || text.len() > 1 && text.ends_with('{') {
                let apart = text.replace(',', ", ").replace('{', " {");
                return Err(Problem::new(at, "a space is missing between these words", Fix::Here(apart)));
            }
            comma = (text.len() < token.word.text.len()).then_some(at);
            token.word.text.truncate(text.len());
            names.extend(Some(token.word).filter(|word| !word.text.is_empty()));
            next = self.next()?;
        }
        match comma {
            Some(at) => {
                let fix = Fix::Do("Write the other address, or take out the comma".to_owned());
                Err(Problem::new(at, "no address follows the comma", fix))
            }
            None => Ok((names, None)),
        }
    }

    /// The lines of a block, up to its brace or to the end of the last file.
    fn block(&mut self, head: Option<At>) -> Result<Vec<Line>, Problem> {
        let mut lines = Vec::new();
        while let Some(token) = self.next()? {
            if token.is("}") {
                let Some(head) = head else { return Err(self.ends.too_many(token.word.at)) };
                self.ends.close(self.sources, head, token.word.at);
                return Ok(lines);
            }
            if token.is("{") {
                let fix = Fix::Do("Write it at the end of the line above, behind a space".to_owned());
                return Err(Problem::new(token.word.at, "this brace stands in a line of its own", fix));
            }
            let mut line = Line { words: vec![token.word], ..Line::default() };
            while let Some(mut token) = self.same_line() {
                if token.is("{") {
                    line.block = Some(self.block(Some(line.at()))?);
                    break;
                }
                if token.is("}") {
                    token.starts = true;
                    self.rest.push(token);
                    break;
                }
                line.words.push(token.word);
            }
            lines.push(line);
        }
        head.map_or(Ok(lines), |head| Err(self.ends.missing(self.sources, head)))
    }
}
