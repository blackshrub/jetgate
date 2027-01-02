//! A configuration of another server, written in our own words.
use crate::{
    report::{Checked, check_text},
    secret,
    tree::{self, At, Fix, Line, Problem, Word},
};
use plain::named;
use std::{
    collections::{BTreeSet, HashSet},
    path::{Path, PathBuf},
};

impl Checked {
    /// All of it as one file that may lie anywhere. `base` is the folder from which its paths count until now.
    pub fn converted(&self, base: &Path) -> Result<String, Vec<Problem>> {
        // The other server only warns about these. In our own language they are mistakes.
        let wrong: Vec<Problem> = self.notes.iter().filter(|note| !matches!(note.fix, Fix::Nothing)).cloned().collect();
        let Some(config) = self.config.as_ref().filter(|_| wrong.is_empty()) else { return Err(wrong) };
        let relative: HashSet<(At, &str)> = config.relative.iter().map(|(at, text)| (*at, &**text)).collect();
        let mut lines = self.lines.clone();
        each_word(&mut lines, &mut |word| {
            if relative.contains(&(word.at, &*word.text)) {
                word.text = base.join(&word.text).display().to_string();
            }
        });
        self.close(&mut lines);
        let text = self.beginning() + &tree::write(&lines);
        // Nobody should find out later that the new file says something else.
        let new = check_text("jetgate.conf", text.clone(), "");
        let place = match new.problems.first() {
            Some(problem) => new.sources.text(problem.at.file).lines().nth(problem.at.line.saturating_sub(1) as usize),
            None if is_same(&lines, &new.lines) => return Ok(text),
            None => None,
        };
        // The files of another server may have lines that are a mistake in our own. Then the reason helps more than the line alone.
        if let Some(problem) = new.problems.first().filter(|problem| !matches!(problem.fix, Fix::Nothing)) {
            let what = format!("files of jetgate cannot have this line: {}", secret::hide(place.unwrap_or_default().trim()));
            let why = secret::hide(&problem.text);
            return Err(vec![Problem::new(At::default(), format!("{what}\n  The reason: {why}"), problem.fix.clone())]);
        }
        let what = format!(
            "jetgate cannot write this configuration in its own language: {}",
            secret::hide(place.unwrap_or("a line changes its meaning"))
        );
        let fix = "jetgate can use the files as they are. Please report this: https://github.com/blackshrub/jetgate/issues";
        Err(vec![Problem::new(At::default(), what, Fix::Do(fix.to_owned()))])
    }

    /// The new file does not read those of before, so it has to say itself that nobody gets them if they lie in the folder of a site.
    fn close(&self, lines: &mut [Line]) {
        let files: Vec<PathBuf> = self.files().iter().filter_map(|(path, _)| named::canonicalize(path).ok()).collect();
        // "internal" takes them out of lists too, and "respond" closes them for a path that the configuration itself has changed.
        for site in lines {
            let at = site.at();
            let Some(block) = &mut site.block else { continue };
            let mut paths = BTreeSet::new();
            paths_to(&files, block, "/", &mut paths);
            // Other signs could mean a pattern or a value.
            paths.retain(|path| path.chars().all(|c| c.is_alphanumeric() || "/._-+@~".contains(c)));
            paths.retain(|path| block.iter().all(|line| line.words.iter().all(|word| word.text != *path)));
            let closed = |path| Line::new(at, [path]).with_block(vec![Line::new(at, ["internal"]), Line::new(at, ["respond", "404"])]);
            block.extend(paths.into_iter().map(closed));
        }
    }

    /// Where the new file comes from, and what there is to know about it.
    fn beginning(&self) -> String {
        let files = self.files();
        let first = files.first().map(|(path, _)| path.display().to_string()).unwrap_or_default();
        let others = if files.len() > 1 { " and the files that it includes" } else { "" };
        let mut text = format!("Converted from {first}{others}.\n");
        self.not_needed(usize::MAX, &mut text);
        text.lines().map(|line| format!("# {line}").trim_end().to_owned() + "\n").chain(["\n".to_owned()]).collect()
    }
}

/// The paths at which a visitor could ask for one of these files. `start` is what the block around these lines takes off a path.
fn paths_to(files: &[PathBuf], lines: &[Line], start: &str, paths: &mut BTreeSet<String>) {
    for line in lines {
        let folder = line.words.get(1).filter(|_| matches!(line.name(), "files" | "root"));
        if let Some(folder) = folder.and_then(|word| named::canonicalize(Path::new(&word.text)).ok()) {
            let inner = files.iter().filter_map(|file| file.strip_prefix(&folder).ok()?.to_str());
            inner.for_each(|name| paths.extend([format!("/{name}"), format!("{start}{name}")]));
        }
        let Some(block) = &line.block else { continue };
        let mut starts = line.words.iter().filter_map(|word| word.text.strip_suffix('*')).filter(|text| text.starts_with('/')).peekable();
        if starts.peek().is_none() {
            paths_to(files, block, start, paths);
        }
        starts.for_each(|start| paths_to(files, block, start, paths));
    }
}

fn each_word(lines: &mut [Line], change: &mut impl FnMut(&mut Word)) {
    for line in lines {
        line.words.iter_mut().for_each(&mut *change);
        each_word(line.block.as_deref_mut().unwrap_or_default(), change);
    }
}

/// Whether both say the same. Remarks do not count.
fn is_same(one: &[Line], other: &[Line]) -> bool {
    let words = |line: &Line| line.words.iter().map(|word| (word.text.clone(), word.comma, tree::is_told_apart(word))).collect::<Vec<_>>();
    one.len() == other.len()
        && one.iter().zip(other).all(|(one, other)| {
            words(one) == words(other)
                && match (&one.block, &other.block) {
                    (Some(one), Some(other)) => is_same(one, other),
                    (one, other) => one.is_none() && other.is_none(),
                }
        })
}

pub const CALLS: &str = "app grpc:// is for gRPC calls only. For another application write h2c:// in its place, and h2:// in place of \
                         grpcs://";
pub const HTTP2: &str = "app h2c:// and app h2:// ask an application over HTTP/2. If it answers gRPC calls, write grpc:// in place of \
                         h2c://, and grpcs:// in place of h2://";

/// Whether a name or an address in another configuration means gRPC calls. No line there says so, and most examples have this port.
pub fn names_grpc(text: &str) -> bool {
    text.to_ascii_lowercase().contains("grpc") || text.ends_with(":50051")
}
