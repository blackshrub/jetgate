//! Lines of nginx as a file that nginx reads, for a configuration that comes together out of many.
use crate::tree::{At, Line, Word};
use std::iter::repeat_n;

/// The lines with their blocks, which are the same when somebody reads them again, and for each line of the text where it was before.
pub fn write(lines: &[Line]) -> (String, Vec<At>) {
    let mut out = Out::default();
    out.write(lines, 0);
    (out.text, out.places)
}

#[derive(Default)]
struct Out {
    text: String,
    places: Vec<At>,
}

impl Out {
    fn put(&mut self, text: &str, at: At) {
        self.text.push_str(text);
        self.places.extend(repeat_n(at, text.matches('\n').count()));
    }

    fn write(&mut self, lines: &[Line], depth: usize) {
        let space = "    ".repeat(depth);
        for line in lines {
            let at = line.at();
            line.remarks.iter().for_each(|remark| self.put(&format!("{space}# {remark}\n"), at));
            let words: Vec<String> = line.words.iter().map(word).collect();
            self.put(&format!("{space}{}", words.join(" ")), at);
            match &line.block {
                // Its inside is another language, and nobody has kept it.
                None if line.name().ends_with("_by_lua_block") => self.put(" { }\n", at),
                None => self.put(";\n", at),
                Some(block) => {
                    self.put(" {\n", at);
                    self.write(block, depth + 1);
                    self.put(&format!("{space}}}\n"), at);
                }
            }
        }
    }
}

fn word(word: &Word) -> String {
    let is_plain = !word.quoted && !word.text.is_empty() && !word.text.contains([' ', '\t', '\r', '\n', ';', '{', '}', '"', '\'', '#']);
    let text = word.text.replace('\\', r"\\");
    if is_plain { text } else { format!("\"{}\"", text.replace('"', "\\\"")) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::Sources;
    use std::path::Path;

    fn read(text: &str) -> Vec<Line> {
        let mut sources = Sources::default();
        let file = sources.add(Path::new("nginx.conf"), text.to_owned());
        super::super::parse(&sources, file).unwrap()
    }

    fn bare(lines: &[Line]) -> Vec<(Vec<&str>, &[String], Option<String>)> {
        let inside = |line: &Line| line.block.as_ref().map(|block| format!("{:?}", bare(block)));
        lines.iter().map(|line| (line.words.iter().map(|word| &*word.text).collect(), &*line.remarks, inside(line))).collect()
    }

    #[test]
    fn what_is_written_reads_the_same() {
        let first = read(
            r#"# Two of them
            http {
                log_format main '$remote_addr "$request" \t \\ \d';
                map $a $b { default ""; "~^(?<x>[^|]+)\|\k<x>$" "${x}#1"; ~*\.css$ 'it''; }
                server { listen 80; location ~* \.(css|js)$ { return 200 "a;b{c}"; } # at the end
                    content_by_lua_block { ngx.say("}") } }
            }"#
            .replace("'it''", r"'it\''")
            .as_str(),
        );
        let (text, places) = write(&first);
        let again = read(&text);
        assert_eq!(bare(&first), bare(&again), "{text}");
        assert_eq!(text, write(&again).0);
        let numbers: Vec<u32> = places.iter().map(|at| at.line).collect();
        let row = |what: &str| numbers[text.lines().position(|line| line.contains(what)).unwrap()];
        assert_eq!((numbers.len(), row("log_format"), row("map"), row("location")), (text.lines().count(), 3, 4, 5), "{text}");
    }
}
