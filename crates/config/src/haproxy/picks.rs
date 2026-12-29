//! Rules that choose a server: "use-server" in a backend. Each server that such a line names has a group of its own, with
//! the others of the backend behind it.
use super::{
    answers::text,
    conditions::{Reader, Test, UNREACHED, under},
    servers::Group,
};
use crate::{nginx::word, tree::Line};

const LINE: &str = "Write the name of a server and a condition: use-server a if { path_beg /reports }";
const ALWAYS: &str = "Take this line out, and write \"backup\" behind the other servers.";

pub(super) fn is_pick(line: &Line) -> bool {
    line.name() == "use-server"
}

impl Reader<'_, '_> {
    /// The lines of this backend that choose a server, with its name behind "app" until `lead` knows the groups. The first
    /// condition that is met decides, here as in HAProxy.
    pub fn picks(&mut self) -> Vec<Line> {
        let (mut out, mut is_over) = (Vec::new(), false);
        for line in self.part.own.iter().filter(|line| is_pick(line)) {
            let Some(name) = line.words.get(1) else {
                self.wrong::<()>(line.at(), "this line names no server", LINE);
                continue;
            };
            let when = if is_over { Some(None) } else { self.when(&line.words[2..], &name.text) };
            let tests = match when {
                Some(Some(tests)) => tests,
                Some(None) => {
                    self.sites.note(line.at(), UNREACHED, &text(line));
                    continue;
                }
                None => continue,
            };
            let from = &line.words[0];
            let app = vec![Line { words: vec![word(from, "app"), name.clone()], ..Line::default() }];
            is_over = tests.is_empty();
            match (is_over, out.is_empty()) {
                (true, true) => {
                    self.wrong::<()>(line.at(), "this line chooses the same server for every request", ALWAYS);
                }
                (true, false) => out.push(Line { words: vec![word(from, "else")], block: Some(app), ..Line::default() }),
                (false, true) => out = under(from, &tests, app),
                (false, false) => {
                    out.push(Line { words: Test::all(from, "else if", &tests), block: Some(app), ..Line::default() });
                }
            }
        }
        out
    }
}

/// Puts the groups in place of the names of servers that `picks` has written.
pub(super) fn lead(steps: &mut [Line], group: &Group) {
    for line in steps {
        if let Some(block) = &mut line.block {
            lead(block, group);
        }
        if line.name() == "app" {
            // A name that no group has is a problem already.
            let to = group.picks.iter().find(|(server, _)| *server == line.words[1].text);
            let name = to.map_or(&*group.name, |(_, to)| &*to.words[1].text);
            line.words[1] = word(&line.words[1], format!("{}{name}", group.scheme));
        }
    }
}
