//! "userlist" and "http-request auth": who comes in with a name and a password.
use super::{
    conditions::parted,
    sites::{Part, Sites, own},
};
use crate::{
    nginx::{make, word},
    tree::{Line, Word},
};
use std::mem;

const FORM: &str = "Write it like this: http-request auth realm Members unless { http_auth(LIST) }";
const HASH: &str = "Make a new one with this command, and write here what stands behind the colon: htpasswd -nB NAME";
const USER: &str = "Write a line such as this into the list: user alice password $2y$10$...";
const PLAIN: &str = "Everybody who may read the file sees these passwords. A hash is safer, and \"htpasswd -nB NAME\" makes one";
pub(super) const TWICE: &str = "another line asks for a password for the same requests";
pub(super) const ONCE: &str = "Write one userlist with the names for both, and one line \"http-request auth\".";
/// The hashes that HAProxy has as well.
const HASHES: &[&str] = &["$2a$", "$2b$", "$2y$", "$5$", "$6$", "$1$"];

/// Is this a line that asks for a password?
pub(super) fn is_login(line: &Line) -> bool {
    line.name() == "http-request" && line.words.get(1).is_some_and(|word| word.text == "auth")
}

fn is_called(line: &Line, kind: &str, name: &str) -> bool {
    line.name() == kind && line.words.get(1).is_some_and(|word| word.text == name)
}

/// One question of a condition, with the signs in front of it.
struct Question<'w> {
    words: &'w [Word],
    is_not: bool,
    /// The list that it asks for a name, and the groups.
    names: Option<&'w [Word]>,
}

/// These words, if they ask a list for the name and the password.
fn names(words: &[Word]) -> Option<&[Word]> {
    let (first, groups) = words.split_first()?;
    let is_it = match parted(&first.text).0 {
        "http_auth" => groups.is_empty(),
        "http_auth_group" => !groups.is_empty() && !groups.iter().any(|group| group.text.starts_with('-')),
        _ => false,
    };
    is_it.then_some(words)
}

/// The questions of a condition. One of these groups must hold, with everything in it.
fn questions<'w>(words: &'w [Word], lines: &'w [Line]) -> Option<Vec<Vec<Question<'w>>>> {
    let mut groups = vec![Vec::new()];
    let (mut start, mut at, mut is_not) = (0, 0, false);
    while let Some(first) = words.get(at) {
        at += 1;
        let name = first.text.trim_start_matches('!');
        is_not ^= (first.text.len() - name.len()) % 2 == 1;
        if name.is_empty() {
            continue;
        }
        if name == "||" || name.eq_ignore_ascii_case("or") {
            groups.push(Vec::new());
            (start, is_not) = (at, false);
            continue;
        }
        let names = if name == "{" {
            let end = at + words[at..].iter().position(|word| word.text == "}")?;
            let inner = &words[at..end];
            at = end + 1;
            names(inner)
        } else {
            let mut acls = lines.iter().filter(|line| is_called(line, "acl", name));
            // Several lines with one name are "or", and a login cannot say that.
            acls.next().filter(|_| acls.next().is_none()).and_then(|line| names(&line.words[2..]))
        };
        groups.last_mut()?.push(Question { words: &words[start..at], is_not: mem::take(&mut is_not), names });
        start = at;
    }
    Some(groups)
}

/// Which names a condition asks for, and its words without that question. Nothing if it is not certain that everybody else
/// gets the question for the password.
fn placed<'w>(words: &'w [Word], lines: &'w [Line]) -> Option<(&'w [Word], Vec<Word>)> {
    let (first, words) = words.split_first()?;
    let groups = questions(words, lines)?;
    let without = |group: &[Question], at: Option<usize>| -> Vec<Word> {
        group.iter().enumerate().filter(|(number, _)| Some(*number) != at).flat_map(|(_, one)| one.words.to_vec()).collect()
    };
    let (names, rest) = match (&*first.text, &groups[..]) {
        ("if", [group]) => {
            let at = group.iter().position(|one| one.is_not && one.names.is_some())?;
            (group[at].names?, without(group, Some(at)))
        }
        ("unless", groups) => {
            let at = groups.iter().position(|group| matches!(&group[..], [one] if !one.is_not && one.names.is_some()))?;
            let others = groups.iter().enumerate().filter(|(number, _)| *number != at);
            let others: Vec<Vec<Word>> = others.map(|(_, group)| without(group, None)).collect();
            (groups[at][0].names?, others.join(&word(first, "or")))
        }
        _ => return None,
    };
    let rest = if rest.is_empty() { rest } else { [vec![first.clone()], rest].concat() };
    Some((names, rest))
}

impl<'a> Sites<'a> {
    /// Our "login" for a line "http-request auth", and the rest of its condition.
    pub fn login(&mut self, part: &Part<'a>, line: &'a Line) -> Option<(Line, Vec<Word>)> {
        let (title, words) = match &line.words[2..] {
            [realm, title, words @ ..] if realm.text == "realm" => (title.clone(), words),
            words => (word(&line.words[1], part.name()), words),
        };
        let Some((names, rest)) = placed(words, part.own) else {
            self.wrong(line.at(), "nobody can see here which names this line lets in", FORM);
            return None;
        };
        let users = self.users(names)?;
        Some((make(line, "login", vec![Word { quoted: true, ..title }]).with_block(users), rest))
    }

    /// The login of a backend. HAProxy asks for it after all lines of the frontend.
    pub fn login_behind(&mut self, part: &Part<'a>) -> Option<Line> {
        let mut lines = part.own.iter().filter(|line| is_login(line));
        let line = lines.next()?;
        if let Some(line) = lines.next() {
            self.wrong(line.at(), TWICE, ONCE);
        }
        let (login, rest) = self.login(part, line)?;
        if let Some(first) = rest.first() {
            let what = "Write the line with its whole condition into the frontend, or lead only these requests to this backend.";
            self.wrong(first.at, "in a backend the password is asked for all requests or for none", what);
            return None;
        }
        Some(login)
    }

    /// The names of a list that may come in, with their hashes.
    fn users(&mut self, asked: &[Word]) -> Option<Vec<Line>> {
        let (first, groups) = asked.split_first()?;
        let list = parted(&first.text).1;
        let Some(head) = self.lists.iter().copied().find(|head| is_called(head, "userlist", list)) else {
            let what = "Write the list into this file: a line \"userlist NAME\", and below it user alice password $2y$10$...";
            self.wrong(first.at, format!("there is no userlist \"{list}\""), what);
            return None;
        };
        self.asked.push(list.to_owned());
        let lines = own(head);
        if let Some(group) = groups.iter().find(|group| !lines.iter().any(|line| is_called(line, "group", &group.text))) {
            let what = format!("Write it into the list: group {} users alice,bob", group.text);
            self.wrong(group.at, format!("there is no group \"{}\" in the userlist \"{list}\"", group.text), what);
            return None;
        }
        let has = |names: &str, name: &str| names.split(',').any(|one| one == name);
        let mut users = Vec::new();
        for line in lines.iter().filter(|line| line.name() != "group") {
            let (name, hash, own) = self.user(line)?;
            let members = |line: &Line, group: &str| {
                is_called(line, "group", group) && line.words.get(3).is_some_and(|names| has(&names.text, &name.text))
            };
            let is_in = |group: &Word| has(&own, &group.text) || lines.iter().any(|line| members(line, &group.text));
            if groups.is_empty() || groups.iter().any(is_in) {
                users.push(make(line, "user", vec![name, hash]));
            }
        }
        if users.is_empty() {
            self.wrong(first.at, format!("nobody could come in: the userlist \"{list}\" has no name for this line"), USER);
            return None;
        }
        Some(users)
    }

    /// The name, the hash and the groups in a line "user".
    fn user(&mut self, line: &Line) -> Option<(Word, Word, String)> {
        let [kind, name, options @ ..] = &line.words[..] else {
            self.wrong(line.at(), "this line has no name", USER);
            return None;
        };
        if kind.text != "user" {
            self.not_read(line.at(), &kind.text, Some(USER));
            return None;
        }
        let (mut hash, mut groups) = (None, String::new());
        for option in options.chunks(2) {
            match option {
                [kind, text] if kind.text == "password" => {
                    if !HASHES.iter().any(|start| text.text.starts_with(start)) {
                        self.wrong(text.at, "jetgate does not know this kind of hash", HASH);
                        return None;
                    }
                    hash = Some(text.clone());
                }
                [kind, text] if kind.text == "insecure-password" => {
                    self.note(kind.at, PLAIN, &name.text);
                    hash = Some(Word { quoted: true, ..word(text, format!("{{PLAIN}}{}", text.text)) });
                }
                [kind, text] if kind.text == "groups" => groups.clone_from(&text.text),
                _ => {
                    self.not_read(option[0].at, &option[0].text, Some(USER));
                    return None;
                }
            }
        }
        if hash.is_none() {
            self.wrong(line.at(), format!("\"{}\" has no password", name.text), USER);
        }
        Some((name.clone(), hash?, groups))
    }
}
