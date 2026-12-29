//! "basic_auth": who comes in with a name and a password.

use super::{Sites, fields::Change};
use crate::{
    nginx::make,
    tree::{Line, Word},
};

const NEW: &str = "Make a new hash with this command: caddy hash-password --algorithm bcrypt";

impl Sites<'_> {
    /// Our "login" with the names in its block.
    pub(super) fn login(&mut self, line: &Line, words: &[Word]) -> Option<Change> {
        let title = match words {
            [] => None,
            [kind] if kind.text == "bcrypt" => None,
            [kind, title] if kind.text == "bcrypt" => Some(Word { quoted: true, ..title.clone() }),
            [kind, ..] if matches!(&*kind.text, "argon2id" | "scrypt") => {
                self.wrong(kind.at, format!("jetgate does not know hashes of the kind \"{}\"", kind.text), NEW);
                return None;
            }
            _ => {
                let fix = "Write basic_auth /admin/* bcrypt \"Members only\"";
                self.wrong(line.at(), "\"basic_auth\" takes the kind of the hashes and a title", fix);
                return None;
            }
        };
        let mut users = Vec::new();
        for user in line.block.iter().flatten() {
            match &user.words[..] {
                [name, hash] if ["$2a$", "$2b$", "$2y$"].iter().any(|start| hash.text.starts_with(start)) => {
                    users.push(make(user, "user", vec![name.clone(), hash.clone()]));
                }
                [_, hash] => {
                    self.wrong(hash.at, "jetgate does not know this kind of hash", NEW);
                    return None;
                }
                _ => {
                    self.wrong(user.at(), "a line in \"basic_auth\" has a name and a hash", NEW);
                    return None;
                }
            }
        }
        if users.is_empty() {
            self.wrong(
                line.at(),
                "\"basic_auth\" has no names, so nobody could come in",
                "Write a line with a name and a hash into its block",
            );
            return None;
        }
        let login = make(line, "login", title.into_iter().collect()).with_block(users);
        Some(Change { lines: vec![login], is_late: false })
    }
}
