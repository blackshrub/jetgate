//! Text with `%{TX.score}` parts, and the names of the variables that rules set themselves.
use crate::vars::{Var, VarSet};
use std::collections::HashMap;

/// Every name that rules use with `TX` and the other stores. Each gets a slot, so no name is compared while a request runs.
/// The slots 0 to 9 are `TX:0` to `TX:9`, the captures of the last pattern. The one after them is set by the form reader.
pub struct Names {
    list: Vec<(Var, Box<[u8]>)>,
    index: HashMap<(Var, Box<[u8]>), u16>,
    /// The variables that templates read.
    pub used: VarSet,
    pub(crate) limits: crate::pattern::Limits,
    pub(crate) selectors: HashMap<Box<[u8]>, crate::pattern::Pattern>,
}

impl Default for Names {
    fn default() -> Self {
        let mut names = Self {
            list: Vec::new(),
            index: HashMap::new(),
            limits: Default::default(),
            selectors: HashMap::new(),
            used: VarSet::default(),
        };
        for n in b'0'..=b'9' {
            names.slot(Var::Tx, &[n]);
        }
        names.slot(Var::Tx, b"msc_multipart_filename_mismatch");
        names
    }
}

impl Names {
    /// 1 when a part of a form gives two file names and they differ.
    pub const MISMATCH: u16 = 10;

    pub fn slot(&mut self, store: Var, name: &[u8]) -> u16 {
        let name: Box<[u8]> = name.to_ascii_lowercase().into();
        *self.index.entry((store, name)).or_insert_with_key(|key| {
            self.list.push(key.clone());
            u16::try_from(self.list.len() - 1).expect("fewer than 65536 names")
        })
    }

    /// `name` must be in lower case.
    pub fn find(&self, store: Var, name: &[u8]) -> Option<u16> {
        self.index.get(&(store, name.into())).copied()
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (u16, Var, &[u8])> {
        (0..).zip(&self.list).map(|(slot, (store, name))| (slot, *store, &name[..]))
    }

    pub fn name(&self, slot: u16) -> &[u8] {
        &self.list[usize::from(slot)].1
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Piece {
    Text(Box<[u8]>),
    Slot(u16),
    Var(Var, Option<Box<[u8]>>),
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Template(pub Vec<Piece>);

impl Template {
    pub fn parse(text: &str, names: &mut Names) -> Result<Self, String> {
        let mut pieces = Vec::new();
        let mut rest = text;
        while let Some(at) = rest.find("%{") {
            let Some(end) = rest[at..].find('}') else { break };
            if at > 0 {
                pieces.push(Piece::Text(rest.as_bytes()[..at].into()));
            }
            let body = &rest[at + 2..at + end];
            rest = &rest[at + end + 1..];
            let (name, key) = body.split_once(['.', ':']).map_or((body, None), |(n, k)| (n, Some(k)));
            let (name, key) = key_of(name).map_or((name, key), |store| (store, Some("key")));
            let var = Var::parse(name).ok_or_else(|| format!("%{{{body}}} is not a known variable"))?;
            names.used = names.used.with(var);
            if let Some(key) = key.filter(|k| k.starts_with('/')) {
                let selector = key[1..].strip_suffix('/').ok_or_else(|| format!("close the pattern in %{{{body}}} with /"))?;
                let pattern = crate::pattern::Pattern::selector(&format!("(?i){selector}"))?;
                names.selectors.insert(key.as_bytes().into(), pattern);
                pieces.push(Piece::Var(var, Some(key.as_bytes().into())));
                continue;
            }
            pieces.push(match key {
                Some(key) if var.is_store() => Piece::Slot(names.slot(var, key.as_bytes())),
                _ => Piece::Var(var, key.map(|k| k.as_bytes().into())),
            });
        }
        if !rest.is_empty() {
            pieces.push(Piece::Text(rest.as_bytes().into()));
        }
        Ok(Self(pieces))
    }

    /// What the text begins with in every request, in lower case like the names of variables.
    pub fn start(&self) -> Vec<u8> {
        if let Some(Piece::Text(start)) = self.0.first() { start.to_ascii_lowercase() } else { Vec::new() }
    }

    /// The text, when nothing in it changes from request to request.
    pub fn fixed(&self) -> Option<&[u8]> {
        match &self.0[..] {
            [] => Some(b""),
            [Piece::Text(t)] => Some(t),
            _ => None,
        }
    }
}

/// `SESSIONID` and `USERID` are the keys of two collections.
pub fn key_of(name: &str) -> Option<&'static str> {
    [("SESSIONID", "SESSION"), ("USERID", "USER")].into_iter().find(|(id, _)| id.eq_ignore_ascii_case(name)).map(|(_, store)| store)
}

/// Reads a number like `atoi`: leading spaces, a sign, digits, and nothing else counts.
pub fn number(s: &[u8]) -> i64 {
    let s = s.trim_ascii_start();
    let (negative, digits) = match s {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, s),
    };
    let n = digits.iter().take_while(|b| b.is_ascii_digit()).fold(0i64, |n, d| n.saturating_mul(10).saturating_add(i64::from(d - b'0')));
    if negative { -n } else { n }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_macros() {
        let mut names = Names::default();
        let t = Template::parse("a %{tx.1}-%{TX.Foo} %{REQUEST_HEADERS.host}%{MATCHED_VAR}", &mut names).unwrap();
        let foo = names.find(Var::Tx, b"foo").unwrap();
        assert_eq!(
            t.0,
            [
                Piece::Text(b"a ".to_vec().into()),
                Piece::Slot(1),
                Piece::Text(b"-".to_vec().into()),
                Piece::Slot(foo),
                Piece::Text(b" ".to_vec().into()),
                Piece::Var(Var::RequestHeaders, Some(b"host".to_vec().into())),
                Piece::Var(Var::MatchedVar, None),
            ]
        );
        assert!(Template::parse("%{nothing.x}", &mut names).is_err());
        assert_eq!(Template::parse("50%", &mut names).unwrap().fixed(), Some(&b"50%"[..]));
    }

    #[test]
    fn reads_numbers_like_atoi() {
        for (text, n) in [("", 0), ("x", 0), (" 12ab", 12), ("-5", -5), ("+7", 7), ("- 5", 0), ("99999999999999999999", i64::MAX)] {
            assert_eq!(number(text.as_bytes()), n, "{text}");
        }
    }
}
