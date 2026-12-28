//! The bodies of PROPFIND, PROPPATCH and LOCK.

use crate::xml::{self, Event, Reader};
use crate::{Name, Wrong, answer::is_live};

/// The longest owner of a lock.
const OWNER: usize = 1024;

/// The properties that somebody asks for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Asked {
    All,
    /// Only which ones there are.
    Names,
    These(Vec<Name>),
}

impl Asked {
    /// Whether the answer needs what programs have given to a file.
    pub fn is_about_own(&self) -> bool {
        match self {
            Self::These(names) => !names.iter().all(is_live),
            _ => true,
        }
    }
}

/// The lock that somebody wants.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Wish {
    pub is_shared: bool,
    /// Who wants it, as XML that can stand in an answer. Its attributes are left out.
    pub owner: Vec<u8>,
}

/// Which properties a PROPFIND asks for.
pub fn propfind(body: &[u8]) -> Result<Asked, Wrong> {
    if body.is_empty() {
        return Ok(Asked::All);
    }
    let mut asked = None;
    elements(body, "propfind", |path| match path {
        [kind] => {
            let kind = match () {
                () if kind.is("allprop") => Asked::All,
                () if kind.is("propname") => Asked::Names,
                () if kind.is("prop") => Asked::These(Vec::new()),
                () => return Ok(()),
            };
            // One excludes the others.
            asked.replace(kind).map_or(Ok(()), |_| Err(Wrong::Request))
        }
        [kind, name] if kind.is("prop") => {
            if let Some(Asked::These(names)) = &mut asked {
                names.push(name.clone());
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    asked.ok_or(Wrong::Request)
}

/// The lock that a LOCK asks for. `None`: the body is empty, so a lock is renewed.
pub fn lock(body: &[u8]) -> Result<Option<Wish>, Wrong> {
    if body.is_empty() {
        return Ok(None);
    }
    let text = xml::text(body)?;
    let mut reader = Reader::new(&text);
    let (mut path, mut is_shared, mut is_write, mut owner) = (Vec::new(), None, false, Vec::new());
    while let Some(event) = reader.next()? {
        match event {
            Event::Start(name) => {
                path.push(name);
                match path.as_slice() {
                    [root] if !root.is("lockinfo") => return Err(Wrong::Request),
                    [_, scope, kind] if scope.is("lockscope") && (kind.is("shared") || kind.is("exclusive")) => {
                        if is_shared.replace(kind.is("shared")).is_some() {
                            return Err(Wrong::Request);
                        }
                    }
                    [_, kind, write] if kind.is("locktype") => is_write |= write.is("write"),
                    [_, own, .., name] if own.is("owner") => {
                        xml::begin(name, &mut owner);
                        owner.push(b'>');
                    }
                    _ => {}
                }
            }
            Event::Text(text) => {
                if path.get(1).is_some_and(|own| own.is("owner")) {
                    xml::escape(&text, &mut owner);
                }
            }
            Event::End => {
                if let [_, own, .., name] = path.as_slice()
                    && own.is("owner")
                {
                    xml::finish(name, &mut owner);
                }
                path.pop();
            }
        }
        if owner.len() > OWNER {
            return Err(Wrong::Request);
        }
    }
    match is_shared {
        Some(is_shared) if is_write => Ok(Some(Wish { is_shared, owner })),
        _ => Err(Wrong::Request),
    }
}

/// Goes through a body and hands over where each element stands: the names below the root down to its own.
fn elements(body: &[u8], root: &str, mut found: impl FnMut(&[Name]) -> Result<(), Wrong>) -> Result<(), Wrong> {
    let text = xml::text(body)?;
    let mut reader = Reader::new(&text);
    let mut path = Vec::new();
    while let Some(event) = reader.next()? {
        match event {
            Event::Start(name) => {
                path.push(name);
                if !path[0].is(root) {
                    return Err(Wrong::Request);
                }
                found(&path[1..])?;
            }
            Event::Text(_) => {}
            Event::End => drop(path.pop()),
        }
    }
    Ok(())
}
