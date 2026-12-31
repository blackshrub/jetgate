//! The properties that programs give to files. A server keeps them with the file, as the XML that they came in.

use crate::xml::{self, Event, Reader};
use crate::{Name, Wrong, answer};

/// The four that Windows Explorer sets after each file that it has written. If they are refused, it says that this has failed.
const WINDOWS: [&[u8]; 4] = [b"Win32CreationTime", b"Win32LastAccessTime", b"Win32LastModifiedTime", b"Win32FileAttributes"];

/// A property that is set, with its element as text that can stand in any answer. Without a text it is taken away.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    pub name: Name,
    pub text: Option<Vec<u8>>,
}

/// What a PROPPATCH does, in its order.
pub fn proppatch(body: &[u8]) -> Result<Vec<Change>, Wrong> {
    let all = changes(&xml::text(body)?, |path| match path {
        [root, change, prop] if root.is("propertyupdate") && prop.is("prop") && (change.is("set") || change.is("remove")) => {
            Some(change.is("set"))
        }
        _ => None,
    })?;
    if all.is_empty() { Err(Wrong::Request) } else { Ok(all) }
}

/// Whether a PROPPATCH only wants what Windows Explorer always wants. It can go on without that.
pub fn is_from_windows(changes: &[Change]) -> bool {
    changes.iter().all(|Change { name, .. }| name.space == b"urn:schemas-microsoft-com:" && WINDOWS.contains(&name.name.as_slice()))
}

/// Goes through a text and collects the elements at some places: `is_set` gets the names around each one.
fn changes(text: &str, is_set: impl Fn(&[Name]) -> Option<bool>) -> Result<Vec<Change>, Wrong> {
    let (mut reader, mut path, mut all) = (Reader::new(text), Vec::new(), Vec::new());
    while let Some(event) = reader.next()? {
        match event {
            Event::Start(name) => match is_set(&path) {
                Some(is_set) => {
                    let text = reader.element()?;
                    all.push(Change { name, text: is_set.then_some(text) });
                }
                None => path.push(name),
            },
            Event::Text(_) => {}
            Event::End => drop(path.pop()),
        }
    }
    Ok(all)
}

/// What a file has got from programs.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Properties(Vec<(Name, Vec<u8>)>);

impl Properties {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Reads what `write` has written. Of anything else, nothing is left.
    pub fn read(kept: &[u8]) -> Self {
        if kept.is_empty() {
            return Self::default();
        }
        let whole = [b"<kept>", kept, b"</kept>"].concat();
        let all = xml::text(&whole).and_then(|text| {
            let (mut reader, mut all) = (Reader::new(&text), Vec::new());
            // The element around them.
            reader.next()?;
            while let Some(event) = reader.next()? {
                if let Event::Start(name) = event {
                    all.push((name, reader.element()?));
                    // They came with many requests, and the limit is one for a request.
                    reader.count_again();
                }
            }
            Ok(all)
        });
        Self(all.unwrap_or_default())
    }

    /// The same as text, one after the other. Nothing: there are none.
    pub fn write(&self) -> Vec<u8> {
        self.0.iter().map(|(_, text)| &text[..]).collect::<Vec<_>>().concat()
    }

    /// Does all of it, or nothing if one is a property that only the server knows. Returns the status of each one.
    pub fn change(&mut self, changes: Vec<Change>) -> Vec<(Name, u16)> {
        let is_fine = !changes.iter().any(|change| answer::is_live(&change.name));
        let mut said = Vec::with_capacity(changes.len());
        for Change { name, text } in changes {
            let status = match is_fine {
                true => 200,
                false if answer::is_live(&name) => 403,
                false => 424,
            };
            if is_fine {
                self.0.retain(|(own, _)| *own != name);
                self.0.extend(text.map(|text| (name.clone(), text)));
            }
            said.push((name, status));
        }
        said
    }

    pub(crate) fn get(&self, name: &Name) -> Option<&[u8]> {
        self.0.iter().find(|(own, _)| own == name).map(|(_, text)| &text[..])
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&Name, &[u8])> {
        self.0.iter().map(|(name, text)| (name, &text[..]))
    }
}
