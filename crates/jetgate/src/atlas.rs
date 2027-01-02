//! Where the addresses of visitors are, as the files of the line `countries` say it.
use crate::certificates::{Stamp, stamp};
use config::{model::Config, tree::At, value::Value};
use countries::{Fact, Places};
use plain::named;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

pub struct Atlas {
    files: Vec<File>,
    /// The values that these files cannot fill, and where they stand.
    pub notes: Vec<(At, String)>,
}

#[derive(Clone)]
struct File {
    path: PathBuf,
    stamp: Option<Stamp>,
    places: Arc<Places>,
}

impl Atlas {
    /// A file that is still the same as in `before` is not read again: one for cities has 100 MB.
    pub fn new(config: &Config, base: &Path, before: Option<&Self>) -> Result<Self, String> {
        let open = |path: &PathBuf| {
            let path = base.join(path);
            // It is taken first, so that a change while the file is read is seen the next time.
            let stamp = stamp(&path);
            let is_same = |file: &&File| file.path == path && file.stamp == stamp && stamp.is_some();
            if let Some(file) = before.and_then(|before| before.files.iter().find(is_same)) {
                return Ok(file.clone());
            }
            let wrong = |why: String| format!("{} in the line \"countries\" cannot be used: {why}\n", path.display());
            let bytes = named::read(&path).map_err(|e| wrong(e.to_string()))?;
            let places = Arc::new(Places::read(bytes).map_err(wrong)?);
            Ok(File { path, stamp, places })
        };
        let files = config.countries.iter().map(open).collect::<Result<Vec<File>, String>>()?;
        let is_said = |value: &Value| fact(value).is_some_and(|fact| files.iter().any(|file| file.places.has(fact)));
        let kinds: Vec<_> = files.iter().map(|file| file.places.kind().escape_debug().to_string()).collect();
        let note = |value: &Value| {
            format!("{value} is always empty: the line \"countries\" names no file that says it, only {}", kinds.join(" and "))
        };
        let notes = config.places.iter().filter(|(_, value)| !is_said(value)).map(|(at, value)| (*at, note(value))).collect();
        Ok(Self { files, notes })
    }

    /// The files as they were when they were read.
    pub fn read(&self) -> impl Iterator<Item = (PathBuf, Option<Stamp>)> {
        self.files.iter().map(|file| (file.path.clone(), file.stamp))
    }

    /// Adds what the first file with an answer says about this address. Nothing in it can end the line of a header.
    pub fn write(&self, address: IpAddr, value: &Value, out: &mut Vec<u8>) {
        let Some(fact) = fact(value) else { return };
        let mut texts = self.files.iter().filter_map(|file| file.places.find(address)?.text(fact));
        if let Some(text) = texts.find(|text| !text.is_empty()) {
            out.extend(text.bytes().filter(|byte| !byte.is_ascii_control()));
        }
    }
}

fn fact(value: &Value) -> Option<Fact> {
    Some(match value {
        Value::Country => Fact::Country,
        Value::CountryName => Fact::CountryName,
        Value::Continent => Fact::Continent,
        Value::Region => Fact::Region,
        Value::RegionName => Fact::RegionName,
        Value::City => Fact::City,
        Value::Postcode => Fact::Postcode,
        Value::TimeZone => Fact::TimeZone,
        Value::Latitude => Fact::Latitude,
        Value::Longitude => Fact::Longitude,
        Value::NetworkNumber => Fact::NetworkNumber,
        Value::NetworkOwner => Fact::NetworkOwner,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    /// Both crates have a list of them.
    #[test]
    fn every_value_of_a_place_has_its_fact() {
        for (name, _) in config::value::all() {
            let value = config::value::Value::named(name).unwrap();
            assert_eq!(value.is_place(), super::fact(&value).is_some(), "{name}");
        }
    }
}
