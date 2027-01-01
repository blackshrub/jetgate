//! Reads files that say where an address is: its country, its city or its network (`.mmdb`).
//!
//! The format is public: <https://maxmind.github.io/MaxMind-DB/>. It does no input or output: the file is handed in.
//! It may be damaged, or made by somebody who means harm, so every place and every length in it is checked.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::Range;

/// Behind the last one of these, the file says what it is.
const MARK: &[u8] = b"\xab\xcd\xefMaxMind.com";
/// It stands within so many bytes of the end.
const END: usize = 128 * 1024;
/// So many zeros stand between the tree and the data.
const GAP: usize = 16;
/// No question reads more elements than this, so that no file can hold up a request.
const MOST: u32 = 4096;

/// What a file can say about an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fact {
    /// Two letters, such as `DE`.
    Country,
    /// In English, like all names.
    CountryName,
    /// Two letters, such as `EU`.
    Continent,
    /// The code of a state or a province within its country, such as `BY`.
    Region,
    RegionName,
    City,
    Postcode,
    /// A name such as `Europe/Berlin`.
    TimeZone,
    Latitude,
    Longitude,
    /// The number of the network on the internet (AS number), such as `64496`.
    NetworkNumber,
    /// Who runs this network.
    NetworkOwner,
}

impl Fact {
    /// Where it stands in the data of an address.
    fn path(self) -> &'static [&'static str] {
        match self {
            Self::Country => &["country", "iso_code"],
            Self::CountryName => &["country", "names", "en"],
            Self::Continent => &["continent", "code"],
            Self::Region => &["subdivisions", "0", "iso_code"],
            Self::RegionName => &["subdivisions", "0", "names", "en"],
            Self::City => &["city", "names", "en"],
            Self::Postcode => &["postal", "code"],
            Self::TimeZone => &["location", "time_zone"],
            Self::Latitude => &["location", "latitude"],
            Self::Longitude => &["location", "longitude"],
            Self::NetworkNumber => &["autonomous_system_number"],
            Self::NetworkOwner => &["autonomous_system_organization"],
        }
    }
}

/// A file with the places of addresses.
pub struct Places {
    bytes: Vec<u8>,
    kind: String,
    made: u64,
    /// How many nodes the tree has.
    nodes: usize,
    /// How many bytes a node has: two records of 24, 28 or 32 bits.
    node: usize,
    /// Where the data stands.
    data: Range<usize>,
    /// Whether the tree is made for IPv6.
    six: bool,
    /// The record that IPv4 addresses start from.
    four: usize,
}

impl Places {
    /// Takes the content of a file. The error says what is wrong with it, for the person who named the file.
    pub fn read(bytes: Vec<u8>) -> Result<Self, String> {
        let end = bytes.len().saturating_sub(END);
        let Some(mark) = bytes[end..].windows(MARK.len()).rposition(|part| part == MARK).map(|at| end + at) else {
            return Err(if bytes.starts_with(b"\x1f\x8b") {
                "it is still packed: unpack it with \"gunzip\" first".into()
            } else {
                "it is not a file in the format \".mmdb\", or its end is missing".into()
            });
        };
        let about = &bytes[mark + MARK.len()..];
        let whole = |key: &str| match look(about, 0, &[key]) {
            Some(Value::Whole(number)) => Ok(number),
            _ => Err(damaged(&format!("\"{key}\" is missing"))),
        };
        let version = whole("binary_format_major_version")?;
        if version != 2 {
            return Err(format!("it is written in version {version} of the format, and only version 2 can be read"));
        }
        let node = match whole("record_size")? {
            24 => 6,
            28 => 7,
            32 => 8,
            other => return Err(damaged(&format!("\"record_size\" is {other}"))),
        };
        let six = match whole("ip_version")? {
            4 => false,
            6 => true,
            other => return Err(damaged(&format!("\"ip_version\" is {other}"))),
        };
        let Some(Value::Text(kind)) = look(about, 0, &["database_type"]) else {
            return Err(damaged("\"database_type\" is missing"));
        };
        let kind = String::from_utf8_lossy(kind).into_owned();
        let made = whole("build_epoch")? as u64;
        let nodes = usize::try_from(whole("node_count")?).unwrap_or(usize::MAX);
        // A count that is too large leads past the end of the file.
        let start = nodes.saturating_mul(node).saturating_add(GAP);
        if bytes[..mark].get(start - GAP..start) != Some(&[0; GAP][..]) {
            return Err(damaged("a part of it is missing"));
        }
        let mut places = Self { bytes, kind, made, nodes, node, data: start..mark, six, four: 0 };
        if six {
            places.four = places.walk(0, 0, 96);
        }
        Ok(places)
    }

    /// The name that its maker gave to this kind of file, such as `GeoLite2-Country`.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// When the file was made, in seconds since 1970.
    pub fn made(&self) -> u64 {
        self.made
    }

    /// Whether this kind of file can supply the fact. An unknown kind may supply any fact.
    pub fn has(&self, fact: Fact) -> bool {
        let network = matches!(fact, Fact::NetworkNumber | Fact::NetworkOwner);
        match self.kind() {
            "GeoIP2-Country"
            | "GeoIP2-Country-Shield"
            | "GeoLite2-Country"
            | "DBIP-Country-Lite"
            | "DBIP-Country-Lite (compat=GeoLite2-Country)" => {
                matches!(fact, Fact::Country | Fact::CountryName | Fact::Continent)
            }
            "GeoIP2-City" | "GeoIP2-City-Shield" | "GeoLite2-City" | "DBIP-City-Lite" | "DBIP-City-Lite (compat=GeoLite2-City)" => !network,
            "GeoLite2-ASN" | "DBIP-ASN-Lite" | "DBIP-ASN-Lite (compat=GeoLite2-ASN)" => network,
            _ => true,
        }
    }

    /// What the file says about an address. `::ffff:192.0.2.1` counts as 192.0.2.1.
    pub fn find(&self, address: IpAddr) -> Option<Place<'_>> {
        let record = match address.to_canonical() {
            IpAddr::V4(address) => self.walk(self.four, u128::from(address.to_bits()) << 96, 32),
            IpAddr::V6(address) if self.six => self.walk(0, address.to_bits(), 128),
            IpAddr::V6(_) => return None,
        };
        // The number of nodes itself means that nothing is known.
        let at = record.checked_sub(self.nodes + GAP)?;
        let data = &self.bytes[self.data.clone()];
        (at < data.len()).then_some(Place { data, at })
    }

    /// Follows the highest bits through the tree, at most `count` of them, and gives the record where the way ends.
    fn walk(&self, mut record: usize, mut bits: u128, count: u32) -> usize {
        for _ in 0..count {
            if record >= self.nodes {
                break;
            }
            record = self.record(record, bits >> 127 == 1);
            bits <<= 1;
        }
        record
    }

    /// The left or the right record of a node.
    fn record(&self, node: usize, right: bool) -> usize {
        let at = node * self.node;
        u32::from_be_bytes(match (&self.bytes[at..at + self.node], right) {
            (&[a, b, c, _, _, _], false) | (&[_, _, _, a, b, c], true) => [0, a, b, c],
            (&[a, b, c, both, _, _, _], false) => [both >> 4, a, b, c],
            (&[_, _, _, both, a, b, c], true) => [both & 15, a, b, c],
            (&[a, b, c, d, _, _, _, _], false) | (&[_, _, _, _, a, b, c, d], true) => [a, b, c, d],
            // No node has another size.
            _ => return self.nodes,
        }) as usize
    }
}

fn damaged(what: &str) -> String {
    format!("it is damaged ({what}): download it again")
}

/// What a file says about one address.
#[derive(Clone, Copy)]
pub struct Place<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Place<'a> {
    /// A fact as text, if the file knows it. Its maker decides what stands in the text, so it may contain line breaks.
    pub fn text(&self, fact: Fact) -> Option<Cow<'a, str>> {
        Some(match look(self.data, self.at, fact.path())? {
            Value::Text(text) => str::from_utf8(text).ok()?.into(),
            Value::Whole(number) => number.to_string().into(),
            Value::Signed(number) => number.to_string().into(),
            Value::Double(number) => number.to_string().into(),
            Value::Float(number) => number.to_string().into(),
            _ => return None,
        })
    }
}

/// The value at the end of a path through maps and lists that starts at a place in the data.
fn look<'a>(data: &'a [u8], at: usize, path: &[&str]) -> Option<Value<'a>> {
    let mut reader = Reader { data, at, left: MOST };
    for step in path {
        reader.enter(step)?;
    }
    reader.value()
}

enum Value<'a> {
    /// The value stands at this place.
    Pointer(usize),
    Text(&'a [u8]),
    Whole(u128),
    Signed(i32),
    Double(f64),
    Float(f32),
    /// So many pairs of a key and a value come next.
    Map(usize),
    /// So many values come next.
    List(usize),
    /// Bytes, or a yes or no. No fact is one of these.
    Other,
}

/// Reads one element after the other. Whatever is wrong in the data ends it with `None`.
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    /// How many elements it may still read.
    left: u32,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let taken = self.data.get(self.at..)?.get(..count)?;
        self.at += count;
        Some(taken)
    }

    /// A whole number of at most 16 bytes.
    fn whole(&mut self, count: usize) -> Option<u128> {
        Some(self.take(count)?.iter().fold(0, |sum, byte| sum << 8 | u128::from(*byte)))
    }

    /// A length or a place of at most 4 bytes.
    fn size(&mut self, count: usize) -> Option<usize> {
        Some(self.whole(count)? as usize)
    }

    fn element(&mut self) -> Option<Value<'a>> {
        self.left = self.left.checked_sub(1)?;
        let first = self.size(1)?;
        let kind = match first >> 5 {
            0 => 7 + self.size(1)?,
            1 => return self.pointer(first).map(Value::Pointer),
            kind => kind,
        };
        let size = match first & 31 {
            29 => 29 + self.size(1)?,
            30 => 285 + self.size(2)?,
            31 => 65_821 + self.size(3)?,
            size => size,
        };
        Some(match (kind, size) {
            (2, _) => Value::Text(self.take(size)?),
            (3, 8) => Value::Double(f64::from_bits(self.whole(8)? as u64)),
            (4, _) => self.take(size).map(|_| Value::Other)?,
            (5, 0..=2) | (6, 0..=4) | (9, 0..=8) | (10, 0..=16) => Value::Whole(self.whole(size)?),
            (7, _) => Value::Map(size),
            (8, 0..=4) => Value::Signed(self.whole(size)? as u32 as i32),
            (11, _) => Value::List(size),
            (14, 0 | 1) => Value::Other,
            (15, 4) => Value::Float(f32::from_bits(self.whole(4)? as u32)),
            _ => return None,
        })
    }

    /// The place that a pointer leads to. Its first byte has the size of the pointer and the highest bits of the place.
    fn pointer(&mut self, first: usize) -> Option<usize> {
        let high = first & 7;
        Some(match first >> 3 & 3 {
            0 => (high << 8) + self.size(1)?,
            1 => (high << 16) + self.size(2)? + 2048,
            2 => (high << 24) + self.size(3)? + 526_336,
            _ => self.size(4)?,
        })
    }

    /// The value here, or the one that a pointer leads to. It stays a pointer, which nobody accepts, if that is a pointer again.
    fn value(&mut self) -> Option<Value<'a>> {
        match self.element()? {
            Value::Pointer(at) => {
                self.at = at;
                self.element()
            }
            value => Some(value),
        }
    }

    /// The key here. The next element is its value, also when a pointer leads to the key.
    fn key(&mut self) -> Option<&'a [u8]> {
        let mut key = self.element()?;
        if let Value::Pointer(at) = key {
            let next = std::mem::replace(&mut self.at, at);
            key = self.element()?;
            self.at = next;
        }
        match key {
            Value::Text(key) => Some(key),
            _ => None,
        }
    }

    /// Goes to the value with this key in a map, or to the first one of a list ("0").
    fn enter(&mut self, step: &str) -> Option<()> {
        match self.value()? {
            Value::Map(count) => {
                for _ in 0..count {
                    if self.key()? == step.as_bytes() {
                        return Some(());
                    }
                    self.skip()?;
                }
                None
            }
            Value::List(1..) if step == "0" => Some(()),
            _ => None,
        }
    }

    /// Goes past a value and all that is in it.
    fn skip(&mut self) -> Option<()> {
        let mut open = 1;
        while open > 0 {
            open -= 1;
            open += match self.element()? {
                Value::Map(count) => 2 * count as u64,
                Value::List(count) => count as u64,
                _ => 0,
            };
        }
        Some(())
    }
}
