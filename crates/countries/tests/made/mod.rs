//! Writes files in the format .mmdb, for the tests of several crates.
#![allow(dead_code)]

use Data::*;
use std::{collections::HashMap, ops::Range};

#[derive(Debug)]
pub enum Data {
    Text(String),
    Double(f64),
    Float(f32),
    Bytes(usize),
    /// The type and the number.
    Whole(u8, u128),
    Signed(i32),
    Flag(bool),
    Map(Vec<(&'static str, Data)>),
    List(Vec<Data>),
    /// To a place in the data.
    Pointer(usize),
}

/// Writes one value after the other, and a pointer in the place of a text or a map that is there already.
#[derive(Default)]
pub struct Writer {
    pub bytes: Vec<u8>,
    pub there: HashMap<String, usize>,
    /// Where values begin, with their type and their length.
    pub heads: Vec<usize>,
    pub pointers: usize,
}

/// The lowest bytes of a number.
pub fn low(number: u128, count: usize) -> Vec<u8> {
    number.to_be_bytes()[16 - count..].to_vec()
}

impl Writer {
    pub fn head(&mut self, kind: u8, size: usize) {
        let (short, rest, count) = match size {
            0..29 => (size, 0, 0),
            29..285 => (29, size - 29, 1),
            285..65_821 => (30, size - 285, 2),
            _ => (31, size - 65_821, 3),
        };
        let high = if kind < 8 { kind << 5 } else { 0 };
        self.heads.push(self.bytes.len());
        self.bytes.push(high | short as u8);
        if kind > 7 {
            self.bytes.push(kind - 7);
        }
        self.bytes.extend(low(rest as u128, count));
    }

    pub fn pointer(&mut self, to: usize) {
        self.pointers += 1;
        let (form, rest, count) = match to {
            // The longest form reaches every place.
            _ if self.pointers.is_multiple_of(5) => (3, to, 4),
            0..2048 => (0, to, 1),
            2048..526_336 => (1, to - 2048, 2),
            _ => (2, to - 526_336, 3),
        };
        self.heads.push(self.bytes.len());
        self.bytes.push(1 << 5 | form << 3 | (rest >> (8 * count)) as u8);
        self.bytes.extend(low(rest as u128, count));
    }

    /// Writes a value, and says where it stands.
    pub fn put(&mut self, data: &Data) -> usize {
        let name = format!("{data:?}");
        if let Some(&at) = self.there.get(&name) {
            self.pointer(at);
            return at;
        }
        let at = self.bytes.len();
        if matches!(data, Text(_) | Map(_)) {
            self.there.insert(name, at);
        }
        match data {
            Text(text) => {
                self.head(2, text.len());
                self.bytes.extend(text.as_bytes());
            }
            Double(number) => {
                self.head(3, 8);
                self.bytes.extend(number.to_be_bytes());
            }
            Bytes(size) => {
                self.head(4, *size);
                self.bytes.extend(vec![7; *size]);
            }
            Whole(kind, number) => {
                let size = 16 - number.leading_zeros() as usize / 8;
                self.head(*kind, size);
                self.bytes.extend(low(*number, size));
            }
            Map(pairs) => {
                self.head(7, pairs.len());
                for (key, value) in pairs {
                    self.put(&Text((*key).into()));
                    self.put(value);
                }
            }
            Signed(number) => {
                self.head(8, 4);
                self.bytes.extend(number.to_be_bytes());
            }
            List(values) => {
                self.head(11, values.len());
                for value in values {
                    self.put(value);
                }
            }
            Flag(yes) => self.head(14, (*yes).into()),
            Float(number) => {
                self.head(15, 4);
                self.bytes.extend(number.to_be_bytes());
            }
            Pointer(to) => self.pointer(*to),
        }
        at
    }
}

/// The highest bits of its addresses, as many as `length` says. Those of IPv4 begin at the top as well.
#[derive(Clone, Copy, PartialEq)]
pub struct Network {
    pub four: bool,
    pub bits: u128,
    pub length: u32,
}

/// The highest bits, as many as `length` says.
pub fn mask(length: u32) -> u128 {
    u128::MAX << (128 - length)
}

pub fn map<const N: usize>(pairs: [(&'static str, Option<Data>); N]) -> Data {
    Map(pairs.into_iter().filter_map(|(key, value)| Some((key, value?))).collect())
}

#[derive(Clone, Copy)]
pub enum Slot {
    Nothing,
    Node(usize),
    Data(usize),
}

pub struct Made {
    pub bytes: Vec<u8>,
    /// How many bytes a node has.
    pub node: usize,
    /// Where the data stands. The tree and 16 zeros are in front of it.
    pub data: Range<usize>,
    /// Where values begin in the data.
    pub heads: Vec<usize>,
    /// Where the data of every network begins.
    pub places: Vec<usize>,
}

/// Makes a file. A filler in front of the data makes places large, so that they need all their bits.
pub fn make(kind: &str, six: bool, record: usize, filler: usize, entries: &[(Network, Data)]) -> Made {
    let mut data = Writer { bytes: vec![0; filler], ..Writer::default() };
    let places: Vec<usize> = entries.iter().map(|(_, value)| data.put(value)).collect();
    let mut order: Vec<usize> = (0..entries.len()).filter(|&entry| six || entries[entry].0.four).collect();
    order.sort_by_key(|&entry| entries[entry].0.length);
    let mut tree = vec![[Slot::Nothing; 2]];
    for entry in order {
        let Network { four, bits, length } = entries[entry].0;
        let (bits, length) = if six && four { (bits >> 96, 96 + length) } else { (bits, length) };
        let mut node = 0;
        for depth in 0..length {
            let side = (bits >> (127 - depth) & 1) as usize;
            if depth + 1 == length {
                tree[node][side] = Slot::Data(places[entry]);
                break;
            }
            node = match tree[node][side] {
                Slot::Node(next) => next,
                // This is a part of a shorter network, and the rest of that one keeps its data.
                before => {
                    tree.push([before; 2]);
                    tree[node][side] = Slot::Node(tree.len() - 1);
                    tree.len() - 1
                }
            };
        }
    }
    let mut bytes = Vec::new();
    for slots in &tree {
        let [[a, b, c, d], [e, f, g, h]] = slots.map(|slot| {
            let number = match slot {
                Slot::Nothing => tree.len(),
                Slot::Node(node) => node,
                Slot::Data(place) => tree.len() + 16 + place,
            };
            u32::try_from(number).unwrap().to_be_bytes()
        });
        match record {
            24 => bytes.extend([b, c, d, f, g, h]),
            28 => bytes.extend([b, c, d, a << 4 | e, f, g, h]),
            _ => bytes.extend([a, b, c, d, e, f, g, h]),
        }
    }
    bytes.extend([0; 16]);
    let start = bytes.len();
    bytes.extend(&data.bytes);
    let end = bytes.len();
    let mut about = Writer::default();
    about.put(&Map(vec![
        ("binary_format_major_version", Whole(5, 2)),
        ("binary_format_minor_version", Whole(5, 0)),
        ("build_epoch", Whole(9, 1_766_000_000)),
        // The same text comes twice, so the second one is a pointer.
        ("description", Map(vec![("en", Text(kind.into()))])),
        ("database_type", Text(kind.into())),
        ("ip_version", Whole(5, if six { 6 } else { 4 })),
        ("languages", List(vec![Text("en".into())])),
        ("node_count", Whole(6, tree.len() as u128)),
        ("record_size", Whole(5, record as u128)),
    ]));
    bytes.extend(b"\xab\xcd\xefMaxMind.com");
    bytes.extend(&about.bytes);
    Made { bytes, node: record / 4, data: start..end, heads: data.heads, places }
}
