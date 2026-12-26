//! HPACK, the way HTTP/2 writes header fields (RFC 7541). Both directions remember the last fields, so that a field that comes
//! again takes one byte.
use crate::fields::{Kind, Size, check_field};
use crate::{Fields, Invalid, huffman, integer};
use std::collections::VecDeque;

/// The size of the table that the protocol starts with. We stay with it in both directions, so nobody has to be told.
const MAX_TABLE: usize = 4096;

/// What an entry counts besides its text.
const OVERHEAD: usize = 32;

type Field<'a> = (&'a [u8], &'a [u8]);

/// RFC 7541, appendix A. The first entry has the number 1.
static STATIC: [Field<'static>; 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// Fields that came before. The text of all entries lies in one piece of memory.
struct Table {
    /// Names and values, one entry after the other. The front may hold entries that are gone.
    text: Vec<u8>,
    /// How much was cut off the front of `text` so far.
    cut: u32,
    /// The oldest first.
    entries: VecDeque<Entry>,
    /// How many entries were added so far.
    added: u32,
    size: usize,
    max: usize,
}

struct Entry {
    /// Counted from the start of the connection, so that it stays the same when the front of the text is cut off.
    start: u32,
    name: u16,
    value: u16,
    kind: Kind,
}

impl Default for Table {
    fn default() -> Self {
        Self { text: Vec::new(), cut: 0, entries: VecDeque::new(), added: 0, size: 0, max: MAX_TABLE }
    }
}

impl Table {
    /// The entry that `age` others came after.
    fn get(&self, age: usize) -> Option<(Field<'_>, Kind)> {
        let entry = self.entries.get(self.entries.len().checked_sub(age + 1)?)?;
        let text = &self.text[entry.start.wrapping_sub(self.cut) as usize..];
        let field = text[..usize::from(entry.name) + usize::from(entry.value)].split_at(entry.name.into());
        Some((field, entry.kind))
    }

    /// Drops the oldest entries until the rest has this size.
    fn shrink(&mut self, size: usize) {
        while self.size > size
            && let Some(entry) = self.entries.pop_front()
        {
            self.size -= usize::from(entry.name) + usize::from(entry.value) + OVERHEAD;
        }
    }

    fn resize(&mut self, max: usize) {
        self.max = max;
        self.shrink(max);
    }

    /// An entry that is larger than the table empties it, and that is no error.
    fn insert(&mut self, name: &[u8], value: &[u8], kind: Kind) {
        let length = name.len() + value.len();
        self.shrink(self.max.saturating_sub(length + OVERHEAD));
        if length + OVERHEAD > self.max {
            return;
        }
        // At least as much is gone as stays, so moving the rest is paid for by the text that came since the last time.
        if self.text.len() + length > 2 * MAX_TABLE {
            let gone = self.entries.front().map_or(self.text.len(), |oldest| oldest.start.wrapping_sub(self.cut) as usize);
            self.text.drain(..gone);
            self.cut = self.cut.wrapping_add(gone as u32);
        }
        let start = self.cut.wrapping_add(self.text.len() as u32);
        self.text.extend_from_slice(name);
        self.text.extend_from_slice(value);
        self.entries.push_back(Entry { start, name: name.len() as u16, value: value.len() as u16, kind });
        self.added = self.added.wrapping_add(1);
        self.size += length + OVERHEAD;
    }

    /// A number for an entry of the static table or of this one, by its place in a header block counted from 0. It stays the
    /// same when others are added, and it is never 0.
    fn id(&self, place: usize) -> u32 {
        match place.checked_sub(STATIC.len()) {
            None => place as u32 + 1,
            Some(age) => 1 << 31 | self.added.wrapping_sub(age as u32),
        }
    }
}

const FAR: Invalid = Invalid("header list far over the limit");

/// Reads the header blocks of the client.
#[derive(Default)]
pub struct Decoder {
    table: Table,
    /// The fields of the block before. Clients repeat most of them, and a row that comes again is copied in one go.
    last: Fields,
}

impl Decoder {
    /// Reads a whole block. If its fields take more than `limit`, the rest is read as well, because later blocks build on the
    /// table, but nothing more is kept and the answer is `None`.
    pub fn decode(&mut self, mut block: &[u8], limit: usize) -> Result<Option<Fields>, Invalid> {
        let mut fields =
            Fields { text: Vec::with_capacity(self.last.text.len() + 128), sizes: Vec::with_capacity(self.last.sizes.len() + 8) };
        let (mut size, mut at_start) = (0, true);
        // One byte can stand for 4 KB. A client that means well does not get this far.
        let far = 8 * limit.max(MAX_TABLE);
        // The fields of the block before that were not passed yet, and whether this one had the same entries so far.
        let (mut text, mut sizes, mut same) = (&self.last.text[..], &self.last.sizes[..], true);
        while let Some(&first) = block.first() {
            let (row, length) = row(&self.table, block, sizes);
            if row > 0 {
                let (copied, passed);
                (copied, text) = text.split_at(length);
                (passed, sizes) = sizes.split_at(row);
                size += length + row * OVERHEAD;
                if size <= limit {
                    fields.text.extend_from_slice(copied);
                    fields.sizes.extend_from_slice(passed);
                }
                block = &block[row..];
                at_start = false;
                if size > far {
                    return Err(FAR);
                }
                continue;
            }
            if first & 0xe0 == 0x20 {
                let max = number(&mut block, 5)?;
                if !at_start || max > MAX_TABLE {
                    return Err(Invalid("wrong size update of the header table"));
                }
                self.table.resize(max);
                continue;
            }
            at_start = false;
            let mut from = 0;
            if first >= 0x80 {
                let index = number(&mut block, 7)?;
                let ((name, value), kind) = entry(&self.table, index)?;
                from = self.table.id(index - 1);
                size += name.len() + value.len() + OVERHEAD;
                if size <= limit {
                    fields.add(name, value, from, kind);
                }
            } else {
                let remember = first >= 0x40;
                let start = fields.text.len();
                match number(&mut block, if remember { 6 } else { 4 })? {
                    0 => string(&mut block, &mut fields.text)?,
                    index => fields.text.extend_from_slice(entry(&self.table, index)?.0.0),
                }
                let name = fields.text.len() - start;
                string(&mut block, &mut fields.text)?;
                let (name, value) = fields.text[start..].split_at(name);
                let mut kind = Kind::Unchecked;
                if remember {
                    // A wrong field stays unchecked, so it is found out again each time.
                    kind = check_field(name, value).unwrap_or_default();
                    self.table.insert(name, value, kind);
                }
                let read = Size { name: name.len() as u32, value: value.len() as u32, entry: 0, kind };
                size += read.both() + OVERHEAD;
                if size <= limit {
                    fields.sizes.push(read);
                } else {
                    fields.text.truncate(start);
                }
            }
            // Most of the time one field took the place of another, and the next row starts behind both.
            if let Some((passed, others)) = sizes.split_first() {
                (text, sizes) = (&text[passed.both()..], others);
                same &= passed.entry == from;
            } else {
                same = false;
            }
            if size > far {
                return Err(FAR);
            }
        }
        if size > limit {
            self.last.clear();
            return Ok(None);
        }
        if !same || !sizes.is_empty() {
            self.last.clear();
            self.last.text.extend_from_slice(&fields.text);
            self.last.sizes.extend_from_slice(&fields.sizes);
        }
        Ok(Some(fields))
    }
}

/// How many fields at the start of the block are the same entries as in `sizes`, and how long they are together.
fn row(table: &Table, block: &[u8], sizes: &[Size]) -> (usize, usize) {
    // Later entries take more than one byte.
    let places = (STATIC.len() + table.entries.len()).min(0x7e) as u8;
    let (mut row, mut length) = (0, 0);
    for (&byte, size) in block.iter().zip(sizes) {
        let place = byte.wrapping_sub(0x81);
        if place >= places || size.entry != table.id(place.into()) {
            break;
        }
        row += 1;
        length += size.both();
    }
    (row, length)
}

/// Takes the static table and ours as one list, as the numbers in a header block do.
fn entry(table: &Table, index: usize) -> Result<(Field<'_>, Kind), Invalid> {
    let found = match index.checked_sub(1).ok_or(Invalid("header field number 0"))? {
        known if known < STATIC.len() => {
            // Those with a value that belong in a request. Most others are names, to use with a value of the client.
            let kind = match known {
                1 | 2 => Kind::Method,
                3 | 4 => Kind::Path,
                5 | 6 => Kind::Scheme,
                15 => Kind::Other,
                _ => Kind::Unchecked,
            };
            Some((STATIC[known], kind))
        }
        other => table.get(other - STATIC.len()),
    };
    found.ok_or(Invalid("unknown header field number"))
}

fn number(from: &mut &[u8], prefix: u32) -> Result<usize, Invalid> {
    integer::decode(from, prefix).map(|number| number as usize).map_err(|_| Invalid("wrong number in a header block"))
}

fn string(from: &mut &[u8], to: &mut Vec<u8>) -> Result<(), Invalid> {
    let coded = from.first().is_some_and(|first| first & 0x80 != 0);
    let length = number(from, 7)?;
    let (text, rest) = from.split_at_checked(length).ok_or(Invalid("header block ends inside a field"))?;
    *from = rest;
    if coded {
        return huffman::decode(text, to);
    }
    to.extend_from_slice(text);
    Ok(())
}

/// Writes our header blocks.
pub struct Encoder {
    /// Names are spelled as the application spells them. They become lower case where they are written.
    table: Table,
    /// For a hash the last entry that had it, by its place in the count of all entries. Others are forgotten, which costs only
    /// compression.
    slots: [u16; 256],
    added: u16,
    /// The smallest and the last size of the table that the client asked for and was not told about yet.
    resized: Option<(usize, usize)>,
}

/// For a hash the entry of the static table whose name has it, or 0.
static NAMES: [u8; 256] = {
    let mut names = [0; 256];
    // From the end, so that the first entry of several with the same name stays.
    let mut i = STATIC.len();
    while i > 0 {
        names[slot(hash(STATIC[i - 1].0, 0))] = i as u8;
        i -= 1;
    }
    names
};

/// A quick hash of the length and of both ends, the same for small and capital letters. `before` is the hash of the text before.
const fn hash(text: &[u8], before: u64) -> u64 {
    const LOWER_CASE: u64 = 0x2020_2020_2020_2020;
    let (mut first, mut last) = (0, 0);
    if let (Some(start), Some(end)) = (text.first_chunk(), text.last_chunk()) {
        (first, last) = (u64::from_le_bytes(*start), u64::from_le_bytes(*end));
    } else {
        let mut i = 0;
        while i < text.len() {
            first = first << 8 | text[i] as u64;
            i += 1;
        }
    }
    let mixed = (first | LOWER_CASE) ^ (last | LOWER_CASE).rotate_left(29) ^ text.len() as u64 ^ before;
    // With this factor, no two names of the static table share a slot.
    let product = mixed.wrapping_mul(0x9c78_694e_c04b_944b);
    product ^ product >> 32
}

const fn slot(hash: u64) -> usize {
    (hash >> 56) as usize
}

impl Default for Encoder {
    fn default() -> Self {
        Self { table: Table::default(), slots: [0; 256], added: 0, resized: None }
    }
}

impl Encoder {
    /// The client says how large our table may be. We never use more than the 4 KB it starts with.
    pub fn resize(&mut self, max: usize) {
        let max = max.min(MAX_TABLE);
        if max != self.table.max || self.resized.is_some() {
            let smallest = self.resized.map_or(max, |(smallest, _)| smallest.min(max));
            self.resized = Some((smallest, max));
            self.table.resize(max);
        }
    }

    /// Comes before the first field of a block.
    pub fn start(&mut self, to: &mut Vec<u8>) {
        if let Some((smallest, last)) = self.resized.take() {
            if smallest < last {
                integer::encode(smallest as u64, 5, 0x20, to);
            }
            integer::encode(last as u64, 5, 0x20, to);
        }
    }

    pub fn status(&mut self, status: u16, to: &mut Vec<u8>) {
        to.push(match status {
            200 => 0x88,
            204 => 0x89,
            206 => 0x8a,
            304 => 0x8b,
            400 => 0x8c,
            404 => 0x8d,
            500 => 0x8e,
            _ => {
                let digit = |value: u16| b'0' + (value % 10) as u8;
                return self.field(b":status", &[digit(status / 100), digit(status / 10), digit(status)], to);
            }
        });
    }

    /// The name may have capital letters.
    pub fn field(&mut self, name: &[u8], value: &[u8], to: &mut Vec<u8>) {
        let by_name = hash(name, 0);
        let by_both = hash(value, by_name);
        if let Some((index, entry)) = self.find(by_both)
            && entry == (name, value)
        {
            return integer::encode(index, 7, 0x80, to);
        }

        let known = usize::from(NAMES[slot(by_name)]).checked_sub(1);
        // Most applications write names in lower case, and equal bytes are found faster.
        let known = known.filter(|&known| STATIC[known].0 == name || STATIC[known].0.eq_ignore_ascii_case(name));
        let index = match known {
            Some(known) => known as u64 + 1,
            None => self.find(by_name).filter(|found| found.1.0 == name).map_or(0, |found| found.0),
        };
        let (high, prefix) = match known.map_or(name, |known| STATIC[known].0) {
            // Secrets stay out of every table, so that nobody can guess them from the size of a block.
            b"set-cookie" | b"cookie" | b"authorization" | b"proxy-authorization" => (0x10, 4),
            // These hardly ever come twice and would push out others.
            b"content-length" | b"content-range" | b"etag" | b"last-modified" | b"location" | b"age" => (0, 4),
            _ if name.len() + value.len() + OVERHEAD > self.table.max / 4 * 3 => (0, 4),
            _ => (0x40, 6),
        };
        integer::encode(index, prefix, high, to);
        if index == 0 {
            write(&name.to_ascii_lowercase(), to);
        }
        write(value, to);
        if high == 0x40 {
            self.table.insert(name, value, Kind::Unchecked);
            self.added = self.added.wrapping_add(1);
            self.slots[slot(by_name)] = self.added;
            self.slots[slot(by_both)] = self.added;
        }
    }

    /// The last entry with this hash and its number in a header block. It can be another one than you look for.
    fn find(&self, hash: u64) -> Option<(u64, Field<'_>)> {
        let age = usize::from(self.added.wrapping_sub(self.slots[slot(hash)]));
        Some(((age + STATIC.len() + 1) as u64, self.table.get(age)?.0))
    }
}

/// Writes a text in the Huffman code if that is shorter.
fn write(text: &[u8], to: &mut Vec<u8>) {
    // Nearly every length fits into one byte, which is filled in at the end.
    let start = to.len();
    to.push(0);
    huffman::encode(text, to);
    let short = to.len() - start - 1;
    if short < text.len().min(0x7f) {
        to[start] = 0x80 | short as u8;
        return;
    }
    to.truncate(start);
    if short < text.len() {
        integer::encode(short as u64, 7, 0x80, to);
        huffman::encode(text, to);
    } else {
        integer::encode(text.len() as u64, 7, 0, to);
        to.extend_from_slice(text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn list(fields: &[(&str, &str)]) -> Fields {
        let mut list = Fields::default();
        fields.iter().for_each(|(name, value)| list.push(name.as_bytes(), value.as_bytes()));
        list
    }

    /// A small and quick generator, always with the same numbers.
    fn random(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state >> 20) as usize
    }

    /// The blocks of one connection with the size that the table has after each.
    type Blocks = &'static [(&'static str, &'static [&'static str], usize)];

    /// RFC 7541, appendix C. The answers are for a table of 256 bytes, so that entries have to go.
    const EXAMPLES: &[(usize, Blocks)] = &[
        (4096, &[("400a637573746f6d2d6b65790d637573746f6d2d686561646572", &["custom-key: custom-header"], 55)]),
        (4096, &[("040c2f73616d706c652f70617468", &[":path: /sample/path"], 0)]),
        (4096, &[("100870617373776f726406736563726574", &["password: secret"], 0)]),
        (4096, &[("82", &[":method: GET"], 0)]),
        (
            4096,
            &[
                (
                    "828684410f7777772e6578616d706c652e636f6d",
                    &[":method: GET", ":scheme: http", ":path: /", ":authority: www.example.com"],
                    57,
                ),
                (
                    "828684be58086e6f2d6361636865",
                    &[":method: GET", ":scheme: http", ":path: /", ":authority: www.example.com", "cache-control: no-cache"],
                    110,
                ),
                (
                    "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
                    &[":method: GET", ":scheme: https", ":path: /index.html", ":authority: www.example.com", "custom-key: custom-value"],
                    164,
                ),
            ],
        ),
        (
            4096,
            &[
                ("828684418cf1e3c2e5f23a6ba0ab90f4ff", &[":method: GET", ":scheme: http", ":path: /", ":authority: www.example.com"], 57),
                (
                    "828684be5886a8eb10649cbf",
                    &[":method: GET", ":scheme: http", ":path: /", ":authority: www.example.com", "cache-control: no-cache"],
                    110,
                ),
                (
                    "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
                    &[":method: GET", ":scheme: https", ":path: /index.html", ":authority: www.example.com", "custom-key: custom-value"],
                    164,
                ),
            ],
        ),
        (
            256,
            &[
                (
                    "4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d706c652e636f6d",
                    &[":status: 302", "cache-control: private", "date: Mon, 21 Oct 2013 20:13:21 GMT", "location: https://www.example.com"],
                    222,
                ),
                (
                    "4803333037c1c0bf",
                    &[":status: 307", "cache-control: private", "date: Mon, 21 Oct 2013 20:13:21 GMT", "location: https://www.example.com"],
                    222,
                ),
                (
                    "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31",
                    &[
                        ":status: 200",
                        "cache-control: private",
                        "date: Mon, 21 Oct 2013 20:13:22 GMT",
                        "location: https://www.example.com",
                        "content-encoding: gzip",
                        "set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                    ],
                    215,
                ),
            ],
        ),
        (
            256,
            &[
                (
                    "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
                    &[":status: 302", "cache-control: private", "date: Mon, 21 Oct 2013 20:13:21 GMT", "location: https://www.example.com"],
                    222,
                ),
                (
                    "4883640effc1c0bf",
                    &[":status: 307", "cache-control: private", "date: Mon, 21 Oct 2013 20:13:21 GMT", "location: https://www.example.com"],
                    222,
                ),
                (
                    "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
                    &[
                        ":status: 200",
                        "cache-control: private",
                        "date: Mon, 21 Oct 2013 20:13:22 GMT",
                        "location: https://www.example.com",
                        "content-encoding: gzip",
                        "set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
                    ],
                    215,
                ),
            ],
        ),
    ];

    #[test]
    fn examples_of_the_rfc() {
        for (max, blocks) in EXAMPLES {
            let mut decoder = Decoder::default();
            let mut update = Vec::new();
            integer::encode(*max as u64, 5, 0x20, &mut update);
            for (hex, fields, size) in *blocks {
                let block = [std::mem::take(&mut update), bytes(hex)].concat();
                let expected = fields.iter().map(|field| field[1..].find(": ").map(|at| (&field[..at + 1], &field[at + 3..])).unwrap());
                let decoded = decoder.decode(&block, 1000).unwrap();
                assert_eq!(decoded, Some(list(&expected.collect::<Vec<_>>())), "{hex}");
                assert_eq!(decoder.table.size, *size, "{hex}");
            }
        }
    }

    #[test]
    fn knows_every_static_field() {
        for (i, (name, value)) in STATIC.into_iter().enumerate() {
            let mut out = Vec::new();
            Encoder::default().field(name, b"!!!!", &mut out);
            assert!(out.len() <= 7, "{}", name.escape_ascii());
            // Without a value it is a name, and what it is good for depends on the value that the client adds.
            let kind = if value.is_empty() { Kind::Unchecked } else { check_field(name, value).unwrap_or_default() };
            assert_eq!(entry(&Table::default(), i + 1), Ok(((name, value), kind)));
        }
    }

    #[test]
    fn what_comes_back_is_the_same() {
        let (mut encoder, mut decoder, mut state) = (Encoder::default(), Decoder::default(), 1);
        let names = ["Content-Type", "x-a", "X-Request-Id", "set-cookie", "etag", "a", "x-something-long-that-has-no-number"];
        for round in 0..3000 {
            let (mut block, mut expected) = (Vec::new(), Fields::default());
            if random(&mut state).is_multiple_of(10) {
                (0..random(&mut state) % 3).for_each(|_| encoder.resize(random(&mut state) % 6000));
            }
            encoder.start(&mut block);
            encoder.status(100 + (round % 500) as u16, &mut block);
            expected.push(b":status", (100 + round % 500).to_string().as_bytes());
            for _ in 0..random(&mut state) % 12 {
                let name = names[random(&mut state) % names.len()];
                let length = if random(&mut state).is_multiple_of(50) { 4000 } else { 40 };
                let byte = random(&mut state) as u8;
                let value = vec![if byte < 128 { b'a' + byte % 4 } else { byte }; random(&mut state) % length];
                encoder.field(name.as_bytes(), &value, &mut block);
                expected.push(name.to_ascii_lowercase().as_bytes(), &value);
            }
            assert_eq!(decoder.decode(&block, 100_000).unwrap(), Some(expected), "{round}");
            assert_eq!((encoder.table.size, encoder.table.entries.len()), (decoder.table.size, decoder.table.entries.len()));
            assert!(decoder.table.size <= decoder.table.max && decoder.table.text.len() <= 2 * MAX_TABLE);
        }
    }

    #[test]
    fn a_field_that_comes_again_is_short() {
        let (mut encoder, mut first, mut second) = (Encoder::default(), Vec::new(), Vec::new());
        for out in [&mut first, &mut second] {
            encoder.start(out);
            encoder.status(301, out);
            encoder.field(b"Content-Type", b"text/html; charset=utf-8", out);
            encoder.field(b"X-Frame-Options", b"DENY", out);
            encoder.field(b"set-cookie", b"id=1", out);
        }
        assert_eq!(second, bytes("c0bfbe1f28").into_iter().chain(first[first.len() - 4..].to_vec()).collect::<Vec<_>>());
        assert_eq!(encoder.table.entries.len(), 3);
    }

    #[test]
    fn tells_the_client_about_a_new_size() {
        let mut encoder = Encoder::default();
        let mut started = |sizes: &[usize]| {
            let mut out = Vec::new();
            sizes.iter().for_each(|&size| encoder.resize(size));
            encoder.start(&mut out);
            out
        };
        assert_eq!(started(&[65536, 4096]), []);
        assert_eq!(started(&[10, 0, 20]), [0x20, 0x20 | 20]);
        assert_eq!(started(&[20]), []);
        assert_eq!(started(&[5]), [0x25]);
        assert_eq!(started(&[1 << 30]), bytes("3fe11f"));
    }

    #[test]
    fn refuses_broken_blocks() {
        for hex in [
            "80",                       // number 0
            "be",                       // nothing in our table yet
            "ffffffffffffffffffffff7f", // a number without end
            "ff",                       // a number that is cut
            "7e0161",                   // the name of an unknown entry
            "40",                       // no name
            "400161",                   // no value
            "4001610561",               // a value that is cut
            "00017f82ffff",             // a Huffman code with a byte of padding
            "3fe21f",                   // a table of 4097 bytes
            "8220",                     // a new size after a field
            "ffffffffffffffffff7f",
            "007fffffffffffffffff7f61",
        ] {
            assert!(Decoder::default().decode(&bytes(hex), 1000).is_err(), "{hex}");
        }
    }

    #[test]
    fn never_panics() {
        let mut state = 7;
        let start = bytes(EXAMPLES[5].1[0].0);
        for _ in 0..20_000 {
            let mut decoder = Decoder::default();
            for _ in 0..3 {
                let mut block = start.clone();
                for _ in 0..random(&mut state) % 4 {
                    let at = random(&mut state) % block.len();
                    block[at] = random(&mut state) as u8;
                }
                block.truncate(random(&mut state) % (block.len() + 1));
                let _ = decoder.decode(&block, random(&mut state) % 300);
            }
        }
    }

    #[test]
    fn a_long_list_is_read_but_not_kept() {
        let mut decoder = Decoder::default();
        // One field of 1 KB, and then its number again and again.
        let mut block = bytes("4001617f8107");
        block.extend([b'x'; 1024]);
        block.extend([0xbe; 9]);
        assert_eq!(decoder.decode(&block, 4096), Ok(None));
        assert!(decoder.last.is_empty());
        // The table has what came after the limit.
        block.extend(bytes("4001620163"));
        assert_eq!(decoder.decode(&block, 4096), Ok(None));
        assert_eq!(decoder.decode(&[0xbe], 4096), Ok(Some(list(&[("b", "c")]))));
        block.extend([0xbf; 1000]);
        assert!(decoder.decode(&block, 4096).is_err());
    }

    #[test]
    fn a_field_out_of_the_table_gets_the_same_answer() {
        let wrong = |reason| Err(Invalid(reason));
        let cases = [
            ("b", "c", Ok(None)),
            ("te", "trailers", Ok(None)),
            ("host", "A", Ok(None)),
            ("content-length", "7", Ok(Some(7))),
            (":path", "/b", Ok(None)),
            ("B", "c", wrong("wrong field name")),
            ("b", "c\r", wrong("control character")),
            ("b", "c ", wrong("space around a value")),
            ("connection", "close", wrong("field of HTTP/1.1")),
            ("keep-alive", "5", wrong("field of HTTP/1.1")),
            ("proxy-connection", "close", wrong("field of HTTP/1.1")),
            ("transfer-encoding", "chunked", wrong("field of HTTP/1.1")),
            ("upgrade", "h2c", wrong("field of HTTP/1.1")),
            ("te", "gzip", wrong("te other than trailers")),
            ("host", "b", wrong("host is not :authority")),
            ("host", "a@b", wrong("wrong :authority")),
            ("content-length", "+7", wrong("wrong content-length")),
            (":method", "G@T", wrong("wrong :method")),
            (":scheme", "ht_tp", wrong("wrong :scheme")),
            (":path", "b", wrong("wrong :path")),
            (":path", "/#b", wrong("wrong :path")),
            (":path", "*", wrong("wrong :path")),
            (":authority", "a@b", wrong("wrong :authority")),
            (":authority", "", wrong("wrong value of a pseudo field")),
            (":status", "200", wrong("unknown pseudo field")),
            (":protocol", "websocket", wrong("unknown pseudo field")),
        ];
        let good: [(&str, &[u8]); 4] = [(":method", &[0x82]), (":path", &[0x84]), (":scheme", &[0x87]), (":authority", &[1, 1, b'a'])];
        for (name, value, result) in cases {
            let others = good.iter().filter(|field| field.0 != name).flat_map(|field| field.1);
            let literal = [&[0x40, name.len() as u8], name.as_bytes(), &[value.len() as u8], value.as_bytes()].concat();
            let mut decoder = Decoder::default();
            // The second block names the field that the first one left in the table, and the third is the same row again.
            for field in [&literal[..], &[0xbe], &[0xbe]] {
                let block: Vec<u8> = others.clone().chain(field).copied().collect();
                let mut fields = decoder.decode(&block, 1000).unwrap().unwrap();
                assert_eq!(crate::check_request(&mut fields, false), result, "{name}: {value:?}, {field:?}");
            }
        }
    }

    #[test]
    fn a_row_that_comes_again_is_the_same() {
        let mut state = 7;
        let (mut encoder, mut decoder) = (Encoder::default(), Decoder::default());
        let mut fields: Vec<(String, String)> = (0..12).map(|i| (format!("name-{i}"), i.to_string())).collect();
        for round in 0..20_000 {
            // Most of the list stays as it was, so that rows of all lengths come again at old and at new places.
            let (at, value) = (random(&mut state) % fields.len(), "v".repeat(random(&mut state) % 90));
            match random(&mut state) % 12 {
                0 => fields[at].1 = value + &round.to_string(),
                1 if fields.len() < 20 => fields.insert(at, (":method".into(), "GET".into())),
                2 if fields.len() < 20 => fields.insert(at, ("etag".into(), value)),
                3 if fields.len() > 5 => drop(fields.remove(at)),
                4 if at == 0 => encoder.resize(random(&mut state) % 1500),
                5 => encoder.resize(MAX_TABLE),
                _ => {}
            }
            let fields: Vec<_> = fields.iter().map(|(name, value)| (&name[..], &value[..])).collect();
            let mut block = Vec::new();
            encoder.start(&mut block);
            fields.iter().for_each(|(name, value)| encoder.field(name.as_bytes(), value.as_bytes(), &mut block));
            let decoded = decoder.decode(&block, 100_000).unwrap().unwrap();
            assert_eq!(decoded, list(&fields), "{round}");
            // What the table says about a field is what a new check finds.
            for ((name, value), size) in decoded.iter().zip(&decoded.sizes) {
                assert!(size.kind == Kind::Unchecked || check_field(name, value) == Ok(size.kind), "{round}");
            }
            // The next block is always compared with this one.
            let entries = |fields: &Fields| fields.sizes.iter().map(|size| size.entry).collect::<Vec<_>>();
            assert_eq!(entries(&decoder.last), entries(&decoded), "{round}");
        }
    }

    #[test]
    fn a_row_ends_where_the_table_changed() {
        let started = |blocks: &[&[u8]]| {
            let mut decoder = Decoder::default();
            blocks.iter().for_each(|block| drop(decoder.decode(block, 1000).unwrap()));
            decoder
        };
        let (a, b): (&[u8], &[u8]) = (&[0x40, 1, b'a', 1, b'1'], &[0x40, 1, b'b', 1, b'2']);
        // The same byte means another entry after one was added.
        assert_eq!(started(&[a, &[0xbe], b]).decode(&[0xbe], 1000), Ok(Some(list(&[("b", "2")]))));
        assert_eq!(started(&[a, &[0xbe], b, &[0xbe]]).decode(&[0xbf], 1000), Ok(Some(list(&[("a", "1")]))));
        // An entry that is gone does not come back, and neither does a field that was in no table.
        for gone in [&[0x20, 0xbe][..], &[0xbf], &[0x80], &[0xff, 0]] {
            assert!(started(&[a, &[0xbe]]).decode(gone, 1000).is_err(), "{gone:?}");
            assert!(started(&[&[0, 1, b'a', 1, b'1']]).decode(gone, 1000).is_err(), "{gone:?}");
        }
        // Rows count for the limits as well.
        let mut decoder = started(&[a, &[0xbe; 20]]);
        assert_eq!(decoder.decode(&[0xbe; 20], 679), Ok(None));
        assert_eq!(decoder.decode(&[0xbe; 20], 680).unwrap().unwrap().len(), 20);
    }
}
