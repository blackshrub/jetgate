//! Says how much a text resembles an attack. What it knows was learned from attacks and ordinary requests.
//! The model has a license of its own: licenses/firewall-model.txt.
//!
//! The text is read once, from its start to its end. At each character two tables say how much more often the last three and the last five
//! characters stand in attacks than in ordinary requests. This adds up, fades slowly, and never falls below zero, and the highest point counts.
//! So an ordinary text before or behind an attack cannot hide it, however long it is.
use crate::transform::{self, Transform};
use std::{
    borrow::Cow,
    sync::{Arc, Mutex, PoisonError, Weak},
};

/// How many entries a table has, as a power of two.
const BITS: u32 = 18;
pub const ENTRIES: usize = 2 << BITS;
/// What fades with each character: one part in 2^FADES.
pub const FADES: u32 = 4;
const START: &[u8; 16] = b"jetgate model 1\n";
/// What stands around a text, as characters of a kind of their own: five in front of the first one, one behind the last.
const EDGE: u64 = 31;
const EDGES: u64 = EDGE * 0x0104_1041;

/// Letters without their case, digits as one, blanks as one, line ends as one, and each sign for itself: 64 kinds.
const KINDS: [u8; 256] = {
    let mut kinds = [30; 256];
    let (mut b, mut sign) = (0, 32);
    while b < 128 {
        kinds[b] = match b as u8 {
            b'0'..=b'9' => 26,
            b' ' | b'\t' => 27,
            b'\n' | b'\r' => 28,
            0..=31 | 127 => 29,
            letter if letter.is_ascii_alphabetic() => letter.to_ascii_lowercase() - b'a',
            _ => {
                sign += 1;
                sign - 1
            }
        };
        b += 1;
    }
    kinds
};

/// Where the tables have what belongs to the characters that were read last.
#[inline(always)]
fn entries(last: u64) -> [usize; 2] {
    let five = (last & ((1 << 30) - 1)).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - BITS);
    [(last & ((1 << 18) - 1)) as usize, (1 << BITS) + five as usize]
}

/// The entries for each character of a text, and for its end.
#[inline(always)]
pub fn each_entry(text: &[u8]) -> impl Iterator<Item = [usize; 2]> {
    let mut last = EDGES;
    text.iter().map(|b| u64::from(KINDS[usize::from(*b)])).chain([EDGE]).map(move |kind| {
        last = last << 6 | kind;
        entries(last)
    })
}

#[derive(Debug)]
pub struct Model {
    /// From here on a text is worth a second look.
    pub doubtful: i32,
    /// From here on it is an attack.
    pub certain: i32,
    weights: Box<[i8; ENTRIES]>,
}

impl Model {
    pub fn new(doubtful: i32, certain: i32, weights: Vec<i8>) -> Option<Self> {
        Some(Self { doubtful, certain, weights: weights.into_boxed_slice().try_into().ok()? })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let rest = bytes.strip_prefix(START).ok_or("this is no model that this version of jetgate can read")?;
        let wrong = "the model has another size than it should";
        let (doubtful, rest) = rest.split_first_chunk().ok_or(wrong)?;
        let (certain, weights) = rest.split_first_chunk().ok_or(wrong)?;
        let weights = weights.iter().map(|b| *b as i8).collect();
        Self::new(i32::from_le_bytes(*doubtful), i32::from_le_bytes(*certain), weights).ok_or_else(|| wrong.into())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let weights = self.weights.iter().map(|w| *w as u8);
        START.iter().copied().chain(self.doubtful.to_le_bytes()).chain(self.certain.to_le_bytes()).chain(weights).collect()
    }

    /// The model of a file. Rules and sites with the same one share it, because it is read for every text and should be in the cache of the
    /// processor once.
    pub fn shared(bytes: &[u8]) -> Result<Arc<Self>, String> {
        static KNOWN: Mutex<Vec<Weak<Model>>> = Mutex::new(Vec::new());
        let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
        known.retain(|model| model.strong_count() > 0);
        if let Some(model) = known.iter().filter_map(Weak::upgrade).find(|model| model.to_bytes() == bytes) {
            return Ok(model);
        }
        let model = Arc::new(Self::from_bytes(bytes)?);
        known.push(Arc::downgrade(&model));
        Ok(model)
    }

    /// How much the text resembles an attack.
    pub fn read(&self, text: &[u8]) -> i32 {
        let (mut sum, mut highest) = (0, 0);
        each_entry(text).for_each(|[three, five]| {
            sum = (sum - (sum >> FADES) + i32::from(self.weights[three]) + i32::from(self.weights[five])).max(0);
            highest = highest.max(sum);
        });
        highest
    }

    /// The signs around the place where the text resembles an attack most.
    pub fn place<'a>(&self, text: &'a [u8]) -> &'a [u8] {
        const BEFORE: usize = 70;
        const BEHIND: usize = 30;
        let (mut sum, mut highest, mut end) = (0, 0, 0);
        for (at, [three, five]) in each_entry(text).enumerate() {
            sum = (sum - (sum >> FADES) + i32::from(self.weights[three]) + i32::from(self.weights[five])).max(0);
            if sum > highest {
                (highest, end) = (sum, at);
            }
        }
        &text[end.saturating_sub(BEFORE).min(text.len())..text.len().min(end + BEHIND)]
    }
}

/// The text, and what becomes of it when an application decodes it: addresses, pages, scripts.
pub fn views(text: &[u8]) -> impl Iterator<Item = Cow<'_, [u8]>> {
    let of_page = |s: &[u8], out: &mut Vec<u8>| Transform::HtmlEntityDecode.apply(s, out, None);
    type Step = fn(&[u8], &mut Vec<u8>);
    let percent: (u8, Step) = (b'%', transform::decode_percent);
    let steps: [(u8, Step); 6] = [percent, (b'&', of_page), (b'\\', transform::decode_script), percent, (b'&', of_page), percent];
    let mut now = Cow::Borrowed(text);
    std::iter::once(now.clone()).chain(steps.into_iter().filter_map(move |(sign, step)| {
        memchr::memchr(sign, &now)?;
        let mut next = Vec::new();
        step(&now, &mut next);
        (next != *now).then(|| {
            now = Cow::Owned(next);
            now.clone()
        })
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Knows one word.
    fn model() -> Model {
        let mut weights = vec![0i8; ENTRIES];
        each_entry(b"attack").take(6).flatten().for_each(|n| weights[n] = 20);
        each_entry(b"flower").take(6).flatten().for_each(|n| weights[n] = -20);
        Model::new(50, 100, weights).unwrap()
    }

    #[test]
    fn nothing_around_an_attack_hides_it() {
        let model = model();
        let alone = model.read(b"xx attack");
        assert!(alone > model.doubtful);
        let flowers = b"flower ".repeat(1000);
        assert_eq!(model.read(&flowers), model.read(b"flower "));
        assert!(model.read(&[&flowers[..], b"xx attack"].concat()) >= alone * 9 / 10);
        assert!(model.read(&[b"xx attack", &flowers[..]].concat()) >= alone);
        assert_eq!(model.read(b"XX ATTACK"), alone);
        assert_eq!(model.read(b""), 0);
        let place = [&flowers[..], b"xx attack", &flowers[..]].concat();
        let place = model.place(&place);
        assert!(place.len() <= 100 && place.windows(9).any(|w| w == b"xx attack"));
        assert_eq!((model.place(b""), model.place(b"an attack")), (&b""[..], &b"an attack"[..]));
        // The end of a text says something too.
        let mut weights = vec![0i8; ENTRIES];
        each_entry(b";id").last().iter().flatten().for_each(|n| weights[*n] = 50);
        let model = Model::new(50, 100, weights).unwrap();
        assert_eq!((model.read(b";id"), model.read(b"a;id") > 0, model.read(b";idea")), (100, true, 0));
    }

    #[test]
    fn a_file_holds_the_same_model() {
        let model = model();
        let again = Model::from_bytes(&model.to_bytes()).unwrap();
        assert_eq!((again.doubtful, again.certain, again.read(b"an attack")), (50, 100, model.read(b"an attack")));
        for broken in [&b""[..], b"something", &model.to_bytes()[..1000], &[&model.to_bytes()[..], b"x"].concat()] {
            assert!(Model::from_bytes(broken).is_err() && Model::shared(broken).is_err());
        }
        let [one, same] = [(); 2].map(|()| Model::shared(&model.to_bytes()).unwrap());
        let other = Model::shared(&Model::new(1, 2, vec![0; ENTRIES]).unwrap().to_bytes()).unwrap();
        assert!(Arc::ptr_eq(&one, &same) && !Arc::ptr_eq(&one, &other));
    }

    #[test]
    fn reads_what_an_application_decodes() {
        let all = |text: &str| views(text.as_bytes()).map(|v| String::from_utf8(v.into_owned()).unwrap()).collect::<Vec<_>>();
        assert_eq!(all("plain text"), ["plain text"]);
        assert_eq!(all("%3Cb%3E"), ["%3Cb%3E", "<b>"]);
        assert_eq!(all("%26lt;b"), ["%26lt;b", "&lt;b", "<b"]);
        assert_eq!(all("100% sure & \\u0061"), ["100% sure & \\u0061", "100% sure & a"]);
        // Old scripts write letters like this.
        assert_eq!(all("%u0424%u0430")[1..], ["Фа"]);
        assert_eq!(all("%u003cb%u003e")[1..], ["<b>"]);
        assert_eq!(all(r"\u{3c}b\u{00003E} \u{1f600}\u{d800}\u{}\u{")[1..], ["<b> \u{1f600}u{d800}u{}u{"]);
        // Two programs decode one after the other.
        assert_eq!(all("%26amp;lt;b").last().unwrap(), "<b");
        assert_eq!(all("%25253Cb").last().unwrap(), "<b");
    }
}
