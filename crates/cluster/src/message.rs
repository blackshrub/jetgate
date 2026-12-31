//! The messages and their short binary form: a byte for the kind, then the numbers with the highest byte first.

use crate::ROOM;

const USED: u8 = 1;
const PROOF: u8 = 2;
const PURGE: u8 = 3;
const HEARD: u8 = 4;
const ALIVE: u8 = 5;
const BYE: u8 = 6;
const ASK: u8 = 7;
const LEFT: u8 = 8;

/// The hash of a key and its count.
const KEY: usize = 8 + 4;
/// So many keys fit into one message, beside its kind and the counter.
const KEYS: usize = (ROOM - 1 - 8) / KEY;
/// So long may the key of a purge be, beside the kind, the number, the cache and `is_beginning`.
pub const LONGEST_KEY: usize = ROOM - 1 - 8 - 8 - 1;
/// The same for the answer to an issuer.
const LONGEST_ANSWER: usize = ROOM - 1 - 8;
/// Stands for all caches in a [`Message::Purge`].
pub const EVERY_STORE: u64 = 0;

/// The purges of one start are counted in so many of the lower bits of their numbers.
const PLACE: u32 = 39;
pub(crate) const PLACES: u64 = (1 << PLACE) - 1;
/// This bit makes a [`Message::Told`] out of an `Alive`. Version 1.0.0 has a time there, which never sets it, and does not look at the time of
/// others. A longer message or another kind it would refuse, and servers are updated one after the other.
const TOLD: u64 = 1 << 63;
const ENDS: u64 = 1 << 62;
const MOST_OPEN: u64 = (1 << (62 - PLACE)) - 1;

/// What one server tells the others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// How often each key was let in since the last time. A key is named by its hash, see [`crate::Secret::hash_of`].
    Used { counter: u64, keys: Vec<(u64, u32)> },
    /// Whoever issues certificates may ask any of the servers for this answer, because they share their names.
    Proof { number: u64, answer: String },
    /// The page with this key leaves the cache, or every page whose key begins like it. `store` is the hash of the name of the cache, or
    /// [`EVERY_STORE`].
    Purge { number: u64, store: u64, key: Vec<u8>, is_beginning: bool },
    /// The answer to the `Proof` or the `Purge` with this number.
    Heard { number: u64 },
    /// The sender has been running since this time. Only version 1.0.0 says that, once a second.
    Alive { since_ms: u64 },
    /// The sender is there. It has sent so many purges since its start, and somebody may still lack one of the last `open` ones. With `ends`
    /// it says so for the last time and repeats none of them any more.
    Told { purges: u64, open: u64, ends: bool },
    /// The sender ends, and whoever hears this has everything that it had to say. It is only for version 1.0.0, because it does not say whom
    /// it is for, see [`crate::Received::takes_bye`].
    Bye,
    /// The sender has not heard this server for a while, or never, and wants to know what it has missed.
    Ask,
    /// The answer: how much of what each key did is not forgiven yet, in thousandths of one time. It may come twice, because it is not added.
    Left { counter: u64, keys: Vec<(u64, u32)> },
}

impl Message {
    /// The number that the answer names, for a message that wants one.
    pub(crate) fn number(&self) -> Option<u64> {
        match self {
            Self::Proof { number, .. } | Self::Purge { number, .. } => Some(*number),
            Self::Used { .. } | Self::Heard { .. } | Self::Alive { .. } | Self::Told { .. } | Self::Bye | Self::Ask | Self::Left { .. } => {
                None
            }
        }
    }

    /// The texts to seal: one, several for a long list of keys, none for an empty one.
    pub(crate) fn write(&self) -> Result<Vec<Vec<u8>>, String> {
        let text = match self {
            Self::Used { counter, keys } | Self::Left { counter, keys } => {
                let kind = if matches!(self, Self::Used { .. }) { USED } else { LEFT };
                let write = |keys: &[(u64, u32)]| {
                    let mut text = begin(kind, &[*counter]);
                    for (hash, count) in keys {
                        text.extend(hash.to_be_bytes());
                        text.extend(count.to_be_bytes());
                    }
                    text
                };
                return Ok(keys.chunks(KEYS).map(write).collect());
            }
            Self::Proof { number, answer } => {
                if answer.len() > LONGEST_ANSWER {
                    return Err(format!("The answer for the issuer has {} bytes, and {LONGEST_ANSWER} fit into a message.", answer.len()));
                }
                [begin(PROOF, &[*number]), answer.as_bytes().to_vec()].concat()
            }
            Self::Purge { number, store, key, is_beginning } => {
                if key.len() > LONGEST_KEY {
                    return Err(format!(
                        "In a cluster the key of a purge may have {LONGEST_KEY} bytes, and this one has {}. \
                         Purge all pages whose keys begin like it instead.",
                        key.len()
                    ));
                }
                let mut text = begin(PURGE, &[*number, *store]);
                text.push(u8::from(*is_beginning));
                text.extend(key);
                text
            }
            Self::Heard { number } => begin(HEARD, &[*number]),
            Self::Alive { since_ms } => begin(ALIVE, &[*since_ms]),
            Self::Told { purges, open, ends } => {
                let ends = if *ends { ENDS } else { 0 };
                begin(ALIVE, &[TOLD | ends | ((*open).min(MOST_OPEN) << PLACE) | (*purges & PLACES)])
            }
            Self::Bye => begin(BYE, &[]),
            Self::Ask => begin(ASK, &[]),
        };
        Ok(vec![text])
    }

    /// Reads one of these texts, and nothing that [`Message::write`] would not have written.
    pub(crate) fn read(text: &[u8]) -> Option<Self> {
        let text = &mut &text[..];
        let [kind] = take::<1>(text)?;
        let message = match kind {
            USED | LEFT => {
                let counter = number(text)?;
                let (keys, []) = std::mem::take(text).as_chunks::<KEY>() else { return None };
                if keys.is_empty() {
                    return None;
                }
                let read = |key: &[u8; KEY]| {
                    let key = &mut &key[..];
                    Some((number(key)?, take(key).map(u32::from_be_bytes)?))
                };
                let keys = keys.iter().map(read).collect::<Option<_>>()?;
                if kind == USED { Self::Used { counter, keys } } else { Self::Left { counter, keys } }
            }
            PROOF => Self::Proof { number: number(text)?, answer: String::from_utf8(std::mem::take(text).to_vec()).ok()? },
            PURGE => {
                let (number, store) = (number(text)?, number(text)?);
                let is_beginning = match take::<1>(text)? {
                    [0] => false,
                    [1] => true,
                    _ => return None,
                };
                Self::Purge { number, store, key: std::mem::take(text).to_vec(), is_beginning }
            }
            HEARD => Self::Heard { number: number(text)? },
            ALIVE => match number(text)? {
                told if told & TOLD != 0 => Self::Told { purges: told & PLACES, open: (told >> PLACE) & MOST_OPEN, ends: told & ENDS != 0 },
                since_ms => Self::Alive { since_ms },
            },
            BYE => Self::Bye,
            ASK => Self::Ask,
            _ => return None,
        };
        text.is_empty().then_some(message)
    }
}

/// Which purge of its start the one with this number is.
pub(crate) fn place_of(number: u64) -> u64 {
    number & PLACES
}

fn begin(kind: u8, numbers: &[u64]) -> Vec<u8> {
    let mut text = vec![kind];
    text.extend(numbers.iter().flat_map(|number| number.to_be_bytes()));
    text
}

/// The next bytes, if there are as many.
pub(crate) fn take<const N: usize>(bytes: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = bytes.split_first_chunk()?;
    *bytes = rest;
    Some(*first)
}

fn number(bytes: &mut &[u8]) -> Option<u64> {
    take(bytes).map(u64::from_be_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Random;

    #[test]
    fn a_long_list_of_keys_becomes_several_messages() {
        let all: Vec<(u64, u32)> = (0..1000).map(|key| (u64::MAX - key, key as u32)).collect();
        let used = |keys: &[(u64, u32)]| Message::Used { counter: 5, keys: keys.to_vec() };
        let texts = used(&all).write().unwrap();
        assert_eq!(texts.len(), 11);
        for (text, keys) in texts.iter().zip(all.chunks(KEYS)) {
            assert!(text.len() <= ROOM);
            assert_eq!(Message::read(text), Some(used(keys)));
        }
        assert!(texts[0].len() + KEY > ROOM, "one more key would have fitted");
        assert!(used(&[]).write().unwrap().is_empty());
    }

    #[test]
    fn a_purge_has_to_fit_into_one_message() {
        let purge = |length| Message::Purge { number: 1, store: 2, key: vec![b'/'; length], is_beginning: false }.write();
        assert_eq!(purge(LONGEST_KEY).unwrap()[0].len(), ROOM);
        assert_eq!(
            purge(LONGEST_KEY + 1).unwrap_err(),
            "In a cluster the key of a purge may have 1129 bytes, and this one has 1130. \
             Purge all pages whose keys begin like it instead."
        );
    }

    #[test]
    fn no_reader_stumbles_over_random_bytes() {
        let mut random = Random(2);
        let mut read = [0; 10];
        for round in 0..100_000 {
            // Few bits make small numbers and valid names, so that the readers come further than the first field.
            let few = [0xff, 0x7f, 0x01][round % 3];
            let mut text = vec![0];
            text.extend(random.bytes([40, ROOM - 1][round % 2]).iter().map(|byte| byte & few));
            for kind in 0..10 {
                text[0] = kind;
                if let Some(message) = Message::read(&text) {
                    assert_eq!(message.write().unwrap(), [&text[..]]);
                    read[usize::from(kind)] += 1;
                }
            }
        }
        assert!(read[1..9].iter().all(|&times| times > 500), "{read:?}");
        assert_eq!((read[0], read[9], Message::read(&[])), (0, 0, None));
    }

    #[test]
    fn version_1_0_0_takes_the_count_of_purges_for_a_sign_of_life() {
        let told = Message::Told { purges: 70_000, open: 3, ends: true };
        let text = told.write().unwrap().remove(0);
        assert_eq!((text[0], text.len()), (5, 9), "it refuses every other length and does not look at the last eight bytes");
        assert_eq!(Message::read(&text), Some(told));
        let since_ms = 1_798_000_000_000_u64;
        assert_eq!(Message::read(&[&[5][..], &since_ms.to_be_bytes()].concat()), Some(Message::Alive { since_ms }));
    }
}
