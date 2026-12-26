//! The Huffman code of HPACK and QPACK (RFC 7541, 5.2 and appendix B).
use crate::Invalid;
use std::mem;

/// How many bits the code of each byte has, and at the end that of EOS. Codes of one length follow each other in the order of
/// the bytes, and after them come the longer ones, so the lengths say it all.
const LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28, 6, 10,
    10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6,
    7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23,
    21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22,
    22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28,
    27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27,
    26, 30,
];

/// The end of a string. It is never sent, but its first bits fill up the last byte.
const EOS: u16 = 256;

/// Codes up to this length are found in one step.
const SHORT: usize = 10;

struct Tables {
    /// The code of each byte and its length.
    codes: [(u32, u8); 257],
    /// By the next bits: the length of the code and the byte, or 0 if the code is longer.
    short: [u16; 1 << SHORT],
    /// The bytes in the order of their codes.
    sorted: [u16; 257],
    /// By length: the end of its codes at the top of 32 bits, and how far a code is from its place in `sorted`.
    long: [(u64, u32); 31],
}

static TABLES: Tables = {
    let mut t = Tables { codes: [(0, 0); 257], short: [0; 1 << SHORT], sorted: [0; 257], long: [(0, 0); 31] };
    let (mut code, mut place, mut length) = (0, 0, 1);
    while length <= 30 {
        let distance = code - place as u32;
        let mut symbol = 0;
        while symbol < 257 {
            if LENGTHS[symbol] as usize == length {
                t.codes[symbol] = (code, length as u8);
                t.sorted[place] = symbol as u16;
                if length <= SHORT {
                    let mut i = (code as usize) << (SHORT - length);
                    while i < (code as usize + 1) << (SHORT - length) {
                        t.short[i] = (length << 8 | symbol) as u16;
                        i += 1;
                    }
                }
                code += 1;
                place += 1;
            }
            symbol += 1;
        }
        t.long[length] = ((code as u64) << (32 - length), distance);
        code <<= 1;
        length += 1;
    }
    t
};

/// What the bits start with, and the length of its code. Every row of bits starts with some code.
fn first(bits: u64) -> (u16, u32) {
    let short = TABLES.short[(bits >> (64 - SHORT)) as usize];
    if short != 0 {
        return (short & 0xff, u32::from(short >> 8));
    }
    let top = bits >> 32;
    let mut length = SHORT + 1;
    while top >= TABLES.long[length].0 {
        length += 1;
    }
    let code = (top >> (32 - length)) as u32;
    (TABLES.sorted[(code - TABLES.long[length].1) as usize], length as u32)
}

/// Adds the text that was encoded. After an error the end of `to` is of no use.
pub fn decode(mut from: &[u8], to: &mut Vec<u8>) -> Result<(), Invalid> {
    let mut at = to.len();
    // The shortest codes have five bits.
    to.resize(at + from.len() * 8 / 5, 0);
    // The next bits, from the top down, and how many there are.
    let (mut bits, mut held) = (0u64, 0);
    loop {
        // The longest code has 30 bits.
        if held < 30 {
            if let Some((next, rest)) = from.split_first_chunk() {
                bits |= u64::from(u32::from_be_bytes(*next)) << (32 - held);
                held += 32;
                from = rest;
            } else {
                for &byte in mem::take(&mut from) {
                    bits |= u64::from(byte) << (56 - held);
                    held += 8;
                }
                if held < 8 && bits.leading_ones() >= held {
                    break;
                }
            }
        }
        let (symbol, length) = first(bits);
        if symbol == EOS || length > held {
            return Err(Invalid("wrong end of a Huffman code"));
        }
        to[at] = symbol as u8;
        at += 1;
        bits <<= length;
        held -= length;
    }
    to.truncate(at);
    Ok(())
}

pub fn encode(from: &[u8], to: &mut Vec<u8>) {
    // The last bits, `held` of which are not written yet.
    let (mut bits, mut held) = (0u64, 0);
    for &byte in from {
        let (code, length) = TABLES.codes[usize::from(byte)];
        bits = bits << length | u64::from(code);
        held += u32::from(length);
        if held >= 32 {
            held -= 32;
            to.extend_from_slice(&((bits >> held) as u32).to_be_bytes());
        }
    }
    while held >= 8 {
        held -= 8;
        to.push((bits >> held) as u8);
    }
    if held > 0 {
        to.push((bits << (8 - held)) as u8 | 0xff >> held);
    }
}

/// How many bytes `encode` adds.
pub fn length(from: &[u8]) -> usize {
    from.iter().map(|&byte| usize::from(LENGTHS[usize::from(byte)])).sum::<usize>().div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(text: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode(text, &mut out);
        assert_eq!(out.len(), length(text));
        out
    }

    fn decoded(bytes: &[u8]) -> Option<Vec<u8>> {
        let mut out = b"before".to_vec();
        decode(bytes, &mut out).ok()?;
        Some(out.strip_prefix(b"before").unwrap().to_vec())
    }

    /// One bit after the other.
    fn slowly(bytes: &[u8]) -> Option<Vec<u8>> {
        let (mut out, mut code, mut length) = (Vec::new(), 0, 0);
        for bit in bytes.iter().flat_map(|byte| (0..8).rev().map(move |i| byte >> i & 1)) {
            (code, length) = (code << 1 | u32::from(bit), length + 1);
            if let Some(symbol) = TABLES.codes.iter().position(|&known| known == (code, length)) {
                out.push(u8::try_from(symbol).ok()?);
                (code, length) = (0, 0);
            }
        }
        (length < 8 && code == (1 << length) - 1).then_some(out)
    }

    #[test]
    fn codes_of_the_rfc() {
        for (symbol, code, length) in
            [(0, 0x1ff8, 13), (48, 0, 5), (88, 0xfc, 8), (92, 0x7fff0, 19), (255, 0x3ffffee, 26), (256, 0x3fffffff, 30)]
        {
            assert_eq!(TABLES.codes[symbol], (code, length));
        }
    }

    #[test]
    fn examples_of_the_rfc() {
        assert_eq!(encoded(b"www.example.com"), [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]);
        assert_eq!(encoded(b"no-cache"), [0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]);
        assert_eq!(encoded(b"302"), [0x64, 0x02]);
        assert_eq!(encoded(b"private"), [0xae, 0xc3, 0x77, 0x1a, 0x4b]);
    }

    #[test]
    fn text_comes_back() {
        let all: Vec<u8> = (0..=255).collect();
        for text in [&b""[..], b"0", b"{\"a\\b\"}", &all] {
            assert_eq!(decoded(&encoded(text)).as_deref(), Some(text));
        }
        for byte in 0..=255 {
            for n in 1..9 {
                assert_eq!(decoded(&encoded(&vec![byte; n])), Some(vec![byte; n]));
            }
        }
    }

    #[test]
    fn wrong_ends() {
        assert_eq!(decoded(&[0x07]), Some(b"0".to_vec()));
        for wrong in [&[0x00][..], &[0x06], &[0xff], &[0x07, 0xff], &[0xff; 4], &[0xff, 0xff, 0xff, 0xfc, 0x07], &[0xfe]] {
            assert_eq!(decoded(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn same_as_slowly() {
        let mut random = 1u64;
        let mut next = || {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random
        };
        let mut good = 0;
        for _ in 0..20_000 {
            let mut bytes: Vec<u8> = (0..next() % 14).map(|_| if next() % 4 == 0 { 0xff } else { next() as u8 }).collect();
            if next() % 2 == 0 {
                bytes = encoded(&bytes);
            }
            good += usize::from(decoded(&bytes).is_some());
            assert_eq!(decoded(&bytes), slowly(&bytes), "{bytes:?}");
        }
        assert!((10_000..19_000).contains(&good), "{good}");
    }
}
