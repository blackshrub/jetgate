//! Integers as HPACK and QPACK write them (RFC 7541, 5.1): in the low bits of a byte whose other bits mean something else, and
//! in the bytes after it if there is not enough room.

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Error {
    /// The bytes end before the number does.
    Incomplete,
    TooLarge,
}

/// Adds a number whose first part has `prefix` bits, 1 to 8. `high` holds the bits above them.
pub fn encode(number: u64, prefix: u32, high: u8, to: &mut Vec<u8>) {
    let most = (1 << prefix) - 1;
    if number < most {
        return to.push(high | number as u8);
    }
    to.push(high | most as u8);
    let mut rest = number - most;
    while rest >= 0x80 {
        to.push(rest as u8 | 0x80);
        rest >>= 7;
    }
    to.push(rest as u8);
}

/// Takes a number off the start. After an error nothing is taken.
pub fn decode(from: &mut &[u8], prefix: u32) -> Result<u64, Error> {
    let (&first, mut rest) = from.split_first().ok_or(Error::Incomplete)?;
    let most = (1 << prefix) - 1;
    let mut number = u64::from(first) & most;
    if number == most {
        let mut shift = 0;
        loop {
            let (&byte, after) = rest.split_first().ok_or(Error::Incomplete)?;
            rest = after;
            number += u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                break;
            }
            shift += 7;
            // QPACK asks for 62 bits. Nine bytes hold 63, and the sum still fits.
            if shift > 56 {
                return Err(Error::TooLarge);
            }
        }
    }
    *from = rest;
    Ok(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn examples_of_the_rfc() {
        for (number, prefix, bytes) in [(10, 5, &[10][..]), (1337, 5, &[31, 154, 10]), (42, 8, &[42])] {
            let mut out = Vec::new();
            encode(number, prefix, 0, &mut out);
            assert_eq!(out, bytes);
        }
    }

    #[test]
    fn numbers_come_back() {
        for prefix in 1..=8 {
            let high = !((1u16 << prefix) - 1) as u8;
            let edges = [0, 1, (1 << prefix) - 2, (1 << prefix) - 1, 1 << prefix, 127, 128, 255, 16_383, 1 << 32, (1 << 62) - 1];
            for number in edges {
                let mut out = Vec::new();
                encode(number, prefix, high, &mut out);
                assert_eq!(out[0] & high, high);
                for cut in 0..out.len() {
                    let mut part = &out[..cut];
                    assert_eq!(decode(&mut part, prefix), Err(Error::Incomplete));
                    assert_eq!(part.len(), cut);
                }
                out.push(7);
                let mut rest = &out[..];
                assert_eq!((decode(&mut rest, prefix), rest), (Ok(number), &[7][..]));
            }
        }
    }

    #[test]
    fn has_a_limit() {
        assert_eq!(decode(&mut &[0xff; 20][..], 5), Err(Error::TooLarge));
        assert!(decode(&mut &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f][..], 8).is_ok());
    }
}
