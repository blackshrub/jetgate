//! Numbers of one to eight bytes, RFC 9000 section 16.

pub const MAX: u64 = (1 << 62) - 1;

pub fn read(bytes: &mut &[u8]) -> Option<u64> {
    let size = 1 << (bytes.first()? >> 6);
    Some(match *bytes.split_off(..size)? {
        [a] => a.into(),
        [a, b] => u16::from_be_bytes([a & 0x3f, b]).into(),
        [a, b, c, d] => u32::from_be_bytes([a & 0x3f, b, c, d]).into(),
        [a, b, c, d, e, f, g, h] => u64::from_be_bytes([a & 0x3f, b, c, d, e, f, g, h]),
        _ => return None,
    })
}

/// A number and as many bytes as it says.
pub fn read_bytes<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = usize::try_from(read(bytes)?).ok()?;
    bytes.split_off(..size)
}

/// The value is at most `MAX`: the two highest bits hold the size.
pub fn write(value: u64, out: &mut Vec<u8>) {
    debug_assert!(value <= MAX);
    match value {
        0..0x40 => out.push(value as u8),
        0x40..0x4000 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

pub fn write_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    write(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

pub fn size(value: u64) -> usize {
    match value {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    }
}

#[cfg(test)]
pub mod random {
    pub struct Random(pub u64);

    impl Random {
        pub fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        pub fn below(&mut self, limit: u64) -> u64 {
            self.next() % limit
        }

        pub fn chance(&mut self) -> bool {
            self.below(2) == 0
        }

        /// A value for a varint, short and long ones equally often.
        pub fn number(&mut self) -> u64 {
            let shift = 2 + self.below(62);
            self.next() >> shift
        }

        pub fn bytes(&mut self, limit: u64) -> Vec<u8> {
            (0..self.below(limit)).map(|_| self.next() as u8).collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{random::Random, *};

    #[test]
    fn examples_of_the_rfc() {
        let examples: [(&[u8], u64); 5] = [
            (&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c], 151_288_809_941_952_652),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (&[0x7b, 0xbd], 15_293),
            (&[0x25], 37),
            (&[0x40, 0x25], 37),
        ];
        for (mut bytes, value) in examples {
            assert_eq!(read(&mut bytes), Some(value));
            assert!(bytes.is_empty());
        }
    }

    #[test]
    fn sizes_change_where_they_should() {
        for (value, bytes) in [(0, 1), (63, 1), (64, 2), (16_383, 2), (16_384, 4), ((1 << 30) - 1, 4), (1 << 30, 8), (MAX, 8)] {
            let mut out = Vec::new();
            write(value, &mut out);
            assert_eq!((out.len(), size(value)), (bytes, bytes));
            assert_eq!(read(&mut &out[..]), Some(value));
        }
    }

    #[test]
    fn what_is_cut_short_is_no_number() {
        let mut random = Random(1);
        for _ in 0..10_000 {
            let value = random.number();
            let mut out = Vec::new();
            write(value, &mut out);
            assert_eq!(read(&mut &out[..out.len() - 1]), None);
            out.extend_from_slice(b"rest");
            let mut rest = &out[..];
            assert_eq!(read(&mut rest), Some(value));
            assert_eq!(rest, b"rest");
        }
        assert_eq!(read_bytes(&mut &[3, 1, 2][..]), None);
        assert_eq!(read_bytes(&mut &[2, 1, 2, 3][..]), Some(&[1, 2][..]));
        assert_eq!(read_bytes(&mut &[0xff; 9][..]), None);
    }
}
