//! How soon a client wants an answer (RFC 9218).

/// What a client says in the field `priority`, or later in a PRIORITY_UPDATE frame.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Priority {
    /// From 0, for what is needed first, to 7.
    pub urgency: u8,
    /// A part of the answer already helps, as with a picture, so it may take turns with others of its kind.
    pub is_shared: bool,
}

impl Default for Priority {
    fn default() -> Self {
        Self { urgency: 3, is_shared: false }
    }
}

impl Priority {
    /// Takes over what this value says. The rest stays, also where the value is wrong.
    pub fn read(mut self, value: &[u8]) -> Self {
        for part in value.split(|&c| c == b',') {
            // What follows a semicolon has no meaning yet.
            match part.split(|&c| c == b';').next().unwrap_or_default().trim_ascii() {
                &[b'u', b'=', urgency @ b'0'..=b'7'] => self.urgency = urgency - b'0',
                b"i" | b"i=?1" => self.is_shared = true,
                b"i=?0" => self.is_shared = false,
                _ => {}
            }
        }
        self
    }
}

/// The row in which the answers of one connection leave.
#[derive(Clone, Copy, Debug, Default)]
pub struct Row {
    /// The client has said something about it. Before that nobody is preferred, and all take turns.
    pub is_wanted: bool,
}

/// The place of those that take turns, after the others of their urgency.
const SHARED: u32 = (1 << 28) - 1;

impl Row {
    /// The place of a request. The smallest is next. Those with the same place take turns, and the others go one after the other
    /// by their numbers, as half a script is of no use.
    pub fn place(&mut self, number: u64, priority: Option<Priority>) -> u32 {
        self.is_wanted |= priority.is_some();
        let Priority { urgency, is_shared } = priority.unwrap_or_default();
        let last = if is_shared || !self.is_wanted { SHARED } else { number.min(u64::from(SHARED) - 1) as u32 };
        u32::from(urgency) << 28 | last
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        let read = |value: &str| {
            let Priority { urgency, is_shared } = Priority::default().read(value.as_bytes());
            (urgency, is_shared)
        };
        assert_eq!(read("u=0, i"), (0, true));
        assert_eq!(read("u=5"), (5, false));
        assert_eq!(read("i"), (3, true));
        assert_eq!(read("i=?1,\tu=1;why=\"it is\""), (1, true));
        // The last one counts.
        assert_eq!(read("i, u=2, u=4, i=?0"), (4, false));
        for wrong in ["", ",", "u", "u=8", "u=-1", "u=10", "u = 1", "I", "i=1", "x=2", "u=\u{ff}"] {
            assert_eq!(read(wrong), (3, false), "{wrong}");
        }
        assert_eq!(Priority { urgency: 1, is_shared: true }.read(b"u=2"), Priority { urgency: 2, is_shared: true });
    }

    #[test]
    fn places() {
        let place = |value: &str, number| Row::default().place(number, Some(Priority::default().read(value.as_bytes())));
        let row = [
            place("u=0", 9),
            place("u=0, i", 1),
            place("u=1", 3),
            place("u=1", 5),
            place("", 7),
            place("", u64::MAX),
            place("i", 1),
            place("u=7", 0),
            place("u=7, i", 0),
        ];
        assert!(row.is_sorted_by(|one, next| one < next), "{row:?}");
        assert_eq!(place("i", 1), place("i", 99));
        assert_eq!(place("u=7, i", 0), i32::MAX as u32);

        // Who says nothing gets the usual place, but only from a client that knows of places.
        let mut row = Row::default();
        assert_eq!((row.place(1, None), row.place(5, None)), (place("i", 1), place("i", 1)));
        row.place(9, Some(Priority { urgency: 0, is_shared: true }));
        assert_eq!((row.place(13, None), row.place(17, None)), (place("", 13), place("", 17)));
    }
}
