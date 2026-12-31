//! The longest datagram that gets through to the client, RFC 9000 section 14.3 and RFC 8899.
//!
//! Datagrams of 1200 bytes always do. Longer ones are tried one at a time, the longest first, because it mostly works at once.

pub const SMALLEST: u16 = 1200;
/// Ethernet, less the heads of IPv6 and UDP.
const LONGEST: u16 = 1452;
/// It is not worth a try to find out more exactly.
const NEAR: u16 = 16;
/// One loss can have any reason.
const TRIES: u8 = 2;

#[derive(Debug)]
pub struct Search {
    size: u16,
    /// Nothing longer gets through, or the client does not want it.
    most: u16,
    limit: u16,
    tries: u8,
    is_under_way: bool,
}

impl Search {
    pub fn new() -> Self {
        Self { size: SMALLEST, most: LONGEST, limit: LONGEST, tries: 0, is_under_way: false }
    }

    /// The transport parameter max_udp_payload_size.
    pub fn set_client(&mut self, most: u64) {
        self.limit = most.clamp(SMALLEST.into(), LONGEST.into()) as u16;
        self.most = self.most.min(self.limit);
    }

    pub fn size(&self) -> usize {
        self.size.into()
    }

    /// The size for the next try. None: one is under way, or there is nothing left to find.
    pub fn next(&self) -> Option<u16> {
        let next = if self.most == self.limit { self.most } else { self.size + (self.most - self.size).div_ceil(2) };
        (!self.is_under_way && self.most - self.size >= NEAR).then_some(next)
    }

    pub fn sent(&mut self) {
        self.is_under_way = true;
    }

    pub fn arrived(&mut self, size: u16) {
        // It can be from before `start_over`.
        if self.is_under_way {
            self.is_under_way = false;
            self.tries = 0;
            self.size = size.clamp(self.size, self.most.max(self.size));
        }
    }

    pub fn lost(&mut self, size: u16) {
        if std::mem::take(&mut self.is_under_way) {
            self.tries += 1;
            if self.tries == TRIES {
                self.tries = 0;
                self.most = size.saturating_sub(1).clamp(self.size, self.most);
            }
        }
    }

    /// Another way to the client, or nothing gets through any more.
    pub fn start_over(&mut self) {
        (self.size, self.most, self.tries, self.is_under_way) = (SMALLEST, self.limit, 0, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes tried on a line that lets datagrams up to `line` through.
    fn tries(search: &mut Search, line: u16) -> Vec<u16> {
        let mut tries = Vec::new();
        while let Some(size) = search.next() {
            search.sent();
            assert_eq!(search.next(), None);
            if size <= line {
                search.arrived(size)
            } else {
                search.lost(size)
            }
            tries.push(size);
        }
        tries
    }

    #[test]
    fn most_lines_need_one_try() {
        let mut search = Search::new();
        assert_eq!(tries(&mut search, 1500), [1452]);
        assert_eq!(search.size(), 1452);
    }

    #[test]
    fn any_line_is_found_nearly() {
        for line in 1200..=1452 {
            let mut search = Search::new();
            let count = tries(&mut search, line).len();
            assert!(count <= 10 && search.size() <= line.into() && search.size() + 2 * usize::from(NEAR) > line.into(), "{line}");
            search.start_over();
            assert_eq!((search.size(), search.next()), (1200, Some(1452)));
        }
    }

    #[test]
    fn the_client_can_want_less() {
        let mut search = Search::new();
        search.set_client(1300);
        assert_eq!(tries(&mut search, 1500), [1300]);
        search.start_over();
        assert_eq!(search.next(), Some(1300));
        for (wanted, first) in [(1200, None), (1210, None), (65_527, Some(1452))] {
            let mut search = Search::new();
            search.set_client(wanted);
            assert_eq!(search.next(), first);
        }
    }

    #[test]
    fn a_try_from_before_says_nothing() {
        let mut search = Search::new();
        search.sent();
        search.start_over();
        search.arrived(1452);
        search.lost(1452);
        assert_eq!((search.size(), search.next()), (1200, Some(1452)));
    }
}
