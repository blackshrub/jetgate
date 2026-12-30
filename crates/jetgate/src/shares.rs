//! Places for work that takes a while, with a share of them for each network, so that nobody takes all of them.
use crate::learned::network;
use std::{
    net::IpAddr,
    sync::{Mutex, MutexGuard, PoisonError},
};

pub struct Shares {
    /// The networks of those who have a place.
    taken: Mutex<Vec<IpAddr>>,
    /// So many places there are, and so many of them for one network.
    pub most: usize,
    pub of_one: usize,
}

/// A place, for as long as this is there.
pub struct Share(&'static Shares, IpAddr);

impl Shares {
    pub const fn new(most: usize, of_one: usize) -> Self {
        Self { taken: Mutex::new(Vec::new()), most, of_one }
    }

    pub fn take(&'static self, client: IpAddr) -> Option<Share> {
        let (own, mut taken) = (network(client), self.all());
        let alike = taken.iter().filter(|other| **other == own).count();
        (taken.len() < self.most && alike < self.of_one).then(|| {
            taken.push(own);
            Share(self, own)
        })
    }

    fn all(&self) -> MutexGuard<'_, Vec<IpAddr>> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut taken = self.0.all();
        if let Some(own) = taken.iter().position(|other| *other == self.1) {
            taken.swap_remove(own);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_takes_the_places_of_all_others() {
        static PLACES: Shares = Shares::new(32, 8);
        let places = |address: &str, count: usize| (0..count).map_while(|_| PLACES.take(address.parse().unwrap())).collect::<Vec<_>>();
        // One household has many addresses of the new kind.
        let first: Vec<_> = ["2001:db8::1", "2001:db8::2"].into_iter().flat_map(|address| places(address, 5)).collect();
        assert_eq!(first.len(), 8);
        let others: Vec<_> = (1..=5).map(|last| places(&format!("203.0.{last}.1"), 9)).collect();
        assert_eq!(others.iter().map(Vec::len).sum::<usize>(), 32 - 8);
        drop(first);
        assert_eq!(places("198.51.100.1", 1).len(), 1);
    }
}
