//! Things that keep their number until they are removed.
use std::ops::{Index, IndexMut};

/// Makes room for a few more in a list that is full. It would get twice as long by itself, and there is one for each worker.
pub fn grow<T>(list: &mut Vec<T>) {
    if list.len() == list.capacity() {
        list.reserve_exact(list.len() / 4 + 8);
    }
}

pub struct Slab<T> {
    items: Vec<Option<T>>,
    free: Vec<u32>,
}

impl<T> Slab<T> {
    pub fn insert(&mut self, item: T) -> u32 {
        if let Some(i) = self.free.pop() {
            self.items[i as usize] = Some(item);
            return i;
        }
        grow(&mut self.items);
        self.items.push(Some(item));
        self.items.len() as u32 - 1
    }

    pub fn remove(&mut self, i: u32) -> Option<T> {
        let item = self.items.get_mut(i as usize)?.take()?;
        self.free.push(i);
        Some(item)
    }

    /// Drops one where it lies. Moving it out first would cost more than all the rest of an operation that is finished.
    pub fn clear(&mut self, i: u32) {
        if let Some(item @ Some(_)) = self.items.get_mut(i as usize) {
            *item = None;
            self.free.push(i);
        }
    }

    /// The numbers of all that is there.
    pub fn numbers(&self) -> impl Iterator<Item = u32> {
        self.items.iter().zip(0..).filter_map(|(item, i)| item.is_some().then_some(i))
    }

    pub fn get_mut(&mut self, i: u32) -> Option<&mut T> {
        self.items.get_mut(i as usize)?.as_mut()
    }
}

impl<T> Default for Slab<T> {
    fn default() -> Self {
        Self { items: Vec::new(), free: Vec::new() }
    }
}

impl<T> Index<u32> for Slab<T> {
    type Output = T;

    fn index(&self, i: u32) -> &T {
        self.items[i as usize].as_ref().expect("this number is taken")
    }
}

impl<T> IndexMut<u32> for Slab<T> {
    fn index_mut(&mut self, i: u32) -> &mut T {
        self.items[i as usize].as_mut().expect("this number is taken")
    }
}
