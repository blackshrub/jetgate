//! Long texts that a worker sends again and again, as files in memory that nobody else uses.
//!
//! The kernel sends a file without copying it, but counts for each of its pages who has it. Where all workers send the same pages, they
//! wait for each other at these counters, and copying would be faster. So each of them has pages of its own, or, when there are many
//! workers, shares them with one other.
use crate::{net, runtime::here, server};
use std::{
    cell::{Cell, RefCell},
    fs::File,
    io::{self, Write},
    os::unix::fs::FileExt,
    rc::{Rc, Weak},
    sync::{self, Arc, Mutex, PoisonError},
};

/// From this size on it is better to send a text out of the kernel than to copy it.
pub const MUCH: usize = 32 * 1024;
/// A text gets a file when it was sent so often.
const OFTEN: u32 = 16;
/// All files of a worker together are not larger than this.
const TOGETHER: usize = 2 << 20;
/// With more workers than this, two of them share their files. That halves the memory and costs less than a tenth of the speed.
const ALONE: usize = 16;

/// Files that two workers share, with their length.
type Files = Vec<(usize, sync::Weak<File>)>;

/// There is a list for each pair, so that nobody waits for the others. More pairs than lists share these too.
static SHARED: [Mutex<Files>; 64] = [const { Mutex::new(Vec::new()) }; 64];

thread_local!(static ALL: RefCell<Vec<Rc<Kept>>> = const { RefCell::new(Vec::new()) });

struct Kept {
    file: Arc<File>,
    length: usize,
    used: Cell<u64>,
}

/// What a worker knows of the file with a text. The file goes when the text does, or when others need the room more.
#[derive(Default)]
pub struct Own {
    uses: Cell<u32>,
    kept: RefCell<Weak<Kept>>,
}

impl Own {
    /// The file with this text, if there is one now. It has to be the same text each time.
    pub fn file(&self, text: &[u8]) -> Option<Arc<File>> {
        if !(MUCH..=TOGETHER).contains(&text.len()) {
            return None;
        }
        if let Some(kept) = self.kept.borrow().upgrade() {
            kept.used.set(here().now());
            return Some(kept.file.clone());
        }
        self.uses.set(self.uses.get() + 1);
        if self.uses.get() < OFTEN {
            return None;
        }
        self.uses.set(0);
        let pair = server::place().filter(|(_, shared)| shared.loads.len() > ALONE).map(|(number, _)| number / 2);
        let kept = Rc::new(Kept { file: file_with(text, pair).ok()?, length: text.len(), used: Cell::new(here().now()) });
        *self.kept.borrow_mut() = Rc::downgrade(&kept);
        let file = kept.file.clone();
        ALL.with_borrow_mut(|all| {
            while all.iter().map(|kept| kept.length).sum::<usize>() + text.len() > TOGETHER {
                let Some((oldest, _)) = all.iter().enumerate().min_by_key(|(_, kept)| kept.used.get()) else { break };
                all.swap_remove(oldest);
            }
            all.push(kept);
        });
        Some(file)
    }
}

impl Drop for Own {
    fn drop(&mut self) {
        if let Some(own) = self.kept.get_mut().upgrade() {
            // At the end of a worker they may be gone already.
            let _ = ALL.try_with(|all| all.borrow_mut().retain(|kept| !Rc::ptr_eq(kept, &own)));
        }
    }
}

/// A new file with this text, or the one that the other worker of the pair has already.
fn file_with(text: &[u8], pair: Option<usize>) -> io::Result<Arc<File>> {
    let make = || {
        let mut file = net::memory_file()?;
        file.write_all(text)?;
        Ok(Arc::new(file))
    };
    let Some(pair) = pair else { return make() };
    let mut shared = SHARED[pair % SHARED.len()].lock().unwrap_or_else(PoisonError::into_inner);
    shared.retain(|(_, file)| file.strong_count() > 0);
    let mut same_length = shared.iter().filter(|(length, _)| *length == text.len()).filter_map(|(_, file)| file.upgrade());
    if let Some(file) = same_length.find(|file| has(file, text)) {
        return Ok(file);
    }
    let file = make()?;
    shared.push((text.len(), Arc::downgrade(&file)));
    Ok(file)
}

/// Whether this is in the file. Nobody changes a file later, but a text can go while the other worker still has its file, and a new one
/// can take its place. So only what is in the file counts.
fn has(file: &File, text: &[u8]) -> bool {
    let mut part = [0; 1024];
    text.chunks(part.len()).enumerate().all(|(number, wanted)| {
        let part = &mut part[..wanted.len()];
        file.read_exact_at(part, (number * 1024) as u64).is_ok() && part == wanted
    })
}

/// Nobody needs the files for now.
pub fn rest() {
    ALL.take();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::tests::in_both;

    #[test]
    fn a_text_that_is_sent_often_gets_a_file_of_the_worker() {
        async fn send() -> [bool; 6] {
            let sum = || ALL.with_borrow(|all| all.iter().map(|kept| kept.length).sum::<usize>());
            let texts: Vec<Vec<u8>> = (0..40u8).map(|number| vec![number; 64 * 1024]).collect();
            let owns: Vec<Own> = texts.iter().map(|_| Own::default()).collect();
            let is_short_without = (0..100).all(|_| Own::default().file(&texts[0]).is_none() && owns[0].file(b"Something").is_none());
            let mut is_right = true;
            let mut first = None;
            for (own, text) in owns.iter().zip(&texts) {
                for number in 1..=2 * OFTEN {
                    let file = own.file(text);
                    is_right &= file.is_some() == (number >= OFTEN) && file.as_ref().is_none_or(|file| has(file, text));
                    first = first.or(file);
                }
            }
            // The first ones had to go, but whoever still sends one has all of it.
            let is_full = sum() == TOGETHER && owns[0].file(&texts[0]).is_none() && first.is_some_and(|file| has(&file, &texts[0]));
            let last = owns.last().unwrap();
            let stays = last.file(&texts[39]).is_some();
            drop(owns);
            let is_empty = sum() == 0;
            let own = Own::default();
            (0..OFTEN).for_each(|_| drop(own.file(&texts[0])));
            rest();
            [is_short_without, is_right, is_full, stays, is_empty, sum() == 0 && own.file(&texts[0]).is_none()]
        }
        assert_eq!(in_both(send), [[true; 6]; 2]);
    }

    #[test]
    fn two_workers_share_the_file_with_a_text() {
        let text = |last| [vec![b'a'; MUCH], vec![last]].concat();
        let file = |text: &[u8], pair| file_with(text, pair).unwrap();
        let first = file(&text(b'1'), Some(3));
        assert!(has(&first, &text(b'1')) && !has(&first, &text(b'2')) && !has(&first, &[text(b'1'), text(b'1')].concat()));
        assert!(Arc::ptr_eq(&first, &file(&text(b'1'), Some(3))));
        // Another text of the same length, another pair, and a worker that shares nothing.
        for (text, pair) in [(text(b'2'), Some(3)), (text(b'1'), Some(4)), (text(b'1'), None)] {
            let other = file(&text, pair);
            assert!(!Arc::ptr_eq(&first, &other) && has(&other, &text));
        }
        // When both have given it up, nothing is left of it.
        drop(first);
        file(&text(b'3'), Some(3));
        assert_eq!(SHARED[3].lock().unwrap().len(), 1);
    }
}
