//! Takes an answer off the hands of an application whose visitor cannot keep up with it.
//!
//! Most applications can only do so many things at a time. One that waits for a visitor on a slow line does nothing for the others.
use super::{Rest, Source, cached, is_events};
use crate::{
    buffers::Kind,
    http,
    part::{Part, Pieces, Text},
    runtime::{Bell, give_way, here},
    spool::{self, LOOK, Spool, Weight},
};
use cache::Fill;
use config::model::{IN_MEMORY, Settings};
use std::{
    cell::{Cell, RefCell},
    future::Future,
    io::{self, ErrorKind},
    mem,
    path::Path,
    rc::Rc,
    sync::Arc,
};

/// The store gets pieces of this size, and a page that is longer comes in the largest buffers there are. A piece and a buffer cost
/// about the same, however much is in them.
const LARGE: usize = 256 * 1024;

/// How much waits for one visitor, and where.
pub struct Room {
    pub memory: usize,
    /// So much may lie in a file.
    pub file: u64,
    pub folder: Arc<Path>,
}

impl Room {
    pub fn new(most: u64, folder: &Arc<Path>) -> Self {
        Self { memory: most.min(IN_MEMORY) as usize, file: if most > IN_MEMORY { most } else { 0 }, folder: folder.clone() }
    }
}

/// What has come for a visitor and is not on its way yet. The oldest parts are in memory, and what came after them is in a file.
struct Queue {
    parts: RefCell<Pieces>,
    /// Those that only wait here. The others are in the store, too.
    weight: Weight,
    room: Room,
    /// So much may lie in the file. Nothing if there is none.
    file: Cell<u64>,
    spool: RefCell<Option<Rc<Spool>>>,
    read: Cell<u64>,
    written: Cell<u64>,
    looked: Cell<u64>,
    /// Why there is no file, for somebody who can say so.
    trouble: Cell<Option<io::Error>>,
    /// Whether the answer is complete, once nothing more comes, and otherwise what has broken it off.
    end: Cell<Option<bool>>,
    broken: Cell<Option<io::Error>>,
    /// When that was.
    ended: Cell<u64>,
    /// The visitor does not want more of it.
    is_left: Cell<bool>,
    filled: Bell,
    emptied: Bell,
}

impl Queue {
    fn new(room: Room) -> Rc<Self> {
        Rc::new(Self {
            parts: RefCell::default(),
            weight: Weight::default(),
            file: Cell::new(room.file),
            room,
            spool: RefCell::default(),
            read: Cell::new(0),
            written: Cell::new(0),
            looked: Cell::new(0),
            trouble: Cell::default(),
            end: Cell::default(),
            broken: Cell::default(),
            ended: Cell::new(0),
            is_left: Cell::new(false),
            filled: Bell::default(),
            emptied: Bell::default(),
        })
    }

    fn in_file(&self) -> u64 {
        self.written.get() - self.read.get()
    }

    /// Whether memory takes one more part. One can always wait, or the answer would never go on.
    fn has_memory(&self) -> bool {
        let held = self.weight.get();
        held == 0 || held < self.room.memory && !Weight::is_too_much()
    }

    /// Whether the application may send more now.
    fn takes_more(&self, rest: &Rest) -> bool {
        let in_file = self.in_file();
        let room = self.file.get().saturating_sub(if in_file == 0 { 0 } else { self.written.get() });
        let fits = match rest {
            // Before all the rest fits, the application has to wait anyway, and a file would change nothing about that.
            Rest::Left(left) => *left <= room,
            _ => room > 0,
        };
        self.is_left.get() || fits || in_file == 0 && self.has_memory()
    }

    /// Takes a part that has come.
    async fn put(&self, mut part: Part) {
        if !part.is_shared() && !self.is_left.get() && (self.in_file() > 0 || !self.has_memory()) {
            part = self.write(part).await;
        }
        if part.is_empty() || self.is_left.get() {
            return;
        }
        if !part.is_shared() {
            self.weight.add(part.len());
        }
        self.parts.borrow_mut().add(part);
        self.filled.ring();
    }

    /// Writes a part into the file. Returns what does not get into it, once the visitor has all that came before.
    async fn write(&self, part: Part) -> Part {
        if self.in_file() == 0 {
            [&self.read, &self.written, &self.looked].iter().for_each(|place| place.set(0));
        }
        let (error, rest) = match self.file().await {
            Ok(spool) => {
                let (count, trouble) = spool.write(part, self.written.get()).await;
                self.written.set(self.written.get() + count);
                self.filled.ring();
                match trouble {
                    Some(trouble) => trouble,
                    None => return Part::EMPTY,
                }
            }
            Err(e) => (e, part),
        };
        // From now on the visitor says how fast it goes.
        self.file.set(0);
        self.trouble.set(Some(error));
        here().unlimited();
        let _ = self.emptied.wait(|| (self.is_left.get() || self.in_file() == 0).then_some(())).await;
        // No more writes after this failure. Release the file as soon as its last bytes have gone to the visitor.
        self.spool.take();
        rest
    }

    async fn file(&self) -> io::Result<Rc<Spool>> {
        if self.file.get() == 0 {
            // Nobody wanted one, and only this part is too much.
            return Err(ErrorKind::QuotaExceeded.into());
        }
        let known = self.spool.borrow().clone();
        let spool = match known {
            Some(spool) => spool,
            None => {
                let new = Rc::new(Spool::new(&self.room.folder).await?);
                self.spool.replace(Some(new.clone()));
                new
            }
        };
        if self.written.get() >= self.looked.get() {
            self.looked.set(self.written.get() + LOOK);
            spool.has_room()?;
        }
        Ok(spool)
    }

    fn finish(&self, result: io::Result<()>) {
        self.end.set(Some(result.is_ok()));
        self.broken.set(result.err());
        self.ended.set(here().now());
        self.filled.ring();
    }

    /// Whether the visitor's side need not wait.
    fn has_more(&self) -> bool {
        self.end.get().is_some() || self.in_file() > 0 || !self.parts.borrow().is_empty()
    }

    /// Whether all of the answer has come, and nothing of it is left here.
    fn is_over(&self) -> bool {
        self.end.get() == Some(true) && self.in_file() == 0 && self.parts.borrow().is_empty()
    }
}

/// The visitor's side of it. Once it is dropped, nobody waits for the rest any more.
pub struct Taker(Rc<Queue>);

impl Taker {
    /// The next part, and whether it is the last one. An error if the application has broken off.
    pub async fn next(&mut self) -> io::Result<(Part, bool)> {
        let queue = &*self.0;
        // The other task has a limit for the application.
        here().unlimited();
        queue.filled.wait(|| queue.has_more().then_some(())).await?;
        let first = queue.parts.borrow_mut().next();
        let part = if let Some(part) = first {
            if !part.is_shared() {
                queue.weight.take(part.len());
            }
            part
        } else if queue.in_file() > 0 {
            let Some(spool) = queue.spool.borrow().clone() else { return Err(ErrorKind::NotFound.into()) };
            let part = spool.read(queue.read.get()..queue.written.get()).await?;
            queue.read.set(queue.read.get() + part.len() as u64);
            part
        } else if queue.is_over() {
            Part::EMPTY
        } else {
            return Err(queue.broken.take().unwrap_or_else(|| ErrorKind::UnexpectedEof.into()));
        };
        queue.emptied.ring();
        Ok((part, queue.is_over()))
    }

    /// The same if it is here already.
    pub async fn soon(&mut self) -> Option<io::Result<(Part, bool)>> {
        if !self.0.has_more() {
            // The other task may only need its turn.
            give_way().await;
        }
        if self.0.has_more() { Some(self.next().await) } else { None }
    }

    /// When the application was done, if it is.
    pub fn ended(&self) -> Option<u64> {
        self.0.end.get().map(|_| self.0.ended.get())
    }

    /// Why the application has to wait all the same, if somebody could change that. Says so once.
    pub fn trouble(&self) -> Option<String> {
        let error = self.0.trouble.take().filter(|_| self.0.room.file > 0)?;
        Some(spool::trouble(&self.0.room.folder, &error))
    }
}

impl Drop for Taker {
    fn drop(&mut self) {
        self.0.is_left.set(true);
        drop(mem::take(&mut *self.0.parts.borrow_mut()));
        self.0.weight.take(self.0.weight.get());
        self.0.emptied.ring();
    }
}

/// Has another task take the rest of an answer as fast as it comes, for the store and for the visitor.
pub fn begin(source: Source, fill: Option<Fill>, room: Room, finishes: bool) -> Taker {
    let queue = Queue::new(room);
    here().spawn(read(source, fill, queue.clone(), finishes));
    Taker(queue)
}

/// Reads the rest for nobody, so that the application can finish its work, or for the store alone.
pub async fn finish(source: Source, fill: Option<Fill>, folder: &Arc<Path>) -> io::Result<()> {
    let queue = Queue::new(Room::new(0, folder));
    queue.is_left.set(true);
    read(source, fill, queue.clone(), true).await;
    queue.broken.take().map_or(Ok(()), Err)
}

/// Has the application finish its work for a visitor who has left.
pub fn leave(source: Source, folder: &Arc<Path>) -> impl Future<Output = ()> + use<> {
    let folder = folder.clone();
    async move { drop(finish(source, None, &folder).await) }
}

/// How much of an answer does not wait for a slow visitor. The application may have said something about it.
pub fn wanted(settings: &Settings, r: &http::Response) -> u64 {
    let usual = settings.ahead();
    match r.header(b"x-accel-buffering").filter(|_| settings.listens_to("x-accel-buffering")) {
        // Each event counts when it comes.
        _ if is_events(r.header(b"content-type").unwrap_or_default()) => 0,
        Some(said) if said.eq_ignore_ascii_case(b"no") => 0,
        Some(said) if said.eq_ignore_ascii_case(b"yes") => usual.max(IN_MEMORY),
        _ => usual,
    }
}

/// Gives the store what has gathered, as one piece, and the visitor the same.
async fn pass_on(gathered: &mut Vec<u8>, fill: &mut Option<Fill>, queue: &Queue) {
    if gathered.is_empty() {
        return;
    }
    // If the page is not kept any more, only this visitor still wants it.
    let part = cached::piece(fill, gathered).unwrap_or_else(|| Text::from(mem::take(gathered)).into());
    gathered.clear();
    queue.put(part).await;
}

async fn read(mut source: Source, mut fill: Option<Fill>, queue: Rc<Queue>, finishes: bool) {
    source.link.kind.set(Kind::Long);
    let (mut left, mut came, mut gathered) = (None, 0, Vec::new());
    let result = loop {
        let is_long = came > LARGE || matches!(source.rest, Rest::Left(left) if left > LARGE as u64);
        if is_long && fill.is_some() && source.link.kind.get() != Kind::Large && here().make_buffers(Kind::Large).is_ok() {
            source.link.kind.set(Kind::Large);
        }
        if fill.is_none() && !queue.takes_more(&source.rest) {
            // It is not kept, so the visitor says how fast it goes.
            here().unlimited();
            let _ = queue.emptied.wait(|| (queue.takes_more(&source.rest) || source.busy.is_over()).then_some(())).await;
        }
        if queue.is_left.get() {
            // Nobody knows whether an answer without a length will ever end, so there is a limit once nobody listens.
            let since = *left.get_or_insert_with(|| here().now());
            let is_endless = !matches!(source.rest, Rest::Left(_)) && here().now() - since > source.time.as_millis() as u64;
            if is_endless || fill.is_none() && !finishes {
                return;
            }
        }
        // The first part goes on at once, so that the visitor sees the beginning as early as before.
        let ready = if gathered.is_empty() || gathered.len() == came { None } else { source.soon(true).await };
        let next = match ready {
            Some(next) => next,
            None => {
                // Others may send the page while it comes in, so nothing waits here once the application pauses.
                pass_on(&mut gathered, &mut fill, &queue).await;
                source.next().await
            }
        };
        match next {
            Ok((mut part, is_last)) => {
                came += part.len();
                while fill.is_some() && !part.is_empty() {
                    let count = part.len().min(LARGE - gathered.len());
                    gathered.extend_from_slice(&part[..count]);
                    part.skip(count);
                    if gathered.len() == LARGE {
                        pass_on(&mut gathered, &mut fill, &queue).await;
                    }
                }
                if !is_last {
                    queue.put(part).await;
                    continue;
                }
                // The application is free before the visitor has all of it.
                source.give_back();
                pass_on(&mut gathered, &mut fill, &queue).await;
                queue.put(part).await;
                if let Some(fill) = fill.take() {
                    fill.commit(here().time());
                }
                break Ok(());
            }
            Err(e) => {
                pass_on(&mut gathered, &mut fill, &queue).await;
                break Err(e);
            }
        }
    };
    // Whoever waits for the page tries again before this visitor learns that it has broken off.
    drop(fill);
    queue.finish(result);
}
