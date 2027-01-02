//! Pages on their way from one store to another: to the server that takes over, or through a file to the one that starts next.
//!
//! What comes in here is from a server of the same kind. Wrong bytes end the reading, and never lead to a wrong page as long as whoever
//! reads from a file has checked it.
use crate::forms::{KINDS, Which};
use crate::room::{PAGE, PIECE};
use crate::shard::{Id, New};
use crate::store::{Errand, Store};
use crate::stored::{Body, Front, Stored};
use crate::vary::Form;
use std::io::{self, ErrorKind, Read, Write};
use std::iter::repeat_n;
use std::sync::{Arc, OnceLock};

/// A body is read in pieces of this size.
const PART: usize = 256 * 1024;
/// More than the heads of an answer and of a request can have together.
const LONGEST_LABEL: u64 = 4 << 20;
/// A page from further in the future than this comes from a clock that was wrong.
const EARLY: u64 = 60_000;

/// Which page of a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageId(pub(crate) Id);

/// What happens in a store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum News {
    /// The page is there now. It is new, or another one than before.
    Page(PageId),
    /// The page with this key is about to go, or all whose keys begin like this. Whoever wants to be sure that it is gone takes it out too.
    Gone { key: Box<[u8]>, is_beginning: bool },
}

/// A page that stays in the store while a copy of it leaves.
pub struct Leaving {
    pub(crate) id: Id,
    pub(crate) key: Arc<[u8]>,
    pub(crate) form: Form,
    pub(crate) stored: Arc<Stored>,
    /// When it was last asked for.
    pub(crate) used: u64,
    pub(crate) regular: bool,
}

/// A page that has come, and is in no store yet.
pub struct Arrived {
    key: Arc<[u8]>,
    form: Form,
    front: Front,
    pieces: Box<[Arc<[u8]>]>,
    length: u64,
    forms: Vec<(Which, Vec<u8>)>,
    used: u64,
    regular: bool,
}

/// Numbers and texts in a row.
pub fn push(out: &mut Vec<u8>, number: u64) {
    out.extend_from_slice(&number.to_le_bytes());
}

pub fn push_text(out: &mut Vec<u8>, text: &[u8]) {
    push(out, text.len() as u64);
    out.extend_from_slice(text);
}

pub struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn number(&mut self) -> Option<u64> {
        let (number, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(u64::from_le_bytes(*number))
    }

    pub fn text(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.number()?).ok()?;
        let (text, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(text)
    }

    /// Nothing if it is empty.
    pub(crate) fn some_text(&mut self) -> Option<Option<&'a [u8]>> {
        self.text().map(|text| Some(text).filter(|text| !text.is_empty()))
    }
}

/// Writes a row of fields after its length.
pub fn write_fields(out: &mut impl Write, fields: &[u8]) -> io::Result<()> {
    out.write_all(&(fields.len() as u64).to_le_bytes())?;
    out.write_all(fields)
}

pub fn read_fields(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; 8];
    input.read_exact(&mut length)?;
    let length = u64::from_le_bytes(length);
    if length > LONGEST_LABEL {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut fields = Vec::with_capacity(length as usize);
    input.take(length).read_to_end(&mut fields)?;
    if fields.len() as u64 == length { Ok(fields) } else { Err(ErrorKind::UnexpectedEof.into()) }
}

/// Reads so many bytes, in pieces that a store can keep.
fn read_pieces(input: &mut impl Read, length: u64) -> io::Result<Box<[Arc<[u8]>]>> {
    let mut pieces = Vec::new();
    let mut left = length;
    while left > 0 {
        let size = left.min(PART as u64) as usize;
        let mut piece: Arc<[u8]> = repeat_n(0, size).collect();
        // Nobody else has it yet.
        input.read_exact(Arc::get_mut(&mut piece).unwrap_or_default())?;
        pieces.push(piece);
        left -= size as u64;
    }
    Ok(pieces.into())
}

impl Leaving {
    /// What it takes in the store.
    pub fn bytes(&self) -> u64 {
        self.stored.bytes()
    }

    /// The length of its body.
    pub fn length(&self) -> u64 {
        self.stored.length()
    }

    /// How long it is fresh, in milliseconds since it came.
    pub fn fresh_for(&self) -> u64 {
        self.stored.fresh_for()
    }

    /// The page without its smaller forms, as `write` would write it. The label comes first, and then the body.
    pub fn plain(&self) -> (Vec<u8>, &[Arc<[u8]>]) {
        let mut out = Vec::with_capacity(1024);
        // Nothing can go wrong with a text in memory.
        let _ = write_fields(&mut out, &self.label(&[]));
        (out, self.stored.pieces())
    }

    pub fn write(&self, out: &mut impl Write) -> io::Result<()> {
        let forms = self.stored.body.forms.get();
        let all = (0..KINDS).flat_map(|kind| [false, true].map(|is_better| Which { kind, is_better }));
        let made: Vec<_> = all.filter_map(|which| Some((which, forms?.bytes(which)))).filter(|(_, bytes)| !bytes.is_empty()).collect();
        write_fields(out, &self.label(&made))?;
        self.stored.pieces().iter().try_for_each(|piece| out.write_all(piece))?;
        made.iter().try_for_each(|(_, bytes)| out.write_all(bytes))
    }

    fn label(&self, made: &[(Which, &[u8])]) -> Vec<u8> {
        let mut label = Vec::with_capacity(1024);
        push_text(&mut label, &self.key);
        push_text(&mut label, &self.form.text);
        push(&mut label, self.used);
        push(&mut label, self.regular.into());
        self.stored.front.write(&mut label);
        push(&mut label, self.stored.length());
        push(&mut label, made.len() as u64);
        for (which, bytes) in made {
            push(&mut label, 2 * which.kind as u64 + u64::from(which.is_better));
            push(&mut label, bytes.len() as u64);
        }
        // Keep whole seconds in their old place. Older readers skip the end of the label.
        let fraction = self.stored.front.older % 1000;
        if fraction != 0 {
            push(&mut label, fraction);
        }
        label
    }
}

impl Arrived {
    /// None: it is larger than `most`, and was read without keeping it.
    pub fn read(input: &mut impl Read, most: u64) -> io::Result<Option<Self>> {
        let wrong = || io::Error::from(ErrorKind::InvalidData);
        let label = read_fields(input)?;
        let mut fields = Fields(&label);
        let mut read = || {
            let (key, text) = (fields.text()?.into(), fields.text()?.to_vec());
            let (used, regular) = (fields.number()?, fields.number()? != 0);
            let mut front = Front::from_fields(&mut fields)?;
            let form = Form { names: front.names(), text, number: 0 };
            let length = fields.number()?;
            let mut forms = Vec::new();
            for _ in 0..fields.number()?.min(2 * KINDS as u64) {
                let (which, length) = (fields.number()?, fields.number()?);
                let kind = usize::try_from(which / 2).ok().filter(|kind| *kind < KINDS)?;
                forms.push((Which { kind, is_better: which % 2 == 1 }, length));
            }
            if !fields.0.is_empty() {
                let fraction = fields.number().filter(|&part| part < 1000)?;
                front.older = front.older.saturating_add(fraction);
            }
            Some((key, form, used, regular, front, length, forms))
        };
        let (key, form, used, regular, front, length, lengths) = read().ok_or_else(wrong)?;
        let all = lengths.iter().try_fold(length, |sum: u64, (_, length)| sum.checked_add(*length)).ok_or_else(wrong)?;
        // The forms are smaller than the page, so they are no reason to leave it out.
        if length > most || all / (1 + 2 * KINDS as u64) > most {
            let read = io::copy(&mut input.take(all), &mut io::sink())?;
            return if read == all { Ok(None) } else { Err(ErrorKind::UnexpectedEof.into()) };
        }
        let pieces = read_pieces(input, length)?;
        let mut forms = Vec::with_capacity(lengths.len());
        for (which, length) in lengths {
            let mut bytes = Vec::new();
            input.take(length).read_to_end(&mut bytes)?;
            if bytes.len() as u64 != length {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            forms.push((which, bytes));
        }
        Ok(Some(Self { key, form, front, pieces, length, forms, used, regular }))
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// The length of its body.
    pub fn bytes(&self) -> u64 {
        self.length
    }

    /// Gives it to a request that waits for it. None: it is another page than that one wants.
    pub(crate) fn settle(self, errand: &Errand, now: u64) -> Option<(Stored, Form)> {
        let Self { key, form, front, pieces, length, .. } = self;
        let is_right = key == errand.key && form.text == front.form(&errand.head).text && front.came() <= now + EARLY;
        if !is_right {
            return None;
        }
        let (store, form) = (&errand.store, errand.store.numbered(form));
        let head = PAGE + front.bytes() + (key.len() + form.text.len()) as u64;
        let body = length + PIECE * pieces.len() as u64;
        // Without room for it, only this visitor gets it.
        let (room, body_room) = (store.make_room(head, now), store.make_room(body, now));
        let is_kept = room.is_some() && body_room.is_some();
        let body = Body { pieces, length, room: body_room.filter(|_| is_kept).map(Arc::new), forms: OnceLock::new() };
        Some((Stored::new(front, Arc::new(body), room.filter(|_| is_kept), now), form))
    }
}

impl Store {
    /// All pages with the time when they were last asked for.
    pub fn list(&self) -> Vec<(u64, PageId)> {
        let mut all = Vec::new();
        self.0.parts().for_each(|part| part.read().list(&mut all));
        all
    }

    /// None: it is not there any more.
    pub fn leaving(&self, id: PageId) -> Option<Leaving> {
        self.0.part(id.0.0).read().leaving(id.0)
    }

    /// Takes it out, if it is still the same.
    pub fn let_go(&self, page: &Leaving) {
        let gone = self.0.part(page.id.0).write().take_if(page.id, |stored| Arc::ptr_eq(stored, &page.stored));
        drop(gone);
    }

    /// Calls this for everything that happens from now on, until it says false.
    pub fn watch(&self, hook: impl Fn(News) -> bool + Send + 'static) {
        self.0.watchers.add(Box::new(hook));
    }

    /// Takes a page in that another store had. Nothing goes for it, and what this store has got by itself is newer. False: it is not kept.
    pub fn admit(&self, page: Arrived, now: u64) -> bool {
        let Arrived { key, form, front, pieces, length, forms, used, regular } = page;
        let (inner, form) = (&self.0, self.0.numbered(form));
        let is_early = front.came() > now + EARLY;
        if is_early || now.saturating_sub(used) > inner.idle() || length > inner.page_limit() {
            return false;
        }
        let head = PAGE + front.bytes() + (key.len() + form.text.len()) as u64;
        let body = length + PIECE * pieces.len() as u64;
        let (Some(room), Some(body_room)) = (inner.budget.take(head), inner.budget.take(body)) else { return false };
        let body = Body { pieces, length, room: Some(Arc::new(body_room)), forms: OnceLock::new() };
        let stored = Stored::new(front, Arc::new(body), Some(room), used.min(now));
        for (which, bytes) in forms {
            if let Some(room) = inner.budget.take(bytes.len() as u64 + crate::FORMS) {
                stored.forms().add(which, bytes, room);
            }
        }
        let id = (self.number(&key), form.number);
        let mut gone = Vec::new();
        let mut shard = inner.part(id.0).write();
        if shard.has_newer(id.0, &key, &form, stored.came()) {
            return false;
        }
        let listener = inner.listener(&key, &form, stored.came());
        shard.put(New { id, key, form, stored: Arc::new(stored), regular }, &mut gone);
        drop(shard);
        inner.tell_page(PageId(id), listener);
        true
    }
}
