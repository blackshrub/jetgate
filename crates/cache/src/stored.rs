use crate::carry::{Fields, push, push_text};
use crate::room::Room;
use crate::rules::{self, Life};
use crate::vary::{self, Form};
use crate::{Forms, Settings, Stale, heads};
use std::sync::{Arc, OnceLock};

/// A kept answer. Whoever sends it holds the `Arc` until the last byte is out: only then its memory is free again.
#[derive(Debug)]
pub struct Stored {
    pub(crate) front: Front,
    pub(crate) body: Arc<Body>,
    /// None: it is not in the store, only the caller has it.
    pub(crate) room: Option<Room>,
}

/// All but the body.
#[derive(Debug, Clone)]
pub(crate) struct Front {
    status: u16,
    head: Vec<u8>,
    names: Option<Arc<[u8]>>,
    came: u64,
    /// Seconds it had spent in other caches before it came here.
    older: u64,
    life: Life,
    /// `X-Accel-Expires` is for us and not for visitors, but the next renewal needs it.
    accel: Option<Box<[u8]>>,
}

#[derive(Debug)]
pub(crate) struct Body {
    pub pieces: Box<[Arc<[u8]>]>,
    pub length: u64,
    /// Its own, because a renewed page shares the body of the old one. Whoever holds pieces of the body holds it too.
    pub room: Option<Arc<Room>>,
    pub forms: OnceLock<Box<Forms>>,
}

/// The status of what stands in the store for a page that is kept in parts. No other page has it.
pub const IN_PARTS: u16 = 206;

impl Stored {
    pub fn status(&self) -> u16 {
        self.front.status()
    }

    /// Whether this only says where the parts of the page are. The body is for the one who has written it.
    pub fn is_in_parts(&self) -> bool {
        self.status() == IN_PARTS
    }

    /// Lines `name: value\r\n`, ready to send, with the right `Content-Length`. `Age` is missing: see `age`.
    pub fn head(&self) -> &[u8] {
        self.front.head()
    }

    pub fn pieces(&self) -> &[Arc<[u8]>] {
        &self.body.pieces
    }

    /// The bytes of the body.
    pub fn length(&self) -> u64 {
        self.body.length
    }

    /// Smaller forms of the body. A page keeps them when it is renewed without a new body.
    pub fn forms(&self) -> &Forms {
        self.body.forms.get_or_init(Box::default)
    }

    /// When the answer came.
    pub fn came(&self) -> u64 {
        self.front.came
    }

    /// How long it is fresh, in milliseconds since it came.
    pub fn fresh_for(&self) -> u64 {
        self.front.life.fresh
    }

    pub fn is_fresh(&self, now: u64) -> bool {
        self.front.is_fresh(now)
    }

    pub fn etag(&self) -> Option<&[u8]> {
        heads::value(self.head(), "etag")
    }

    pub fn last_modified(&self) -> Option<&[u8]> {
        heads::value(self.head(), "last-modified")
    }

    /// The names from `Vary` in small letters, with commas between them.
    pub fn vary(&self) -> Option<&[u8]> {
        self.front.names.as_deref()
    }

    /// Seconds since the application made it, for the header `Age`.
    pub fn age(&self, now: u64) -> u64 {
        self.front.age(now)
    }

    /// What it takes in the store.
    pub(crate) fn bytes(&self) -> u64 {
        self.room.as_ref().map_or(0, Room::bytes) + self.body.room.as_ref().map_or(0, |room| room.bytes())
    }

    pub(crate) fn good_enough(&self, why: Stale, settings: &Settings, now: u64) -> bool {
        self.front.life.good_enough(why, self.front.since(now), settings)
    }
}

impl Front {
    /// Reads the head of an answer. The second part says whether it may be kept.
    pub fn read(status: u16, lines: &[u8], request: &[u8], settings: &Settings, sent: u64, now: u64) -> (Self, bool) {
        let (older, life) = rules::timing(status, request, lines, settings, sent, now);
        let names = vary::names(lines, settings);
        let keep = life.is_some() && names.is_ok();
        let accel = heads::value(lines, "x-accel-expires").map(Into::into);
        let (head, life, names) = (heads::lasting(lines), life.unwrap_or_default(), names.unwrap_or_default());
        (Self { status, head, names, came: now, older, life, accel }, keep)
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn head(&self) -> &[u8] {
        &self.head
    }

    pub fn is_fresh(&self, now: u64) -> bool {
        self.since(now) < self.life.fresh
    }

    pub fn age(&self, now: u64) -> u64 {
        self.older.saturating_add(self.since(now) / 1000)
    }

    fn since(&self, now: u64) -> u64 {
        now.saturating_sub(self.came)
    }

    /// All lines after an answer 304, which carries only what has changed.
    pub fn renewed(&self, lines: &[u8]) -> Vec<u8> {
        let mut old = self.head.clone();
        if let Some(accel) = &self.accel {
            heads::push(&mut old, b"X-Accel-Expires", accel);
        }
        heads::renewed(&old, lines)
    }

    pub fn form(&self, request: &[u8]) -> Form {
        let mut text = self.names.as_deref().map(|names| vary::text(names, request)).unwrap_or_default();
        text.shrink_to_fit();
        Form { names: self.names.clone(), text, number: 0 }
    }

    pub fn finish(&mut self, length: u64) {
        if self.status != 204 {
            heads::push(&mut self.head, b"Content-Length", length.to_string().as_bytes());
        }
        self.head.shrink_to_fit();
    }

    pub fn came(&self) -> u64 {
        self.came
    }

    pub fn names(&self) -> Option<Arc<[u8]>> {
        self.names.clone()
    }

    /// Writes all of it down for `from_fields`.
    pub fn write(&self, out: &mut Vec<u8>) {
        let Life { fresh, while_renewing, after_trouble, strict } = self.life;
        for number in [self.status.into(), self.came, self.older, fresh, while_renewing, after_trouble, strict.into()] {
            push(out, number);
        }
        for text in [Some(&self.head[..]), self.names.as_deref(), self.accel.as_deref()] {
            push_text(out, text.unwrap_or_default());
        }
    }

    pub fn from_fields(fields: &mut Fields) -> Option<Self> {
        let status = u16::try_from(fields.number()?).ok()?;
        let (came, older) = (fields.number()?, fields.number()?);
        let (fresh, while_renewing, after_trouble) = (fields.number()?, fields.number()?, fields.number()?);
        let life = Life { fresh, while_renewing, after_trouble, strict: fields.number()? != 0 };
        let head = fields.text()?.to_vec();
        let (names, accel) = (fields.some_text()?.map(Into::into), fields.some_text()?.map(Into::into));
        Some(Self { status, head, names, came, older, life, accel })
    }

    pub fn bytes(&self) -> u64 {
        (self.head.len() + self.names.as_ref().map_or(0, |names| names.len()) + self.accel.as_ref().map_or(0, |accel| accel.len())) as u64
    }
}
