//! Answers that get smaller on their way to the visitor.
use super::{Client, Sender, includes};
use crate::{
    http::{self, Body, Headers, write_field},
    known::Known,
    part::{Part, Text},
    runtime::{self, here},
    setup::Ready,
    smaller::{LONGEST, Press, Whole, smallest},
    tags,
};
use compress::{Coding, Codings, Then};
use std::{
    io::{self, Write},
    rc::Rc,
    time::Duration,
};

/// Whoever has waited this long for a form that somebody else makes, makes an own one.
const PATIENCE: Duration = Duration::from_secs(5);

/// What this visitor likes best of all that can be made of an answer. Nothing if there is only one form of it.
pub fn codings_for(known: &Known, status: u16, own: &(impl Headers + ?Sized)) -> Option<Codings> {
    let smaller = known.setup.ready(known.area).smaller.as_ref()?;
    smaller.fits(status, own).then(|| smaller.wanted(known))
}

/// Adds what a head says when there is more than one form of the answer.
pub fn tell_forms(ready: &Ready, is_good: bool, is_smaller: bool, own: &(impl Headers + ?Sized), head: &mut Vec<u8>) {
    if is_smaller
        && !ready.dropped.has(b"etag")
        && let Some(etag) = own.first(b"etag").and_then(tags::marked)
    {
        write_field(b"etag", &etag, head);
    }
    let says = |names: &[u8]| http::has_word(names, "accept-encoding") || http::has_word(names, "*");
    let is_told = ready.tells_vary[usize::from(is_good)] || !ready.dropped.has(b"vary") && own.all(b"vary").any(says);
    if !is_told {
        head.extend_from_slice(b"vary: accept-encoding\r\n");
    }
}

impl Sender {
    /// Makes a part of the body smaller. With the first one it turns out how the visitor gets the whole, and the head says so.
    pub fn shrink(&mut self, known: &mut Known, head: Option<&mut Text>, part: Part, then: Then) -> Part {
        let is_last = then == Then::Nothing;
        if let Some(head) = head {
            let length = match self.body {
                _ if is_last => Some(part.len() as u64),
                Body::Length(length) => Some(length),
                _ => None,
            };
            let mut press = Press::begin(known, self.codings, length, true, self.kind);
            if let Some(press) = press.as_mut().filter(|_| is_last) {
                let smaller = press.add(&part, Then::Nothing);
                if smaller.len() < part.len() {
                    self.tell(known, head, Some(press.coding), Some(smaller.len() as u64));
                    return smaller.into();
                }
            }
            // It is too short, it does not get smaller, or others need all the encoders.
            self.press = press.filter(|_| !is_last).map(Box::new);
            match &self.press {
                Some(press) => self.tell(known, head, Some(press.coding), None),
                None => {
                    self.codings = Codings::NONE;
                    self.tell(known, head, None, length);
                }
            }
        }
        match &mut self.press {
            Some(press) if is_last || !part.is_empty() => press.add(&part, then).into(),
            _ => part,
        }
    }

    /// Says how the body comes, once that is clear.
    pub fn tell(&mut self, known: &mut Known, head: &mut Text, coding: Option<Coding>, length: Option<u64>) {
        let start = head.len();
        if let Some(coding) = coding {
            write_field(b"content-encoding", coding.name().as_bytes(), head);
            self.body = Body::Chunked;
        }
        if let Some(length) = length {
            let _ = write!(head, "content-length: {length}\r\n");
            self.body = Body::Length(length);
        }
        if known.setup.ready(known.area).wants_answer {
            known.answer_lines.extend_from_slice(&head[start..]);
        }
    }
}

/// Sends all of a text in a smaller form, which is made first unless somebody has done that already. One in which something changes is
/// made anew for each visitor.
pub async fn send_smaller(client: &mut Client<'_>, known: &mut Known<'_>, whole: Whole, mut sender: Sender) -> io::Result<()> {
    if sender.changes.as_ref().is_some_and(|changes| changes.fills_in) {
        match includes::all_of(&whole, includes::LONGEST_PAGE).await? {
            Some(text) => {
                let modified = if let Whole::File(file) = &whole { file.date.as_bytes() } else { b"" };
                return Box::pin(includes::send(client, known, &text, modified, sender)).await;
            }
            None => includes::leave(known),
        }
    }
    let length = whole.length();
    if length <= LONGEST && sender.changes.is_none() {
        let mut head = sender.head.take().unwrap_or_default();
        if let Some((coding, form)) = form_of(known, &whole, sender.codings).await? {
            let size = (*form).as_ref().len();
            sender.tell(known, &mut head, Some(coding), Some(size as u64));
            return client.answer(head, sender.body, Part::shared(form, 0, size), true).await;
        }
        sender.codings = Codings::NONE;
        sender.tell(known, &mut head, None, Some(length));
        sender.head = Some(head);
    }
    let (mut parts, mut at) = (whole.parts(), 0);
    loop {
        let part = parts.next().await?;
        at += part.len() as u64;
        if sender.send(client, known, part, if at < length { Then::More } else { Then::Nothing }).await? {
            return Ok(());
        }
    }
}

/// The smallest form for this visitor, and how it is coded. Nothing if the text is better sent as it is.
async fn form_of(known: &Known<'_>, whole: &Whole, codings: Codings) -> io::Result<Option<(Coding, Rc<dyn AsRef<[u8]>>)>> {
    let Some(coding) = codings.quickest() else { return Ok(None) };
    let mut has_waited = false;
    loop {
        let forms = whole.forms();
        if let Some(which) = smallest(forms, codings) {
            let form = whole.form(which);
            return Ok(if (*form).as_ref().is_empty() { None } else { Some((Coding::ALL[which.kind], form)) });
        }
        let (call, make) = runtime::call();
        let making = forms.begin(coding as usize, make);
        if making.is_none() && !has_waited {
            has_waited = true;
            here().limit(PATIENCE);
            // In vain or not, it looks again.
            let _ = call.wait().await;
            here().unlimited();
            continue;
        }
        let Some(mut bytes) = whole.press(known, codings).await? else { return Ok(None) };
        if bytes.len() as u64 >= whole.length() {
            // This is remembered too, so that nobody tries it again.
            bytes = Vec::new();
        }
        match making.and_then(|making| Some((making, whole.room(bytes.len())?))) {
            Some((making, room)) => making.finish(bytes, room),
            None if bytes.is_empty() => return Ok(None),
            None => return Ok(Some((coding, Rc::new(bytes)))),
        }
    }
}
