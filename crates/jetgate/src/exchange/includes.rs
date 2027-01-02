//! Fills in what pages ask for in comments, such as `<!--#include virtual="/menu.html" -->` (server-side includes).
use super::{
    Client, Plan, Sender, Then, answer,
    beside::{self, Aside},
    encode, fault,
    replace::Changes,
};
use crate::{
    clock, http,
    known::{Carried, Known, Parts, Visitor, Within},
    part::Text,
    route::{self, Next},
    runtime::{Bell, here},
    setup::Setup,
    smaller::Whole,
    socket::{Either, first_of},
};
use config::{nginx::value_for_page, pattern};
use firewall::pattern::Small;
use includes::{Limits, Page, Step, Values, Variables};
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    collections::{HashMap, VecDeque},
    io::{self, ErrorKind},
    mem,
    pin::pin,
    ptr,
    rc::Rc,
    task::Poll,
};

/// A page that is longer goes out as it is.
pub const LONGEST_PAGE: usize = 1 << 20;
/// How long a part of a page may be.
pub const LONGEST_PART: usize = 8 << 20;
/// So many pages may stand in each other.
const DEEPEST: u8 = 10;
/// So many parts may be fetched for one request of a visitor, for all pages in each other together.
const MOST: u32 = 500;
/// So many of them are fetched at the same time for one page.
const AT_ONCE: usize = 8;
/// What is there is sent once it has so many bytes, although the page goes on.
const ENOUGH: usize = 64 << 10;
/// Bytes that the patterns of one page may be compared with.
const MOST_COMPARED: usize = 1 << 20;
const LONGEST_PATTERN: usize = 1024;

/// A page, and what it is called.
struct Source<'t, 's> {
    /// An inline file has its own address and query, but the sender still belongs to the outer page.
    file: Option<&'t Rc<Known<'s>>>,
    text: &'t [u8],
    path: &'t [u8],
    /// Since when it is as it is, if somebody knows that.
    modified: &'t [u8],
    deep: u8,
}

/// Fills in a page and sends it.
pub async fn send(client: &mut Client<'_>, known: &mut Known<'_>, text: &[u8], modified: &[u8], mut sender: Sender) -> io::Result<()> {
    let text = sender.changes.as_mut().map_or(Cow::Borrowed(text), |changes| changes.decode_all(text));
    let text = &*text;
    // A copy of a request, or a page that is only fetched for the cache.
    if matches!(client, Client::Nobody) {
        return Ok(());
    }
    // Nobody knows how long it gets, and what the visitor wanted of it has been decided.
    (sender.range, sender.at) = (0..u64::MAX, 0);
    let within = match known.rare.within.clone() {
        Some(within) => {
            // The complete response is here. Leave room for the parts it asks for.
            within.parts.finish(here().current());
            within
        }
        None => Within { deep: 0, parts: Rc::new(Parts { left: Cell::new(MOST), order: RefCell::default() }), variables: None },
    };
    let (path, deep) = (known.path().to_vec(), within.deep);
    let mut walk =
        Walk { client, known, sender, parts: within.parts, ready: Vec::new(), pieces: VecDeque::new(), head: None, compared: Cell::new(0) };
    let variables = within.variables.as_deref().map(RefCell::take).unwrap_or_default();
    let variables = walk.page(Source { file: None, text, path: &path, modified, deep }, variables).await?;
    if let Some(shared) = within.variables {
        shared.replace(variables);
    }
    while !walk.pieces.is_empty() {
        walk.advance().await?;
    }
    let Walk { client, known, mut sender, ready, .. } = walk;
    sender.send(client, known, Text::from(ready).into(), Then::Nothing).await.map(|_| ())
}

/// All of a text. Nothing if it is longer than it may be.
pub async fn all_of(whole: &Whole, most: usize) -> io::Result<Option<Vec<u8>>> {
    let length = whole.length();
    if length > most as u64 {
        return Ok(None);
    }
    let mut text = Vec::with_capacity(length as usize);
    let mut parts = whole.parts();
    while (text.len() as u64) < length {
        let part = parts.next().await?;
        if part.is_empty() {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        text.extend_from_slice(&part);
    }
    Ok(Some(text))
}

/// Says that a page is too long to be filled in.
pub fn leave(known: &Known) {
    let path = String::from_utf8_lossy(known.path());
    fault::say(format!("The page {path} is larger than 1 MB, so it goes out as it is and nothing is included in it"), known);
}

/// What the visitor gets, in the order of the page.
enum Piece<'s> {
    Text(Vec<u8>),
    Coming {
        errand: Coming,
        target: Vec<u8>,
        stub: Option<Stub<'s>>,
        /// What is shown if it does not come.
        mistake: Vec<u8>,
        path: Vec<u8>,
    },
}

/// What a page has in place of a part that does not come or is empty.
struct Stub<'s> {
    file: Option<Rc<Known<'s>>>,
    modified: Vec<u8>,
    text: Vec<u8>,
    variables: Variables,
    deep: u8,
}

/// The first eight tasks may fetch their parts. The others wait in the same line, even in
/// a fallback block or in a page that an application has sent.
struct Place {
    task: u32,
    parts: Rc<Parts>,
}

impl Place {
    async fn enter(&self, errand: &Errand) -> bool {
        self.parts.order.borrow_mut().push_back(self.task);
        std::future::poll_fn(|_| {
            if errand.is_unwanted.get() {
                Poll::Ready(false)
            } else if self.parts.order.borrow().iter().take(AT_ONCE).any(|&task| task == self.task) {
                Poll::Ready(true)
            } else {
                Poll::Pending
            }
        })
        .await
    }
}

impl Parts {
    fn finish(&self, task: u32) {
        let mut order = self.order.borrow_mut();
        let Some(at) = order.iter().position(|&id| id == task) else { return };
        order.remove(at);
        if at < AT_ONCE
            && let Some(&next) = order.get(AT_ONCE - 1)
        {
            here().wake(next);
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.parts.finish(self.task);
    }
}

/// A part that another task fetches.
#[derive(Default)]
struct Errand {
    result: RefCell<Option<Result<Vec<u8>, String>>>,
    bell: Bell,
    task: Cell<u32>,
    is_unwanted: Cell<bool>,
}

struct Coming(Rc<Errand>);

impl Coming {
    fn is_here(&self) -> bool {
        self.0.result.borrow().is_some()
    }

    async fn take(&self) -> io::Result<Result<Vec<u8>, String>> {
        self.0.bell.wait(|| self.0.result.borrow_mut().take()).await
    }
}

impl Drop for Coming {
    fn drop(&mut self) {
        self.0.is_unwanted.set(true);
        // If the task is over, the number may belong to another one, which looks and waits on.
        here().wake(self.0.task.get());
    }
}

/// What an `include` asks for.
struct Wish {
    target: Vec<u8>,
    stub: Option<Vec<u8>>,
    set: Option<String>,
    wait: bool,
}

struct Walk<'a, 'c, 's> {
    client: &'a mut Client<'c>,
    known: &'a mut Known<'s>,
    sender: Sender,
    parts: Rc<Parts>,
    /// Is sent next.
    ready: Vec<u8>,
    pieces: VecDeque<Piece<'s>>,
    /// How parts are asked for, once the first one is.
    head: Option<Rc<Text>>,
    compared: Cell<usize>,
}

impl<'s> Walk<'_, '_, 's> {
    /// Goes through a page from its first byte to its last. Returns the variables, which the page around it shares.
    async fn page(&mut self, own: Source<'_, 's>, variables: Variables) -> io::Result<Variables> {
        let mut page = Page::new(own.text, Limits::default());
        page.variables = variables;
        let mut groups = Vec::new();
        loop {
            let known = own.file.map_or(&*self.known, Rc::as_ref);
            let names = &mut Names { known, modified: own.modified, groups: &mut groups, compared: &self.compared };
            match page.next(names) {
                None => return Ok(page.variables),
                Some(Step::Text(range)) => self.say(&own.text[range]),
                Some(Step::Said(said)) => self.say(&said),
                Some(Step::Failed { why, shown }) => self.fail(own.path, why, &shown),
                Some(Step::Include { target, stub, set, wait, .. }) => {
                    self.include(&mut page, &own, Wish { target, stub, set, wait }).await?;
                }
            }
        }
    }

    fn say(&mut self, text: &[u8]) {
        match self.pieces.back_mut() {
            Some(Piece::Text(before)) => before.extend_from_slice(text),
            None => self.ready.extend_from_slice(text),
            Some(Piece::Coming { .. }) => self.pieces.push_back(Piece::Text(text.to_vec())),
        }
    }

    fn fail(&mut self, path: &[u8], why: &str, shown: &[u8]) {
        self.complain(path, why);
        self.say(shown);
    }

    fn complain(&self, path: &[u8], why: &str) {
        fault::say(format!("The page {}: {why}", String::from_utf8_lossy(path)), self.known);
    }

    async fn include(&mut self, page: &mut Page<'_>, own: &Source<'_, 's>, wish: Wish) -> io::Result<()> {
        let left = self.parts.left.get();
        let limit = match () {
            () if own.deep >= DEEPEST => Some("pages include each other more than 10 deep, as when a page includes itself"),
            () if left == 0 => Some("one request led to more than 500 parts, and the rest is left out"),
            () => None,
        };
        if let Some(why) = limit {
            self.fail(own.path, why, page.mistake());
            return Ok(());
        }
        self.parts.left.set(left.saturating_sub(1));
        let target = address(own.path, &wish.target);
        let known = &*self.known;
        let head = self.head.get_or_insert_with(|| Rc::new(beside::for_part(known))).clone();
        let mut asked = Known::nothing(known.setup, known.visitor, known.site);
        let within = Within { deep: own.deep + 1, parts: self.parts.clone(), variables: None };
        let next = begin(&mut asked, &head, known.carried(), within.clone(), &target);

        // What lies here is read at once, and in the order of the page.
        let result = match &next {
            Next::File(entry) if entry.file().is_some() => {
                let file = entry.file().expect("it is one").clone();
                let kind = route::kind_of(&asked.area.settings, asked.path());
                let mut changes = Changes::of_text(&asked, kind.as_bytes(), false).unwrap_or_default();
                let is_page = changes.fills_in;
                let modified = file.date.clone();
                let text = match all_of(&Whole::File(file), if is_page { LONGEST_PAGE } else { LONGEST_PART }).await {
                    Ok(Some(text)) if changes.is_converted() => Ok(Some(changes.decode_all(&text).into_owned())),
                    text => text,
                };
                match text {
                    Ok(Some(text)) if is_page && wish.set.is_none() && wish.stub.is_none() && !text.is_empty() => {
                        let variables = mem::take(&mut page.variables);
                        let file = Rc::new(asked);
                        let inner =
                            Source { file: Some(&file), text: &text, path: file.path(), modified: modified.as_bytes(), deep: within.deep };
                        page.variables = Box::pin(self.page(inner, variables)).await?;
                        return Ok(());
                    }
                    Ok(Some(text)) if !is_page || text.is_empty() => Ok(text),
                    // Both set and stub need the rendered bytes, including any nested parts, in order.
                    Ok(Some(_)) => {
                        let variables = Rc::new(RefCell::new(mem::take(&mut page.variables)));
                        let errand = self.start(head, target.clone(), Within { variables: Some(variables.clone()), ..within });
                        self.send_ready().await?;
                        let received = errand.take().await?;
                        page.variables = variables.take();
                        received
                    }
                    Ok(None) => Err(format!("it is larger than {} MB", if is_page { LONGEST_PAGE } else { LONGEST_PART } >> 20)),
                    Err(e) => Err(format!("it cannot be read: {e}")),
                }
            }
            Next::Refuse(status) => Err(format!("the answer is {status}")),
            _ => {
                while self.under_way() >= AT_ONCE {
                    self.advance().await?;
                }
                // An application can still be answering when the page changes its variables.
                let variables = Some(Rc::new(RefCell::new(page.variables.clone())));
                let errand = self.start(head, target.clone(), Within { variables, ..within });
                if wish.set.is_none() && !wish.wait {
                    let stub = wish.stub.map(|text| Stub {
                        file: own.file.cloned(),
                        modified: own.modified.to_vec(),
                        text,
                        variables: page.variables.clone(),
                        deep: own.deep + 1,
                    });
                    let (mistake, path) = (page.mistake().to_vec(), own.path.to_vec());
                    self.pieces.push_back(Piece::Coming { errand, target, stub, mistake, path });
                    return Ok(());
                }
                // With wait, the fallback block runs here, in the variables of the page.
                while wish.set.is_none() && !self.pieces.is_empty() {
                    self.advance().await?;
                }
                self.send_ready().await?;
                errand.take().await?
            }
        };
        if let Some(name) = &wish.set {
            let set = result.map_err(|why| cannot(&target, &why)).and_then(|text| page.set(name, text).map_err(str::to_owned));
            if let Err(why) = set {
                self.complain(own.path, &why);
            }
            return Ok(());
        }
        match (result, wish.stub) {
            (Ok(text), Some(stub)) if text.is_empty() => self.instead(page, own, &stub).await?,
            (Ok(text), _) => self.say(&text),
            (Err(why), Some(stub)) => {
                self.complain(own.path, &cannot(&target, &why));
                self.instead(page, own, &stub).await?;
            }
            (Err(why), None) => self.fail(own.path, &cannot(&target, &why), page.mistake()),
        }
        Ok(())
    }

    /// Shows what the page has in place of a part.
    async fn instead(&mut self, page: &mut Page<'_>, own: &Source<'_, 's>, stub: &[u8]) -> io::Result<()> {
        let variables = mem::take(&mut page.variables);
        let inner = Source { file: own.file, text: stub, path: own.path, modified: own.modified, deep: own.deep + 1 };
        page.variables = Box::pin(self.page(inner, variables)).await?;
        Ok(())
    }

    fn start(&self, head: Rc<Text>, target: Vec<u8>, within: Within) -> Coming {
        let (known, errand) = (&*self.known, Rc::new(Errand::default()));
        let site = known.setup.config().sites.iter().position(|site| ptr::eq(site, known.site)).unwrap_or(0);
        let fetching = fetch(known.setup.clone(), known.visitor.clone(), site, head, known.carried(), within, target, errand.clone());
        errand.task.set(here().spawn(fetching));
        Coming(errand)
    }

    fn under_way(&self) -> usize {
        self.pieces.iter().filter(|piece| matches!(piece, Piece::Coming { .. })).count()
    }

    async fn send_ready(&mut self) -> io::Result<()> {
        if !self.ready.is_empty() {
            let part = Text::from(mem::take(&mut self.ready)).into();
            self.sender.send(self.client, self.known, part, Then::Pause).await?;
        }
        Ok(())
    }

    /// Waits for the first part that is still on its way. What stands before it in the page is sent meanwhile.
    async fn advance(&mut self) -> io::Result<()> {
        match self.pieces.pop_front() {
            None => {}
            Some(Piece::Text(text)) => self.ready.extend_from_slice(&text),
            Some(Piece::Coming { errand, target, stub, mistake, path }) => {
                if !errand.is_here() || self.ready.len() >= ENOUGH {
                    self.send_ready().await?;
                }
                let result = errand.take().await?;
                if let Err(why) = &result {
                    self.complain(&path, &cannot(&target, why));
                }
                match (result, stub) {
                    (Ok(text), stub) if !text.is_empty() || stub.is_none() => self.ready.extend_from_slice(&text),
                    (_, Some(Stub { file, modified, text, variables, deep })) => {
                        let rest = mem::take(&mut self.pieces);
                        let inner = Source { file: file.as_ref(), text: &text, path: &path, modified: &modified, deep };
                        Box::pin(self.page(inner, variables)).await?;
                        self.pieces.extend(rest);
                    }
                    (_, None) => self.ready.extend_from_slice(&mistake),
                }
            }
        }
        Ok(())
    }
}

fn cannot(target: &[u8], why: &str) -> String {
    format!("{} is not included: {why}", String::from_utf8_lossy(target))
}

/// The address of a part. Without a slash at its beginning it lies in the folder of the page.
fn address(page: &[u8], target: &[u8]) -> Vec<u8> {
    if target.first() == Some(&b'/') {
        return target.to_vec();
    }
    let folder = page.iter().rposition(|&c| c == b'/').map_or(0, |at| at + 1);
    let mut whole = Vec::new();
    encode(&page[..folder], &mut whole);
    whole.extend_from_slice(target);
    whole
}

/// Finds out who answers a request for a part.
fn begin<'s>(asked: &mut Known<'s>, head: &[u8], from: Carried, within: Within, target: &[u8]) -> Next<'s> {
    let mut fields = http::Fields::new();
    let Some(r) = http::request_again(head, &mut fields) else { return Next::Refuse(431) };
    asked.read(&r);
    asked.carry_on(from);
    asked.gets = true;
    asked.rare.own().within = Some(within);
    route::inside(asked, target)
}

/// Fetches a part, whoever has it.
#[expect(clippy::too_many_arguments, reason = "the page may be over before this is")]
async fn fetch(
    setup: Rc<Setup>,
    visitor: Visitor,
    site: usize,
    head: Rc<Text>,
    carried: Carried,
    within: Within,
    target: Vec<u8>,
    errand: Rc<Errand>,
) {
    let place = Place { task: here().current(), parts: within.parts.clone() };
    if !place.enter(&errand).await {
        return;
    }
    let mut plan = Plan::new(&setup, &visitor, &setup.config().sites[site], Next::Drop);
    plan.next = begin(&mut plan.known, &head, carried, within, &target);
    let mut aside = Aside::for_page(LONGEST_PART);
    let unwanted = std::future::poll_fn(|_| if errand.is_unwanted.get() { Poll::Ready(()) } else { Poll::Pending });
    let answered = match first_of(pin!(pattern::alone(pin!(answer(&mut Client::Aside(&mut aside), &mut plan)))), pin!(unwanted)).await {
        Either::First(answered) => answered,
        Either::Second(()) => return,
    };
    plan.conclude().await;
    let status = plan.known.status;
    let (head, text) = aside.into_parts();
    let packed =
        http::lines(&head).find(|(name, value)| name.eq_ignore_ascii_case(b"content-encoding") && !value.eq_ignore_ascii_case(b"identity"));
    let result = match answered {
        Err(e) if e.kind() == ErrorKind::OutOfMemory => Err(format!("it is larger than {} MB", LONGEST_PART >> 20)),
        Err(e) => Err(format!("the answer has ended too early: {e}")),
        Ok(()) if !matches!(status, 200..=299) => Err(format!("the answer is {status}")),
        Ok(()) if packed.is_some() => Err("the application compresses it although it is not asked to".to_owned()),
        Ok(()) => Ok(text),
    };
    *errand.result.borrow_mut() = Some(result);
    errand.bell.ring();
}

/// What a page can ask for by name, and its patterns.
struct Names<'n, 's> {
    known: &'n Known<'s>,
    modified: &'n [u8],
    /// What the last pattern has found.
    groups: &'n mut Vec<Vec<u8>>,
    compared: &'n Cell<usize>,
}

impl Values for Names<'_, '_> {
    fn get(&self, name: &str) -> Option<Vec<u8>> {
        if let Ok(number) = name.parse::<usize>() {
            return self.groups.get(number).cloned();
        }
        let mut text = Vec::new();
        match name.to_ascii_lowercase().as_str() {
            "document_name" => text.extend_from_slice(self.known.path().rsplit(|&c| c == b'/').next()?),
            "last_modified" => text.extend_from_slice(self.modified),
            _ => self.known.value(&value_for_page(name)?, &mut text),
        }
        (!text.is_empty()).then_some(text)
    }

    fn time(&self, format: &str, is_local: bool) -> Vec<u8> {
        clock::written(format, here().second(), is_local)
    }

    fn is_match(&mut self, pattern: &[u8], text: &[u8]) -> Result<bool, &'static str> {
        thread_local!(static KEPT: RefCell<HashMap<Vec<u8>, Option<Rc<Small>>>> = RefCell::default());
        if pattern.len() > LONGEST_PATTERN {
            return Err("a pattern in a condition has more than 1,024 bytes");
        }
        let compared = self.compared.get() + pattern.len() + text.len();
        self.compared.set(compared);
        if compared > MOST_COMPARED {
            return Err("the patterns of the page have more than 1 MB to compare");
        }
        let found = KEPT.with_borrow_mut(|kept| {
            if kept.len() >= 256 && !kept.contains_key(pattern) {
                kept.clear();
            }
            kept.entry(pattern.to_vec()).or_insert_with(|| Small::new(pattern).map(Rc::new)).clone()
        });
        let Some(small) = found else { return Err("a pattern in a condition is not a regular expression, or is too large") };
        let Some(groups) = small.groups(text) else { return Ok(false) };
        *self.groups = groups.into_iter().map(<[u8]>::to_vec).collect();
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_without_a_slash_lies_in_the_folder_of_the_page() {
        for (page, target, whole) in [
            ("/a/b.html", "/c.html", "/c.html"),
            ("/a/b.html", "c.html?x=1", "/a/c.html?x=1"),
            ("/a b/?/c.html", "d.html", "/a%20b/%3F/d.html"),
            ("/", "@name", "/@name"),
        ] {
            assert_eq!(String::from_utf8_lossy(&address(page.as_bytes(), target.as_bytes())), whole);
        }
    }
}
