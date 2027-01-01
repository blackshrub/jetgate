//! Answers programs that work with a folder as with a drive (WebDAV, RFC 4918).
use super::{
    Client, Plan, fault, fault_of_client,
    upload::{Hold, Kept, hold_body},
};
use crate::{
    clock,
    drive::{Done, FILES, Judged, LONG, LONGEST, No, Place, QUICK, Said, Wishes, Work, goal},
    http::{self, Body, write_field},
    known::{Known, clean, encode},
    list::Reach,
    part::Text,
    route::{self, Next},
    spool::{LOOK, Spool},
    why,
};
use config::model::{Answer, Drive};
use dav::{Depth, Method};
use std::{
    io,
    sync::Arc,
    time::{Duration, SystemTime},
};

/// What a program says about properties and locks is no longer than this.
const LONGEST_WISH: u64 = 64 * 1024;
/// So long the disk may take for something small.
const PATIENCE: Duration = Duration::from_secs(60);

/// Whether the files here are open as a drive. Then the rules about pages do not count for them.
pub fn is_here(known: &Known) -> bool {
    known.area.settings.drive.is_some() && known.area.answer == Answer::Files
}

/// Says which methods there are for files here.
pub fn tell_methods(known: &mut Known) {
    let names = methods(known.area.settings.drive.as_ref().filter(|_| known.area.answer == Answer::Files));
    write_field(b"allow", names.as_bytes(), &mut known.extra);
}

fn methods(drive: Option<&Drive>) -> String {
    let mut names = vec!["GET", "HEAD"];
    if let Some(drive) = drive {
        names.push("OPTIONS");
        names.extend(drive.names());
    }
    names.join(", ")
}

/// Does what a program wants. Returns what is to be done instead if that does not work.
pub async fn answer<'s>(client: &mut Client<'_>, plan: &mut Plan<'s>, drive: &'s Drive, method: Method) -> io::Result<Option<Next<'s>>> {
    let is_upload = method == Method::Put;
    let said = match serve(client, plan, drive, method).await? {
        Ok(said) => said,
        Err(No(status, line, condition)) => {
            if matches!(status, 403 | 413) {
                let (kind, lines) = (if is_upload { why::Kind::Upload } else { why::Kind::File }, plan.known.area.settings.lines);
                let (at, detail) = match &line {
                    Some(line) => (condition, line.clone()),
                    None if status == 403 => (condition, "The drive does not open what lies there, or what would be replaced.".to_owned()),
                    None if is_upload => {
                        let most = plan.known.area.settings.upload;
                        (lines.upload, format!("The file is larger than the {most} bytes that \"upload\" allows here."))
                    }
                    None => (None, format!("The program describes what it wants in more than {LONGEST_WISH} bytes.")),
                };
                why::because(&mut plan.known, kind, at, detail);
            }
            if let Some(line) = line {
                fault::say(line, &plan.known);
            }
            return Ok(Some(Next::Refuse(status)));
        }
    };
    if !plan.share.grows(said.text.len()) {
        return Ok(Some(Next::Refuse(503)));
    }
    let mut head = Text::new();
    http::write_start(said.status, said.text.len(), &mut head);
    head.extend_from_slice(&said.head);
    if !said.text.is_empty() {
        write_field(b"content-type", b"application/xml; charset=\"utf-8\"", &mut head);
    }
    super::send_text(client, &mut plan.known, said.status, head, said.text).await.map(|()| None)
}

async fn serve(client: &mut Client<'_>, plan: &mut Plan<'_>, drive: &Drive, method: Method) -> io::Result<Done> {
    if method == Method::Options {
        return Ok(Ok(options(drive)));
    }
    let work = match judge(&mut plan.known, method).and_then(|judged| work(&plan.known, drive, method, judged)) {
        Ok(work) => work,
        Err(no) => return Ok(Err(no)),
    };
    if method == Method::Put {
        return put(client, plan, Arc::new(work)).await;
    }
    if method == Method::Mkcol && plan.body != Body::NONE {
        return Ok(Err(415.into()));
    }
    let mut wish = Vec::new();
    if matches!(method, Method::Propfind | Method::Proppatch | Method::Lock) {
        let hold = Hold { most: LONGEST_WISH, memory: LONGEST_WISH, otherwise: LONGEST_WISH, packed: None };
        match hold_body(client, plan, hold).await? {
            Ok(true) if plan.has_come() <= LONGEST_WISH => {}
            Ok(_) => return Ok(Err(413.into())),
            Err(status) => return Ok(Err(status.into())),
        }
        plan.is_spent = true;
        let mut kept = Kept::of(plan);
        while let part = kept.next().await?
            && !part.is_empty()
        {
            wish.extend_from_slice(&part);
        }
    }
    let first = |name: &'static [u8]| plan.known.header(name).next().map(<[u8]>::to_vec);
    let is_long = matches!(method, Method::Delete | Method::Copy | Method::Move);
    let (goal, overwrites) = (first(b"destination"), dav::overwrites(first(b"overwrite").as_deref()));
    let (token, seconds) = (first(b"lock-token"), dav::seconds(first(b"timeout").as_deref(), LONGEST));
    let job = move || {
        let goal = || work.locate(goal.as_deref().ok_or(400)?);
        match method {
            Method::Propfind => work.list(&dav::propfind(&wish)?),
            Method::Proppatch => work.patch(dav::proppatch(&wish)?),
            Method::Mkcol => work.make_folder(),
            Method::Delete => work.delete(),
            Method::Copy => work.copy_to(&goal()?, overwrites.ok_or(400)?),
            Method::Move => work.move_to(&goal()?, overwrites.ok_or(400)?),
            Method::Lock => work.lock(dav::lock(&wish)?, seconds),
            Method::Unlock => work.unlock(token.as_deref().ok_or(400)?),
            Method::Options | Method::Put => Err(405.into()),
        }
    };
    let done = if is_long { LONG.run(None, job).await } else { QUICK.run(Some(PATIENCE), job).await };
    Ok(done.unwrap_or(Err(503.into())))
}

/// If a condition judges the path here, looks at it for the other paths as well that a program means.
fn judge(known: &mut Known, method: Method) -> Done<Option<Judged>> {
    let Some(&(_, at)) = known.site.judging.iter().find(|(block, _)| *block == known.area.block) else { return Ok(None) };
    if matches!(method, Method::Copy | Method::Move) {
        // An address that means no path is refused later.
        let host = known.header(b"host").next().unwrap_or_default();
        let path = known.header(b"destination").next().and_then(|address| goal(address, host).ok());
        if path.is_some_and(|path| !route::is_same_at(known, path)) {
            return Err(No(403, None, Some(at)));
        }
    }
    let below = [known.path(), b"/"].concat();
    let is_same_below = known.path().ends_with(b"/") || route::is_same_at(known, below);
    Ok(Some(Judged { at, is_same_below }))
}

/// What the disk has to know about a request.
fn work(known: &Known, drive: &Drive, method: Method, judged: Option<Judged>) -> Done<Work> {
    let (area, first) = (known.area, |name: &'static [u8]| known.header(name).next());
    if known.is_rewritten && matches!(method, Method::Copy | Method::Move) {
        let line = "A program cannot move or copy files here, because a line \"rewrite\" has changed the path, and that says nothing about \
                    the path that the file goes to. Give the drive a block with the path that programs use";
        return Err(No(403, Some(line.to_owned()), None));
    }
    let folder = area.settings.root.as_ref().ok_or(404)?;
    let top = Work::on_disk(&known.inside(area, b"").ok_or(404)?, 0, b"").ok_or(404)?;
    let asked = known.asked_path();
    let mut href = Vec::new();
    encode(clean(asked).ok_or(400)?.as_deref().unwrap_or(asked), &mut href);
    // Without this header, all below a folder is meant.
    let depth = dav::depth(first(b"depth"), Depth::All).ok_or(400)?;
    let list = |name: &'static [u8]| {
        let all: Vec<&[u8]> = known.header(name).collect();
        (!all.is_empty()).then(|| all.join(&b", "[..]))
    };
    let wishes = Wishes {
        matches: list(b"if-match"),
        others: list(b"if-none-match"),
        since: known.single_header(b"if-unmodified-since").and_then(clock::read_date),
    };
    Ok(Work {
        reach: Reach::of(known).ok_or(500)?,
        settings: area.settings.clone(),
        drive: *drive,
        here: Place { path: known.path().to_vec(), on_disk: Work::on_disk(&top, folder.skip, known.path()).ok_or(404)? },
        skip: folder.skip,
        top,
        links_from: known.links_from(area),
        host: first(b"host").unwrap_or_default().to_vec(),
        href,
        user: known.user.clone(),
        tokens: dav::conditions(first(b"if"))?,
        wishes,
        depth,
        judged,
    })
}

fn options(drive: &Drive) -> Said {
    let mut said = Said::from(200);
    let classes: &[u8] = if drive.takes(b"LOCK") { b"1, 2, 3" } else { b"1, 3" };
    write_field(b"dav", classes, &mut said.head);
    write_field(b"allow", methods(Some(drive)).as_bytes(), &mut said.head);
    // Windows looks for this one.
    write_field(b"ms-author-via", b"DAV", &mut said.head);
    said
}

/// Takes in a file. Whoever asks for it in the meantime gets the one that was there before.
async fn put(client: &mut Client<'_>, plan: &mut Plan<'_>, work: Arc<Work>) -> io::Result<Done> {
    let (known, settings) = (&plan.known, plan.settings());
    if known.header(b"content-range").next().is_some() {
        // A part of a file must not take the place of the whole.
        return Ok(Err(400.into()));
    }
    let length = if let Body::Length(length) = plan.body { Some(length) } else { None };
    let (changed, is_told) = time_of(known);
    let first = work.clone();
    let coming = match QUICK.run(Some(PATIENCE), move || first.begin(length)).await {
        Ok(Ok(coming)) => coming,
        Ok(Err(no)) => return Ok(Err(no)),
        Err(_) => return Ok(Err(503.into())),
    };
    let Some(file) = coming.file() else { return Ok(Err(500.into())) };
    let spool = Spool::of(file.clone());
    let (mut kept, mut size, mut looked) = (Kept::of(plan), 0, LOOK);
    plan.is_spent = true;
    loop {
        let mut part = kept.next().await?;
        if part.is_empty() && length != Some(size) {
            part = match plan.crawl.next(client, settings.times.body).await {
                Ok(part) => part,
                Err(e) => return fault_of_client(e).map(|status| Err(status.into())),
            };
        }
        if part.is_empty() {
            break;
        }
        let end = size + part.len() as u64;
        plan.known.body = end;
        if settings.upload > 0 && end > settings.upload {
            return Ok(Err(413.into()));
        }
        let mut trouble = None;
        if end > looked {
            looked = end + LOOK;
            trouble = coming.has_room(LOOK).err();
        }
        if trouble.is_none() {
            trouble = spool.write(part, size).await.1.map(|(e, _)| e);
        }
        if let Some(e) = trouble {
            return Ok(Err(work.trouble(&e)));
        }
        size = end;
    }
    if length.is_some_and(|length| length != size) {
        return Ok(Err(400.into()));
    }
    let done = FILES.run(None, move || work.finish(coming, changed)).await.unwrap_or(Err(503.into()));
    Ok(done.map(|mut said| {
        if is_told {
            write_field(b"x-oc-mtime", b"accepted", &mut said.head);
        }
        said
    }))
}

/// When the content of a file has changed, if the program says it, and whether it wants to hear that this was understood.
fn time_of(known: &Known) -> (Option<SystemTime>, bool) {
    let time = |seconds: i64| {
        let by = Duration::from_secs(seconds.unsigned_abs());
        if seconds < 0 { SystemTime::UNIX_EPOCH.checked_sub(by) } else { SystemTime::UNIX_EPOCH.checked_add(by) }
    };
    // File dates name the second that contains the instant. Half a second before 1970 belongs to second -1.
    let own = known.header(b"x-oc-mtime").next().and_then(|value| {
        let text = std::str::from_utf8(value).ok()?.trim();
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let seconds: i64 = whole.parse().ok()?;
        if !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let before = whole.starts_with('-') && fraction.bytes().any(|b| b != b'0');
        seconds.checked_sub(i64::from(before))
    });
    if let Some(own) = own.and_then(time) {
        return (Some(own), true);
    }
    let date = known.header(b"date").next().filter(|_| known.area.settings.like_nginx);
    (date.and_then(clock::read_date).and_then(time), false)
}
