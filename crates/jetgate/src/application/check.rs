//! Asks applications again and again whether they are well, as the line "check" of their group says it.
use super::{Group, Member};
use crate::{
    clock,
    exchange::fault::{Fault, said},
    http::{self, Head},
    part::{Part, Text},
    runtime::{here, sleep},
    say::{self, Level},
    server,
    setup::Setup,
    socket::Socket,
};
use config::model::Check;
use std::{
    io::{self, ErrorKind, Write},
    rc::{Rc, Weak},
    time::Duration,
};

/// More than this is not read of an answer.
const MOST: usize = 64 << 10;

/// Looks after all applications that are to be checked. One worker does it for all, and each worker has its share of them.
pub fn start(setup: &Rc<Setup>, worker: usize, workers: usize) {
    let checked = setup.config().groups.iter().zip(&setup.groups).filter_map(|(about, group)| Some((about, about.check.as_ref()?, group)));
    let members = checked.flat_map(|(about, check, group)| {
        let wanted = group.members.iter().filter(|member| !member.is_down);
        wanted.map(move |member| (about, check, group, member))
    });
    for (about, check, group, member) in members.skip(worker).step_by(workers) {
        let secured = setup.checked_with(about, group);
        here().spawn(look_after(Rc::downgrade(setup), group.clone(), member.clone(), about.name.clone(), check.clone(), secured));
    }
}

/// Looks after one of them until another configuration holds.
async fn look_after(setup: Weak<Setup>, group: Rc<Group>, member: Rc<Member>, name: String, check: Check, secured: Option<super::Secured>) {
    let is_current = || server::current().is_some_and(|current| Weak::as_ptr(&setup) == Rc::as_ptr(&current));
    let health = &member.health;
    // As long as something is unsure, it is asked more often.
    let step = (check.every / 4).max(Duration::from_millis(25));
    let (mut due, mut passed, mut failed) = (0, 0, 0);
    while is_current() {
        let (was_out, now) = (health.is_out(), clock::now());
        let is_unsure = !health.is_paused() && (was_out || failed > 0);
        // Once another server is there, that one asks.
        if is_unsure || now >= due && !server::is_leaving() {
            due = now + check.every.saturating_sub(step / 2).as_millis() as u64;
            let result = ask(&member, &check, secured.as_ref()).await;
            if !is_current() {
                return;
            }
            let is_new = health.is_new();
            match result {
                Ok(()) if was_out && passed + 1 < check.passes => passed += 1,
                Ok(()) => {
                    (passed, failed) = (0, 0);
                    if was_out {
                        let time = health.take_back();
                        say(&member, Level::Info, || format!("{} in the group {name} is back after {time}s", member.name));
                    }
                }
                Err(why) => {
                    (passed, failed) = (0, failed + 1);
                    // Of one that nobody knows yet, nothing speaks for it.
                    if (was_out || is_new || failed >= check.fails) && health.leave_out(&why) {
                        let is_alone =
                            group.members.iter().all(|member| member.is_down || member.health.is_paused() || member.health.is_out());
                        let more = if is_alone { ". Nobody else in the group is well, so it is still asked" } else { "" };
                        say(&member, Level::Error, || {
                            format!("{} in the group {name} gets no requests until its checks pass: {why}{more}", member.name)
                        });
                    }
                }
            }
        }
        sleep(step).await;
    }
}

/// Writes into the log how one of them is, unless somebody is working on it.
fn say(member: &Member, level: Level, what: impl FnOnce() -> String) {
    if !member.health.is_paused() {
        say::write(level, &what(), &[("application", member.name.as_bytes())]);
    }
}

/// Asks once, and says what is wrong.
async fn ask(member: &Member, check: &Check, secured: Option<&super::Secured>) -> Result<(), String> {
    let result = answer(member, check, secured).await;
    here().unlimited();
    result
}

async fn answer(member: &Member, check: &Check, secured: Option<&super::Secured>) -> Result<(), String> {
    // The time counts until the end of the answer.
    let link = member.connect(check.within, secured).await.map_err(|e| Fault::away(&e, check.within).why().to_owned())?;
    let Some(path) = &check.path else { return Ok(()) };
    let host = check.host.as_deref().unwrap_or(if member.name.starts_with("unix:") { "localhost" } else { &member.name });
    let mut request = Text::new();
    let _ = write!(request, "GET {path} HTTP/1.1\r\nhost: {host}\r\nuser-agent: jetgate-check\r\naccept: */*\r\nconnection: close\r\n\r\n");
    let closed = || format!("it closed the connection without an answer to GET {path}");
    let silent = |e: io::Error| match e.kind() {
        ErrorKind::TimedOut => format!("GET {path} was not answered within {}", said(check.within)),
        _ => closed(),
    };
    link.send(Part::from(request), false).await.map_err(silent)?;
    let mut came = Vec::new();
    let status = loop {
        match http::response(&came, false, &mut http::Fields::new()) {
            Head::Ok(answer) if answer.status >= 200 || answer.status == 101 => break answer.status,
            // An answer before the answer, such as 103.
            Head::Ok(answer) => {
                let used = answer.head_len;
                came.drain(..used);
                continue;
            }
            Head::Partial if came.len() < MOST => {}
            _ => return Err(format!("what it answers to GET {path} is not HTTP")),
        }
        let part = link.receive().await.map_err(silent)?;
        if part.is_empty() {
            return Err(closed());
        }
        came.extend_from_slice(&part);
    };
    here().spawn(finish(link));
    let is_good = if check.statuses.is_empty() {
        (200..400).contains(&status)
    } else {
        check.statuses.iter().any(|&(first, last)| (first..=last).contains(&status))
    };
    is_good.then_some(()).ok_or_else(|| format!("GET {path} was answered with {status}"))
}

/// Takes the rest of an answer, so that the application does not see a broken connection each time.
async fn finish(link: Socket) {
    here().limit(Duration::from_secs(1));
    let mut left = MOST;
    while let Ok(part) = link.receive().await {
        if part.is_empty() || part.len() > left {
            return;
        }
        left -= part.len();
    }
}
