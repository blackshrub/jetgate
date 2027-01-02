//! Finds out who answers a request.
use crate::{
    careless, drive,
    exchange::{self, fault},
    files::{Entry, What},
    http::write_field,
    known::{AtHand, Door, Known, Place, again::Aim, clean, doors, encode},
    login, signin, spelling, why,
};
use config::{
    model::{
        Access, Answer, App, Area, Ask, Beside, Drive, Guard, Kind, List, Login, Net, NewPath, NewStatus, Otherwise, Readings, Respond,
        Settings, Step, TakeOut, Test, Then, To, Written,
    },
    pattern::Pattern,
    spelling::Spelling,
    types,
    value::{Piece, Text, Value},
};
use std::{
    io::Write,
    iter, mem,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ptr,
    rc::Rc,
    slice,
    sync::Arc,
};

/// So often a request may be sent to another path.
const TURNS: u8 = 10;

/// What is to be done with a request.
pub enum Next<'s> {
    Forward(&'s App),
    File(Rc<Entry>),
    /// The application has named a path inside this server that answers.
    Inside(Vec<u8>),
    /// An answer in the store. Only the request that fetched it can have a speed from the application.
    Stored(Arc<cache::Stored>, &'s App, Option<u64>),
    /// An answer with this text, and what kind of text it is if its name does not say so.
    Say(u16, &'static str, Vec<u8>),
    /// The visitor has to go to this address.
    Move(u16, Vec<u8>),
    /// The visitor has to come again over TLS, to this address.
    Secure(u16, Vec<u8>),
    /// Somebody else has to say first whether it may pass.
    Ask(&'s Ask),
    /// A password has to be checked, which takes a while.
    Check(&'s Login),
    /// The provider of a login has not answered yet.
    Wait(&'s Arc<config::model::SignIn>),
    /// The provider of a login has sent the visitor back.
    Back,
    /// The visitor signs out.
    Out,
    /// Pages have to leave a cache.
    Purge(&'s TakeOut),
    /// What is in a folder: its path, and where it lies.
    List(Vec<u8>, Vec<u8>),
    /// A program works with a folder as with a drive.
    Drive(&'s Drive, dav::Method),
    /// The numbers of the server, all of them or the few that nginx has.
    Numbers(bool),
    /// An error, for which there may be a page.
    Refuse(u16),
    /// The connection ends without a word.
    Drop,
}

/// What steps have led to.
enum Turn<'s> {
    GoOn,
    /// The steps that follow are left out.
    Break,
    /// The path has changed, so another block may have to answer.
    Again,
    Done(Pending<'s>),
}

pub enum Pending<'s> {
    Respond(&'s Respond),
    Redirect(u16, Vec<u8>),
    /// The request goes on at another path.
    GoOn(Place),
}

impl<'s> Pending<'s> {
    fn answer(self, known: &mut Known<'s>) -> Next<'s> {
        match self {
            Self::Respond(response) => say(known, response),
            Self::Redirect(status, to) => Next::Move(status, to),
            Self::GoOn(place) => {
                known.move_to(place);
                go(known)
            }
        }
    }

    fn after_access(self, known: &mut Known<'s>) -> Option<Next<'s>> {
        // In nginx mode a return or redirect ends the rewrite phase immediately.
        if known.area.settings.like_nginx {
            return Some(self.answer(known));
        }
        known.pending = Some(Box::new(self));
        allowed(known)
    }
}

/// Looks at a request for the first time. Returns nothing if the block that was found has to answer.
///
/// `https` is the port to which everybody is sent.
pub fn begin<'s>(known: &mut Known<'s>, https: Option<u16>) -> Option<Next<'s>> {
    let site = known.site;
    believe(known, &site.area);
    read_name(known);
    let moved = https.and_then(|port| {
        if known.is_secure() {
            // They have TLS up to the server in front and would come back the same way, in a circle. A certificate that they have to show
            // has stayed there as well.
            if !matches!(site.tls.clients, Some((_, true))) {
                return None;
            }
            let detail = "The site wants a certificate from its visitors, and this one came without TLS, through a server in front.";
            why::because(known, why::Kind::Access, None, detail);
            return Some(Next::Refuse(403));
        }
        let mut to = b"https://".to_vec();
        known.value(&Value::Host, &mut to);
        if port != 443 {
            let _ = write!(to, ":{port}");
        }
        to.extend_from_slice(known.target());
        Some(Next::Secure(if known.is_safe() { 301 } else { 308 }, to))
    });
    if moved.is_some() && known.method() != b"PURGE" {
        return moved;
    }
    // These paths belong to no block, so that no rule comes in between and no application gets to see the code.
    if moved.is_none() && signin::is_return(known) {
        return Some(Next::Back);
    }
    if moved.is_none() && signin::is_leaving(known) {
        return Some(Next::Out);
    }
    known.set_out(Aim::Asked);
    let found = past_the_site(known);
    // Whoever may take pages out needs no TLS for it.
    if known.purge.is_some() { found } else { moved.or(found) }
}

/// Does the steps of the site and finds the block.
fn past_the_site<'s>(known: &mut Known<'s>) -> Option<Next<'s>> {
    let site = known.site;
    let turn = in_order(known, &site.area, &site.steps, &mut false, Look::No);
    known.site_case = known.case;
    if let Turn::Done(reply) = turn {
        return reply.after_access(known);
    }
    // With `go-on`, everything counts in the order of the file. Otherwise only its answers do: a login for a path holds as well if a line
    // behind it leads there.
    known.is_elsewhere &= !matches!(turn, Turn::GoOn);
    look_again(known, Look::Rules);
    find(known)
}

/// Has a request go its way again as soon as nobody has anything to ask the visitor any more, if steps on it have to know who that is. Returns
/// nothing if the block that is found now has to answer.
fn settle<'s>(known: &mut Known<'s>) -> Option<Next<'s>> {
    let is_open = known.question.is_some() || known.rare.behind.is_some() || !known.rare.rules.is_empty();
    if is_open || !known.is_unsettled() {
        return None;
    }
    let site = known.site;
    let Some(aim) = known.go_back() else {
        let text = "the conditions about the visitor lead in a circle, because each block that they lead to has another login. Give these blocks \
                    the same \"login\", or write it in front of them, for the whole site";
        fault::say(format!("{}: {text}", String::from_utf8_lossy(known.asked_path())), known);
        return Some(Next::Refuse(500));
    };
    if !matches!(aim, Aim::Asked) && known.is_new() {
        // What the lines of the site have said about somebody else, or about nobody, does not hold for them.
        known.only_late(|known| {
            stand(known, &site.area, 0);
            let _ = judge(known, &site.area, &site.steps, Look::Rules);
        });
    }
    known.is_elsewhere = !matches!(aim, Aim::Asked);
    match aim {
        Aim::Asked => {
            stand(known, &site.area, 0);
            past_the_site(known)
        }
        Aim::Path => find(known),
        Aim::Block(name) => {
            if let Some(refused) = look_again(known, Look::Refusals) {
                return refused.after_access(known);
            }
            called(known, &name)
        }
    }
}

/// Keeps what the pattern of the site finds in the name that the visitor asks for.
fn read_name(known: &mut Known) {
    let site = known.site;
    if !site.patterns.is_empty() {
        let mut host = Vec::new();
        known.value(&Value::Host, &mut host);
        site.patterns.iter().any(|pattern| known.fits(pattern, &host, false));
    }
}

/// Believes those in front of this server about the visitor: the address, and whether they have TLS. The nearest one that is not trusted is
/// the visitor.
fn believe(known: &mut Known, area: &Area) {
    let settings = &area.settings;
    (known.client, known.trust, known.front_tls) =
        (known.visitor.origin(settings.trust_front.as_ref()), known.setup.ready(area).trust, None);
    let Some(name) = settings.trust_header.as_deref().filter(|_| !settings.trust.is_empty()) else { return };
    let is_trusted = |address: IpAddr| settings.trust.iter().any(|net| net.holds(address));
    let lines: Vec<&[u8]> = known.header(name.as_bytes()).collect();
    let (mut client, mut private_counts) = (known.client, true);
    // `set_real_ip_from` is only about the address: with nginx, `$scheme` is that of the connection.
    let front_tls = if !settings.like_nginx && is_trusted(client.ip()) { front_tls(known) } else { None };
    for item in lines.iter().rev().flat_map(|line| line.rsplit(|&c| c == b',')) {
        if !is_trusted(client.ip()) {
            break;
        }
        let item = std::str::from_utf8(item.trim_ascii()).unwrap_or_default();
        let address = item.parse().or_else(|_| item.trim_matches(['[', ']']).parse().map(|ip| SocketAddr::new(ip, 0)));
        let Ok(address) = address else { break };
        // Who was named by a server that may name only public addresses may be invented, so it may not name private ones either.
        private_counts = private_counts && settings.may_name_private(client.ip());
        if !private_counts && !is_public(address.ip()) {
            break;
        }
        client = address;
        if settings.trust_last {
            break;
        }
    }
    (known.client, known.front_tls) = (client, front_tls);
}

/// Whether somebody on the internet can have this address, as Apache sees it for `RemoteIPTrustedProxy`.
fn is_public(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(four) => !(four.is_private() || four.is_loopback() || four.is_link_local()),
        // Only 2000::/3 is given out.
        IpAddr::V6(six) => six.segments()[0] >> 13 == 1,
    }
}

/// Whether the visitor has TLS, as the server in front says. The first word is that of the outermost one, and nothing else is a protocol.
fn front_tls(known: &Known) -> Option<bool> {
    let line = known.header(b"x-forwarded-proto").next()?;
    let word = line.split(|&c| c == b',').next()?.trim_ascii();
    let is = |scheme: &[u8]| word.eq_ignore_ascii_case(scheme);
    if is(b"https") { Some(true) } else { is(b"http").then_some(false) }
}

/// What a program does to a folder in a drive, it does to all that is in it, also if it leaves out the slash at the end. So the block for what is in
/// it answers. Returns the path with its slash then.
fn as_folder(known: &Known) -> Option<Vec<u8>> {
    let is_of_a_drive = |method| !matches!(method, dav::Method::Options | dav::Method::Put);
    let (site, path) = (known.site, known.path());
    if path.ends_with(b"/") || !dav::method(known.method()).is_some_and(is_of_a_drive) {
        return None;
    }
    let below = [path, b"/"].concat();
    let (here, there) = (site.find(path), site.find(&below));
    let are_files = here.answer == Answer::Files && there.answer == Answer::Files;
    // A block for just this path was meant for it.
    let is_other = || here.number != there.number && !site.areas().iter().any(|area| area.exact.contains_key(path));
    (are_files && !here.settings.like_nginx && is_other()).then_some(below)
}

/// Finds the block for the path.
fn find<'s>(known: &mut Known<'s>) -> Option<Next<'s>> {
    loop {
        if known.turns == TURNS {
            return Some(Next::Refuse(500));
        }
        known.turns += 1;
        known.is_final = false;
        if let Some(refused) = look_again(known, Look::Refusals) {
            return refused.after_access(known);
        }
        let site = known.site;
        if let Some(path) = as_folder(known) {
            known.find_at(path);
        }
        let mut patterns: Vec<&Pattern> = Vec::new();
        let block = site.find_by(known.path(), |pattern| patterns.push(pattern));
        if !patterns.is_empty() {
            let path = known.path().to_vec();
            patterns.into_iter().for_each(|pattern| _ = known.fits(pattern, &path, true));
        }
        (known.area, known.block) = (block, "");
        let turn = enter(known);
        if matches!(turn, Turn::Again) {
            continue;
        }
        // With `stop`, the new path is only for this block.
        known.is_elsewhere = false;
        note_site(known, block);
        if let Some(refused) = judge_named(known, None) {
            return Some(refused);
        }
        return if let Turn::Done(reply) = turn { reply.after_access(known) } else { allowed(known) };
    }
}

/// What goes through conditions wants from them.
#[derive(Clone, Copy, PartialEq)]
enum Look {
    /// Their steps are done.
    No,
    /// Nothing is done. Only the rules in those that are met now count.
    Rules,
    /// The same, and an answer that refuses the request.
    Refusals,
}

/// Looks at the conditions of the site for the path that the request has got to. The rules in those that are met there count on top of what has
/// counted so far, so that no way inside leads around them. Returns the answer of one that refuses the path.
fn look_again<'s>(known: &mut Known<'s>, look: Look) -> Option<Pending<'s>> {
    if !mem::take(&mut known.is_elsewhere) {
        return None;
    }
    let case = match case_here(known, look) {
        Ok(case) => case,
        Err(refused) => return Some(refused),
    };
    if case != known.site_case && !known.site.area.settings.like_nginx && !known.rare.site_cases.contains(&case) {
        known.rare.own().site_cases.push(case);
    }
    None
}

/// Which case of the site holds at the path where the request is now. `known` stands in it afterwards, also if an answer there refuses the path.
fn case_here<'s>(known: &mut Known<'s>, look: Look) -> Result<usize, Pending<'s>> {
    let site = known.site;
    stand(known, &site.area, 0);
    known.afresh(|known| {
        read_name(known);
        judge(known, &site.area, &site.steps, look)
    })?;
    Ok(known.case)
}

/// Goes through the conditions of a block to find out which ones are met at the path where the request is now.
fn judge<'s>(known: &mut Known<'s>, block: &'s Area, steps: &'s [Step], look: Look) -> Result<(), Pending<'s>> {
    // The configuration itself names some pages for errors, and those who are asked about a request.
    let is_ours = known.is_fixed_page || known.is_beside && known.rare.within.is_none();
    match in_order(known, block, steps, &mut false, if is_ours { Look::Rules } else { look }) {
        Turn::Done(refused) => Err(refused),
        _ => Ok(()),
    }
}

/// Has the rules for another path judge the request as well, because the file or the script that answers it lies there: it is as closed as at its
/// own address. Returns the answer if they refuse the request without asking for anything.
fn judge_at<'s>(known: &mut Known<'s>, path: Vec<u8>, called: Option<Led<'s>>) -> Option<Next<'s>> {
    let (area, case) = (known.area, known.case);
    let refused = stand_at(known, path, called);
    let there = known.area;
    if let Err(refused) = refused {
        return Some(refused.after_access(known).unwrap_or_else(|| answer(known)));
    }
    if let Answer::Respond(respond) = &there.answer
        && respond.status >= 400
    {
        // Whoever may not come in there does not get this answer either.
        known.pending = Some(Box::new(Pending::Respond(respond)));
        return Some(allowed(known).unwrap_or_else(|| answer(known)));
    }
    be_in(known, area, case);
    note_rules(known, there);
    None
}

/// Has the rules judge the request as well as if it had the method that the visitor names in it for the application. Nobody knows which one of the two
/// the application goes by, so both have to pass. `called`: the block, if not the path has led to it.
fn judge_named<'s>(known: &mut Known<'s>, called: Option<&'s Area>) -> Option<Next<'s>> {
    match known.named_methods() {
        [] => None,
        [_] => {
            let path = known.path().to_vec();
            known.with_named(|known| judge_at(known, path, called.map(Led::to)))
        }
        _ => {
            why::because(
                known,
                why::Kind::Access,
                None,
                "The request names several methods for the application, and only one can be meant.",
            );
            Some(Next::Refuse(400))
        }
    }
}

/// A block that is known already, and the patterns that have led there.
#[derive(Clone)]
struct Led<'s> {
    block: &'s Area,
    patterns: Vec<&'s Pattern>,
}

impl<'s> Led<'s> {
    fn to(block: &'s Area) -> Self {
        Self { block, patterns: Vec::new() }
    }
}

/// Has the request stand in the block of another path or in the one that is known already, in the case that holds there. An answer comes back if a
/// condition refuses the request.
fn stand_at<'s>(known: &mut Known<'s>, path: Vec<u8>, called: Option<Led<'s>>) -> Result<(), Pending<'s>> {
    let Led { block, patterns } = called.unwrap_or_else(|| {
        let mut patterns = Vec::new();
        Led { block: known.site.find_by(&path, |pattern| patterns.push(pattern)), patterns }
    });
    known.with_path(path.clone(), |known| {
        let case = case_here(known, Look::Refusals)?;
        stand_in(known, block, case);
        known.afresh(|known| {
            patterns.into_iter().for_each(|pattern| _ = known.fits(pattern, &path, true));
            judge(known, block, &block.steps, Look::Refusals)
        })
    })
}

/// Other spellings of a path, and the path itself if conditions judge it.
struct Others {
    of: Option<Vec<u8>>,
    paths: Vec<Vec<u8>>,
}

/// Has the rules for the other spellings of the path judge the request as well, before a program gets it: nobody knows which one it goes by. `is_file`:
/// the path names a script that lies there under just this name. Returns nothing if the program may have the request.
fn reread<'s>(known: &mut Known<'s>, answer: &'s Answer, is_file: bool) -> Option<Next<'s>> {
    let readings: &'s Readings = known.site.readings.as_deref()?;
    if mem::replace(&mut known.is_reread, true) {
        return None;
    }
    // The configuration itself names some pages for errors, and those who are asked about a request.
    let is_ours = known.is_fixed_page && known.block.is_empty() || known.is_beside && known.rare.within.is_none();
    if is_ours && known.left.is_empty() {
        return None;
    }
    // It gets the path as it was sent as well.
    let gets_raw = !known.is_page || !known.left.is_empty();
    let raw = if gets_raw { spelling::with_dots(known.asked_path()) } else { None };
    // With `stop`, the path that it gets is not one of this site.
    let own = (!is_ours && !is_file && !known.is_final).then(|| known.path());
    let left = known.left.iter().map(|path| (&path[..], false)).chain(own.map(|path| (path, true)));
    let left = left.filter(|(path, _)| !readings.exact.contains(*path) && !spelling::is_plain(path, readings));
    // Our own way to FastCGI looks for the rules of a script itself if something follows its name.
    let is_split = !known.area.settings.like_nginx && known.area.fcgi().is_some_and(|fcgi| fcgi.split.is_some());
    let mut all: Vec<Others> = Vec::new();
    for (path, is_own, is_raw) in left.map(|(path, is_own)| (path, is_own, false)).chain(raw.iter().map(|path| (&path[..], true, true))) {
        let mut others = Vec::new();
        if !spelling::read(path, !(is_own && is_split), &mut others) {
            return Some(unclear(known));
        }
        others.retain(|other| !all.iter().any(|one| one.paths.contains(other)));
        if !others.is_empty() {
            all.push(Others { of: (!is_raw && readings.judges).then(|| path.to_vec()), paths: others });
        }
    }
    if all.is_empty() {
        return None;
    }
    // The rules of these have judged the request already.
    let mut judged = vec![known.area.block];
    judged.extend(known.left.iter().map(|path| known.site.find(path).number));
    for Others { of, paths } in all {
        let usual = of.map(|path| rules_at(known, path, None));
        let changed = spelling::with_slashes(&paths, readings);
        let changed = changed.iter().map(|(path, from)| (&path[..], Some(*from)));
        for (other, from) in paths.iter().map(|path| (&path[..], None)).chain(changed) {
            let refused = judge_spelling(known, readings, other, from, &judged, usual);
            known.set_added(None);
            if refused.is_some() {
                return refused;
            }
        }
    }
    if known.rare.rules.is_empty() && !known.is_unsettled() {
        return None;
    }
    known.rare.own().at_hand = Some(AtHand::Answer(answer));
    Some(self::answer(known))
}

/// Refuses a path of which nobody can say which rules it has to meet.
fn unclear<'s>(known: &mut Known) -> Next<'s> {
    let detail = "The path is written in such a way that some applications take it for another one, and nobody can say for which.";
    why::because(known, why::Kind::Access, None, detail);
    Next::Refuse(400)
}

/// The block for a path in the case that holds there. Nothing if a condition refuses the request there.
fn rules_at<'s>(known: &mut Known<'s>, path: Vec<u8>, called: Option<Led<'s>>) -> Option<&'s Area> {
    let (area, case) = (known.area, known.case);
    let is_let_in = stand_at(known, path, called).is_ok();
    let there = known.area;
    be_in(known, area, case);
    is_let_in.then_some(there)
}

/// Has the rules for one of these spellings judge the request. `usual`: what `rules_at` says of the path itself. If lines of the site let it pass
/// there because they change the path later, they let its spellings pass as well. `from`: the spelling that this one differs from only by the slash at
/// its end, which is not from the visitor then. The rules for that one have judged the request already.
fn judge_spelling<'s>(
    known: &mut Known<'s>,
    readings: &'s Readings,
    path: &[u8],
    from: Option<&[u8]>,
    judged: &[usize],
    usual: Option<Option<&'s Area>>,
) -> Option<Next<'s>> {
    let small = path.to_ascii_lowercase();
    let from = from.map(|from| (from, from.to_ascii_lowercase()));
    let is_added = from.is_some() && path.ends_with(b"/");
    // A pattern with capitals may hide behind another one that fits as well.
    for is_loose in [false, true].into_iter().take(1 + usize::from(readings.has_pattern)) {
        let mut patterns = Vec::new();
        let spelling = Spelling { path, small: &small, is_loose, is_added };
        let block = known.site.find_alike(readings, &spelling, |pattern| patterns.push(pattern));
        let is_judged = judged.contains(&block.number);
        if is_judged && !readings.judges {
            continue;
        }
        // A block that fits without this change as well is not there because of the slash: the configuration has chosen another one over it, such as
        // `location ~ ^/a$` over `location /`. Then only conditions can tell the two apart.
        let from = from.as_ref().filter(|(path, small)| {
            let from = Spelling { path, small, is_loose, is_added: false };
            known.site.may_lead_to(block, readings, &from)
        });
        if from.is_some() && !readings.judges {
            continue;
        }
        if from.is_none() && !is_judged && !patterns.is_empty() && readings.parts.contains(&block.number) {
            return Some(unclear(known));
        }
        let is_small = patterns.iter().any(|pattern| !pattern.is_match(path));
        let ways = [
            (path, from.map(|(from, _)| *from), !is_small),
            (&small[..], from.map(|(_, small)| &small[..]), is_small || readings.judges && small != path),
        ];
        for (path, from, _) in ways.into_iter().filter(|(.., is_meant)| *is_meant) {
            let led = Led { block, patterns: patterns.clone() };
            known.set_added(None);
            let usual = from.map(|from| rules_at(known, from.to_vec(), Some(led.clone()))).or(usual);
            known.set_added(is_added.then(|| path.to_vec()));
            if let Some(usual) = usual {
                let is_same = match (usual, rules_at(known, path.to_vec(), Some(led.clone()))) {
                    (Some(one), Some(other)) => one.settings.asks_like(&other.settings) && one.settings.limits == other.settings.limits,
                    (one, other) => one.is_none() && other.is_none(),
                };
                if is_same && (from.is_some() || !matches!(&block.answer, Answer::Respond(respond) if respond.status >= 400)) {
                    continue;
                }
            }
            let judge = |known: &mut Known<'s>| known.with_goal(|known| judge_at(known, path.to_vec(), Some(led.clone())));
            let refused = judge(known).or_else(|| if known.named_methods().len() == 1 { known.with_named(judge) } else { None });
            if refused.is_some() {
                return refused;
            }
        }
    }
    None
}

/// Whether this visitor may do the same at another path as at the one where the request is, by what the conditions say about both.
pub fn is_same_at(known: &mut Known, path: Vec<u8>) -> bool {
    let (area, case) = (known.area, known.case);
    let is_let_in = known.with_goal(|known| stand_at(known, path, None).is_ok());
    let (here, there) = (&area.settings, &known.area.settings);
    let is_same = is_let_in && there.asks_like(here) && there.drive == here.drive;
    be_in(known, area, case);
    is_same
}

/// Has the rules of another block judge the request as well, if they ask for anything else than those that do so already.
fn note_rules<'s>(known: &mut Known<'s>, area: &'s Area) {
    let is_same = |other: &&Area| {
        let (one, other) = (&area.settings, &other.settings);
        Arc::ptr_eq(one, other) || one.asks_like(other) && one.limits == other.limits
    };
    if !known.rare.rules.iter().chain([&known.area]).any(is_same) {
        known.rare.own().rules.push(area);
    }
}

/// The same for a block as it is in the cases that the site has at the paths on the way.
fn note_site<'s>(known: &mut Known<'s>, block: &'s Area) {
    let cases = known.rare.there().map(|rare| mem::take(&mut rare.site_cases));
    for case in cases.unwrap_or_default() {
        let own = known.case - known.site_case;
        note_rules(known, block.in_case(own + case));
        known.rare.own().site_cases.push(case);
    }
}

/// Answers with what was found under another path, once the rules there have let the request pass.
fn found_there<'s>(known: &mut Known<'s>, found: AtHand<'s>) -> Next<'s> {
    known.is_inside = true;
    if let Some(refused) = judge_at(known, known.path().to_vec(), None) {
        return refused;
    }
    known.rare.own().at_hand = Some(found);
    answer(known)
}

/// Does the steps of the block that was found.
fn enter<'s>(known: &mut Known<'s>) -> Turn<'s> {
    let block = known.area;
    stand_in(known, block, known.site_case);
    // With nginx, a request leaves a block before anybody has looked at its rules.
    let before = (!block.settings.like_nginx && !block.steps.is_empty()).then(|| known.place());
    let turn = steps(known, block, &block.steps);
    match before {
        // A rule that somebody has written into the block is there for those who come to it, wherever they are sent on to.
        Some(before) if matches!(turn, Turn::Again) && has_own_rules(known) => Turn::Done(Pending::GoOn(known.move_to(before))),
        _ => turn,
    }
}

/// Whether the block where the request is asks for anything else than the site, or may do so for the method that the request names.
fn has_own_rules(known: &Known) -> bool {
    let (own, site) = (&known.area.settings, &known.site.area.in_case(known.site_case).settings);
    !own.asks_like(site) || own.limits != site.limits || !known.named_methods().is_empty()
}

/// Has a block answer as it is in a case of the site.
fn stand_in<'s>(known: &mut Known<'s>, block: &'s Area, site_case: usize) {
    // With nginx, nothing in a condition of the site reaches a block.
    let is_apart = block.settings.like_nginx && block.number != known.site.area.number;
    stand(known, block, if is_apart { 0 } else { site_case });
}

/// Has a block answer as it is in one of its cases.
fn stand<'s>(known: &mut Known<'s>, block: &'s Area, case: usize) {
    be_in(known, block.in_case(case), case);
}

fn be_in<'s>(known: &mut Known<'s>, area: &'s Area, case: usize) {
    (known.area, known.case) = (area, case);
    // It may trust others than the one before.
    if known.setup.ready(area).trust != known.trust {
        believe(known, area);
    }
}

/// Does the steps in their order. A change of the path counts behind all of them.
fn steps<'s>(known: &mut Known<'s>, block: &'s Area, all: &'s [Step]) -> Turn<'s> {
    let mut changed = false;
    match in_order(known, block, all, &mut changed, Look::No) {
        Turn::GoOn if changed => Turn::Again,
        turn => turn,
    }
}

/// The same, also for those inside a condition, behind which the others go on.
fn in_order<'s>(known: &mut Known<'s>, block: &'s Area, all: &'s [Step], changed: &mut bool, look: Look) -> Turn<'s> {
    for step in all {
        match step {
            Step::Set(slot, text) => known.set_to(*slot, text),
            Step::Rewrite { pattern, to: text, then } => {
                let path = known.path().to_vec();
                if !known.fits(pattern, &path, true) || look != Look::No {
                    continue;
                }
                let is_moved = matches!(then, Then::Redirect(_));
                let (mut to, mut query) = known.way(text, Some(pattern), is_moved);
                let is_address = to.starts_with(b"http://") || to.starts_with(b"https://");
                if is_address && !is_moved {
                    (to, query) = known.way(text, Some(pattern), true);
                }
                // What was asked for goes along, unless the new address ends with a question mark.
                let ends = query.as_ref().is_some_and(|query| query.last().is_none_or(|&last| last == b'?'));
                match &mut query {
                    Some(new) if ends => _ = new.pop(),
                    Some(new) => {
                        if let Some(old) = known.query() {
                            new.extend_from_slice(if new.is_empty() { b"" } else { b"&" });
                            new.extend_from_slice(old);
                        }
                    }
                    None => {}
                }
                if is_moved || is_address {
                    known.stay_here(Some(text), &mut to);
                    if let Some(query) = query.as_deref().or(known.query()).filter(|query| !query.is_empty()) {
                        to.push(b'?');
                        to.extend_from_slice(query);
                    }
                    return Turn::Done(Pending::Redirect(if let Then::Redirect(status) = then { *status } else { 302 }, to));
                }
                // The lines of the site come before the rules for a path.
                if block.number != known.site.area.number {
                    known.leave();
                }
                known.go_to(to, query);
                match then {
                    Then::Again => return Turn::Again,
                    Then::Stop => {
                        known.is_final = true;
                        return Turn::Break;
                    }
                    _ => *changed = true,
                }
            }
            Step::If(branches) => {
                let Some(branch) = branches.iter().find(|branch| branch.test.as_ref().is_none_or(|test| holds(known, test))) else {
                    continue;
                };
                if let Some(case) = branch.case {
                    stand(known, block, if block.settings.like_nginx { case } else { known.case + case });
                }
                let moves = known.moves;
                let turn = in_order(known, block, &branch.steps, changed, look);
                known.is_led |= known.moves != moves;
                if !matches!(turn, Turn::GoOn) {
                    return turn;
                }
            }
            Step::Respond(respond) if look == Look::No || look == Look::Refusals && respond.status >= 400 => {
                return Turn::Done(Pending::Respond(respond));
            }
            Step::Respond(_) => {}
            Step::Break => return Turn::Break,
            Step::Late(step) => {
                if known.leaves_out() {
                    continue;
                }
                let moves = known.moves;
                let turn = known.as_late(|known| in_order(known, block, slice::from_ref(step), changed, look));
                known.is_led |= known.moves != moves;
                if !matches!(turn, Turn::GoOn) {
                    return turn;
                }
            }
        }
    }
    Turn::GoOn
}

/// Whether a condition is met, by what is known of the request now.
pub fn holds(known: &mut Known, test: &Test) -> bool {
    match test {
        Test::Holds(text) => known.holds(text),
        Test::Is(one, others) => {
            let value = known.filled(one);
            let is_one = |value: &[u8]| others.iter().any(|other| *value == *known.filled(other));
            match one.0[..] {
                // Each line of the header is asked by itself.
                [Piece::Value(Value::HeaderLines(_))] => {
                    value.split_inclusive(|sign| *sign == b'\n').any(|line| is_one(line.strip_suffix(b"\n").unwrap_or(line)))
                }
                _ => is_one(&value),
            }
        }
        Test::Within(text, nets) => known.ip(text).is_some_and(|ip| nets.iter().any(|net| net.holds(ip))),
        Test::Matches(text, pattern) => {
            let (value, is_path) = (known.filled(text), known.is_path(text));
            !known.is_about_added(pattern, &value) && known.fits(pattern, &value, is_path)
        }
        Test::Fits(text, pattern) => {
            let value = known.filled(text);
            pattern.is_match(&value) && !known.is_about_added(pattern, &value)
        }
        Test::Exists(text, kind) => {
            let entry = known.look(known.area, &known.filled(text));
            match (&entry.what, kind) {
                (What::File(_), Kind::Anything | Kind::File) | (What::Folder, Kind::Anything | Kind::Folder) => true,
                (What::File(file), Kind::Program) => file.is_program,
                (What::Closed, kind) => *kind == Kind::Anything,
                _ => false,
            }
        }
        Test::Not(test) => !holds(known, test),
        Test::All(tests) => tests.iter().all(|test| holds(known, test)),
        Test::Any(tests) => tests.iter().any(|test| holds(known, test)),
    }
}

/// Whether the visitor may come in here. Notes who has to be asked about it.
pub fn allowed<'s>(known: &mut Known<'s>) -> Option<Next<'s>> {
    let settings: &'s Settings = &known.area.settings;
    if settings.internal && !known.is_inside {
        return Some(Next::Refuse(404));
    }
    known.question = None;
    // A page shows no more than its visitor may open. nginx does not look at that again for the parts of a page.
    if known.is_beside && (known.rare.within.is_none() || settings.like_nginx) {
        return settle(known);
    }
    // The page for an error does without the rules that have judged this visitor already. nginx asks again for every page.
    let (doors, mut is_open, mut is_shared) = (doors(settings), [false; 5], [false; 5]);
    if known.is_page && !settings.like_nginx {
        let is_judged = |n: usize| known.rare.judged[n] == doors[n];
        let there = || (0..5).filter(|&n| doors[n].is_some());
        there().for_each(|n| is_shared[n] = known.rare.failed[n] == doors[n]);
        there().for_each(|n| is_open[n] = is_judged(n) || known.is_lenient && is_shared[n]);
        if settings.any && !there().all(|n| is_open[n]) {
            // One of them is enough, so each one may still let the visitor in.
            is_open = [false; 5];
        }
        known.is_let_in |= there().any(|n| is_open[n] && !is_judged(n));
    }
    let asks = |door: Door| !is_open[door as usize];
    if settings.signed.as_ref().is_some_and(|rule| !rule.lets_pass) && asks(Door::Signature) {
        known.rare.own().judged[Door::Signature as usize] = doors[Door::Signature as usize];
        match known.signed() {
            b"1" => {}
            b"0" => {
                why::because(known, why::Kind::Signed, settings.lines.signed, "The time of this link is over.");
                return Some(Next::Refuse(410));
            }
            _ => {
                why::because(known, why::Kind::Signed, settings.lines.signed, "The signature of this link is missing or wrong.");
                return Some(Next::Refuse(403));
            }
        }
    }
    if let Some((methods, access)) = &settings.other_methods {
        let is_other = |method: &&[u8]| !methods.iter().any(|one| one.as_bytes() == *method || one == "GET" && *method == b"HEAD");
        let own = known.method();
        let other = iter::once(own).chain(known.named_methods().iter().map(Vec::as_slice)).find(is_other);
        if let Some((method, &(false, _, at))) = other.zip(first(access, known.client.ip())) {
            let is_named =
                if method == own { "" } else { " Some applications carry out this method, because the request names it for them." };
            let detail = format!("This address may not send {} here.{is_named}", String::from_utf8_lossy(method));
            why::because(known, why::Kind::Access, Some(at.0), detail);
            return Some(Next::Refuse(403));
        }
    }
    let rule = first(&settings.access, known.client.ip());
    let said = rule.map(|rule| rule.0);
    let ask = settings.ask.as_ref().filter(|_| asks(Door::Word));
    let has_token = settings.token.is_some() && asks(Door::Token);
    let sign_in = settings.sign_in.as_ref().filter(|_| asks(Door::SignIn));
    // In a site like nginx, a variable can say that some visitors need no password.
    let is_off = |login: &Login| settings.like_nginx && known.filled(&login.realm) == b"off";
    let login = settings.login.as_ref().filter(|login| asks(Door::Password) && !is_off(login));
    let has_other = ask.is_some() || has_token || login.is_some() || sign_in.is_some() || is_open.contains(&true);
    if said == Some(false) && !(settings.any && has_other) {
        why::because(known, why::Kind::Access, rule.map(|rule| rule.2.0), "This address may not come in here.");
        return Some(Next::Refuse(403));
    }
    if let Some(purge) = &settings.cache.purge {
        let is_meant = known.method() == b"PURGE" && !purge.from.is_empty();
        let client = known.client.ip();
        // A program on this machine that asks for the site by its name comes from the public address.
        let is_here = known.client == known.visitor.peer && client == known.visitor.server.ip();
        let may = |ip: IpAddr| purge.from.iter().any(|net| net.is_none_or(|net| net.holds(ip)));
        if is_meant && !may(client) && !(is_here && may(IpAddr::V4(Ipv4Addr::LOCALHOST))) {
            let text = format!("{client} may not take pages out of the cache. This line allows it: cache-purge from {client}\n");
            return Some(Next::Say(403, "text/plain", text.into_bytes()));
        }
        if is_meant {
            known.purge = Some(purge);
            return None;
        }
        // Anybody can send what this line looks for, so they need the password as well.
        if purge.when.iter().any(|text| known.holds(text)) {
            known.purge = Some(purge);
        }
    }
    let mut is_enough = settings.any && said == Some(true);
    if let Some(login) = login.filter(|_| !is_enough) {
        let outcome = login::known(known, login);
        if outcome.is_some() {
            known.rare.own().judged[Door::Password as usize] = doors[Door::Password as usize];
        }
        match outcome {
            // The page for that is no way to try more passwords than the limit allows.
            None if known.is_over => return Some(Next::Refuse(429)),
            None => return Some(Next::Check(login)),
            Some(Ok(name)) => (known.user, is_enough) = (name, settings.any),
            // Whoever is asked next may still let them in.
            Some(Err(401)) if settings.any && (has_token || ask.is_some()) => {}
            Some(Err(status)) => {
                if let Some(detail) = login::wrong(known, login, status) {
                    why::because(known, why::Kind::Login, settings.lines.login, detail);
                }
                if status == 401 && speaks(known, is_shared[Door::Password as usize]) {
                    want_password(known, login);
                }
                return Some(refused(known, status, is_shared[Door::Password as usize]));
            }
        }
    }
    if has_token && !is_enough {
        known.rare.own().judged[Door::Token as usize] = doors[Door::Token as usize];
        match known.token().and_then(|token| token.refusal(known)) {
            None => is_enough = settings.any,
            // Whoever is asked next may still let them in.
            Some(_) if settings.any && (ask.is_some() || sign_in.is_some()) => {}
            Some((status, name, how, wrong)) => {
                if matches!(status, 401 | 403) && !wrong.is_empty() {
                    why::because(known, why::Kind::Token, settings.token.as_ref().map(|token| token.at), format!("{wrong}."));
                }
                if speaks(known, is_shared[Door::Token as usize]) {
                    write_field(name, how.as_bytes(), &mut known.extra);
                    if let Some(login) = login.filter(|_| settings.any && status == 401) {
                        want_password(known, login);
                    }
                }
                return Some(refused(known, status, is_shared[Door::Token as usize]));
            }
        }
    }
    if let Some(rule) = sign_in.filter(|_| !is_enough) {
        known.rare.own().judged[Door::SignIn as usize] = doors[Door::SignIn as usize];
        match signin::session(known, rule) {
            Some(session) => {
                if known.rare.own().signed_in.replace(session).is_none() {
                    write_field(b"cache-control", b"private", &mut known.extra);
                }
                is_enough = settings.any;
            }
            None if settings.any && ask.is_some() => {}
            None if is_shared[Door::SignIn as usize] => return Some(Next::Refuse(401)),
            None => return Some(signin::refusal(known, rule)),
        }
    }
    if let Some(ask) = ask.filter(|ask| !is_enough && !known.agreed.is_some_and(|agreed| is_same(agreed, ask))) {
        if known.was_agreed(|agreed| is_same(agreed, ask)) {
            known.agreed = Some(ask);
        } else if known.is_over {
            return Some(Next::Refuse(429));
        } else {
            known.question = Some(ask);
        }
    }
    settle(known)
}

/// Refuses a visitor who can do something about it. A page for an error that asks for more than the block that has failed says so itself, or
/// nobody would ever get to see it. For a rule that both have (`is_shared`) the first error stays.
fn refused<'s>(known: &mut Known, status: u16, is_shared: bool) -> Next<'s> {
    if known.is_page && !is_shared {
        known.status = status;
    }
    Next::Refuse(status)
}

/// Whether a rule tells the visitor how to show who they are. The page for that very error comes with what was said before.
fn speaks(known: &Known, is_shared: bool) -> bool {
    !known.is_page || !is_shared && known.status != 401
}

/// Whether the page for an error asks the same as the block that has failed.
pub fn asks_the_same(known: &Known) -> bool {
    let settings = &known.area.settings;
    known.is_page && !settings.like_nginx && known.rare.failed[Door::Word as usize] == settings.lines.ask
}

/// Has the browser ask for a name and a password.
fn want_password(known: &mut Known, login: &Login) {
    let is_plain = known.area.settings.like_nginx;
    let mut how = b"Basic realm=\"".to_vec();
    for byte in known.filled(&login.realm) {
        // nginx writes it as it is.
        if matches!(byte, b'"' | b'\\') && !is_plain {
            how.push(b'\\');
        }
        how.push(if byte.is_ascii_control() { b' ' } else { byte });
    }
    how.extend_from_slice(if is_plain { b"\"" } else { b"\", charset=\"UTF-8\"" });
    write_field(b"www-authenticate", &how, &mut known.extra);
}

/// Whether it is the same question, so that the answer is known. A request that goes from one block to another is asked about once then.
fn is_same(one: &Ask, other: &Ask) -> bool {
    /// Whether a text says the same for all of a request, also when its path has changed on the way.
    fn is_steady(text: &Text) -> bool {
        text.values().all(|value| {
            use Value::{
                Client, Cookie, ForwardedFor, FrontAddress, FrontPort, Header, Host, Id, Method, Peer, Protocol, Scheme, Site, Uri,
            };
            let is_of_visitor = matches!(value, Client | Peer | ForwardedFor | FrontAddress | FrontPort);
            is_of_visitor || matches!(value, Header(_) | Cookie(_) | Host | Uri | Method | Scheme | Protocol | Id | Site)
        })
    }
    if ptr::eq(one, other) {
        return true;
    }
    let is_same_one = match (&one.who, &other.who) {
        (Beside::Path(one), Beside::Path(other)) => one == other && is_steady(one),
        (Beside::App(one), Beside::App(other)) => {
            let (Answer::App(app), Answer::App(other_app)) = (&one.answer, &other.answer) else { return false };
            let path = if let Some(NewPath::Whole(path)) = &app.path { is_steady(path) } else { false };
            let to = if let To::Text(to) = &app.to { is_steady(to) } else { true };
            let (headers, others) = (&one.settings.app_headers, &other.settings.app_headers);
            let are_steady = headers.iter().filter_map(|(_, text)| text.as_ref()).all(is_steady);
            path && to && are_steady && app.to == other_app.to && app.path == other_app.path && headers == others
        }
        _ => false,
    };
    is_same_one && one.sets == other.sets
}

/// Lets a request set out for a path that the configuration or an application has named.
pub fn set_out<'s>(known: &mut Known<'s>) -> Next<'s> {
    known.set_out(Aim::Path);
    go(known)
}

/// Finds the block for another path, and what it answers.
fn go<'s>(known: &mut Known<'s>) -> Next<'s> {
    known.go_on();
    (known.is_inside, known.is_elsewhere) = (true, true);
    find(known).unwrap_or_else(|| answer(known))
}

/// Goes on in a block that is called by its name.
fn named<'s>(known: &mut Known<'s>, name: &str) -> Next<'s> {
    known.go_on();
    called(known, name).unwrap_or_else(|| answer(known))
}

/// Finds the block with this name.
fn called<'s>(known: &mut Known<'s>, name: &str) -> Option<Next<'s>> {
    known.turns += 1;
    let Some((name, area)) = known.site.named.get_key_value(name).filter(|_| known.turns < TURNS) else { return Some(Next::Refuse(500)) };
    (known.area, known.block, known.is_inside) = (area, name, true);
    entered(known)
}

/// What comes of a block that nobody has looked for by its path. Nothing if it has to answer.
fn entered<'s>(known: &mut Known<'s>) -> Option<Next<'s>> {
    let block = known.area;
    match enter(known) {
        // It is still the visitor who asks, unless somebody inside has sent the request on.
        Turn::Again => find(known),
        turn => {
            if known.is_settling() {
                note_site(known, block);
            }
            if let Some(refused) = judge_named(known, Some(block)) {
                return Some(refused);
            }
            if let Turn::Done(reply) = turn { reply.after_access(known) } else { allowed(known) }
        }
    }
}

/// Goes on in the block that was found, if the visitor may come in there.
pub fn come_in<'s>(known: &mut Known<'s>) -> Next<'s> {
    allowed(known).unwrap_or_else(|| answer(known))
}

/// What the block answers, but no file that somebody has only left there.
pub fn answer<'s>(known: &mut Known<'s>) -> Next<'s> {
    match found(known) {
        Next::File(_) if is_kept(known) => Next::Refuse(404),
        next => next,
    }
}

/// Whether the block keeps the file to itself that would be the answer. Where a line names the file, its name counts, and not the path.
fn is_kept(known: &Known) -> bool {
    let settings = &known.area.settings;
    let named = settings.root.as_ref().filter(|root| root.is_file).and_then(|_| known.file(known.path()));
    careless::keeps(settings, named.as_deref().unwrap_or(known.path()))
}

fn found<'s>(known: &mut Known<'s>) -> Next<'s> {
    known.copies = &[];
    if let Some(ask) = known.question.take() {
        known.rare.own().judged[Door::Word as usize] = known.area.settings.lines.ask;
        return Next::Ask(ask);
    }
    // Then those whose rules count as well are asked, one after the other.
    let here = known.area;
    if known.rare.behind.is_some() {
        known.rare.own().passed.push(&here.settings);
    }
    if let Some(next) = known.rare.there().and_then(|rare| rare.rules.pop()) {
        known.rare.own().behind.get_or_insert(here);
        be_in(known, next, known.case);
        return come_in(known);
    }
    if let Some(area) = known.rare.there().and_then(|rare| rare.behind.take()) {
        be_in(known, area, known.case);
    }
    // All of them have said who the visitor is, so steps may have to be done that ask for it.
    if known.is_unsettled() {
        return settle(known).unwrap_or_else(|| found(known));
    }
    if let Some(reply) = known.pending.take() {
        return reply.answer(known);
    }
    let area: &'s Area = known.area;
    let is_passed_on =
        !matches!(area.answer, Answer::Respond(_)) && !known.is_beside && !known.is_copied && !known.is_page && known.purge.is_none();
    if is_passed_on {
        known.copies = &area.settings.copies;
    }
    match known.rare.there().and_then(|rare| rare.at_hand.take()) {
        Some(AtHand::File(file)) => return Next::File(file),
        Some(AtHand::Answer(answer)) => return by(known, answer),
        None => {}
    }
    if let Some(next) = by_drive(known, area) {
        return next;
    }
    let Some((tries, otherwise)) = &area.settings.tries else { return by(known, &area.answer) };
    known.is_led |= area.settings.tries_by_case;
    for text in tries {
        let mut path = known.filled(text);
        let Some(found) = lies_at(known, &path).filter(|found| !matches!(found.what, What::Link)) else { continue };
        let is_folder = found.is_folder();
        if area.settings.like_nginx {
            if is_folder != text.ends_with_slash() {
                continue;
            }
            if is_folder {
                path.pop();
            }
        } else if area.settings.exact_tries {
            if is_folder != path.ends_with(b"/") {
                continue;
            }
            // The path may have ended with one already.
            if is_folder && text.ends_with_slash() {
                path.pop();
            }
        } else if is_folder {
            // It counts if there is something to show for it.
            if let Some(next) = folder(known, path) {
                return next;
            }
            continue;
        } else if path.last() == Some(&b'/') {
            continue;
        }
        let is_sent = matches!((&area.answer, &found.what), (Answer::Files, What::File(_)));
        let at_hand = if is_sent { AtHand::File(found) } else { AtHand::Answer(&area.answer) };
        // What follows a script in the path belongs to it.
        if path != known.path() && (area.fcgi().is_none() || known.script().0 != path) {
            known.find_at(path);
            // nginx sends it by the rules for the path that was asked for.
            if !area.settings.like_nginx {
                return found_there(known, at_hand);
            }
        }
        return if let AtHand::File(file) = at_hand { Next::File(file) } else { by(known, &area.answer) };
    }
    match otherwise {
        Otherwise::Status(status) => Next::Refuse(*status),
        Otherwise::Path(text) => {
            let (path, query) = known.way(text, None, false);
            known.leave();
            known.go_to(path, Some(query.unwrap_or_default()));
            go(known)
        }
        Otherwise::Named(name) => named(known, name),
        Otherwise::Answer(answer) => by(known, answer),
    }
}

/// What a program does with a folder that is open as a drive.
fn by_drive<'s>(known: &mut Known<'s>, area: &'s Area) -> Option<Next<'s>> {
    let is_visitor = !known.is_beside && !known.is_copied && !known.is_page && known.rare.within.is_none();
    let drive = area.settings.drive.as_ref().filter(|_| is_visitor && area.answer == Answer::Files)?;
    let method = dav::method(known.method())?;
    if method != dav::Method::Options && !drive.takes(known.method()) {
        exchange::drive::tell_methods(known);
        return Some(Next::Refuse(405));
    }
    if is_kept_back(known.path()) {
        why::because(known, why::Kind::File, None, "The name belongs to jetgate or begins with .ht, and such files are never open.");
        return Some(Next::Refuse(403));
    }
    Some(Next::Drive(drive, method))
}

fn by<'s>(known: &mut Known<'s>, answer: &'s Answer) -> Next<'s> {
    match answer {
        Answer::Files => {
            let Some(found) = lies_at(known, known.path()) else { return Next::Refuse(404) };
            match &found.what {
                What::File(_) => Next::File(found),
                What::Closed => {
                    let detail = "The user of jetgate may not read what lies there, or it is neither a file nor a folder.";
                    why::because(known, why::Kind::File, None, detail);
                    Next::Refuse(403)
                }
                What::Link => {
                    let detail = "A symbolic link leads there, and the line \"links\" does not allow it.";
                    why::because(known, why::Kind::File, None, detail);
                    Next::Refuse(403)
                }
                _ => {
                    let path = known.path().to_vec();
                    if let Some(next) = folder(known, path) {
                        return next;
                    }
                    if !known.area.settings.like_nginx {
                        return Next::Refuse(404);
                    }
                    why::because(known, why::Kind::File, None, "The folder has no index file, and nothing allows a list of it.");
                    Next::Refuse(403)
                }
            }
        }
        Answer::App(app) => {
            let Some(fcgi) = app.fcgi().filter(|fcgi| fcgi.is_checked || fcgi.split.is_some()) else {
                return reread(known, answer, false).unwrap_or(Next::Forward(app));
            };
            let (script, rest) = known.script();
            if !rest.is_empty()
                && let Some(next) = in_its_block(known, &script)
            {
                return next;
            }
            // Whoever looks for scripts that are not there does not keep the application busy.
            let is_there = || lies_at(known, &script).is_some_and(|entry| entry.file().is_some());
            let is_strange = || known.area.settings.guard == Guard::On && careless::is_uploaded(&script);
            if fcgi.is_checked && (!is_there() || is_strange()) {
                return Next::Refuse(404);
            }
            reread(known, answer, fcgi.is_checked && rest.is_empty()).unwrap_or(Next::Forward(app))
        }
        Answer::Respond(respond) => say(known, respond),
        Answer::Purge(what) => Next::Purge(what),
        Answer::Metrics { short } => numbers(known, *short),
        Answer::Nobody => Next::Refuse(404),
    }
}

/// Goes on in the block of a script if something follows its name in the path, as in `/login.php/x.css`. Its rules count as well then, and it
/// says who answers. nginx looks at the whole path only.
fn in_its_block<'s>(known: &mut Known<'s>, script: &[u8]) -> Option<Next<'s>> {
    if known.area.settings.like_nginx {
        return None;
    }
    let mut patterns: Vec<&Pattern> = Vec::new();
    let block = known.site.find_script(known.path(), script, |pattern| patterns.push(pattern))?;
    if block.number == known.area.block {
        // Conditions may be about the script as well.
        if mem::replace(&mut known.is_known_script, true) {
            return None;
        }
        return judge_at(known, script.to_vec(), None)
            .or_else(|| (!known.rare.rules.is_empty() || known.is_unsettled()).then(|| answer(known)));
    }
    known.turns += 1;
    if known.turns >= TURNS {
        return Some(Next::Refuse(500));
    }
    known.area = block;
    patterns.into_iter().for_each(|pattern| _ = known.fits(pattern, script, true));
    Some(entered(known).unwrap_or_else(|| answer(known)))
}

/// The numbers of the server are for its owner. Unless the configuration says who may read them, that is only somebody on this machine.
fn numbers<'s>(known: &Known<'s>, is_short: bool) -> Next<'s> {
    if !matches!(known.method(), b"GET" | b"HEAD") {
        return Next::Refuse(405);
    }
    let (settings, client) = (&known.area.settings, known.client.ip());
    let asks_who = settings.login.is_some()
        || settings.token.is_some()
        || settings.sign_in.is_some()
        || settings.ask.is_some()
        || settings.signed.as_ref().is_some_and(|rule| !rule.lets_pass);
    let is_known = || known.visitor.secure.as_ref().is_some_and(|secure| secure.identity.is_some());
    let has_certificate = matches!(known.site.tls.clients, Some((_, true))) && is_known();
    // nginx shows them to everybody, and what is translated from it does the same.
    let is_said = settings.like_nginx || settings.internal || asks_who || has_certificate || says(&settings.access, client) == Some(true);
    // Somebody behind another server on this machine is somewhere else.
    let is_sent_on = [&b"x-forwarded-for"[..], b"forwarded"].iter().any(|name| known.header(name).next().is_some());
    let is_unknown = is_sent_on && known.client == known.visitor.origin(settings.trust_front.as_ref());
    let is_here = !is_sent_on && (client.to_canonical().is_loopback() || client == known.visitor.server.ip());
    if is_said || is_here {
        return Next::Numbers(is_short);
    }
    let then = match is_unknown {
        // Whoever lets in the server in front lets in all that come through it.
        true => format!("You come through {client}. Say with \"trust\" that it may be believed, and with \"allow\" who may read them.\n"),
        false => format!("This line lets {client} read them too: allow {client}\n"),
    };
    Next::Say(403, "text/plain", format!("Only this machine may read the numbers of the server. {then}").into_bytes())
}

/// The first rule that fits an address, if there is one.
fn first(access: &Access, client: IpAddr) -> Option<&(bool, Option<Net>, Written)> {
    access.iter().find(|(_, net, _)| net.is_none_or(|net| net.holds(client)))
}

/// What that rule says.
pub fn says(access: &Access, client: IpAddr) -> Option<bool> {
    first(access, client).map(|&(allow, ..)| allow)
}

/// What lies at a path. Nothing if nobody may know.
fn lies_at(known: &Known, path: &[u8]) -> Option<Rc<Entry>> {
    if is_hidden(path, known.setup.ready(known.area).shows_hidden) || known.area.settings.drive.is_some() && is_kept_back(path) {
        return None;
    }
    let found = known.look(known.area, &known.file(path)?);
    (!matches!(found.what, What::Nothing)).then_some(found)
}

/// Names that begin with a dot are for the people who run the site, but for one.
fn is_hidden(path: &[u8], shows_hidden: bool) -> bool {
    let mut names = path.split(|&c| c == b'/').filter(|name| name.first() == Some(&b'.'));
    let is_known = |name: &[u8]| name != b".." && (shows_hidden || name == b".well-known");
    !names.all(is_known)
}

/// Names that a drive keeps to itself: those of files that are still being written, and of those with passwords.
pub fn is_kept_back(path: &[u8]) -> bool {
    path.split(|&c| c == b'/').any(|name| name.starts_with(drive::OWN) || name.starts_with(b".ht"))
}

/// A folder is answered with its index, or with a list of what is in it. Without a slash at the end of its path, links in it would lead
/// elsewhere.
fn folder<'s>(known: &mut Known<'s>, mut path: Vec<u8>) -> Option<Next<'s>> {
    let settings = &known.area.settings;
    let mut has_slash = path.last() == Some(&b'/');
    if !has_slash {
        path.push(b'/');
    }
    let found = index(known, &settings.index, &path);
    if found.is_none() {
        if settings.list == List::No {
            return None;
        }
        // The slash may come from the configuration, and a browser knows only what it has asked for.
        has_slash &= known.target().split(|&c| c == b'?').next().is_some_and(|asked| asked.ends_with(b"/"));
    }
    if !has_slash {
        let mut to = Vec::new();
        encode(&path, &mut to);
        if let Some(query) = known.query() {
            to.push(b'?');
            to.extend_from_slice(query);
        }
        return Some(Next::Move(301, to));
    }
    let Some((new, file)) = found else {
        let place = known.file(&path)?;
        return Some(Next::List(path, place));
    };
    // An absolute index is a path to follow even when it belongs to this block.
    if file.is_none() && known.turns == TURNS {
        return None;
    }
    if let Some(file) = file
        && known.site.find(&new).number == known.area.block
    {
        known.find_at(new);
        return Some(found_there(known, AtHand::File(file)));
    }
    known.go_to(new, None);
    Some(go(known))
}

/// The path of the page that stands for a folder, and its file if it is known already.
fn index(known: &Known, names: &[Text], folder: &[u8]) -> Option<(Vec<u8>, Option<Rc<Entry>>)> {
    names.iter().find_map(|name| {
        let name = known.filled(name);
        if name.first() == Some(&b'/') {
            return Some((name, None));
        }
        let path = [folder, &name].concat();
        let mut place = known.file(&path)?;
        // "file" says where the folder is, whatever the path. The page lies in it.
        if known.area.settings.root.as_ref().is_some_and(|root| root.is_file) {
            place.push(b'/');
            place.extend_from_slice(&name);
        }
        let found = known.look(known.area, &place);
        found.file().is_some().then_some((path, Some(found)))
    })
}

fn say<'s>(known: &mut Known<'s>, respond: &'s Respond) -> Next<'s> {
    let detail = match respond.status {
        401 | 403 | 410 | 413 | 429 if !known.is_page => "Whoever comes here gets this answer.",
        444 => "The connection is closed without an answer.",
        _ => "",
    };
    if !detail.is_empty() {
        why::because(known, why::Kind::Fixed, Some(respond.at.0), detail);
    }
    // Only who runs the site decides that a text is a page. What a visitor has sent may be in it.
    let is_page =
        respond.text.as_ref().is_some_and(|text| matches!(text.0.first(), Some(Piece::Fixed(text)) if text.trim_start().starts_with('<')));
    let kind = if is_page { "text/html; charset=utf-8" } else { "text/plain; charset=utf-8" };
    match (respond.status, &respond.text) {
        (444, _) => Next::Drop,
        (status @ (301 | 302 | 303 | 307 | 308), to) => {
            let mut address = to.as_ref().map(|to| known.address(to)).unwrap_or_default();
            known.stay_here(to.as_ref(), &mut address);
            Next::Move(status, address)
        }
        (status @ 300.., None) => Next::Refuse(status),
        (status, text) => {
            let keep_status = status == 200 && known.is_page && !known.area.settings.like_nginx;
            let status = if keep_status { known.page_status.unwrap_or(status) } else { status };
            Next::Say(status, kind, text.as_ref().map(|text| known.filled(text)).unwrap_or_default())
        }
    }
}

/// Goes on with a path, or with a block, that an application has named.
pub fn inside<'s>(known: &mut Known<'s>, to: &[u8]) -> Next<'s> {
    known.is_led = true;
    if to.first() == Some(&b'@') {
        return set_out_for(known, &String::from_utf8_lossy(to));
    }
    let end = to.iter().position(|&c| c == b'?').unwrap_or(to.len());
    // It comes as it would in a link, so it may have signs in it that stand for others.
    let Some(path) = clean(&to[..end]).filter(|_| to.first() == Some(&b'/')) else { return Next::Refuse(404) };
    let path = path.unwrap_or_else(|| to[..end].to_vec());
    known.go_to(path, Some(to.get(end + 1..).unwrap_or_default().to_vec()));
    set_out(known)
}

/// Lets a request set out for a block that the configuration or an application has called by its name.
fn set_out_for<'s>(known: &mut Known<'s>, name: &str) -> Next<'s> {
    known.set_out(Aim::Block(name.to_owned()));
    named(known, name)
}

/// Whether there is a page for this error.
pub fn has_page(settings: &Settings, status: u16) -> bool {
    settings.errors.iter().any(|page| page.statuses.contains(&status))
}

/// What is answered instead of a plain error. Nothing if there is no page for it, or if the page itself has failed.
pub fn page<'s>(known: &mut Known<'s>, status: u16) -> Option<Next<'s>> {
    if known.is_page {
        return None;
    }
    // What was still to be asked is settled.
    known.pending = None;
    if let Some(rare) = known.rare.there() {
        (rare.behind, rare.at_hand) = (None, None);
        rare.rules.clear();
        rare.site_cases.clear();
    }
    (known.is_page, known.status) = (true, status);
    if known.is_beside {
        // Only the number counts.
        return None;
    }
    let settings = &known.area.settings;
    let Some(page) = settings.errors.iter().find(|page| page.statuses.contains(&status)) else {
        // A folder may have a page of its own for it, as `404.html`.
        let path = format!("/{status}.html");
        let file = [known.area, known.site.area.in_case(known.site_case)].into_iter().find_map(|area| {
            let found = known.look(area, &known.inside(area, path.as_bytes())?);
            found.file().is_some().then_some(found)
        })?;
        known.page_status = Some(status);
        known.find_at(path.into_bytes());
        return Some(Next::File(file));
    };
    let to = known.filled(&page.to);
    known.page_status = match page.status {
        None => Some(status),
        Some(NewStatus::Is(status)) => Some(status),
        Some(NewStatus::OfThePage) => None,
    };
    let aim = match to.first() {
        Some(b'@') => None,
        Some(b'/') => Some(known.way(&page.to, None, false)),
        _ => {
            let status = known.page_status.take().filter(|status| matches!(status, 301 | 303 | 307 | 308)).unwrap_or(302);
            let mut address = known.address(&page.to);
            known.stay_here(Some(&page.to), &mut address);
            return Some(Next::Move(status, address));
        }
    };
    known.is_fixed_page = page.to.values().all(|value| *value == Value::Status);
    // With nginx, a page only gets the query that its line names.
    let no_query = known.area.settings.like_nginx.then(Vec::new);
    let query = known.query.clone();
    known.is_led = true;
    let walk = |known: &mut Known<'s>| {
        known.turns = 0;
        let Some((path, own_query)) = &aim else { return set_out_for(known, &String::from_utf8_lossy(&to)) };
        known.gets = true;
        known.query.clone_from(&query);
        known.go_to(path.clone(), own_query.clone().or_else(|| no_query.clone()));
        set_out(known)
    };
    let doors = doors(settings);
    if doors != known.rare.failed {
        known.rare.own().failed = doors;
    }
    // Whoever was refused gets the page without being judged for that path again.
    if known.is_reread {
        known.left.clear();
    } else if aim.is_some() {
        known.leave();
    }
    // Some errors come before anybody was asked for anything. Everybody gets a text or a file for them that the line itself names, but nothing
    // that depends on what they have sent: for that the rules count.
    known.is_lenient = known.rare.failed.iter().zip(&known.rare.judged).any(|(door, judged)| door.is_some() && door != judged);
    let next = walk(known);
    let is_harmless = match &next {
        Next::Say(..) | Next::Move(..) | Next::Refuse(_) | Next::Drop => true,
        Next::File(_) => aim.is_some() && known.is_fixed_page,
        _ => false,
    };
    if known.is_let_in && !is_harmless {
        (known.is_lenient, known.is_let_in) = (false, false);
        return Some(walk(known));
    }
    Some(next)
}

/// The type of what is sent, from the end of its name.
fn kind<'s>(settings: &'s Settings, path: &[u8]) -> Option<&'s str> {
    let name = path.rsplit(|&c| c == b'/').next()?;
    let end = &name[name.iter().rposition(|&c| c == b'.')? + 1..];
    let end = std::str::from_utf8(end).ok()?;
    settings.types.get(end).or_else(|| settings.types.get(&end.to_ascii_lowercase()))
}

/// The type of a file, by the end of its name.
pub fn kind_of<'s>(settings: &'s Settings, path: &[u8]) -> &'s str {
    kind(settings, path).unwrap_or(&settings.type_of_others)
}

/// Whether the types of such texts say how they are written.
pub fn has_charset(kind: &[u8]) -> bool {
    let kind = types::bare(kind).to_ascii_lowercase();
    matches!(&kind[..], b"application/javascript" | b"application/rss+xml") || kind.starts_with(b"text/") && kind != b"text/event-stream"
}

/// The same with another type for what has no name that says it.
pub fn kind_or<'s>(settings: &'s Settings, path: &[u8], other: &'s str) -> &'s str {
    let kind = kind_of(settings, path);
    if kind == "application/octet-stream" && !other.is_empty() { other } else { kind }
}

/// Writes the type of what is sent, with its alphabet if it is a text.
pub fn write_kind(known: &Known, status: u16, other: &str, out: &mut Vec<u8>) {
    let before = out.len();
    out.extend_from_slice(b"content-type: ");
    let start = out.len();
    write_kind_value(&known.area.settings, known.path(), other, out);
    // Compare the whole value, including any charset, with a line added by the site.
    if known.setup.ready(known.area).dropped_for_own.takes(b"content-type", &out[start..], exchange::is_good(status)) {
        out.truncate(before);
    } else {
        out.extend_from_slice(b"\r\n");
    }
}

/// The same value for a file in a response and in a WebDAV listing.
pub fn write_kind_value(settings: &Settings, path: &[u8], other: &str, out: &mut Vec<u8>) {
    let kind = kind_or(settings, path, other).as_bytes();
    let start = out.len();
    out.extend_from_slice(kind);
    let Some(charset) = settings.charset.as_ref().filter(|_| has_charset(kind)) else { return };
    match exchange::charset::stated(kind) {
        None => [b"; charset=", charset.as_bytes()].iter().for_each(|part| out.extend_from_slice(part)),
        // A file with an unknown encoding stays as it is unless the configuration overrides it.
        Some(place)
            if settings
                .recode
                .as_ref()
                .is_some_and(|r| r.is_always || encoding_rs::Encoding::for_label_no_replacement(&kind[place.clone()]).is_some()) =>
        {
            out.truncate(start + place.start);
            out.extend_from_slice(charset.as_bytes());
            out.extend_from_slice(&kind[place.end..]);
        }
        Some(_) => {}
    }
}
