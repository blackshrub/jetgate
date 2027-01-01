//! Names the rules of an ending or a pattern that a block for a folder keeps from its paths: `*.sec deny all` says nothing about `/dl/a.sec`
//! if there is a block `/dl/*`.
use crate::{
    model::{Answer, Area, Branch, Config, Settings, Step},
    pattern::Pattern,
    tree::Problem,
};

/// So many folders are named in one sentence.
const MOST_NAMED: usize = 3;

pub fn notes(config: &Config) -> Vec<Problem> {
    let mut notes = Vec::new();
    // nginx looks at its patterns first.
    config.sites.iter().filter(|site| !site.area.settings.like_nginx).for_each(|site| look(&site.area, &mut notes));
    notes
}

fn look(area: &Area, notes: &mut Vec<Problem>) {
    for (pattern, number) in &area.patterns {
        let block = &area.below[*number];
        if !keeps_out(block, area) || notes.iter().any(|note| note.at == block.at) {
            continue;
        }
        let is_passed = |start: &[u8], folder: &Area| {
            let has_own = folder.patterns.iter().any(|(own, _)| own.text() == pattern.text());
            may_meet(pattern, start) && !has_own && !shuts(folder) && keeps_out(block, folder)
        };
        let folders: Vec<_> = area.starts.iter().map(|(start, number, _)| (start, &area.below[*number])).collect();
        let mut folders: Vec<_> = folders.into_iter().filter(|(start, folder)| is_passed(start, folder)).collect();
        folders.sort_by_key(|(_, folder)| (folder.at.file, folder.at.line));
        let Some((_, first)) = folders.first() else { continue };
        let names: Vec<_> = folders.iter().take(MOST_NAMED).map(|(start, _)| format!("{}*", String::from_utf8_lossy(start))).collect();
        let more = if folders.len() > MOST_NAMED { " and others" } else { "" };
        let text = format!(
            "this rule does not apply to paths of the block {}{more}, because a block for the start of a path comes before an ending or a \
             pattern. If it is to apply there too, repeat the line inside that block: {} {{ ... }}",
            names.join(", "),
            names[0]
        );
        notes.push(Problem::note(block.at, text).see(first.at));
    }
    area.below.iter().for_each(|below| look(below, notes));
}

/// Whether a block keeps somebody out whom the other one lets in, always or while a condition of its own is met.
fn keeps_out(block: &Area, other: &Area) -> bool {
    closes(block, other) || closes_if(block, &block.steps, 0, other)
}

/// The same for conditions, which stand in the case with this number. One that the other block has too, and that closes there as well, says
/// nothing new.
fn closes_if(block: &Area, steps: &[Step], case: usize, other: &Area) -> bool {
    let shuts = |area: &Area, case: usize, branch: &Branch| {
        branch.case.is_some() && closes(area.in_case(case), other)
            || branch.steps.iter().any(|step| matches!(step.inner(), Step::Respond(said) if said.status >= 400))
    };
    branches(steps).any(|branch| {
        let inner = case + branch.case.unwrap_or(0);
        let is_same = |own: &Branch| own.test == branch.test && shuts(other, own.case.unwrap_or(0), own);
        shuts(block, inner, branch) && !branches(&other.steps).any(is_same) || closes_if(block, &branch.steps, inner, other)
    })
}

fn branches(steps: &[Step]) -> impl Iterator<Item = &Branch> {
    steps.iter().filter_map(|step| if let Step::If(branches) = step.inner() { Some(branches) } else { None }).flatten()
}

/// Whether a block keeps somebody out whom the other one lets in.
fn closes(block: &Area, other: &Area) -> bool {
    let (one, two): (&Settings, &Settings) = (&block.settings, &other.settings);
    let refuses = |area: &Area| matches!(&area.answer, Answer::Respond(respond) if respond.status >= 400);
    one.login.is_some() && one.login != two.login
        || one.sign_in.is_some() && one.sign_in != two.sign_in
        || one.token.is_some() && one.token != two.token
        || one.signed.is_some() && one.signed != two.signed
        || one.ask.is_some() && one.ask != two.ask
        || one.internal && !two.internal
        || one.access != two.access && one.access.iter().any(|(allow, ..)| !allow)
        || refuses(block) && !refuses(other)
}

/// Whether nobody gets anything of the site's files or applications in this block.
fn shuts(area: &Area) -> bool {
    let settings = &area.settings;
    let is_for_nobody = settings.access.first().is_some_and(|(allow, net, _)| !allow && net.is_none());
    settings.internal || is_for_nobody && !settings.any || matches!(area.answer, Answer::Respond(_) | Answer::Metrics { .. })
}

/// Whether a pattern may match a path that begins like this. It says no only if the pattern itself names another beginning.
fn may_meet(pattern: &Pattern, start: &[u8]) -> bool {
    let text = pattern.text();
    let Some(rest) = text.trim_start_matches("(?i)").strip_prefix('^').filter(|rest| !rest.contains('|')) else { return true };
    let mut own = Vec::new();
    let mut signs = rest.bytes().peekable();
    while let Some(sign) = signs.next() {
        let sign = match sign {
            b'\\' if signs.peek().is_some_and(u8::is_ascii_punctuation) => signs.next().expect("peek has shown it"),
            b'\\' | b'.' | b'[' | b'(' | b')' | b'$' | b'^' => break,
            b'*' | b'?' | b'{' => {
                own.pop();
                break;
            }
            b'+' => break,
            sign => sign,
        };
        own.push(sign);
    }
    own.iter().zip(start).all(|(one, other)| one.eq_ignore_ascii_case(other))
}
