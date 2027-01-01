//! The thread that looks after the rules of the server, those of the engine and those of OWASP: it fetches new ones, ends their trial, and does
//! what `jetgate rules` wants.
use crate::{
    certificates::{Running, roots, state},
    clock,
    control::Call,
    faults,
    keeper::how_long,
    say,
    setup::Live,
};
use certificates::{Client, Control};
pub use rules::update::Wish;
use rules::{
    Set, Source, Version,
    state::State,
    update::{Loaded, Now, Updates, first_wait},
};
use std::{
    mem, path,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Sender},
    },
    thread,
    time::{Duration, Instant},
};

/// With this signal the server hears that other rules are to be used from now on.
pub const NEWS: i32 = libc::SIGURG;
/// The reason why there is nothing to show and nothing to do.
pub const UNUSED: &str = "No site of this server uses the engine rules or the OWASP rules, so there is nothing to renew. The line \"rules on\" in the \
    configuration protects a site.";
/// So often it looks whether something is due.
const PAUSE: Duration = Duration::from_secs(5 * 60);
/// So long somebody waits for the answer to a command at most.
const LONGEST: Duration = Duration::from_secs(60);

type Answer = Result<String, String>;
type Replies = Vec<(Sender<Answer>, Answer)>;

/// How many requests new rules on trial have refused that the rules before let pass, since the thread last looked.
static DISAGREED: [AtomicU64; Set::ALL.len()] = [const { AtomicU64::new(0) }; Set::ALL.len()];

/// What the thread knew last about each set, for those who may not read its files.
static LAST: Mutex<[Option<State>; Set::ALL.len()]> = Mutex::new([const { None }; Set::ALL.len()]);

/// New rules on trial have refused a request that the rules before let pass.
pub fn disagree(set: Set) {
    DISAGREED[set as usize].fetch_add(1, Ordering::Relaxed);
}

/// What commands want from the thread, because nobody else writes to its folder.
static WISHES: Mutex<Vec<(Wish, Sender<Answer>)>> = Mutex::new(Vec::new());
/// The thread has other rules for the server.
static IS_NEW: AtomicBool = AtomicBool::new(false);
/// The answers to them. They speak of rules that the server may have to load first.
static PENDING: Mutex<Replies> = Mutex::new(Vec::new());

fn all<T>(list: &Mutex<T>) -> MutexGuard<'_, T> {
    list.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Starts the thread, if a site uses these rules. The one from `before` has to end first, because both write to the same folder.
pub fn start(live: &Live, before: Option<Running>) -> Option<Running> {
    /// When the server has started, and after how many seconds it may ask for new rules.
    static START: OnceLock<(Instant, [u64; Set::ALL.len()])> = OnceLock::new();
    before.iter().for_each(Running::stop);
    let &(started, waits) = START.get_or_init(|| (Instant::now(), Set::ALL.map(first_wait)));
    if live.renewed.is_empty() {
        return None;
    }
    live.renewed.iter().for_each(|loaded| all(&LAST)[loaded.set as usize] = Some(loaded.state.clone()));
    // Then nobody is asked, but a trial that has begun still comes to its end, and commands are heard.
    let is_off = live.config.keeps_rules;
    let control = Arc::<Control>::default();
    let warn = |why| {
        if !is_off {
            say::warning!("New rules cannot be fetched. {why}");
        }
    };
    let each = live.renewed.iter().map(|loaded| {
        let (loaded, set) = (loaded.clone(), loaded.set);
        let folder = state().join(set.folder());
        let folder = path::absolute(&folder).unwrap_or(folder);
        let wait = if is_off { u64::MAX } else { waits[set as usize] };
        Ok(Updates {
            loaded,
            folder,
            source: Source::of(set),
            client: Client::new(&roots(), control.clone())?,
            wait,
            quiet: 0,
            usual: None,
        })
    });
    let mut each: Vec<_> = each.collect::<Result<_, String>>().map_err(warn).ok()?;
    let own = control.clone();
    let thread = thread::spawn(move || {
        // A server that runs only for a moment does nothing here.
        let mut pause = if before.is_none() { PAUSE } else { Duration::ZERO };
        before.into_iter().for_each(|before| _ = before.thread.join());
        let work = || {
            while !own.wait(pause) {
                let now = Now { since_1970: clock::since_1970() / 1000, since_start: started.elapsed().as_secs() };
                // The list is free while the thread works, so that the server never waits for it.
                let wishes = mem::take(&mut *all(&WISHES));
                let mut replies = Vec::new();
                for (wish, sender) in wishes {
                    let answers = each.iter_mut().map(|updates| updates.obey(wish, now, &mut |_| ())).collect();
                    replies.push((sender, joined(answers)));
                }
                let is_new = each.iter_mut().fold(false, |is_new, updates| {
                    let refused = DISAGREED[updates.loaded.set as usize].swap(0, Ordering::Relaxed);
                    let has_changed = updates.look(now, refused, &mut |text| say::info!("{text}"));
                    if let Ok(state) = updates.loaded.known(&updates.folder) {
                        all(&LAST)[updates.loaded.set as usize] = Some(state);
                    }
                    has_changed || is_new
                });
                if is_new {
                    all(&PENDING).extend(replies);
                    IS_NEW.store(true, Ordering::Relaxed);
                    // SAFETY: the server waits for this signal, and whoever does not know it ignores it.
                    unsafe { libc::kill(libc::getpid(), NEWS) };
                } else {
                    reply(replies, Ok(()));
                }
                // It is still this thread after an hour only if something was in the way.
                pause = if is_new { 12 * PAUSE } else { PAUSE };
            }
        };
        faults::again(work, |pause| _ = own.wait(pause));
    });
    Some(Running { control, thread })
}

/// What both sets of rules answer. The command has done something if one of them has.
fn joined(answers: Vec<Answer>) -> Answer {
    let is_done = answers.iter().any(Result::is_ok);
    let text = answers.into_iter().map(|answer| answer.unwrap_or_else(|why| why)).collect::<Vec<_>>().join("\n");
    if is_done { Ok(text) } else { Err(text) }
}

/// Has the thread do what a command wants. Somebody else waits for the answer, because the project may take its time.
pub fn wish(running: &Running, wish: Wish, call: Call) {
    let (sender, answer) = mpsc::channel();
    all(&WISHES).push((wish, sender));
    running.control.wake();
    thread::spawn(move || {
        let late = "This takes longer than a minute and goes on. See what comes of it with: jetgate rules\n";
        call.answer(&answer.recv_timeout(LONGEST).unwrap_or_else(|_| Err(late.to_owned())));
    });
}

/// Whether somebody waits for rules that the server has to load.
pub fn has_news() -> bool {
    !all(&PENDING).is_empty() || IS_NEW.swap(false, Ordering::Relaxed)
}

/// Take only this batch before starting the next updater. Its first check can finish before the workers change rules.
pub fn apply(change: impl FnOnce() -> Result<(), String>) {
    IS_NEW.store(false, Ordering::Relaxed);
    let pending = mem::take(&mut *all(&PENDING));
    reply(pending, change());
}

fn reply(replies: Replies, changed: Result<(), String>) {
    for (sender, answer) in replies {
        if changed.is_ok() {
            let (Ok(text) | Err(text)) = &answer;
            say::info!("{text}");
        }
        let answer = answer.and_then(|text| changed.clone().map(|()| text));
        let _ = sender.send(answer.map(|text| text + "\n").map_err(|text| text + "\n"));
    }
}

#[test]
fn a_second_check_cannot_answer_for_a_change_in_progress() {
    let (sender, answer) = mpsc::channel();
    all(&PENDING).push((sender, Ok("back".to_owned())));
    apply(|| {
        apply(|| Ok(()));
        assert_eq!(answer.try_recv(), Err(mpsc::TryRecvError::Empty));
        Ok(())
    });
    assert_eq!(answer.try_recv().unwrap().unwrap(), "back\n");
}

/// What there is to say about one set of the rules of a server.
pub struct Told {
    pub set: Set,
    pub state: State,
    /// The ones with the last word, if they are not those in the program.
    pub used: Option<Version>,
    /// The ones on trial, and until when at the latest.
    pub trial: Option<(Version, u64)>,
    /// So many requests they alone would have refused.
    pub alone: u64,
}

impl Told {
    /// How it is now, for each set that a site uses. A command can have changed the files without the workers being able to use them.
    fn now(live: &Live) -> Result<Vec<Self>, String> {
        let each = live.renewed.iter().map(|loaded| Ok(Self::of(loaded, loaded.known(&state().join(loaded.set.folder()))?)));
        each.collect()
    }

    /// The same without a look at the files, for a thread that may not read them.
    pub fn last(live: &Live) -> Vec<Self> {
        let last = all(&LAST).clone();
        live.renewed.iter().map(|loaded| Self::of(loaded, last[loaded.set as usize].clone().unwrap_or_default())).collect()
    }

    fn of(loaded: &Loaded, state: State) -> Self {
        let (active, set) = (&loaded.state, loaded.set);
        let trial = active.used.zip(active.trial_until());
        // On trial, the rules before have the last word.
        let used = if trial.is_some() { active.before } else { active.used };
        let new = DISAGREED[set as usize].load(Ordering::Relaxed);
        let alone = if trial.is_some() { state.disagreements + new } else { 0 };
        Self { set, state, used, trial, alone }
    }

    /// For scripts, without the brackets around it.
    fn json(&self, asks: bool) -> String {
        let (none, quoted) = (|| "null".to_owned(), |version: Version| format!("\"{version}\""));
        let Self { set, state, used, trial, alone } = self;
        let trial = trial.map_or_else(none, |(version, until)| {
            format!("{{\"version\":{},\"until\":{until},\"disagreements\":{alone}}}", quoted(version))
        });
        let refused: Vec<_> = state.refused.iter().copied().map(quoted).collect();
        format!(
            "\"set\":\"{}\",\"used\":{},\"from\":\"{}\",\"trial\":{trial},\"refused\":[{}],\"asked\":{},\"failed\":{},\"asks\":{}",
            set.word(),
            used.or_else(|| set.in_program()).map_or_else(none, quoted),
            if used.is_some() { set.host() } else { "program" },
            refused.join(","),
            state.asked.map_or_else(none, |asked| asked.to_string()),
            state.said.is_some(),
            asks && !state.is_off,
        )
    }

    /// For people.
    fn text(&self, asks: bool) -> String {
        let Self { set, state, used, trial, alone } = self;
        let (name, host) = (set.name(), set.host());
        let mut text = match (used, set.in_program()) {
            (Some(version), _) => format!("In use:     {name} {version}, from {host}\n"),
            (None, Some(version)) => format!("In use:     {name} {version}, which came with jetgate\n"),
            (None, None) => format!("In use:     the {name} that came with jetgate\n"),
        };
        if let Some((version, until)) = trial {
            let alone = match alone {
                0 => "So far it agrees with the rules in use on every request.".to_owned(),
                1 => "It alone would have refused 1 request.".to_owned(),
                _ => format!("It alone would have refused {alone} requests."),
            };
            text += &format!("On trial:   {version}, from {host}, until {} at the latest. {alone}\n", clock::date(*until));
        }
        if !state.refused.is_empty() {
            let refused: Vec<_> = state.refused.iter().map(Version::to_string).collect();
            text += &format!("Not taken:  {}\n", refused.join(", "));
        }
        text += match (asks, state.is_off, set) {
            (false, ..) => "Newer ones: not asked for, because of \"rules update off\" in the configuration\n",
            (_, true, _) => "Newer ones: not asked for, because of \"jetgate rules off\"\n",
            (.., Set::Owasp) => "Newer ones: asked for once a day\n",
            (.., Set::Engine) => "Newer ones: asked for every 15 minutes\n",
        };
        let since = |asked| Duration::from_secs((clock::since_1970() / 1000).saturating_sub(asked));
        let end = if state.said.is_some() { " ago, without an answer that can be used. The log says why." } else { " ago" };
        let asked = state.asked.map_or("not yet".to_owned(), |asked| how_long(since(asked)) + end);
        text + &format!("Last asked: {asked}\n")
    }
}

/// Says which rules are in use, which ones are on trial, and whether newer ones are asked for.
pub fn list(live: &Live, is_json: bool) -> Answer {
    let (all, asks) = (Told::now(live).map_err(|why| why + "\n")?, !live.config.keeps_rules);
    if !is_json {
        let texts: Vec<_> = all.iter().map(|told| told.text(asks)).collect();
        return if texts.is_empty() { Err(format!("{UNUSED}\n")) } else { Ok(texts.join("\n")) };
    }
    // The OWASP rules come first, as in version 1.0, which had no others.
    Ok(match &all[..] {
        [] => "null\n".to_owned(),
        [told] => format!("{{{}}}\n", told.json(asks)),
        [first, others @ ..] => {
            let others: String = others.iter().map(|told| format!(",\"{}\":{{{}}}", told.set.word(), told.json(asks))).collect();
            format!("{{{}{others}}}\n", first.json(asks))
        }
    })
}
