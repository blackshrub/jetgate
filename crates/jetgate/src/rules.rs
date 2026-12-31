//! The thread that looks after the OWASP rules of the server: it fetches new ones, ends their trial, and does what `jetgate rules` wants.
use crate::{
    certificates::{Running, roots, state},
    clock,
    control::Call,
    exchange::DISAGREED,
    faults,
    keeper::how_long,
    say,
    setup::Live,
};
use certificates::{Client, Control};
pub use rules::update::Wish;
use rules::{
    Source, Version,
    state::{State, in_program},
    update::{Now, Updates, first_wait},
};
use std::{
    mem, path,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Sender},
    },
    thread,
    time::{Duration, Instant},
};

/// With this signal the server hears that other rules are to be used from now on.
pub const NEWS: i32 = libc::SIGURG;
/// The reason why there is nothing to show and nothing to do.
pub const UNUSED: &str = "No site of this server uses the OWASP rules that come with jetgate.";
/// So often it looks whether something is due.
const PAUSE: Duration = Duration::from_secs(10 * 60);
/// So long somebody waits for the answer to a command at most.
const LONGEST: Duration = Duration::from_secs(60);

type Answer = Result<String, String>;
type Replies = Vec<(Sender<Answer>, Answer)>;

/// What commands want from the thread, because nobody else writes to its folder.
static WISHES: Mutex<Vec<(Wish, Sender<Answer>)>> = Mutex::new(Vec::new());
/// The thread has other rules for the server.
static IS_NEW: AtomicBool = AtomicBool::new(false);
/// The answers to them. They speak of rules that the server may have to load first.
static PENDING: Mutex<Replies> = Mutex::new(Vec::new());

fn all<T>(list: &Mutex<Vec<T>>) -> MutexGuard<'_, Vec<T>> {
    list.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Starts the thread, if a site uses these rules. The one from `before` has to end first, because both write to the same folder.
pub fn start(live: &Live, before: Option<Running>) -> Option<Running> {
    /// When the server has started, and after how many seconds it may ask for new rules.
    static START: OnceLock<(Instant, u64)> = OnceLock::new();
    before.iter().for_each(Running::stop);
    let &(started, wait) = START.get_or_init(|| (Instant::now(), first_wait()));
    let loaded = live.owasp.clone()?;
    // Then nobody is asked, but a trial that has begun still comes to its end, and commands are heard.
    let is_off = live.config.keeps_rules;
    let control = Arc::<Control>::default();
    let warn = |why| {
        if !is_off {
            say::warning!("New OWASP rules cannot be fetched. {why}");
        }
    };
    let client = Client::new(&roots(), control.clone()).map_err(warn).ok()?;
    let folder = state().join("rules");
    let folder = path::absolute(&folder).unwrap_or(folder);
    let wait = if is_off { u64::MAX } else { wait };
    let mut updates = Updates { loaded, folder, source: Source::default(), client, wait, quiet: 0 };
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
                    let answer = updates.obey(wish, now, &mut |_| ());
                    replies.push((sender, answer));
                }
                let is_new = updates.look(now, DISAGREED.swap(0, Ordering::Relaxed), &mut |text| say::info!("{text}"));
                if is_new {
                    all(&PENDING).extend(replies);
                    IS_NEW.store(true, Ordering::Relaxed);
                    // SAFETY: the server waits for this signal, and whoever does not know it ignores it.
                    unsafe { libc::kill(libc::getpid(), NEWS) };
                } else {
                    reply(replies, Ok(()));
                }
                // It is still this thread after an hour only if something was in the way.
                pause = if is_new { 6 * PAUSE } else { PAUSE };
            }
        };
        faults::again(work, |pause| _ = own.wait(pause));
    });
    Some(Running { control, thread })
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

/// What there is to say about the OWASP rules of a server.
pub struct Told {
    pub state: State,
    /// The ones with the last word, if they are not those in the program.
    pub used: Option<Version>,
    /// The ones on trial, and until when at the latest.
    pub trial: Option<(Version, u64)>,
    /// So many requests they alone would have refused.
    pub alone: u64,
}

impl Told {
    /// How it is now, if a site uses these rules.
    pub fn now(live: &Live) -> Option<Result<Self, String>> {
        let loaded = live.owasp.as_ref()?;
        // A command can have changed the files without the workers being able to use them.
        let active = &loaded.state;
        Some(loaded.known(&state().join("rules")).map(|state| {
            let trial = active.used.zip(active.trial_until());
            // On trial, the rules before have the last word.
            let used = if trial.is_some() { active.before } else { active.used };
            let alone = if trial.is_some() { state.disagreements + DISAGREED.load(Ordering::Relaxed) } else { 0 };
            Self { state, used, trial, alone }
        }))
    }
}

/// Says which OWASP rules are in use, which ones are on trial, and whether newer ones are asked for.
pub fn list(live: &Live, is_json: bool) -> Answer {
    let Some(told) = Told::now(live) else {
        return if is_json { Ok("null\n".to_owned()) } else { Err(format!("{UNUSED}\n")) };
    };
    let Told { state, used, trial, alone } = told.map_err(|why| why + "\n")?;
    let has_failed = state.said.is_some();
    if is_json {
        let (none, quoted) = (|| "null".to_owned(), |version: Version| format!("\"{version}\""));
        let trial = trial.map_or_else(none, |(version, until)| {
            format!("{{\"version\":{},\"until\":{until},\"disagreements\":{alone}}}", quoted(version))
        });
        let refused: Vec<_> = state.refused.iter().copied().map(quoted).collect();
        return Ok(format!(
            "{{\"used\":{},\"from\":\"{}\",\"trial\":{trial},\"refused\":[{}],\"asked\":{},\"failed\":{has_failed},\"asks\":{}}}\n",
            used.or_else(in_program).map_or_else(none, quoted),
            if used.is_some() { "github.com" } else { "program" },
            refused.join(","),
            state.asked.map_or_else(none, |asked| asked.to_string()),
            !live.config.keeps_rules && !state.is_off,
        ));
    }
    let mut text = match (used, in_program()) {
        (Some(version), _) => format!("In use:     {version}, from github.com\n"),
        (None, Some(version)) => format!("In use:     {version}, which came with jetgate\n"),
        (None, None) => "In use:     the version that came with jetgate\n".to_owned(),
    };
    if let Some((version, until)) = trial {
        let alone = match alone {
            0 => "So far it agrees with the rules in use on every request.".to_owned(),
            1 => "It alone would have refused 1 request.".to_owned(),
            _ => format!("It alone would have refused {alone} requests."),
        };
        text += &format!("On trial:   {version}, from github.com, until {} at the latest. {alone}\n", clock::date(until));
    }
    if !state.refused.is_empty() {
        let refused: Vec<_> = state.refused.iter().map(Version::to_string).collect();
        text += &format!("Not taken:  {}\n", refused.join(", "));
    }
    text += match (live.config.keeps_rules, state.is_off) {
        (true, _) => "Newer ones: not asked for, because of \"rules update off\" in the configuration\n",
        (_, true) => "Newer ones: not asked for, because of \"jetgate rules off\"\n",
        _ => "Newer ones: asked for once a day\n",
    };
    let since = |asked| Duration::from_secs((clock::since_1970() / 1000).saturating_sub(asked));
    let end = if has_failed { " ago, without an answer that can be used. The log says why." } else { " ago" };
    let asked = state.asked.map_or("not yet".to_owned(), |asked| how_long(since(asked)) + end);
    Ok(text + &format!("Last asked: {asked}\n"))
}
