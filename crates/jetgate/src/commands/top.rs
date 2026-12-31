//! What `jetgate top` shows: whether all is well, and what each site does at this moment.
use super::{Asked, Server, fail, tell, why};
use crate::{clock, guide::screen::Screen, numbers::STEPS};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt::Write as _,
    thread,
    time::{Duration, Instant},
};
use tokens::json::quote;

/// Between two pictures.
const EVERY: Duration = Duration::from_secs(1);
/// The first picture does not wait that long.
const FIRST: Duration = Duration::from_millis(500);
/// The numbers of a picture are from this time, so that a quiet site has some as well.
const WINDOW: Duration = Duration::from_secs(10);
/// How wide a picture is that no terminal shows.
const WIDE: usize = 100;
/// So many refusals stand below the sites, none of them older than a day.
const REFUSALS: usize = 3;
const DAY: u64 = 86_400_000;

/// What the server has counted for a site since it began to count.
#[derive(Default)]
struct Site {
    busy: u64,
    answers: u64,
    failed: u64,
    refused: u64,
    sent: u64,
    /// In billionths of a second.
    time: u128,
    steps: Vec<u64>,
}

struct Application {
    address: String,
    state: String,
    why: String,
}

/// What the server has said at one moment.
struct Sample {
    at: Instant,
    connections: u64,
    is_accepted: bool,
    /// The names of certificates with a trouble, and what it is.
    certificates: Vec<(String, &'static str)>,
    applications: Vec<Application>,
    sites: BTreeMap<String, Site>,
    /// The last refusals, as `jetgate why` gets them.
    refusals: String,
}

/// What has happened at a site between two moments.
struct Row<'s> {
    name: &'s str,
    busy: u64,
    answers: u64,
    failed: u64,
    refused: u64,
    /// For each second.
    rate: f64,
    sent: f64,
    /// In thousandths of a second. Nothing without an answer.
    average: Option<f64>,
    /// 95 of 100 answers took no longer. Infinite if that is more than the longest step.
    most: Option<f64>,
}

struct Picture<'s> {
    now: &'s Sample,
    seconds: f64,
    troubles: Vec<String>,
    rows: Vec<Row<'s>>,
}

pub fn top(asked: &mut Asked) -> bool {
    let server = asked.server("top");
    let screen = Screen::open();
    if asked.json || asked.once || !screen.can_watch() {
        let look = || Sample::of(&server).unwrap_or_else(|e| fail(e.trim_end()));
        let before = look();
        thread::sleep(EVERY);
        let now = look();
        let picture = Picture::new(&before, &now);
        let width = if screen.can_watch() { screen.size().0 } else { WIDE };
        tell(&if asked.json { picture.json() } else { picture.lines(&screen, width, usize::MAX, false).join("\n") + "\n" });
        return picture.troubles.is_empty();
    }
    let mut samples = VecDeque::new();
    let end = screen.watch(EVERY, |is_due, (width, height)| {
        if samples.is_empty() {
            samples.push_back(Sample::of(&server)?);
            thread::sleep(FIRST);
        }
        if is_due {
            samples.push_back(Sample::of(&server)?);
        }
        while samples.len() > 2 && samples[1].at.elapsed() >= WINDOW {
            samples.pop_front();
        }
        Ok::<_, String>(Picture::new(&samples[0], &samples[samples.len() - 1]).lines(&screen, width, height, true))
    });
    end.unwrap_or_else(|e| fail(e.trim_end()));
    true
}

impl Sample {
    fn of(server: &Server) -> Result<Self, String> {
        let text = server.ask("top").map_err(|e| format!("The server has ended or does not answer: {e}"))??;
        let at = Instant::now();
        // Without its refusals, the rest is still worth a look.
        let refusals = server.ask("why").ok().and_then(Result::ok).map(|text| why::plain(&text)).unwrap_or_default();
        let mut new = Self {
            at,
            connections: 0,
            is_accepted: true,
            certificates: Vec::new(),
            applications: Vec::new(),
            sites: BTreeMap::new(),
            refusals,
        };
        for line in text.lines() {
            let parts: Vec<&str> = line.splitn(9, ' ').collect();
            let number = |at: usize| parts.get(at).and_then(|part| part.parse::<u64>().ok()).unwrap_or(0);
            match parts[..] {
                ["connections", _] => new.connections = number(1),
                ["accepted", is_accepted] => new.is_accepted = is_accepted == "1",
                ["certificate", what, ..] => {
                    let what = if what == "expired" { "has expired" } else { "has a problem" };
                    new.certificates.push((parts[2..].join(" "), what));
                }
                ["application", state, address, ..] => {
                    new.applications.push(Application { address: address.to_owned(), state: state.to_owned(), why: parts[3..].join(" ") });
                }
                ["site", .., steps, name] if parts.len() == 9 => {
                    let steps = steps.split(',').filter_map(|step| step.parse().ok()).collect();
                    let (busy, answers, failed) = (number(1), number(2), number(3));
                    let site =
                        Site { busy, answers, failed, refused: number(4), sent: number(5), time: parts[6].parse().unwrap_or(0), steps };
                    new.sites.insert(name.to_owned(), site);
                }
                _ => {}
            }
        }
        Ok(new)
    }
}

impl<'s> Row<'s> {
    fn new(name: &'s str, before: &Site, now: &Site, seconds: f64) -> Self {
        // A site removed and added again starts all of its counters at zero. Busy is a gauge.
        let reset = now.answers < before.answers
            || now.failed < before.failed
            || now.refused < before.refused
            || now.sent < before.sent
            || now.time < before.time
            || now.steps.iter().zip(&before.steps).any(|(new, old)| new < old);
        let empty = Site::default();
        let before = if reset { &empty } else { before };
        let more = |of: fn(&Site) -> u64| of(now).saturating_sub(of(before));
        let earlier = before.steps.iter().chain(std::iter::repeat(&0));
        let steps: Vec<u64> = now.steps.iter().zip(earlier).map(|(now, before)| now.saturating_sub(*before)).collect();
        let (timed, mut until_here) = (steps.iter().sum::<u64>(), 0);
        let is_enough = |step: &u64| {
            until_here += step;
            until_here >= timed - timed / 20
        };
        let most = steps.iter().position(is_enough).filter(|_| timed > 0);
        let answers = more(|site| site.answers);
        Self {
            name,
            busy: now.busy,
            answers,
            failed: more(|site| site.failed),
            refused: more(|site| site.refused),
            rate: answers as f64 / seconds,
            sent: more(|site| site.sent) as f64 / seconds,
            average: (timed > 0).then(|| now.time.saturating_sub(before.time) as f64 / timed as f64 / 1e6),
            most: most.map(|place| STEPS.get(place).map_or(f64::INFINITY, |&step| step as f64 / 1e6)),
        }
    }
}

impl<'s> Picture<'s> {
    fn new(before: &Sample, now: &'s Sample) -> Self {
        let seconds = (now.at - before.at).as_secs_f64().max(0.001);
        let nothing = Site::default();
        let row = |(name, site): (&'s String, _)| Row::new(name, before.sites.get(name).unwrap_or(&nothing), site, seconds);
        let mut rows: Vec<Row> = now.sites.iter().map(row).collect();
        rows.sort_by(|a, b| b.answers.cmp(&a.answers).then(b.busy.cmp(&a.busy)).then(a.name.cmp(b.name)));
        let mut troubles = Vec::new();
        for one in now.applications.iter().filter(|one| one.state == "out") {
            // The rest of it says what to do, and "jetgate apps" shows that as well.
            let why = one.why.split(". ").next().unwrap_or_default().trim_end_matches('.');
            troubles.push(format!(
                "The application {} is down{}{why}. See: jetgate apps",
                one.address,
                if why.is_empty() { "" } else { ": " }
            ));
        }
        for row in rows.iter().filter(|row| row.failed > 0) {
            troubles.push(format!("{} has failed to answer {} of {} requests.", row.name, row.failed, row.answers));
        }
        for (name, what) in &now.certificates {
            troubles.push(format!("The certificate of {name} {what}. See: jetgate certificates"));
        }
        if !now.is_accepted {
            troubles.push("The changed configuration has a mistake, and the one before is in use. See: jetgate check".to_owned());
        }
        Self { now, seconds, troubles, rows }
    }

    fn sum(&self, of: impl Fn(&Row) -> u64) -> u64 {
        self.rows.iter().map(of).sum()
    }

    fn refusals(&self) -> Vec<why::Refusal<'_>> {
        let since = clock::since_1970().saturating_sub(DAY);
        let mut all = why::refusals(&self.now.refusals);
        all.retain(|one| one.get("time").parse::<u64>().is_ok_and(|time| time >= since));
        all.sort_by_key(|one| std::cmp::Reverse(one.number()));
        all.truncate(REFUSALS);
        all
    }

    /// The lines of the picture, none of them wider than this. What is wrong comes first, and the sites get what is left of the height.
    fn lines(&self, screen: &Screen, width: usize, height: usize, is_moving: bool) -> Vec<String> {
        let mut lines = Vec::new();
        match self.troubles.len() {
            0 => lines.push(screen.strong(cut("All is well", width))),
            1 => lines.push(screen.alarm(cut("1 problem", width))),
            number => lines.push(screen.alarm(cut(&format!("{number} problems"), width))),
        }
        let room = (height / 3).max(1);
        lines.extend(self.troubles.iter().take(room).map(|trouble| cut(&format!("! {trouble}"), width)));
        if self.troubles.len() > room {
            lines.push(cut(&format!("! and {} more", self.troubles.len() - room), width));
        }
        lines.push(String::new());
        lines.extend(self.totals(width));

        let mut refusals = self.refusals();
        // On a low terminal three sites go before the refusals.
        refusals.truncate(height.saturating_sub(lines.len() + self.rows.len().min(3) + 7));
        let below = if refusals.is_empty() { 0 } else { refusals.len() + 2 } + 2 * usize::from(is_moving);
        // The empty line, the heads of the columns, and the line for those that do not fit.
        let room = height.saturating_sub(lines.len() + below + 3).max(1);
        lines.push(String::new());
        lines.extend(self.table(screen, width, room));
        if self.rows.len() > room {
            lines.push(screen.quiet(cut(&format!("and {} more sites with fewer requests", self.rows.len() - room), width)));
        }
        if !refusals.is_empty() {
            lines.push(String::new());
            lines.push(screen.bold(cut("Refused lately (more about one: jetgate why NUMBER)", width)));
        }
        for one in &refusals {
            let kind = if one.is_watched() { "watched" } else { one.get("kind") };
            let time = one.time();
            let (number, time) = (why::grouped(one.number()), &time[11..]);
            lines.push(cut(&format!("{number}  {time} UTC  {kind}  {}  {}", one.get("client"), one.get("request")), width));
        }
        if is_moving {
            lines.push(String::new());
            lines.push(screen.quiet(cut("q ends this", width)));
        }
        lines
    }

    /// The numbers of all sites together, in as many lines as they need.
    fn totals(&self, width: usize) -> Vec<String> {
        let mut all = vec![
            format!("{} requests/s", rate(self.rows.iter().fold(0.0, |sum, row| sum + row.rate))),
            many(self.sum(|row| row.failed), "error"),
            format!("{} refused by the firewall", self.sum(|row| row.refused)),
            many(self.now.connections, "connection"),
            format!("{}/s sent", bytes(self.rows.iter().fold(0.0, |sum, row| sum + row.sent))),
        ];
        let timed = self.rows.iter().filter(|row| row.average.is_some());
        if let (Some(slowest), true) =
            (timed.clone().max_by(|a, b| a.average.unwrap_or(0.0).total_cmp(&b.average.unwrap_or(0.0))), timed.count() > 1)
        {
            all.push(format!("slowest: {} ({})", slowest.name, time(slowest.average)));
        }
        let mut lines = vec![String::new()];
        for part in all {
            let line = lines.last_mut().expect("there is one");
            if line.is_empty() {
                *line = cut(&part, width);
            } else if line.chars().count() + part.chars().count() + 3 <= width {
                let _ = write!(line, "   {part}");
            } else {
                lines.push(cut(&part, width));
            }
        }
        lines
    }

    fn table(&self, screen: &Screen, width: usize, room: usize) -> Vec<String> {
        /// What stands above a column, how wide it is, and what a site has there.
        type Column = (&'static str, usize, fn(&Row) -> String);
        const COLUMNS: [Column; 6] = [
            ("Requests/s", 12, |row| rate(row.rate)),
            ("Errors", 8, |row| row.failed.to_string()),
            ("Average", 9, |row| time(row.average)),
            ("95% within", 12, |row| time(row.most)),
            ("Refused", 9, |row| row.refused.to_string()),
            ("Sent/s", 10, |row| bytes(row.sent)),
        ];
        // The last columns are only there if the names have enough room beside them.
        let columns = match width {
            84.. => &COLUMNS[..],
            74.. => &COLUMNS[..5],
            56.. => &COLUMNS[..4],
            _ => &COLUMNS[..2],
        };
        let shown = &self.rows[..room.min(self.rows.len())];
        let longest = shown.iter().map(|row| row.name.chars().count()).max().unwrap_or(0).max(4);
        let names = longest.min(width.saturating_sub(columns.iter().map(|(_, wide, _)| wide).sum())).max(4);
        let line = |name: &str, cell: &dyn Fn(&Column) -> String| {
            let mut line = format!("{:<names$}", cut(name, names));
            columns.iter().for_each(|column| _ = write!(line, "{:>1$}", cell(column), column.1));
            cut(&line, width)
        };
        let mut lines = vec![screen.bold(line("Site", &|column| column.0.to_owned()))];
        lines.extend(shown.iter().map(|row| {
            let line = line(row.name, &|column| column.2(row));
            match row.answers {
                0 => screen.quiet(line),
                _ if row.failed > 0 => screen.alarm(line),
                _ => line,
            }
        }));
        lines
    }

    fn json(&self) -> String {
        let quoted = |text: &str| quote(text).to_string();
        let number =
            |number: Option<f64>| number.filter(|number| number.is_finite()).map_or("null".to_owned(), |number| format!("{number:.3}"));
        let site = |row: &Row| {
            format!(
                "{{\"name\":{},\"requests_per_second\":{:.3},\"requests\":{},\"errors\":{},\"refused\":{},\"in_progress\":{},\
                 \"average_ms\":{},\"p95_ms\":{},\"sent_bytes_per_second\":{:.0}}}",
                quoted(row.name),
                row.rate,
                row.answers,
                row.failed,
                row.refused,
                row.busy,
                number(row.average),
                number(row.most),
                row.sent
            )
        };
        let application = |one: &Application| {
            format!("{{\"address\":{},\"state\":{},\"why\":{}}}", quoted(&one.address), quoted(&one.state), quoted(&one.why))
        };
        format!(
            "{{\"well\":{},\"problems\":[{}],\"seconds\":{:.3},\"connections\":{},\"requests\":{},\"errors\":{},\"refused\":{},\
             \"sites\":[{}],\"applications\":[{}],\"refusals\":[{}]}}\n",
            self.troubles.is_empty(),
            self.troubles.iter().map(|trouble| quoted(trouble)).collect::<Vec<_>>().join(","),
            self.seconds,
            self.now.connections,
            self.sum(|row| row.answers),
            self.sum(|row| row.failed),
            self.sum(|row| row.refused),
            self.rows.iter().map(site).collect::<Vec<_>>().join(","),
            self.now.applications.iter().map(application).collect::<Vec<_>>().join(","),
            self.refusals().iter().map(why::Refusal::json).collect::<Vec<_>>().join(",")
        )
    }
}

/// The text, or its beginning if it is longer than this.
fn cut(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        return text.to_owned();
    }
    let dots = ".".repeat(width.min(3));
    text.chars().take(width - dots.len()).collect::<String>() + &dots
}

fn many(number: u64, what: &str) -> String {
    format!("{number} {what}{}", if number == 1 { "" } else { "s" })
}

fn rate(number: f64) -> String {
    if number == 0.0 || number >= 100.0 { format!("{number:.0}") } else { format!("{number:.1}") }
}

/// A time in thousandths of a second.
fn time(time: Option<f64>) -> String {
    match time {
        None => "-".to_owned(),
        Some(time) if time.is_infinite() => "over 60 s".to_owned(),
        Some(time) if time < 1.0 => format!("{time:.2} ms"),
        Some(time) if time < 10.0 => format!("{time:.1} ms"),
        Some(time) if time < 1000.0 => format!("{time:.0} ms"),
        Some(time) => format!("{:.1} s", time / 1000.0),
    }
}

fn bytes(mut number: f64) -> String {
    let mut units = ["B", "KB", "MB", "GB"].iter().peekable();
    while let Some(unit) = units.next() {
        if number < 1000.0 || units.peek().is_none() {
            return if *unit == "B" || number >= 100.0 { format!("{number:.0} {unit}") } else { format!("{number:.1} {unit}") };
        }
        number /= 1000.0;
    }
    unreachable!("the last unit takes all")
}

#[test]
fn a_site_that_starts_over_counts_all_of_its_new_answers() {
    let before = Site { answers: 100, sent: 4_000, time: 500_000_000, steps: vec![100, 0], ..Site::default() };
    let now = Site { answers: 1, failed: 1, sent: 125, time: 250_000, steps: vec![0, 1], ..Site::default() };
    let row = Row::new("example.org", &before, &now, 2.0);
    assert_eq!((row.answers, row.failed, row.sent, row.rate), (1, 1, 62.5, 0.5));
    assert_eq!((row.average, row.most), (Some(0.25), Some(0.25)));
}

#[test]
fn averages_use_the_interval_even_after_the_total_passes_64_bits() {
    let before = Site { time: u128::from(u64::MAX), ..Site::default() };
    let now = Site { time: before.time + 3_000_000, steps: vec![1, 1], ..Site::default() };
    let row = Row::new("example.org", &before, &now, 1.0);
    assert_eq!(row.average, Some(1.5));
    assert_eq!(row.most, Some(0.25));
}
