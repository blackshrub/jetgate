use std::time::Duration;

/// What the operator wants for a place. The server fills it in from its configuration.
#[derive(Debug, Clone)]
pub struct Settings {
    /// How long answers with these statuses are fresh if they do not say so themselves. The first that fits counts.
    /// No status: 200, 301 and 302. Status 0: every status.
    pub times: Vec<(Vec<u16>, Duration)>,
    /// Headers of an answer that are not heeded, such as `Set-Cookie` or `Cache-Control`.
    pub ignore: Vec<String>,
    /// When an old page is good enough.
    pub stale: Vec<Stale>,
    /// Those who want a missing page wait for the one who fetches it. After this time another one may fetch it too.
    pub together: Option<Duration>,
    /// A page is kept once it was asked for so often.
    pub uses: u32,
    /// Visitors may ask for a new page with `Cache-Control: no-cache`.
    pub obey_visitor: bool,
    /// The application never learns which codings a visitor can read, so its answer is the same for all of them.
    pub one_coding: bool,
}

/// What stands in the way of a new page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stale {
    Failure,
    Timeout,
    /// Somebody fetches it right now.
    Updating,
    Status(u16),
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            times: Vec::new(),
            ignore: Vec::new(),
            stale: vec![Stale::Updating, Stale::Failure, Stale::Timeout],
            together: Some(Duration::from_secs(5)),
            uses: 1,
            obey_visitor: false,
            one_coding: false,
        }
    }
}

impl Settings {
    pub(crate) fn heeds(&self, name: &str) -> bool {
        !self.ignore.iter().any(|other| other.eq_ignore_ascii_case(name))
    }

    pub(crate) fn time_for(&self, status: u16) -> Option<u64> {
        let fits = |list: &[u16]| match list {
            [] => matches!(status, 200 | 301 | 302),
            _ => list.contains(&status) || list.contains(&0),
        };
        self.times.iter().find(|(list, _)| fits(list)).map(|(_, time)| millis(*time))
    }
}

pub(crate) fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}
