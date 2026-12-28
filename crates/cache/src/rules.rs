//! May an answer be kept, and for how long: RFC 9111 for a shared cache, with `X-Accel-Expires` of nginx before all else.
use crate::{Settings, Stale, dates, heads, stored::IN_PARTS};

/// All in milliseconds, from the moment the answer came.
#[derive(Debug, Clone, Copy, Default)]
pub struct Life {
    pub fresh: u64,
    /// After that it is good enough while a new one is fetched, and when that fails.
    pub while_renewing: u64,
    pub after_trouble: u64,
    /// Never used once it is old, whatever the operator says.
    pub strict: bool,
}

/// How long the answer lives. None: it must not be kept.
pub fn life(status: u16, request: &[u8], answer: &[u8], settings: &Settings, now: u64) -> Option<Life> {
    let value = |name| if settings.heeds(name) { heads::value(answer, name) } else { None };
    let control = if settings.heeds("cache-control") { Control::read(answer) } else { Control::default() };
    // What stands for a page in parts lives like the page.
    let (partial, status) = (status < 200 || status == 304, if status == IN_PARTS { 200 } else { status });
    let personal = value("set-cookie").is_some() || (heads::value(request, "authorization").is_some() && !control.for_all);
    let unwanted = settings.obey_visitor && Control::read(request).no_store;
    if partial || personal || unwanted || !heads::sound(answer) {
        return None;
    }
    let own = value("x-accel-expires").and_then(|value| accel_time(value, now));
    if own == Some(0) || (own.is_none() && control.not_kept) {
        return None;
    }
    let expires = || value("expires").map(|end| time_until(end, value("date"), now));
    let said = || control.shared.or(control.most).or_else(expires);
    let fresh = own.or_else(|| said().map(|time| time.saturating_sub(age(answer)) * 1000)).or_else(|| settings.time_for(status))?;
    let life =
        Life { fresh, while_renewing: control.while_renewing * 1000, after_trouble: control.after_trouble * 1000, strict: control.strict };
    (fresh > 0 || life.while_renewing > 0).then_some(life)
}

/// Seconds the answer spent in other caches.
pub fn age(answer: &[u8]) -> u64 {
    heads::value(answer, "age").map_or(0, seconds)
}

/// The visitor wants a page that was fetched for this request.
pub fn wants_new(request: &[u8]) -> bool {
    let control = Control::read(request);
    control.no_cache || control.most == Some(0)
}

impl Life {
    /// `age` is the time since the answer came.
    pub fn good_enough(&self, why: Stale, age: u64, settings: &Settings) -> bool {
        let allowed = match why {
            Stale::Updating => self.while_renewing,
            Stale::Failure | Stale::Timeout | Stale::Status(500 | 502 | 503 | 504) => self.after_trouble,
            Stale::Status(_) => 0,
        };
        !self.strict && (settings.stale.contains(&why) || age < self.fresh.saturating_add(allowed))
    }
}

/// What `Cache-Control` says. Times are in seconds.
#[derive(Default)]
struct Control {
    no_store: bool,
    no_cache: bool,
    not_kept: bool,
    /// Also the answer to a visitor who logged in is meant for everybody (RFC 9111, section 3.5).
    for_all: bool,
    strict: bool,
    shared: Option<u64>,
    most: Option<u64>,
    while_renewing: u64,
    after_trouble: u64,
}

impl Control {
    fn read(head: &[u8]) -> Self {
        let mut control = Self::default();
        for item in heads::values(head, b"cache-control").flat_map(heads::items) {
            let mut parts = item.splitn(2, |byte| *byte == b'=');
            let name = parts.next().unwrap_or_default().trim_ascii().to_ascii_lowercase();
            control.add(&name, parts.next().unwrap_or_default());
        }
        control
    }

    fn add(&mut self, name: &[u8], value: &[u8]) {
        match name {
            b"no-store" => (self.no_store, self.not_kept) = (true, true),
            b"no-cache" => (self.no_cache, self.not_kept) = (true, true),
            b"private" => self.not_kept = true,
            b"public" => self.for_all = true,
            b"must-revalidate" => (self.for_all, self.strict) = (true, true),
            b"proxy-revalidate" => self.strict = true,
            b"s-maxage" => (self.for_all, self.shared) = (true, self.shared.or(Some(seconds(value)))),
            b"max-age" => self.most = self.most.or(Some(seconds(value))),
            b"stale-while-revalidate" => self.while_renewing = seconds(value),
            b"stale-if-error" => self.after_trouble = seconds(value),
            _ => {}
        }
    }
}

fn number(value: &[u8]) -> Option<u64> {
    let digits = value.trim_ascii();
    let sound = !digits.is_empty() && digits.iter().all(u8::is_ascii_digit);
    sound.then(|| digits.iter().fold(0u64, |sum, digit| sum.saturating_mul(10).saturating_add(u64::from(digit - b'0'))))
}

/// A damaged number counts as no time at all, and a huge one as 2^31, as RFC 9111 wants it.
fn seconds(value: &[u8]) -> u64 {
    let bare = value.trim_ascii();
    let bare = bare.strip_prefix(b"\"").and_then(|rest| rest.strip_suffix(b"\"")).unwrap_or(bare);
    number(bare).unwrap_or(0).min(1 << 31)
}

/// Seconds from now, or a moment in seconds since 1970 after an `@`. A damaged value counts as none.
fn accel_time(value: &[u8], now: u64) -> Option<u64> {
    match value.strip_prefix(b"@") {
        Some(moment) => Some(number(moment)?.saturating_mul(1000).saturating_sub(now)),
        None => Some(number(value)?.min(1 << 31) * 1000),
    }
}

/// Seconds. The clock of the application counts if it says its time. A damaged `Expires` is in the past.
fn time_until(end: &[u8], date: Option<&[u8]>, now: u64) -> u64 {
    let start = date.and_then(dates::parse).unwrap_or(now / 1000);
    dates::parse(end).map_or(0, |end| end.saturating_sub(start)).min(1 << 31)
}
