//! How much of an answer may be under way, and how fast it leaves: RFC 9002 section 7 with CUBIC, RFC 9438.
use std::time::{Duration, Instant};

/// More than RFC 9002 section 7.2 advises: a page of 12 to 40 KB arrives one round trip earlier.
const FIRST: u32 = 32 * 1200;
/// Above every line there is, and low enough that no product below overflows.
const MOST: u64 = 1 << 40;
/// What a line that has lost nothing yet gets at once after a silence, when its window has grown to that.
const PAGE: u64 = 64 * 1024;
/// The most that the pace lets go at once. Timers wake up no more than once in a millisecond, so this is 2 Gbit/s without the help
/// of acknowledgements, and what the buffer of a client still takes.
const BURST: u64 = 256 * 1024;
/// The pace is counted in bytes for 2^22 nanoseconds, about 4 ms.
const PACE: u32 = 22;
/// Parts of a byte in the estimate of what Reno would do, which grows by less than a byte for each ACK.
const PARTS: u32 = 23;
const MILLISECOND: u64 = 1_000_000;

pub struct Congestion {
    window: u64,
    /// The most that was under way since the last time nothing was.
    peak: u64,
    /// When the window shrank last. What left before that says nothing about the window of now.
    reduced: Option<Instant>,
    /// Up to when the time of the curve is counted.
    counted: Option<Instant>,
    /// When the bucket was counted last.
    filled: Option<Instant>,
    /// What the pace allows to leave now, as of `filled`.
    bucket: u32,
    arrived: u32,
    datagram: u16,
    stage: Stage,
}

/// The two never need their numbers at the same time, which keeps a connection small.
enum Stage {
    First(Start),
    Later(Cubic),
}

impl Congestion {
    pub fn new(datagram: usize) -> Self {
        let mut new = Self {
            window: u64::from(FIRST),
            peak: 0,
            reduced: None,
            counted: None,
            filled: None,
            bucket: 0,
            arrived: 0,
            datagram: 0,
            stage: Stage::First(Start::default()),
        };
        new.set_datagram(datagram);
        new
    }

    pub fn set_datagram(&mut self, datagram: usize) {
        self.datagram = datagram.clamp(1200, 65527) as u16;
        self.window = self.window.max(self.smallest());
    }

    /// How many bytes may leave now, never less than one datagram. `Err(Some(at))`: the pace says wait until `at`.
    /// `Err(None)`: the window is full, and only an acknowledgement helps.
    pub fn room(&mut self, now: Instant, under_way: usize, round_trip: Duration) -> Result<usize, Option<Instant>> {
        let datagram = u64::from(self.datagram);
        let left = self.window.saturating_sub(under_way as u64);
        if left < datagram {
            return Err(None);
        }
        let pace = self.pace(round_trip);
        let waited = self.filled.map_or(0, |filled| nanoseconds(now.saturating_duration_since(filled)));
        let most = (pace.saturating_mul(2 * MILLISECOND) >> PACE).max(10 * datagram).min(BURST);
        let rest = u64::from(self.bucket);
        let mut bucket = (rest + (pace.saturating_mul(waited) >> PACE)).min(most.max(rest));
        if under_way == 0 {
            bucket = bucket.max(self.at_once()).max(datagram);
        }
        if bucket < datagram {
            // Nothing is written down here: many early calls would otherwise round the pace down to nothing.
            let wait = ((datagram - bucket) << PACE).div_ceil(pace).max(MILLISECOND);
            return Err(Some(now + Duration::from_nanos(wait)));
        }
        self.bucket = bucket as u32;
        self.filled = Some(now);
        Ok(left.min(bucket) as usize)
    }

    /// `under_way` has these bytes in it.
    pub fn sent(&mut self, now: Instant, bytes: usize, under_way: usize) {
        if under_way <= bytes {
            self.peak = 0;
            self.counted = Some(now);
        }
        self.peak = self.peak.max(under_way as u64);
        self.bucket = self.bucket.saturating_sub(small(bytes));
    }

    /// Once for each packet of an ACK, `sent` being when it left.
    pub fn arrived(&mut self, sent: Instant, bytes: usize) {
        if self.is_news(sent) {
            self.arrived = self.arrived.saturating_add(small(bytes));
        }
    }

    /// Here the window grows. `under_way` is what remains after this ACK.
    pub fn end_of_ack(&mut self, now: Instant, under_way: usize, smoothed: Duration, latest: Duration) {
        let arrived = u64::from(std::mem::take(&mut self.arrived));
        let passed = self.counted.replace(now).map_or(0, |before| nanoseconds(now.saturating_duration_since(before)));
        if arrived == 0 {
            return;
        }
        if let Stage::First(start) = &mut self.stage
            && start.is_over(arrived, under_way as u64, latest)
        {
            self.stage = Stage::Later(Cubic { threshold: self.window, ..Cubic::default() });
        }
        // A window that is not used was never tested, so it does not grow, RFC 9002 section 7.8.
        if self.peak < self.window / 2 {
            return;
        }
        let window = match &mut self.stage {
            Stage::First(start) if start.careful > 0 => self.window + arrived / 4,
            Stage::First(_) => self.window + arrived,
            Stage::Later(cubic) if self.window < cubic.threshold => (self.window + arrived).min(cubic.threshold),
            Stage::Later(cubic) => cubic.grow(self.window, arrived, u64::from(self.datagram), passed, nanoseconds(smoothed)),
        };
        self.window = window.min(MOST);
    }

    /// A loss or an ECN mark. `sent` is when the newest lost packet left.
    pub fn lost(&mut self, now: Instant, sent: Instant, is_persistent: bool) {
        if self.is_news(sent) {
            let most = match &self.stage {
                // Fast convergence, RFC 9438 section 4.7: the line has less room than before, so leave some to others.
                Stage::Later(cubic) if self.window < cubic.most => self.window * 17 / 20,
                _ => self.window,
            };
            self.shrink(now, self.window * 7 / 10);
            self.stage = Stage::Later(Cubic { threshold: self.window, most, ..Cubic::default() });
        }
        if is_persistent {
            self.shrink(now, 0);
            // The curve of before is worth nothing now, RFC 9438 section 4.8. The threshold stays.
            if let Stage::Later(cubic) = &mut self.stage {
                *cubic = Cubic { threshold: cubic.threshold, ..Cubic::default() };
            }
        }
    }

    #[cfg(test)]
    pub fn window(&self) -> usize {
        self.window as usize
    }

    /// For another address, RFC 9000 section 9.4. Packets that left for the old one must not be reported after this.
    pub fn start_over(&mut self) {
        *self = Self::new(usize::from(self.datagram));
    }

    fn shrink(&mut self, now: Instant, window: u64) {
        self.window = window.max(self.smallest());
        self.reduced = Some(now);
        self.arrived = 0;
        self.peak = 0;
    }

    /// What leaves after a silence before the pace begins, never more than the window. RFC 9002 section 7.7 allows a first window, and
    /// more on a line that is known to take it.
    fn at_once(&self) -> u64 {
        match self.stage {
            Stage::First(_) => PAGE,
            Stage::Later(_) => FIRST.into(),
        }
    }

    fn smallest(&self) -> u64 {
        2 * u64::from(self.datagram)
    }

    fn is_news(&self, sent: Instant) -> bool {
        self.reduced.is_none_or(|reduced| sent > reduced)
    }

    fn pace(&self, round_trip: Duration) -> u64 {
        let is_slow_start = match &self.stage {
            Stage::First(_) => true,
            Stage::Later(cubic) => self.window < cubic.threshold,
        };
        let window = if is_slow_start { 2 * self.window } else { self.window + self.window / 4 };
        ((window << PACE) / nanoseconds(round_trip).max(1)).max(1)
    }
}

/// HyStart++, RFC 9406: the first slow start ends when round trips grow, before the queue of the line overflows.
struct Start {
    /// Bytes that still have to arrive until this round is over.
    round: u64,
    /// The shortest round trip of the round before, of this one, and of the one that gave the warning, in microseconds.
    before: u32,
    least: u32,
    warning: u32,
    samples: u8,
    /// Rounds of conservative slow start, 0 outside it.
    careful: u8,
}

impl Default for Start {
    fn default() -> Self {
        Self { round: 0, before: u32::MAX, least: u32::MAX, warning: 0, samples: 0, careful: 0 }
    }
}

impl Start {
    fn is_over(&mut self, arrived: u64, under_way: u64, latest: Duration) -> bool {
        if self.round == 0 {
            self.round = arrived.saturating_add(under_way);
        }
        self.least = self.least.min(u32::try_from(latest.as_micros()).unwrap_or(u32::MAX));
        self.samples = self.samples.saturating_add(1);
        if self.samples >= 8 {
            let limit = self.before.saturating_add((self.before / 8).clamp(4_000, 16_000));
            if self.careful > 0 && self.least < self.warning {
                self.careful = 0;
            } else if self.careful == 0 && self.before != u32::MAX && self.least >= limit {
                self.careful = 1;
                self.warning = self.least;
            }
        }
        self.round = self.round.saturating_sub(arrived);
        if self.round == 0 {
            self.before = std::mem::replace(&mut self.least, u32::MAX);
            self.samples = 0;
            self.careful += u8::from(self.careful > 0);
        }
        self.careful > 5
    }
}

/// RFC 9438 section 4, in bytes.
#[derive(Default)]
struct Cubic {
    /// Below it slow start goes on. It is 0.7 of the window before the last loss.
    threshold: u64,
    /// The window around which the curve is flat.
    most: u64,
    /// What Reno would have, in 2^-23 bytes.
    estimate: u64,
    /// Nanoseconds since the curve began, without those in which the window was not used.
    elapsed: u64,
    /// K, the milliseconds until the curve reaches `most`.
    flat: u32,
    has_begun: bool,
}

impl Cubic {
    fn grow(&mut self, window: u64, arrived: u64, datagram: u64, passed: u64, round_trip: u64) -> u64 {
        if !self.has_begun {
            self.has_begun = true;
            self.most = self.most.max(window);
            self.flat = (((self.most - window) as f64 / (0.4 * datagram as f64)).cbrt() * 1000.0) as u32;
            self.estimate = window << PARTS;
        } else {
            self.elapsed = self.elapsed.saturating_add(passed);
        }
        let share = ((arrived.min(window) << PARTS) / window).max(1);
        let reno = share * datagram;
        // 9/17 makes Reno with our 0.7 as fast as Reno with its 0.5, until the window of before is reached again.
        let is_behind = self.estimate >> PARTS < self.threshold * 10 / 7;
        self.estimate = self.estimate.saturating_add(if is_behind { reno * 9 / 17 } else { reno });
        let target = self.curve(self.elapsed.saturating_add(round_trip) / MILLISECOND, datagram).clamp(window, window + window / 2);
        (window + (((target - window) * share) >> PARTS)).max(self.estimate >> PARTS)
    }

    fn curve(&self, at: u64, datagram: u64) -> u64 {
        let flat = u64::from(self.flat);
        // 2^20 ms of the curve are more than the largest window needs.
        let bytes = at.abs_diff(flat).min(1 << 20).pow(3) / 1_000_000 * datagram / 2500;
        if at < flat { self.most.saturating_sub(bytes) } else { self.most + bytes }
    }
}

fn nanoseconds(time: Duration) -> u64 {
    u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)
}

fn small(bytes: usize) -> u32 {
    u32::try_from(bytes).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const PACKET: usize = 1200;
    const TRIP: Duration = Duration::from_millis(100);

    fn ms(time: u64) -> Duration {
        Duration::from_millis(time)
    }

    /// In congestion avoidance after a loss with this window before it, and at work.
    fn after_loss(now: Instant, window: u64) -> Congestion {
        let mut congestion = Congestion::new(PACKET);
        congestion.window = window;
        congestion.lost(now, now, false);
        congestion.sent(now, PACKET, congestion.window());
        congestion.bucket = 0;
        congestion.filled = Some(now);
        congestion
    }

    fn cubic(congestion: &Congestion) -> &Cubic {
        match &congestion.stage {
            Stage::Later(cubic) => cubic,
            Stage::First(_) => panic!("still in the first slow start"),
        }
    }

    #[test]
    fn is_small() {
        assert!(size_of::<Congestion>() <= 120, "{}", size_of::<Congestion>());
    }

    #[test]
    fn first_window_leaves_at_once() {
        let now = Instant::now();
        for datagram in [1200, 1452, 9000] {
            let mut congestion = Congestion::new(datagram);
            assert_eq!(congestion.window(), 38400);
            let mut under_way = 0;
            while let Ok(room) = congestion.room(now, under_way, TRIP) {
                assert!(room >= datagram);
                under_way += datagram;
                congestion.sent(now, datagram, under_way);
            }
            assert_eq!(under_way, 38400 / datagram * datagram);
            assert_eq!(congestion.room(now, under_way, TRIP), Err(None));
        }
        assert_eq!(Congestion::new(65527).room(now, 0, TRIP), Ok(65536));
    }

    #[test]
    fn first_window_is_free_again_after_silence() {
        let now = Instant::now();
        let mut congestion = after_loss(now, 10_000_000);
        assert!(matches!(congestion.room(now, 5_000_000, TRIP), Err(Some(_))));
        let mut under_way = 0;
        while let Ok(room) = congestion.room(now, under_way, TRIP) {
            under_way += room;
            congestion.sent(now, room, under_way);
        }
        assert_eq!(under_way, 38400);
        assert_eq!(congestion.room(now, under_way, TRIP), Err(Some(now + ms(1))));
        // 7 MB in 100 ms and a quarter more are 87.5 KB in 1 ms, and a late timer gets two of them.
        assert!((87_400..=87_500).contains(&congestion.room(now + ms(1), under_way, TRIP).unwrap()));
    }

    #[test]
    fn pace_is_kept() {
        // One call every 100 ns must not round it down to nothing, and a late timer must not lose it.
        for (step, window) in [(100, 100_000), (1_700, 1_000_000), (1_300_000, 1_000_000), (1_900_000, 3_000_000)] {
            let begin = Instant::now();
            let mut congestion = after_loss(begin, window);
            let (mut bytes, mut time) = (0, 0);
            while time < 200_000_000 {
                let now = begin + Duration::from_nanos(time);
                if congestion.room(now, PACKET, TRIP).is_ok_and(|room| room >= PACKET) {
                    let room = congestion.room(now, PACKET, TRIP).unwrap();
                    bytes += room;
                    congestion.sent(now, room, 2 * PACKET + room);
                }
                time += step;
            }
            let expected = congestion.window() as f64 * 1.25 * 2.0;
            assert!((bytes as f64 / expected - 1.0).abs() < 0.03, "{bytes} instead of {expected} with {step}");
        }
    }

    #[test]
    fn slow_start_doubles_only_when_used() {
        let now = Instant::now();
        let mut congestion = Congestion::new(PACKET);
        congestion.sent(now, 38400, 38400);
        (0..32).for_each(|_| congestion.arrived(now, PACKET));
        congestion.end_of_ack(now + TRIP, 0, TRIP, TRIP);
        assert_eq!(congestion.window(), 2 * 38400);
        // Small answers, for a day.
        for second in 1..86_400 {
            let now = now + Duration::from_secs(second);
            congestion.sent(now, 30_000, 30_000);
            congestion.arrived(now, 30_000);
            congestion.end_of_ack(now + TRIP, 0, TRIP, TRIP);
        }
        assert_eq!(congestion.window(), 2 * 38400);
    }

    #[test]
    fn silence_is_no_time_of_the_curve() {
        let mut now = Instant::now();
        let (mut busy, mut slow) = (after_loss(now, 1_000_000), after_loss(now, 1_000_000));
        let mut late = now;
        for _ in 0..100 {
            for (congestion, time) in [(&mut busy, now), (&mut slow, late)] {
                let window = congestion.window();
                let left = time + ms(1);
                congestion.sent(left, window, window);
                congestion.arrived(left, window);
                congestion.end_of_ack(time + TRIP, 0, TRIP, TRIP);
            }
            now += TRIP;
            late += Duration::from_secs(3600);
        }
        assert_eq!(busy.window(), slow.window());
        assert!(busy.window() > 1_000_000);
    }

    #[test]
    fn one_reduction_for_each_round_trip() {
        let now = Instant::now();
        let mut congestion = after_loss(now, 1_000_000);
        assert_eq!(congestion.window(), 700_000);
        congestion.lost(now + ms(50), now, false);
        assert_eq!(congestion.window(), 700_000);
        congestion.arrived(now, 700_000);
        congestion.end_of_ack(now + ms(60), 0, TRIP, TRIP);
        assert_eq!(congestion.window(), 700_000);
        // Below the window of before: fast convergence.
        congestion.lost(now + ms(200), now + ms(100), false);
        assert_eq!((congestion.window(), cubic(&congestion).most), (490_000, 595_000));
    }

    #[test]
    fn persistent_congestion_starts_from_the_smallest_window() {
        let now = Instant::now();
        let mut congestion = after_loss(now, 1_000_000);
        congestion.lost(now + ms(1), now, true);
        assert_eq!(congestion.window(), 2 * PACKET);
        for round in 1..20 {
            let (sent, window) = (now + TRIP * round, congestion.window());
            congestion.sent(sent, window, window);
            congestion.arrived(sent, window);
            congestion.end_of_ack(sent + TRIP, 0, TRIP, TRIP);
            assert_eq!(congestion.window().min(700_000), (2 * window).min(700_000));
        }
        assert!(congestion.window() < 1_000_000);
    }

    #[test]
    fn longer_round_trips_end_the_first_slow_start() {
        let round = |start: &mut Start, trip: u64| (0..10).any(|left| start.is_over(1, 9 - left, ms(trip)));
        let mut start = Start::default();
        assert!([50, 51, 54, 57].iter().all(|&trip| !round(&mut start, trip)));
        assert_eq!(start.careful, 0);
        assert!(!round(&mut start, 65));
        assert_eq!(start.careful, 2);
        // It was only a moment.
        assert!(!round(&mut start, 60));
        assert_eq!(start.careful, 0);
        assert!([70, 70, 71, 72].iter().all(|&trip| !round(&mut start, trip)));
        assert!(round(&mut start, 73));
    }

    /// RFC 9438 as it is written, in packets and seconds.
    #[derive(Default)]
    struct Model {
        window: f64,
        prior: f64,
        most: f64,
        k: f64,
        estimate: f64,
        start: Option<f64>,
    }

    impl Model {
        fn ack(&mut self, now: f64, packets: f64, trip: f64) {
            if self.start.is_none() {
                self.start = Some(now);
                self.k = ((self.most - self.window) / 0.4).cbrt();
                self.estimate = self.window;
            }
            let time = now - self.start.unwrap();
            let curve = |time: f64| 0.4 * (time - self.k).powi(3) + self.most;
            self.estimate += packets / self.window * if self.estimate < self.prior { 0.9 / 1.7 } else { 1.0 };
            if curve(time) < self.estimate {
                self.window = self.estimate;
            } else {
                self.window += (curve(time + trip).clamp(self.window, 1.5 * self.window) - self.window) / self.window * packets;
            }
        }
    }

    #[test]
    fn curve_of_the_rfc() {
        for (packets, trip, seconds) in [(20.0, 0.01, 10.0), (100.0, 0.02, 10.0), (500.0, 0.1, 15.0), (10_000.0, 0.2, 30.0)] {
            let begin = Instant::now();
            let mut congestion = after_loss(begin, packets as u64 * PACKET as u64);
            let mut model = Model { window: packets * 0.7, prior: packets, most: packets, ..Model::default() };
            let (mut time, round_trip) = (trip, Duration::from_secs_f64(trip));
            while time < seconds {
                let now = begin + Duration::from_secs_f64(time);
                congestion.peak = u64::MAX;
                congestion.arrived(now, 4 * PACKET);
                congestion.end_of_ack(now, 0, round_trip, round_trip);
                model.ack(time, 4.0, trip);
                let window = congestion.window() as f64 / PACKET as f64;
                assert!((window / model.window - 1.0).abs() < 0.01, "{window} instead of {} after {time}", model.window);
                time += trip * 4.0 / model.window;
            }
            assert!(model.window > packets);
        }
    }

    struct Flow {
        congestion: Congestion,
        begin: u64,
        timer: Option<u64>,
        /// Packets the line did not drop: when their ACK comes back, their number, when they left.
        acks: VecDeque<(u64, u64, u64)>,
        waiting: VecDeque<(u64, u64)>,
        number: u64,
        smoothed: u64,
        bytes: u64,
        lost: u64,
    }

    /// A line with a rate in bytes for each second, a round trip in ms and a queue in bytes that drops what does not fit.
    /// Gives for each connection the part of the line it had after `from`, and the part of its packets that was lost.
    fn line(rate: u64, trip: u64, queue: u64, begins: &[u64], from: u64, end: u64) -> Vec<(f64, f64)> {
        let base = Instant::now();
        let at = |time: u64| base + Duration::from_nanos(time);
        let [from, end, trip] = [from, end, trip].map(|time| time * MILLISECOND);
        let flow = |begin: &u64| Flow {
            congestion: Congestion::new(PACKET),
            begin: begin * MILLISECOND,
            timer: Some(begin * MILLISECOND),
            acks: VecDeque::new(),
            waiting: VecDeque::new(),
            number: 0,
            smoothed: trip,
            bytes: 0,
            lost: 0,
        };
        let mut flows: Vec<Flow> = begins.iter().map(flow).collect();
        let mut line_free = 0;
        loop {
            let next = |flow: &Flow| flow.acks.front().map(|ack| ack.0).into_iter().chain(flow.timer).min().unwrap_or(u64::MAX);
            let flow = flows.iter_mut().min_by_key(|flow| next(flow)).unwrap();
            let now = next(flow).max(flow.begin);
            if now >= end {
                break;
            }
            if let Some(&(_, number, sent)) = flow.acks.front().filter(|ack| ack.0 <= now) {
                flow.acks.pop_front();
                let mut lost = None;
                while flow.waiting.front().is_some_and(|packet| packet.0 < number) {
                    lost = flow.waiting.pop_front();
                    flow.lost += 1;
                }
                flow.waiting.pop_front();
                if let Some((_, sent)) = lost {
                    flow.congestion.lost(at(now), at(sent), false);
                }
                flow.smoothed = (7 * flow.smoothed + now - sent) / 8;
                flow.congestion.arrived(at(sent), PACKET);
                let latest = Duration::from_nanos(now - sent);
                flow.congestion.end_of_ack(at(now), flow.waiting.len() * PACKET, Duration::from_nanos(flow.smoothed), latest);
                flow.bytes += if now >= from { PACKET as u64 } else { 0 };
            }
            flow.timer = None;
            loop {
                let room = flow.congestion.room(at(now), flow.waiting.len() * PACKET, Duration::from_nanos(flow.smoothed));
                let Ok(room) = room else {
                    flow.timer = room.unwrap_err().map(|then| then.duration_since(base).as_nanos() as u64);
                    break;
                };
                for _ in 0..room / PACKET {
                    flow.waiting.push_back((flow.number, now));
                    flow.congestion.sent(at(now), PACKET, flow.waiting.len() * PACKET);
                    let start = line_free.max(now);
                    if (start - now) * rate / 1_000_000_000 <= queue {
                        line_free = start + PACKET as u64 * 1_000_000_000 / rate;
                        flow.acks.push_back((line_free + trip, flow.number, now));
                    }
                    flow.number += 1;
                }
            }
        }
        let whole = rate as f64 * (end - from) as f64 / 1e9;
        flows.iter().map(|flow| (flow.bytes as f64 / whole, flow.lost as f64 / flow.number as f64)).collect()
    }

    #[test]
    fn a_line_is_filled() {
        // 100 Mbit/s with a queue of one round trip and of half of one. Most of the loss is the end of the first slow start,
        // which overflows such a queue within the round trip that HyStart++ needs to see it.
        for (trip, queue, limit) in [(20, 250_000, 0.002), (20, 125_000, 0.002), (200, 2_500_000, 0.03), (200, 1_250_000, 0.03)] {
            let (part, lost) = line(12_500_000, trip, queue, &[0], 2_000, 20_000)[0];
            println!("{trip} ms, queue {queue}: {part:.3} of the line, {lost:.5} lost");
            assert!(part >= 0.9 && lost < limit, "{trip} ms, queue {queue}: {part} of the line, {lost} lost");
        }
    }

    #[test]
    fn two_share_a_line() {
        for (trip, queue) in [(20, 60_000), (50, 150_000)] {
            let parts = line(3_000_000, trip, queue, &[0, 3_000], 20_000, 80_000);
            println!("{trip} ms: {parts:.4?}");
            let (first, second) = (parts[0].0, parts[1].0);
            assert!(first + second > 0.9 && first.max(second) < 1.5 * first.min(second), "{trip} ms: {parts:?}");
        }
    }

    #[test]
    fn random_calls_keep_the_limits() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let mut now = Instant::now();
        let mut congestion = Congestion::new(PACKET);
        let mut datagram = PACKET;
        let mut waiting: VecDeque<(Instant, usize)> = VecDeque::new();
        let mut under_way = 0;
        for _ in 0..200_000 {
            now += [Duration::ZERO, Duration::from_nanos(random(5000)), ms(random(50)), ms(random(2) * 3_600_000)][random(4) as usize];
            let trip = [Duration::ZERO, Duration::from_micros(random(3000)), ms(random(300)), ms(random(100_000))][random(4) as usize];
            let before = congestion.window();
            match random(100) {
                0..60 => match congestion.room(now, under_way, trip) {
                    Ok(room) => {
                        assert!(room >= datagram && under_way + room <= before);
                        waiting.push_back((now, room));
                        under_way += room;
                        congestion.sent(now, room, under_way);
                    }
                    Err(None) => assert!(before < under_way + datagram),
                    Err(Some(at)) => {
                        assert!(at >= now + ms(1));
                        now = at;
                        assert!(congestion.room(now, under_way, trip).is_ok());
                    }
                },
                60..90 => {
                    for (sent, bytes) in waiting.drain(..(random(4) as usize).min(waiting.len())) {
                        under_way -= bytes;
                        congestion.arrived(sent, bytes);
                    }
                    congestion.end_of_ack(now, under_way, trip, ms(random(400)));
                    assert!(congestion.window() >= before);
                }
                90..94 => {
                    if let Some((sent, bytes)) = waiting.pop_front() {
                        under_way -= bytes;
                        let is_news = congestion.reduced.is_none_or(|reduced| sent > reduced);
                        let is_persistent = random(8) == 0;
                        congestion.lost(now, sent, is_persistent);
                        let expected = if is_persistent { 0 } else { before * if is_news { 7 } else { 10 } / 10 };
                        assert_eq!(congestion.window(), expected.max(2 * datagram));
                    }
                }
                94..98 => {
                    datagram = 1200 + random(300) as usize;
                    congestion.set_datagram(datagram);
                    assert_eq!(congestion.window(), before.max(2 * datagram));
                }
                98 => congestion.window = MOST >> random(28),
                _ => {
                    congestion.start_over();
                    waiting.clear();
                    under_way = 0;
                    assert_eq!(congestion.window(), 38400);
                }
            }
            assert!((2 * datagram..=MOST as usize).contains(&congestion.window()));
        }
    }

    #[test]
    fn the_largest_window_overflows_nothing() {
        let begin = Instant::now();
        for trip in [Duration::ZERO, ms(1), Duration::MAX] {
            let mut congestion = after_loss(begin, MOST);
            congestion.set_datagram(usize::MAX);
            for hour in 1..400 {
                let now = begin + Duration::from_secs(3600 * hour);
                congestion.sent(now, usize::MAX, usize::MAX);
                congestion.arrived(now, usize::MAX);
                congestion.end_of_ack(now + ms(1_800_000), usize::MAX, trip, trip);
                assert!(congestion.room(now + ms(1), PACKET, trip).is_ok_and(|room| room >= 65527) || trip == Duration::MAX);
            }
            assert_eq!(congestion.window() as u64, MOST);
        }
    }
}
