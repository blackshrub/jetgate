//! Which packets have arrived, which are lost, and when to ask again, RFC 9002 sections 2 to 6.
use crate::error::Error;
use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

/// The timer of the system is no finer than this.
const GRANULARITY: Duration = Duration::from_millis(1);
const FIRST_GUESS: Duration = Duration::from_millis(333);
/// Packets that overtake each other by this many are taken for lost.
const REORDERED: u64 = 3;
const LONGEST_PROBE: Duration = Duration::from_secs(60);
/// The transport parameter allows no more, RFC 9000 section 18.2.
const MOST_ACK_DELAY: Duration = Duration::from_millis((1 << 14) - 1);
/// Some networks drop marked packets. So only the first few carry a mark until one of them has arrived.
const TRIED: u8 = 10;
/// Places that a space keeps when all has arrived. An idle connection shall not hold the memory of its busiest moment.
const KEPT: usize = 64;
const SPACES: [Space; 3] = [Space::Initial, Space::Handshake, Space::Data];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Space {
    Initial,
    Handshake,
    Data,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    Arrived,
    Lost,
}

pub struct Packet<C> {
    pub time: Instant,
    /// 0 when it does not count as under way.
    pub bytes: u16,
    pub content: C,
}

/// RFC 9002 section 5.
pub struct RoundTrip {
    smoothed: Duration,
    latest: Duration,
    least: Duration,
    variance: Duration,
    /// When the first sample was taken.
    sampled: Option<Instant>,
}

impl RoundTrip {
    fn new() -> Self {
        Self { smoothed: FIRST_GUESS, latest: FIRST_GUESS, least: FIRST_GUESS, variance: FIRST_GUESS / 2, sampled: None }
    }

    pub fn smoothed(&self) -> Duration {
        self.smoothed
    }

    pub fn latest(&self) -> Duration {
        self.latest
    }

    #[cfg(test)]
    pub fn least(&self) -> Duration {
        self.least
    }

    #[cfg(test)]
    pub fn variance(&self) -> Duration {
        self.variance
    }

    pub fn probe_timeout(&self, max_ack_delay: Duration) -> Duration {
        self.smoothed + (self.variance * 4).max(GRANULARITY) + max_ack_delay
    }

    /// RFC 9002 section 6.1.2.
    fn loss_delay(&self) -> Duration {
        (self.smoothed.max(self.latest) * 9 / 8).max(GRANULARITY)
    }

    fn sample(&mut self, now: Instant, latest: Duration, delay: Duration) {
        self.latest = latest;
        if self.sampled.is_none() {
            self.sampled = Some(now);
            (self.least, self.smoothed, self.variance) = (latest, latest, latest / 2);
            return;
        }
        self.least = self.least.min(latest);
        let adjusted = if latest >= self.least + delay { latest - delay } else { latest };
        self.variance = (self.variance * 3 + self.smoothed.abs_diff(adjusted)) / 4;
        self.smoothed = (self.smoothed * 7 + adjusted) / 8;
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Outcome {
    /// When the newest lost or marked packet left.
    pub congested: Option<Instant>,
    pub is_persistent: bool,
    /// The highest number that this ACK newly acknowledged.
    pub newest: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Expired {
    Nothing,
    Lost(Outcome),
    /// Up to two packets that ask for an ACK are to be sent in this space.
    Probe(Space),
}

struct Sent<C> {
    packet: Packet<C>,
    asks_for_ack: bool,
    is_marked: bool,
    /// It went to another address and says nothing about the way to this one.
    is_old: bool,
    /// Only set while an ACK is read.
    has_arrived: bool,
}

/// What one ACK says that was not known before.
#[derive(Default)]
struct News {
    /// The highest number in the ACK, known before or not.
    highest: u64,
    /// The highest new one, when it left, and whether it went to an earlier address.
    newest: Option<(u64, Instant, bool)>,
    asks_for_ack: bool,
    marked: u64,
}

struct Losses {
    newest: Option<Instant>,
    /// The longest time in which every packet was lost.
    longest: Duration,
}

/// The packets of one space. The first place belongs to the number `first`, and a place is empty once its fate is known.
struct Numbers<C> {
    next: u64,
    left_out: Option<u64>,
    acknowledged: Option<u64>,
    first: u64,
    places: VecDeque<Option<Sent<C>>>,
    under_way: usize,
    /// How many packets under way ask for an ACK, and when the last such packet or probe was due.
    asking: usize,
    asked: Option<Instant>,
    loss: Option<Instant>,
    /// ECT(0) and CE as the client counted them last.
    marks: [u64; 2],
}

impl<C> Numbers<C> {
    fn new() -> Self {
        Self {
            next: 0,
            left_out: None,
            acknowledged: None,
            first: 0,
            places: VecDeque::new(),
            under_way: 0,
            asking: 0,
            asked: None,
            loss: None,
            marks: [0; 2],
        }
    }

    /// The number after the last one sent.
    fn end(&self) -> u64 {
        self.first + self.places.len() as u64
    }

    fn push(&mut self, number: u64, sent: Sent<C>) {
        debug_assert!(number >= self.end(), "packets are sent in the order of their numbers");
        if self.places.is_empty() {
            self.first = number;
        }
        for _ in self.end()..number {
            self.places.push_back(None);
        }
        self.under_way += usize::from(sent.packet.bytes);
        if sent.asks_for_ack {
            self.asking += 1;
            self.asked = Some(sent.packet.time);
        }
        self.places.push_back(Some(sent));
        self.next = number + 1;
    }

    /// Finds out what is new, and touches nothing when the client lies.
    fn read(&mut self, ranges: impl Iterator<Item = RangeInclusive<u64>>) -> Result<News, Error> {
        let mut news = News::default();
        let end = self.end();
        let mut below = end;
        for range in ranges {
            let (low, high) = range.into_inner();
            if high >= end || self.left_out.is_some_and(|number| low <= number && number <= high) {
                self.places.iter_mut().flatten().for_each(|sent| sent.has_arrived = false);
                return Err(Error::ProtocolViolation);
            }
            news.highest = news.highest.max(high);
            // No place is looked at twice, whatever the ranges are.
            let (bottom, top) = (low.max(self.first), below.min(high + 1));
            if bottom < top {
                let places = (bottom - self.first) as usize..(top - self.first) as usize;
                for (number, place) in (bottom..top).zip(self.places.range_mut(places)) {
                    let Some(sent) = place else { continue };
                    sent.has_arrived = true;
                    news.asks_for_ack |= sent.asks_for_ack;
                    news.marked += u64::from(sent.is_marked);
                    if news.newest.is_none_or(|(newest, ..)| newest < number) {
                        news.newest = Some((number, sent.packet.time, sent.is_old));
                    }
                }
            }
            below = below.min(low);
            if low <= self.first && self.left_out.is_none_or(|number| number >= low) {
                break;
            }
        }
        Ok(news)
    }

    /// Tells the fate of all that is decided. Whatever the highest acknowledged packet overtook by three goes away here, so that
    /// the next ACK finds at most two old places in front of what is new.
    fn settle(&mut self, now: Instant, round_trip: &RoundTrip, each: &mut impl FnMut(Fate, Packet<C>)) -> Losses {
        let mut losses = Losses { newest: None, longest: Duration::ZERO };
        self.loss = None;
        let Some(acknowledged) = self.acknowledged else { return losses };
        let delay = round_trip.loss_delay();
        let count = (acknowledged + 1).saturating_sub(self.first) as usize;
        let mut since = None;
        for (number, place) in (self.first..).zip(self.places.iter_mut().take(count)) {
            let is_lost = |sent: &Sent<C>| number + REORDERED <= acknowledged || now.saturating_duration_since(sent.packet.time) >= delay;
            let Some(sent) = place.take_if(|sent| sent.has_arrived || is_lost(sent)) else {
                if let Some(Sent { packet, asks_for_ack, .. }) = place
                    && (*asks_for_ack || packet.bytes > 0)
                {
                    let time = packet.time + delay;
                    self.loss = Some(self.loss.map_or(time, |loss| loss.min(time)));
                }
                // An empty place arrived earlier and ends the row of losses. One that was never sent does not.
                if self.left_out != Some(number) {
                    since = None;
                }
                continue;
            };
            let Sent { packet, asks_for_ack, is_old, has_arrived, .. } = sent;
            self.under_way = self.under_way.saturating_sub(usize::from(packet.bytes));
            self.asking -= usize::from(asks_for_ack);
            if has_arrived {
                since = None;
                each(Fate::Arrived, packet);
                continue;
            }
            if packet.bytes > 0 && !is_old {
                losses.newest = losses.newest.max(Some(packet.time));
                if asks_for_ack && round_trip.sampled.is_some_and(|sampled| sampled < packet.time) {
                    let since = *since.get_or_insert(packet.time);
                    losses.longest = losses.longest.max(packet.time.saturating_duration_since(since));
                }
            }
            each(Fate::Lost, packet);
        }
        while let Some(None) = self.places.front() {
            self.places.pop_front();
            self.first += 1;
        }
        if self.places.is_empty() && self.places.capacity() > 2 * KEPT {
            self.places.shrink_to(KEPT);
        }
        losses
    }

    fn discard(&mut self) {
        self.first = self.end();
        self.places = VecDeque::new();
        (self.under_way, self.asking, self.loss) = (0, 0, None);
    }

    fn start_over(&mut self) {
        for sent in self.places.iter_mut().flatten() {
            sent.packet.bytes = 0;
            sent.is_marked = false;
            sent.is_old = true;
        }
        self.under_way = 0;
    }
}

/// Whether ECN gets through, RFC 9000 section 13.4.2.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Marks {
    /// How many more packets may carry a mark before the client has seen one.
    Trying(u8),
    Working,
    Broken,
}

pub struct Recovery<C> {
    spaces: [Numbers<C>; 3],
    round_trip: RoundTrip,
    max_ack_delay: Duration,
    is_confirmed: bool,
    /// Probes since the last ACK of something new.
    probes: u32,
    marks: Marks,
}

impl<C> Recovery<C> {
    pub fn new() -> Self {
        Self {
            spaces: [Numbers::new(), Numbers::new(), Numbers::new()],
            round_trip: RoundTrip::new(),
            max_ack_delay: Duration::from_millis(25),
            is_confirmed: false,
            probes: 0,
            marks: Marks::Trying(TRIED),
        }
    }

    /// From the transport parameters of the client.
    pub fn set_client(&mut self, max_ack_delay: Duration) {
        self.max_ack_delay = max_ack_delay.min(MOST_ACK_DELAY);
    }

    /// The handshake is complete: from now on there are probes for Data, and the client may take its time for an ACK.
    pub fn confirm(&mut self) {
        self.is_confirmed = true;
    }

    /// The number for the next packet. It is used up only by `sent`.
    pub fn next(&self, space: Space) -> u64 {
        self.spaces[space as usize].next
    }

    /// Leaves out one number, now and then and in Data only: a client that acknowledges it acknowledges what it never saw,
    /// RFC 9000 section 21.4.
    pub fn leave_out(&mut self) {
        let numbers = &mut self.spaces[Space::Data as usize];
        numbers.left_out = Some(numbers.next);
        numbers.next += 1;
    }

    pub fn sent(&mut self, space: Space, number: u64, now: Instant, asks_for_ack: bool, bytes: u16, content: C) {
        let is_marked = self.uses_marks();
        if let Marks::Trying(left) = &mut self.marks {
            *left = left.saturating_sub(1);
        }
        let packet = Packet { time: now, bytes, content };
        self.spaces[space as usize].push(number, Sent { packet, asks_for_ack, is_marked, is_old: false, has_arrived: false });
    }

    /// The packet sent last went to an address that is not the one in use, RFC 9000 section 9.4. It is under way like all others.
    pub fn went_elsewhere(&mut self, space: Space) {
        if let Some(Some(sent)) = self.spaces[space as usize].places.back_mut() {
            sent.is_old = true;
        }
    }

    /// The highest acknowledged number.
    pub fn acknowledged(&self, space: Space) -> Option<u64> {
        self.spaces[space as usize].acknowledged
    }

    /// `ranges` come highest first, `delay` is multiplied out, `marks` are ECT(0), ECT(1) and CE.
    pub fn on_ack(
        &mut self,
        now: Instant,
        space: Space,
        ranges: impl Iterator<Item = RangeInclusive<u64>>,
        delay: Duration,
        marks: Option<[u64; 3]>,
        each: &mut impl FnMut(Fate, Packet<C>),
    ) -> Result<Outcome, Error> {
        let news = self.spaces[space as usize].read(ranges)?;
        let Some((newest, time, is_old)) = news.newest else { return Ok(Outcome::default()) };
        self.probes = 0;
        if newest == news.highest && news.asks_for_ack && !is_old {
            let delay = if self.is_confirmed { delay.min(self.max_ack_delay) } else { Duration::ZERO };
            self.round_trip.sample(now, now.saturating_duration_since(time), delay);
        }
        // An ACK that comes late has old counts, which prove nothing.
        let is_late = self.acknowledged(space) >= Some(newest);
        let is_marked = !is_late && self.check_marks(space, marks, news.marked) && !is_old;
        if !is_late {
            self.spaces[space as usize].acknowledged = Some(newest);
        }
        let mut outcome = self.settle(now, space, each);
        outcome.newest = Some(newest);
        if is_marked {
            outcome.congested = outcome.congested.max(Some(time));
        }
        Ok(outcome)
    }

    /// The one timer of the connection. While a loss is about to be decided there is no probe, RFC 9002 section 6.2.1. A server that
    /// may not send before it knows the address of the client (section 6.2.2.1) has to leave this timer alone.
    pub fn timeout(&self) -> Option<Instant> {
        self.loss().or_else(|| self.probe()).map(|(time, _)| time)
    }

    pub fn on_timeout(&mut self, now: Instant, each: &mut impl FnMut(Space, Fate, Packet<C>)) -> Expired {
        if let Some((time, space)) = self.loss() {
            let mut each = |fate, packet| each(space, fate, packet);
            return if time <= now { Expired::Lost(self.settle(now, space, &mut each)) } else { Expired::Nothing };
        }
        let Some((_, space)) = self.probe().filter(|&(time, _)| time <= now) else { return Expired::Nothing };
        self.probes = self.probes.saturating_add(1);
        // The next one is counted from here, also when nothing could be sent now. Otherwise the timer would stay in the past.
        self.spaces[space as usize].asked = Some(now);
        if let Marks::Trying(left) = &mut self.marks {
            *left = 0;
        }
        Expired::Probe(space)
    }

    /// What the packets carried that ask for an ACK and have none yet, the oldest first.
    pub fn waiting(&self, space: Space) -> impl Iterator<Item = &C> {
        self.spaces[space as usize].places.iter().flatten().filter(|sent| sent.asks_for_ack).map(|sent| &sent.packet.content)
    }

    /// How often it was asked without an answer.
    pub fn probes(&self) -> u32 {
        self.probes
    }

    pub fn probe_timeout(&self) -> Duration {
        self.round_trip.probe_timeout(self.max_ack_delay)
    }

    pub fn under_way(&self) -> usize {
        self.spaces.iter().map(|numbers| numbers.under_way).sum()
    }

    pub fn round_trip(&self) -> &RoundTrip {
        &self.round_trip
    }

    /// The keys of this space are gone.
    pub fn discard(&mut self, space: Space) {
        self.spaces[space as usize].discard();
        self.probes = 0;
    }

    /// The client has another address. Packets sent before still tell their fate, with 0 for their bytes.
    pub fn start_over(&mut self) {
        self.spaces.iter_mut().for_each(Numbers::start_over);
        self.round_trip = RoundTrip::new();
        self.probes = 0;
        self.marks = Marks::Trying(TRIED);
    }

    /// Whether packets may carry ECT(0). Whoever sends many at once may ask once for all of them.
    pub fn uses_marks(&self) -> bool {
        !matches!(self.marks, Marks::Trying(0) | Marks::Broken)
    }

    fn settle(&mut self, now: Instant, space: Space, each: &mut impl FnMut(Fate, Packet<C>)) -> Outcome {
        let losses = self.spaces[space as usize].settle(now, &self.round_trip, each);
        // RFC 9002 section 7.6.1.
        let is_persistent = losses.longest > self.round_trip.probe_timeout(self.max_ack_delay) * 3;
        if is_persistent {
            self.round_trip.least = self.round_trip.latest;
        }
        Outcome { congested: losses.newest, is_persistent, newest: None }
    }

    fn loss(&self) -> Option<(Instant, Space)> {
        SPACES.into_iter().filter_map(|space| Some((self.spaces[space as usize].loss?, space))).min_by_key(|&(time, _)| time)
    }

    fn probe(&self) -> Option<(Instant, Space)> {
        let due = |space: Space| {
            let numbers = &self.spaces[space as usize];
            let delay = if space == Space::Data { self.max_ack_delay } else { Duration::ZERO };
            if numbers.asking == 0 || space == Space::Data && !self.is_confirmed {
                return None;
            }
            let wait = self.round_trip.probe_timeout(delay).saturating_mul(1 << self.probes.min(16));
            Some((numbers.asked? + wait.min(LONGEST_PROBE), space))
        };
        SPACES.into_iter().filter_map(due).min_by_key(|&(time, _)| time)
    }

    /// RFC 9000 section 13.4.2.1. True when a router on the way has reported congestion since the last ACK.
    fn check_marks(&mut self, space: Space, marks: Option<[u64; 3]>, arrived: u64) -> bool {
        let numbers = &mut self.spaces[space as usize];
        let Some([zero, one, congested]) = marks else {
            if arrived > 0 {
                self.marks = Marks::Broken;
            }
            return false;
        };
        let [zero_before, congested_before] = std::mem::replace(&mut numbers.marks, [zero, congested]);
        let is_growing = zero >= zero_before && congested >= congested_before;
        let is_possible = one == 0 && zero.saturating_add(congested) <= numbers.end();
        if !is_growing || !is_possible || zero - zero_before + (congested - congested_before) < arrived {
            self.marks = Marks::Broken;
        } else if arrived > 0 && self.marks != Marks::Broken {
            self.marks = Marks::Working;
        }
        self.marks == Marks::Working && congested > congested_before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const DATA: Space = Space::Data;

    fn ms(count: u64) -> Duration {
        Duration::from_millis(count)
    }

    /// A connection after the handshake. The content of each packet is its number.
    struct Side {
        recovery: Recovery<u64>,
        start: Instant,
        fates: Vec<(u64, Fate)>,
    }

    impl Side {
        fn new() -> Self {
            let mut recovery = Recovery::new();
            recovery.set_client(ms(25));
            recovery.confirm();
            Self { recovery, start: Instant::now(), fates: Vec::new() }
        }

        fn send(&mut self, at: u64, random: u8) -> u64 {
            if random == 0 {
                self.recovery.leave_out();
            }
            let number = self.recovery.next(DATA);
            self.recovery.sent(DATA, number, self.start + ms(at), true, 1200, number);
            number
        }

        fn send_ack(&mut self, at: u64) -> u64 {
            let number = self.recovery.next(DATA);
            self.recovery.sent(DATA, number, self.start + ms(at), false, 0, number);
            number
        }

        fn read(&mut self, at: u64, ranges: &[RangeInclusive<u64>], delay: u64, marks: Option<[u64; 3]>) -> Result<Outcome, Error> {
            let mut each = |fate, packet: Packet<u64>| self.fates.push((packet.content, fate));
            self.recovery.on_ack(self.start + ms(at), DATA, ranges.iter().cloned(), ms(delay), marks, &mut each)
        }

        fn ack(&mut self, at: u64, ranges: &[RangeInclusive<u64>]) -> Outcome {
            self.read(at, ranges, 0, None).unwrap()
        }

        fn expire(&mut self, at: u64) -> Expired {
            self.recovery.on_timeout(self.start + ms(at), &mut |_, fate, packet| self.fates.push((packet.content, fate)))
        }

        /// In microseconds since the start.
        fn timeout(&self) -> Option<u128> {
            self.recovery.timeout().map(|time| (time - self.start).as_micros())
        }

        fn lost(&self) -> Vec<u64> {
            self.fates.iter().filter(|(_, fate)| *fate == Fate::Lost).map(|(number, _)| *number).collect()
        }
    }

    #[test]
    fn round_trip_follows_the_samples() {
        let mut side = Side::new();
        assert_eq!(side.recovery.round_trip().probe_timeout(Duration::ZERO), ms(999));
        side.send(0, 1);
        side.read(100, &[0..=0], 20, None).unwrap();
        let trip = side.recovery.round_trip();
        // The first sample is taken as it is, RFC 9002 section 5.3.
        assert_eq!((trip.smoothed(), trip.latest(), trip.least(), trip.variance()), (ms(100), ms(100), ms(100), ms(50)));
        side.send(200, 1);
        side.read(320, &[0..=1], 10, None).unwrap();
        let trip = side.recovery.round_trip();
        assert_eq!((trip.smoothed(), trip.latest(), trip.least(), trip.variance()), (ms(405) / 4, ms(120), ms(100), ms(40)));
        assert_eq!(trip.probe_timeout(ms(25)), ms(405) / 4 + ms(185));
        // A delay that would lead below the least round trip is not believed.
        side.send(400, 1);
        side.read(505, &[0..=2], 20, None).unwrap();
        assert_eq!(side.recovery.round_trip().smoothed(), (ms(405) / 4 * 7 + ms(105)) / 8);
    }

    #[test]
    fn delays_count_up_to_the_limit_and_only_after_the_handshake() {
        for is_confirmed in [false, true] {
            let mut side = Side::new();
            side.recovery.is_confirmed = is_confirmed;
            side.send(0, 1);
            side.ack(100, &[0..=0]);
            side.send(200, 1);
            side.read(500, &[1..=1], u64::MAX, None).unwrap();
            let adjusted = if is_confirmed { 275 } else { 300 };
            assert_eq!(side.recovery.round_trip().smoothed(), (ms(700) + ms(adjusted)) / 8);
        }
        let mut side = Side::new();
        side.recovery.set_client(Duration::MAX);
        side.send(0, 1);
        assert!(side.timeout().unwrap() < 18_000_000);
    }

    #[test]
    fn three_packets_or_nine_eighths_decide_a_loss() {
        let mut side = Side::new();
        (0..6).for_each(|at| _ = side.send(at, 1));
        assert_eq!(side.recovery.under_way(), 7200);
        let outcome = side.ack(104, &[4..=4]);
        assert_eq!(outcome, Outcome { congested: Some(side.start + ms(1)), is_persistent: false, newest: Some(4) });
        assert_eq!(side.fates, [(0, Fate::Lost), (1, Fate::Lost), (4, Fate::Arrived)]);
        assert_eq!((side.timeout(), side.recovery.under_way()), (Some(114_500), 3600));
        assert_eq!(side.expire(114), Expired::Nothing);
        assert_eq!(side.expire(115), Expired::Lost(Outcome { congested: Some(side.start + ms(2)), ..Outcome::default() }));
        assert_eq!((side.lost(), side.timeout()), (vec![0, 1, 2], Some(115_500)));
        side.expire(116);
        assert_eq!(side.lost(), [0, 1, 2, 3]);
        // What is newer than the ACK is not lost, it is asked for again.
        assert_eq!((side.timeout(), side.recovery.under_way()), (Some(5_000 + 100_000 + 200_000 + 25_000), 1200));
        // The ACK of a lost packet comes late and changes nothing.
        assert_eq!(side.ack(117, &[0..=4]), Outcome::default());
        assert_eq!(side.ack(118, &[0..=5]).newest, Some(5));
        assert_eq!((side.timeout(), side.recovery.under_way(), side.fates.len()), (None, 0, 6));
    }

    #[test]
    fn probes_come_half_as_often_each_time() {
        let mut side = Side::new();
        side.send(0, 1);
        let mut at = 0;
        for wait in [1024, 2048, 4096, 8192, 16_384, 32_768, 60_000, 60_000] {
            assert_eq!(side.timeout(), Some(u128::from(at + wait) * 1000));
            assert_eq!(side.expire(at + wait - 1), Expired::Nothing);
            at += wait;
            assert_eq!(side.expire(at), Expired::Probe(DATA));
        }
        side.recovery.probes = u32::MAX;
        assert_eq!(side.timeout(), Some(u128::from(at + 60_000) * 1000));
        side.send(at, 1);
        side.send(at, 1);
        side.ack(at + 10, &[1..=1]);
        assert_eq!(side.recovery.probes, 0);
    }

    #[test]
    fn data_waits_for_the_handshake() {
        let (mut recovery, now) = (Recovery::new(), Instant::now());
        recovery.sent(DATA, 0, now, true, 1200, ());
        assert_eq!(recovery.timeout(), None);
        recovery.sent(Space::Handshake, 0, now + ms(5), true, 1200, ());
        recovery.sent(Space::Initial, 0, now + ms(6), true, 1200, ());
        assert_eq!(recovery.timeout(), Some(now + ms(1004)));
        assert_eq!(recovery.on_timeout(now + ms(1004), &mut |_, _, _| ()), Expired::Probe(Space::Handshake));
        assert_eq!(recovery.timeout(), Some(now + ms(6 + 1998)));
        recovery.discard(Space::Initial);
        assert_eq!((recovery.under_way(), recovery.timeout()), (2400, Some(now + ms(1004 + 999))));
        recovery.confirm();
        recovery.discard(Space::Handshake);
        assert_eq!((recovery.under_way(), recovery.timeout()), (1200, Some(now + ms(999 + 25))));
        // Nothing is left of the space but its numbers.
        let ranges = || [0..=0].into_iter();
        assert_eq!(recovery.on_ack(now, Space::Initial, ranges(), ms(0), None, &mut |_, _| ()), Ok(Outcome::default()));
        assert_eq!(recovery.next(Space::Handshake), 1);
        assert_eq!(recovery.spaces[0].places.capacity() + recovery.spaces[1].places.capacity(), 0);
    }

    #[test]
    fn whoever_acknowledges_what_never_came_is_refused() {
        let mut side = Side::new();
        assert_eq!(side.read(0, &[0..=0], 0, None), Err(Error::ProtocolViolation));
        (0..4).for_each(|_| _ = side.send(0, 1));
        assert_eq!(side.send(0, 0), 5);
        let before = (side.timeout(), side.recovery.under_way());
        for ranges in [&[5..=6][..], &[0..=u64::MAX], &[5..=5, 2..=4], &[5..=5, 0..=4], &[4..=4], &[0..=5]] {
            assert_eq!(side.read(50, ranges, 0, None), Err(Error::ProtocolViolation));
            assert_eq!((side.timeout(), side.recovery.under_way()), before);
        }
        assert!(side.fates.is_empty() && side.recovery.acknowledged(DATA).is_none());
        // Had a refused ACK left a trace, 2 and 3 would arrive here as well.
        side.ack(50, &[1..=1]);
        assert_eq!(side.fates, [(1, Fate::Arrived)]);
        side.ack(51, &[5..=5, 0..=3]);
        assert_eq!((side.fates.len(), side.recovery.under_way()), (5, 0));
        // It is known for ever, also when its place is gone.
        assert_eq!(side.read(52, &[0..=5], 0, None), Err(Error::ProtocolViolation));
    }

    #[test]
    fn strange_ranges_do_no_harm() {
        let mut side = Side::new();
        (0..10).for_each(|_| _ = side.send(0, 1));
        #[allow(clippy::reversed_empty_ranges)]
        let outcome = side.ack(9, &[8..=3, 7..=8, 7..=8, 5..=9, 0..=7, 6..=6]);
        // Each range counts only below the one before it.
        assert_eq!(outcome.newest, Some(7));
        assert_eq!((side.fates.len(), side.recovery.under_way()), (8, 2400));
        assert_eq!(side.ack(9, &[]), Outcome::default());
    }

    #[test]
    fn thousand_numbers_left_out() {
        let mut side = Side::new();
        assert_eq!((0..1000).map(|_| side.send(0, 0)).last(), Some(1999));
        assert_eq!(side.read(1, &[1998..=1999], 0, None), Err(Error::ProtocolViolation));
        let odd: Vec<_> = (0..1000).rev().map(|half| 2 * half + 1..=2 * half + 1).collect();
        side.ack(1, &odd);
        assert_eq!((side.lost().len(), side.fates.len(), side.recovery.under_way()), (0, 1000, 0));
        assert!(side.recovery.spaces[2].places.capacity() <= 2 * KEPT);
        (0..1000).for_each(|_| side.recovery.leave_out());
        side.send(2, 1);
        assert_eq!(side.recovery.spaces[2].places.len(), 1);
    }

    #[test]
    fn packets_with_nothing_but_an_ack() {
        let mut side = Side::new();
        (0..5).for_each(|_| _ = side.send_ack(0));
        assert_eq!((side.timeout(), side.recovery.under_way()), (None, 0));
        side.send(1, 1);
        assert_eq!(side.ack(50, &[5..=5]), Outcome { newest: Some(5), ..Outcome::default() });
        assert_eq!((side.lost(), side.timeout()), (vec![0, 1, 2], None));
        // An ACK of nothing else says nothing about the round trip, RFC 9002 section 5.1.
        side.ack(400, &[3..=5]);
        assert_eq!((side.recovery.round_trip().latest(), side.fates.len()), (ms(49), 6));
    }

    /// The example of RFC 9002 section 7.6.3, with a second for each step, and what changes it.
    #[test]
    fn persistent_congestion() {
        let run = |ranges: &[RangeInclusive<u64>], left_out: u64| {
            let mut side = Side::new();
            side.recovery.set_client(ms(800));
            for at in 0..80 {
                let number = side.send(at * 1200, 1);
                side.ack((at + 1) * 1200, &[number..=number]);
            }
            let zero = 100_000;
            side.send(zero, 1);
            side.send(zero + 1000, 1);
            side.ack(zero + 1200, &[80..=80]);
            for at in [2, 3, 4, 5, 6, 8, 12] {
                side.send(zero + at * 1000, u8::from(at != left_out));
            }
            let outcome = side.ack(zero + 13_200, ranges);
            (outcome.is_persistent, outcome.congested == Some(side.start + ms(zero + 8000)))
        };
        assert_eq!(run(&[88..=88], 0), (true, true));
        assert_eq!(run(&[89..=89], 4), (true, true));
        assert_eq!(run(&[88..=88, 84..=84], 0), (false, true));
        // Before the first sample there is none.
        let mut side = Side::new();
        assert_eq!([0, 50_000, 90_000].map(|at| side.send(at, 1)), [0, 1, 2]);
        assert!(!side.ack(90_100, &[2..=2]).is_persistent);
        assert_eq!(side.lost(), [0, 1]);
    }

    #[test]
    fn marks_are_checked() {
        let after = |marks| {
            let mut side = Side::new();
            assert_eq!([0, 0].map(|at| side.send(at, 1)), [0, 1]);
            side.read(10, &[0..=1], 0, marks).unwrap();
            side.recovery.marks
        };
        assert_eq!(after(Some([2, 0, 0])), Marks::Working);
        assert_eq!(after(Some([0, 0, 2])), Marks::Working);
        for marks in [None, Some([1, 0, 0]), Some([1, 1, 0]), Some([2, 1, 0]), Some([3, 0, 0]), Some([u64::MAX; 3])] {
            assert_eq!(after(marks), Marks::Broken);
        }
        let mut side = Side::new();
        (0..11).for_each(|at| _ = side.send(at, 1));
        assert!(!side.recovery.uses_marks());
        assert_eq!(side.read(20, &[0..=8], 0, Some([9, 0, 0])).unwrap().congested, None);
        assert!(side.recovery.uses_marks());
        assert_eq!(side.read(21, &[10..=10, 0..=8], 0, Some([9, 0, 1])).unwrap().congested, Some(side.start + ms(10)));
        // This one was overtaken, and its old counts are no lie.
        assert_eq!(side.read(21, &[0..=9], 0, Some([3, 0, 0])).unwrap(), Outcome { newest: Some(9), ..Outcome::default() });
        assert!(side.recovery.uses_marks());
        side.send(30, 1);
        side.read(40, &[0..=11], 0, Some([8, 0, 3])).unwrap();
        assert!(!side.recovery.uses_marks());
        side.recovery.start_over();
        assert!(side.recovery.uses_marks());
        side.send(50, 1);
        side.expire(5000);
        assert!(!side.recovery.uses_marks());
    }

    #[test]
    fn another_address() {
        let mut side = Side::new();
        (0..6).for_each(|_| _ = side.send(0, 1));
        side.ack(100, &[0..=0]);
        side.recovery.start_over();
        assert_eq!((side.recovery.under_way(), side.recovery.round_trip().smoothed()), (0, FIRST_GUESS));
        // Still asked for, although it counts no more.
        assert!(side.timeout().is_some());
        side.send(110, 1);
        assert_eq!(side.recovery.under_way(), 1200);
        assert_eq!(side.read(500, &[5..=5], 0, Some([6, 0, 1])).unwrap(), Outcome { newest: Some(5), ..Outcome::default() });
        assert_eq!((side.recovery.round_trip().sampled, side.recovery.under_way()), (None, 1200));
        assert_eq!(side.lost(), [1, 2, 3, 4]);
        side.ack(510, &[6..=6]);
        assert_eq!((side.recovery.round_trip().smoothed(), side.recovery.under_way()), (ms(400), 0));
    }

    #[test]
    fn time_stands_still_or_runs_back() {
        let mut side = Side::new();
        (0..5).for_each(|_| _ = side.send(1000, 1));
        side.ack(1000, &[0..=0]);
        assert_eq!(side.recovery.round_trip().smoothed(), Duration::ZERO);
        assert_eq!(side.timeout(), Some(1_026_000));
        side.ack(500, &[2..=2]);
        assert_eq!((side.lost().len(), side.timeout()), (0, Some(1_001_000)));
        assert_eq!(side.expire(1000), Expired::Nothing);
        side.expire(1001);
        assert_eq!(side.lost(), [1]);
        for _ in 0..200 {
            let Some(at) = side.timeout() else { panic!("3 and 4 are still under way") };
            assert_eq!(side.expire(at.div_ceil(1000) as u64), Expired::Probe(DATA));
        }
    }

    struct Random(u64);

    impl Random {
        fn below(&mut self, limit: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) % limit
        }
    }

    /// What is under way: time, whether it asks for an ACK, bytes.
    #[derive(Default)]
    struct Model {
        packets: BTreeMap<u64, (Instant, bool, u16)>,
        acknowledged: Option<u64>,
        end: u64,
        left_out: Option<u64>,
    }

    impl Model {
        fn settle(&mut self, arrived: &[u64], now: Instant, delay: Duration) -> Vec<(u64, Fate)> {
            self.acknowledged = self.acknowledged.max(arrived.first().copied());
            let mut fates = Vec::new();
            for (&number, &(time, ..)) in &self.packets {
                let is_overtaken = self.acknowledged.is_some_and(|acknowledged| {
                    number + 3 <= acknowledged || number < acknowledged && now.saturating_duration_since(time) >= delay
                });
                if arrived.contains(&number) {
                    fates.push((number, Fate::Arrived));
                } else if is_overtaken {
                    fates.push((number, Fate::Lost));
                }
            }
            fates.iter().for_each(|(number, _)| _ = self.packets.remove(number));
            fates
        }

        fn loss(&self, delay: Duration) -> Option<Instant> {
            let counted =
                self.packets.iter().filter(|&(&number, &(_, asks, bytes))| Some(number) < self.acknowledged && (asks || bytes > 0));
            counted.map(|(_, (time, ..))| *time + delay).min()
        }
    }

    #[test]
    fn random_connections_behave_like_the_model() {
        let mut random = Random(0x9e37_79b9_7f4a_7c15);
        let (mut refused, mut arrived_in_all, mut lost_in_all, mut probes) = (0, 0, 0, 0);
        for _ in 0..150 {
            let mut recovery = Recovery::new();
            let mut models = SPACES.map(|_| Model::default());
            let mut now = Instant::now();
            recovery.confirm();
            for _ in 0..400 {
                now += Duration::from_micros(random.below(4) * random.below(3000));
                let space = SPACES[random.below(3) as usize];
                let model = &mut models[space as usize];
                let mut fates = Vec::new();
                let mut each = |fate, packet: Packet<u64>| fates.push((packet.content, fate));
                match random.below(100) {
                    0..60 => {
                        if space == DATA && random.below(30) == 0 {
                            recovery.leave_out();
                        }
                        let number = recovery.next(space);
                        if number > model.end {
                            model.left_out = Some(model.end);
                        }
                        model.end = number + 1;
                        let (asks, bytes) = [(true, 1200), (true, 60), (false, 0), (false, 40)][random.below(4) as usize];
                        model.packets.insert(number, (now, asks, bytes));
                        recovery.sent(space, number, now, asks, bytes, number);
                    }
                    60..85 => {
                        let mut ranges = Vec::new();
                        let mut top = model.end.saturating_sub(random.below(4)) + u64::from(random.below(200) == 0);
                        while top > 0 && ranges.len() < 9 {
                            let low = top.saturating_sub(1 + random.below(12));
                            // A client that is honest leaves out what it did not get.
                            match model.left_out.filter(|number| (low..top).contains(number) && random.below(20) > 0) {
                                Some(number) if number + 1 < top => ranges.push(number + 1..=top - 1),
                                Some(_) => {}
                                None => ranges.push(low..=top - 1),
                            }
                            top = low.min(ranges.last().map_or(low, |range| *range.start())).saturating_sub(1 + random.below(3));
                        }
                        let is_lie = ranges
                            .iter()
                            .any(|range| *range.end() >= model.end || model.left_out.is_some_and(|number| range.contains(&number)));
                        let result = recovery.on_ack(now, space, ranges.iter().cloned(), ms(random.below(50)), None, &mut each);
                        if is_lie {
                            assert_eq!((result, fates.len()), (Err(Error::ProtocolViolation), 0));
                            refused += 1;
                        } else {
                            let arrived: Vec<_> =
                                ranges.into_iter().flat_map(|range| range.rev()).filter(|n| model.packets.contains_key(n)).collect();
                            assert_eq!(result.unwrap().newest, arrived.first().copied());
                            if !arrived.is_empty() {
                                assert_eq!(fates, model.settle(&arrived, now, recovery.round_trip().loss_delay()));
                                assert_eq!(recovery.spaces[space as usize].loss, model.loss(recovery.round_trip().loss_delay()));
                            }
                            arrived_in_all += arrived.len();
                        }
                    }
                    85..98 => {
                        let losing = recovery.loss();
                        match recovery.on_timeout(now, &mut |_, fate, packet| each(fate, packet)) {
                            Expired::Lost(_) => {
                                let model = &mut models[losing.unwrap().1 as usize];
                                assert_eq!(fates, model.settle(&[], now, recovery.round_trip().loss_delay()));
                            }
                            Expired::Probe(space) => {
                                assert!(models[space as usize].packets.values().any(|packet| packet.1));
                                probes += 1;
                            }
                            Expired::Nothing => assert!(recovery.timeout().is_none_or(|time| time > now)),
                        }
                    }
                    98 => {
                        recovery.start_over();
                        models.iter_mut().flat_map(|model| model.packets.values_mut()).for_each(|packet| packet.2 = 0);
                    }
                    _ => {
                        recovery.discard(space);
                        model.packets.clear();
                    }
                }
                lost_in_all += fates.iter().filter(|(_, fate)| *fate == Fate::Lost).count();
                let bytes = models.iter().flat_map(|model| model.packets.values()).map(|packet| usize::from(packet.2)).sum::<usize>();
                assert_eq!(recovery.under_way(), bytes);
                assert_eq!(
                    recovery.timeout().is_some(),
                    models.iter().any(|model| model.packets.values().any(|packet| packet.1)) || recovery.loss().is_some()
                );
                for (space, model) in SPACES.into_iter().zip(&models) {
                    let numbers = &recovery.spaces[space as usize];
                    assert_eq!((recovery.acknowledged(space), numbers.end()), (model.acknowledged, model.end));
                    // This is why the next ACK has nothing to walk over.
                    assert!(numbers.acknowledged.is_none_or(|acknowledged| numbers.first + 3 > acknowledged));
                }
            }
        }
        assert!(
            refused > 50 && arrived_in_all > 5000 && lost_in_all > 1000 && probes > 50,
            "{refused} {arrived_in_all} {lost_in_all} {probes}"
        );
    }
}
