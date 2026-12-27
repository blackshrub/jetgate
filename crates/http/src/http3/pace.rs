//! How much of an answer leaves at once.
//!
//! The library sends ten datagrams and spreads the others over a round trip. On a line of 20 Mbit/s a picture of 40 KB then arrives 20 ms later
//! than from a server that sends it in one go. So here nothing waits until a whole first window is on its way, which is what RFC 9002 (7.7) has
//! as the limit. What goes beyond it spreads out, so that a large download does not flood a slow line.
use quinn_proto::{
    Connection, RttEstimator,
    congestion::{Controller, ControllerFactory, ControllerMetrics, Cubic, CubicConfig},
};
use std::{any::Any, sync::Arc, time::Instant};

/// How many bytes a client gets before its first acknowledgement. RFC 9002 advises a third of it, and then a page of 12 KB waits for a second
/// round trip.
const FIRST_WINDOW: u64 = 32 * 1200;
/// The library spreads nothing out while the window is larger than 32 bits can say. What stands above this is how many datagrams may leave.
const AT_ONCE: u64 = 1 << 40;

/// Makes one for each connection.
pub struct Pace(Arc<CubicConfig>);

impl Default for Pace {
    fn default() -> Self {
        let mut cubic = CubicConfig::default();
        cubic.initial_window(FIRST_WINDOW);
        Self(Arc::new(cubic))
    }
}

impl ControllerFactory for Pace {
    fn build(self: Arc<Self>, now: Instant, datagram: u16) -> Box<dyn Controller> {
        Box::new(Speed { cubic: Cubic::new(self.0.clone(), now, datagram), datagram: datagram.into(), under_way: 0, most: 0 })
    }
}

/// How many datagrams the library may be asked for. It tells the controller what has left only after all of them.
pub fn datagrams(quic: &Connection, most: usize) -> usize {
    let free = quic.congestion_state().window().checked_sub(AT_ONCE);
    most.min(free.map_or(usize::MAX, |free| free as usize)).max(1)
}

#[derive(Clone)]
struct Speed {
    cubic: Cubic,
    datagram: u64,
    /// Bytes that nobody has acknowledged yet.
    under_way: u64,
    /// The most there were since everything had arrived.
    most: u64,
}

impl Controller for Speed {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        if self.under_way == 0 {
            self.most = 0;
        }
        self.under_way += bytes;
        self.most = self.most.max(self.under_way);
        self.cubic.on_sent(now, bytes, last);
    }

    /// Before the first loss the window grows when half of it was in use, as in Linux. The library wants all of it, which no page would fill.
    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, had_no_more: bool, rtt: &RttEstimator) {
        let ControllerMetrics { congestion_window: window, ssthresh, .. } = self.cubic.metrics();
        let grows = window < 2 * self.most && ssthresh.is_some_and(|end| window < end);
        self.cubic.on_ack(now, sent, bytes, had_no_more && !grows, rtt);
    }

    fn on_end_acks(&mut self, now: Instant, under_way: u64, had_no_more: bool, last: Option<u64>) {
        self.under_way = under_way;
        self.cubic.on_end_acks(now, under_way, had_no_more, last);
    }

    fn on_congestion_event(&mut self, now: Instant, sent: Instant, nothing_arrives: bool, lost: u64) {
        self.under_way = self.under_way.saturating_sub(lost);
        self.cubic.on_congestion_event(now, sent, nothing_arrives, lost);
    }

    fn on_mtu_update(&mut self, datagram: u16) {
        self.datagram = datagram.into();
        self.cubic.on_mtu_update(datagram);
    }

    fn window(&self) -> u64 {
        let window = self.cubic.window();
        match window.min(FIRST_WINDOW).saturating_sub(self.under_way) / self.datagram {
            // The library counts one that is not finished as well.
            0 | 1 => window,
            free => AT_ONCE + free,
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        self.cubic.metrics()
    }

    /// For the same client at another address, where nothing is under way yet.
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self { under_way: 0, most: 0, ..self.clone() })
    }

    fn initial_window(&self) -> u64 {
        self.cubic.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
