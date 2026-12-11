//! Bounded Brutal-compatible congestion controller for Hysteria2.
//!
//! The controller follows the reference window and loss compensation:
//! `window = rate × effective RTT / ack_rate`, where the effective RTT grows
//! from one to two BDP as the peer's ACK delay approaches the smoothed RTT.
//! `quinn` derives its pacer from the same window, so the window is kept at
//! the throughput-equivalent BDP rather than the reference's fixed two BDP.
//! This is the bounded approximation accepted by ADR-0050.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use quinn::congestion::{BbrConfig, Controller, ControllerFactory};
use quinn_proto::RttEstimator;

const MAX_WINDOW: u64 = 1024 * 1024 * 1024;
const INITIAL_WINDOW: u64 = 14_720;
/// Largest rate that can be represented exactly before converting to `f64`.
const MAX_RATE: u64 = 1 << 53;
const MIN_RTT: Duration = Duration::from_millis(1);
const MAX_ACK_DELAY: Duration = Duration::from_secs(1);
const ACK_SLOTS: usize = 5;
const ACK_MIN_SAMPLES: u64 = 50;
const ACK_FLOOR: f64 = 0.8;

/// Factory for the Brutal-compatible controller with a BBR fallback.
pub(crate) struct BrutalConfig {
    rate: Arc<AtomicU64>,
}

impl BrutalConfig {
    pub(crate) fn new(rate: Arc<AtomicU64>) -> Self {
        Self { rate }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let fallback = Arc::new(BbrConfig::default()).build(now, current_mtu);
        Box::new(BrutalController {
            rate: Arc::clone(&self.rate),
            fallback,
            state: BrutalState::new(now, current_mtu),
        })
    }
}

/// Brutal window and loss-compensation state for one connection.
#[derive(Clone)]
struct BrutalState {
    srtt: Duration,
    ack_delay: Duration,
    mtu: u64,
    ack_rate: AckRate,
}

impl BrutalState {
    fn new(now: Instant, current_mtu: u16) -> Self {
        Self {
            srtt: Duration::from_millis(100),
            ack_delay: Duration::ZERO,
            mtu: u64::from(current_mtu),
            ack_rate: AckRate::new(now),
        }
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, rtt: &RttEstimator) {
        self.srtt = rtt.get().max(MIN_RTT);
        let raw = now.saturating_duration_since(sent);
        let sample = raw
            .saturating_sub(self.srtt)
            .min(self.srtt)
            .min(MAX_ACK_DELAY);
        self.ack_delay = smooth(self.ack_delay, sample);
        self.ack_rate.record_ack(now);
    }

    fn on_loss(&mut self, now: Instant, lost_bytes: u64) {
        if lost_bytes == 0 {
            return;
        }
        let packets = lost_bytes.div_ceil(self.mtu.max(1));
        self.ack_rate.record_loss(now, packets);
    }

    fn window(&self, rate: u64) -> u64 {
        let srtt = self.srtt.max(MIN_RTT);
        let effective = srtt + self.ack_delay.min(srtt);
        let rate = rate.min(MAX_RATE);
        let window = (rate as f64 * effective.as_secs_f64() / self.ack_rate.rate()) as u64;
        // `quinn` blocks when `in_flight + bytes_to_send >= window`, so a
        // one-MTU window would block every full-sized packet.
        let minimum = self.mtu.saturating_mul(2).max(1);
        window.clamp(minimum, MAX_WINDOW)
    }

    fn set_mtu(&mut self, current_mtu: u16) {
        self.mtu = u64::from(current_mtu);
    }
}

/// Five one-second slots of ACK and loss counts, matching the reference.
#[derive(Clone)]
struct AckRate {
    slots: [AckSlot; ACK_SLOTS],
    epoch: Instant,
    rate: f64,
}

#[derive(Clone, Copy, Default)]
struct AckSlot {
    second: u64,
    acked: u64,
    lost: u64,
}

impl AckRate {
    fn new(epoch: Instant) -> Self {
        Self {
            slots: [AckSlot::default(); ACK_SLOTS],
            epoch,
            rate: 1.0,
        }
    }

    fn record_ack(&mut self, now: Instant) {
        self.record(now, true, 1);
    }

    fn record_loss(&mut self, now: Instant, packets: u64) {
        if packets > 0 {
            self.record(now, false, packets);
        }
    }

    fn record(&mut self, now: Instant, acked: bool, packets: u64) {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let index = (second % ACK_SLOTS as u64) as usize;
        let slot = &mut self.slots[index];
        if slot.second != second {
            *slot = AckSlot {
                second,
                ..AckSlot::default()
            };
        }
        if acked {
            slot.acked = slot.acked.saturating_add(packets);
        } else {
            slot.lost = slot.lost.saturating_add(packets);
        }
        self.recompute(second);
    }

    fn recompute(&mut self, current: u64) {
        let oldest = current.saturating_sub(ACK_SLOTS as u64);
        let mut acked = 0_u64;
        let mut lost = 0_u64;
        for slot in &self.slots {
            if slot.second >= oldest && slot.second <= current {
                acked = acked.saturating_add(slot.acked);
                lost = lost.saturating_add(slot.lost);
            }
        }
        let total = acked.saturating_add(lost);
        self.rate = if total < ACK_MIN_SAMPLES {
            1.0
        } else {
            (acked as f64 / total as f64).max(ACK_FLOOR)
        };
    }

    fn rate(&self) -> f64 {
        self.rate
    }
}

/// The active controller: Brutal while the shared rate is positive, BBR at 0.
struct BrutalController {
    rate: Arc<AtomicU64>,
    fallback: Box<dyn Controller>,
    state: BrutalState,
}

impl BrutalController {
    fn brutal(&self) -> Option<u64> {
        let rate = self.rate.load(Ordering::Relaxed);
        (rate > 0).then_some(rate)
    }
}

impl Controller for BrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.fallback.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &RttEstimator,
    ) {
        self.state.on_ack(now, sent, rtt);
        self.fallback.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self, now: Instant, in_flight: u64, app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.fallback
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self, now: Instant, sent: Instant, is_persistent_congestion: bool, lost_bytes: u64,
    ) {
        self.state.on_loss(now, lost_bytes);
        self.fallback
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.state.set_mtu(new_mtu);
        self.fallback.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        match self.brutal() {
            Some(rate) => self.state.window(rate),
            None => self.fallback.window(),
        }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: Arc::clone(&self.rate),
            fallback: self.fallback.clone_box(),
            state: self.state.clone(),
        })
    }

    fn initial_window(&self) -> u64 {
        if self.brutal().is_some() {
            INITIAL_WINDOW
        } else {
            self.fallback.initial_window()
        }
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

fn smooth(previous: Duration, sample: Duration) -> Duration {
    let nanos = (previous.as_nanos() * 7 + sample.as_nanos()) / 8;
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller(rate: u64) -> (Arc<AtomicU64>, Box<dyn Controller>) {
        let shared = Arc::new(AtomicU64::new(rate));
        let controller =
            Arc::new(BrutalConfig::new(Arc::clone(&shared))).build(Instant::now(), 1200);
        (shared, controller)
    }

    #[test]
    fn window_tracks_the_shared_rate() {
        let (rate, controller) = controller(1_000_000);
        let active = controller.window();
        assert!(active > 1200);
        rate.store(0, Ordering::Relaxed);
        assert!(controller.window() > 0);
        assert_ne!(controller.window(), active);
    }

    #[test]
    fn ack_rate_stays_one_until_enough_samples() {
        let now = Instant::now();
        let mut ack_rate = AckRate::new(now);
        ack_rate.record_loss(now, 49);
        assert_eq!(ack_rate.rate(), 1.0);
    }

    #[test]
    fn ack_rate_compensates_loss() {
        let now = Instant::now();
        let mut ack_rate = AckRate::new(now);
        for _ in 0..80 {
            ack_rate.record_ack(now);
        }
        ack_rate.record_loss(now, 20);
        assert_eq!(ack_rate.rate(), 0.8);
    }

    #[test]
    fn ack_rate_has_a_floor() {
        let now = Instant::now();
        let mut ack_rate = AckRate::new(now);
        for _ in 0..50 {
            ack_rate.record_ack(now);
        }
        ack_rate.record_loss(now, 50);
        assert_eq!(ack_rate.rate(), 0.8);
    }

    #[test]
    fn ack_rate_expires_old_slots() {
        let now = Instant::now();
        let mut ack_rate = AckRate::new(now);
        ack_rate.record_loss(now, 100);
        assert_eq!(ack_rate.rate(), 0.8);
        let later = now + Duration::from_secs(10);
        for _ in 0..50 {
            ack_rate.record_ack(later);
        }
        assert_eq!(ack_rate.rate(), 1.0);
    }

    #[test]
    fn window_expands_with_ack_delay() {
        let mut state = BrutalState::new(Instant::now(), 1200);
        state.srtt = Duration::from_millis(100);
        state.ack_delay = Duration::ZERO;
        let base = state.window(10_000_000);
        state.ack_delay = Duration::from_millis(100);
        let delayed = state.window(10_000_000);
        assert_eq!(base, 1_000_000);
        assert_eq!(delayed, 2_000_000);
    }

    #[test]
    fn ack_delay_smoothing_converges() {
        let mut delay = Duration::ZERO;
        for _ in 0..64 {
            delay = smooth(delay, Duration::from_millis(100));
        }
        assert!(delay > Duration::from_millis(90));
        assert!(delay <= Duration::from_millis(100));
    }

    #[test]
    fn lost_bytes_are_counted_as_packets() {
        let now = Instant::now();
        let mut state = BrutalState::new(now, 1200);
        for _ in 0..6 {
            state.on_loss(now, 10_000);
        }
        assert_eq!(state.ack_rate.rate(), 0.8);
    }

    #[test]
    fn window_is_bounded_below_two_mtu() {
        let mut state = BrutalState::new(Instant::now(), 1200);
        state.srtt = Duration::from_millis(100);
        assert_eq!(state.window(1), 2400);
    }
}
