//! Bounded fixed-rate congestion controller for Hysteria2 Brutal.
//!
//! `quinn` exposes a window-based controller and its own pacer. This controller
//! sets the window from a shared bytes-per-second rate and the smoothed RTT, so
//! the pacer's effective rate is close to the configured rate. It does not
//! reproduce quic-go's separate pacer and loss compensation; that is P3-9.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;
use std::time::Instant;

const MAX_WINDOW: u64 = 1024 * 1024 * 1024;
const INITIAL_WINDOW: u64 = 14_720;

/// Factory for the fixed-rate Brutal-compatible controller.
pub(crate) struct BrutalConfig {
    rate: Arc<AtomicU64>,
}

impl BrutalConfig {
    pub(crate) fn new(rate: Arc<AtomicU64>) -> Self {
        Self { rate }
    }
}

impl ControllerFactory for BrutalConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal {
            rate: Arc::clone(&self.rate),
            mtu: u64::from(current_mtu),
            srtt: Duration::from_millis(100),
        })
    }
}

struct Brutal {
    rate: Arc<AtomicU64>,
    mtu: u64,
    srtt: Duration,
}

impl Controller for Brutal {
    fn on_ack(
        &mut self, _now: Instant, _sent: Instant, _bytes: u64, _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.srtt = rtt.get().max(Duration::from_millis(1));
    }

    fn on_congestion_event(
        &mut self, _now: Instant, _sent: Instant, _is_persistent_congestion: bool, _lost_bytes: u64,
    ) {
        // Brutal is deliberately loss-insensitive.
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
    }

    fn window(&self) -> u64 {
        let rate = self.rate.load(Ordering::Relaxed);
        let window = (rate as f64 * self.srtt.as_secs_f64()) as u64;
        window.clamp(self.mtu.max(1), MAX_WINDOW)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: Arc::clone(&self.rate),
            mtu: self.mtu,
            srtt: self.srtt,
        })
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_tracks_the_shared_rate() {
        let rate = Arc::new(AtomicU64::new(1_000_000));
        let controller = Arc::new(BrutalConfig::new(Arc::clone(&rate))).build(Instant::now(), 1200);
        assert!(controller.window() > 1200);
        rate.store(0, Ordering::Relaxed);
        assert_eq!(controller.window(), 1200);
    }
}
