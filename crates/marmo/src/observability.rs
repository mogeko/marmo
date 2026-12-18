#![allow(dead_code, unused_imports, unused_macros)]
//! Internal no-op-capable tracing facade.
//!
//! Business code uses these macros and [`InstrumentFuture`]; the `tracing`
//! feature toggles their implementation without scattering `cfg` attributes.
//! No `tracing` type is exposed in the public API.

use std::future::Future;

#[cfg(feature = "tracing")]
pub(crate) type Span = tracing::Span;

/// Disabled tracing span placeholder.
#[cfg(not(feature = "tracing"))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Span;

#[cfg(feature = "tracing")]
macro_rules! log_trace {
    ($($arg:tt)*) => { tracing::trace!($($arg)*) };
}
#[cfg(feature = "tracing")]
pub(crate) use log_trace;
#[cfg(not(feature = "tracing"))]
macro_rules! log_trace {
    ($($arg:tt)*) => {{}};
}
#[cfg(not(feature = "tracing"))]
pub(crate) use log_trace;

#[cfg(feature = "tracing")]
macro_rules! log_debug {
    ($($arg:tt)*) => { tracing::debug!($($arg)*) };
}
#[cfg(feature = "tracing")]
pub(crate) use log_debug;
#[cfg(not(feature = "tracing"))]
macro_rules! log_debug {
    ($($arg:tt)*) => {{}};
}
#[cfg(not(feature = "tracing"))]
pub(crate) use log_debug;

#[cfg(feature = "tracing")]
macro_rules! log_info {
    ($($arg:tt)*) => { tracing::info!($($arg)*) };
}
#[cfg(feature = "tracing")]
pub(crate) use log_info;
#[cfg(not(feature = "tracing"))]
macro_rules! log_info {
    ($($arg:tt)*) => {{}};
}
#[cfg(not(feature = "tracing"))]
pub(crate) use log_info;

#[cfg(feature = "tracing")]
macro_rules! log_warn {
    ($($arg:tt)*) => { tracing::warn!($($arg)*) };
}
#[cfg(feature = "tracing")]
pub(crate) use log_warn;
#[cfg(not(feature = "tracing"))]
macro_rules! log_warn {
    ($($arg:tt)*) => {{}};
}
#[cfg(not(feature = "tracing"))]
pub(crate) use log_warn;

#[cfg(feature = "tracing")]
macro_rules! debug_span {
    ($($arg:tt)*) => { tracing::debug_span!($($arg)*) };
}
#[cfg(feature = "tracing")]
pub(crate) use debug_span;
#[cfg(not(feature = "tracing"))]
macro_rules! debug_span {
    ($($arg:tt)*) => {
        $crate::observability::Span
    };
}
#[cfg(not(feature = "tracing"))]
pub(crate) use debug_span;

#[cfg(feature = "tracing")]
macro_rules! info_span {
    ($($arg:tt)*) => { tracing::info_span!($($arg)*) };
}
#[cfg(feature = "tracing")]
pub(crate) use info_span;
#[cfg(not(feature = "tracing"))]
macro_rules! info_span {
    ($($arg:tt)*) => {
        $crate::observability::Span
    };
}
#[cfg(not(feature = "tracing"))]
pub(crate) use info_span;

#[cfg(feature = "tracing")]
macro_rules! trace_span {
    ($($arg:tt)*) => { tracing::trace_span!($($arg)*) };
}
#[cfg(feature = "tracing")]
pub(crate) use trace_span;
#[cfg(not(feature = "tracing"))]
macro_rules! trace_span {
    ($($arg:tt)*) => {
        $crate::observability::Span
    };
}
#[cfg(not(feature = "tracing"))]
pub(crate) use trace_span;

pub(crate) fn current_span() -> Span {
    #[cfg(feature = "tracing")]
    {
        tracing::Span::current()
    }
    #[cfg(not(feature = "tracing"))]
    {
        Span
    }
}

/// Instruments a future with a span when tracing is enabled.
pub(crate) trait InstrumentFuture: Future + Sized {
    #[cfg(feature = "tracing")]
    fn instrument_with(self, span: Span) -> tracing::instrument::Instrumented<Self>;

    #[cfg(not(feature = "tracing"))]
    fn instrument_with(self, _span: Span) -> Self {
        self
    }
}

impl<F: Future + Sized> InstrumentFuture for F {
    #[cfg(feature = "tracing")]
    fn instrument_with(self, span: Span) -> tracing::instrument::Instrumented<Self> {
        tracing::Instrument::instrument(self, span)
    }
}

#[cfg(all(test, feature = "tracing"))]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("capture").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture_subscriber(capture: &Capture) -> impl tracing::Subscriber {
        tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::TRACE)
            .finish()
    }

    #[test]
    fn events_emitted_through_the_facade_include_structured_fields() {
        let capture = Capture::default();
        let subscriber = capture_subscriber(&capture);
        tracing::subscriber::with_default(subscriber, || {
            log_debug!(
                target: "marmo::test",
                inbound = "socks",
                outcome = "accepted",
            );
        });
        let output = String::from_utf8(capture.0.lock().expect("capture").clone()).expect("utf8");
        assert!(output.contains("marmo::test"));
        assert!(output.contains("inbound=\"socks\""));
        assert!(output.contains("outcome=\"accepted\""));
    }

    #[tokio::test]
    async fn instrumented_future_inherits_parent_span_context() {
        let capture = Capture::default();
        let subscriber = capture_subscriber(&capture);
        let _guard = tracing::subscriber::set_default(subscriber);
        let span = debug_span!(
            target: "marmo::test",
            "parent",
            inbound = "socks",
            network = "tcp",
        );
        async {
            log_debug!(target: "marmo_transport::test", outcome = "child");
        }
        .instrument_with(span)
        .await;
        let output = String::from_utf8(capture.0.lock().expect("capture").clone()).expect("utf8");
        assert!(output.contains("marmo_transport::test"));
        assert!(output.contains("outcome=\"child\""));
        assert!(output.contains("parent"));
    }
}
