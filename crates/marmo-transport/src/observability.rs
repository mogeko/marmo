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
