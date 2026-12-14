//! Bound listeners, per-connection supervision, and the accept loops.

use tokio::task::JoinSet;

use crate::metrics::{MetricEvent, Metrics};

pub(super) fn reap_finished(tasks: &mut JoinSet<()>, metrics: &Metrics) {
    while let Some(result) = tasks.try_join_next() {
        record_task_result(&result, metrics);
    }
}

pub(super) fn record_task_result(result: &Result<(), tokio::task::JoinError>, metrics: &Metrics) {
    if let Err(error) = result
        && !error.is_cancelled()
    {
        metrics.record(MetricEvent::TaskPanicked);
    }
}
