//! Bound listeners, per-connection supervision, and the accept loops.

use tokio::task::JoinSet;

use crate::metrics::{MetricEvent, Metrics, TaskScope};

pub(super) fn reap_finished(
    tasks: &mut JoinSet<()>, metrics: &Metrics, scope: TaskScope, inbound: Option<&str>,
) {
    while let Some(result) = tasks.try_join_next() {
        record_task_result(&result, metrics, scope, inbound);
    }
}

pub(super) fn record_task_result(
    result: &Result<(), tokio::task::JoinError>, metrics: &Metrics, scope: TaskScope,
    inbound: Option<&str>,
) {
    if let Err(error) = result
        && !error.is_cancelled()
    {
        metrics.record(MetricEvent::TaskPanicked { scope, inbound });
    }
}
