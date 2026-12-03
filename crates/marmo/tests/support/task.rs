//! Named task handles with explicit shutdown or join semantics.

use std::future::Future;

use tokio::task::{JoinError, JoinHandle};

/// A spawned test task that aborts on drop and can be shut down explicitly.
///
/// `shutdown` is for long-running listeners: it aborts the task, waits for it,
/// and turns a background panic into a test failure. `finish` is for finite
/// tasks that must complete; it waits without aborting.
#[must_use = "call shutdown().await or finish().await"]
pub struct TestTask<T = ()> {
    name: &'static str,
    handle: Option<JoinHandle<T>>,
}

impl<T> TestTask<T> {
    /// Wraps an existing join handle.
    pub fn new(name: &'static str, handle: JoinHandle<T>) -> Self {
        Self {
            name,
            handle: Some(handle),
        }
    }

    /// Aborts and waits for a long-running task.
    pub async fn shutdown(mut self) {
        let Some(handle) = self.handle.take() else {
            return;
        };
        handle.abort();
        match handle.await {
            Ok(_) => {}
            Err(error) if error.is_cancelled() => {}
            Err(error) => panic!("{} task failed: {error}", self.name),
        }
    }

    /// Waits for a finite task without aborting it.
    pub async fn finish(mut self) -> Result<T, JoinError> {
        let handle = self.handle.take().expect("test task was already finished");
        handle.await
    }
}

impl<T: Send + 'static> TestTask<T> {
    /// Spawns a task on the current Tokio runtime.
    pub fn spawn(name: &'static str, future: impl Future<Output = T> + Send + 'static) -> Self {
        Self::new(name, tokio::spawn(future))
    }
}

impl<T> Drop for TestTask<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}
