//! marmo instance setup and shutdown for integration tests.

use std::net::SocketAddr;
use std::time::Duration;

use marmo::{
    Config, Instance, InstanceBuilder, InstanceHandle, MetricsSnapshot, Network, ServeError,
};
use tokio::time::timeout;

use super::task::TestTask;

/// One listener address reported by a bound instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundAddress {
    /// Inbound tag.
    pub tag: String,
    /// TCP or UDP.
    pub network: Network,
    /// Bound socket address.
    pub addr: SocketAddr,
}

/// A running marmo instance with its serve task under explicit lifecycle.
pub struct MarmoInstance {
    /// Every listener address, including a UDP address beside TCP.
    pub addrs: Vec<BoundAddress>,
    /// Cloneable control handle.
    pub handle: InstanceHandle,
    task: TestTask<Result<(), ServeError>>,
}

impl MarmoInstance {
    /// Builds, binds, and starts a marmo instance over `json`.
    pub async fn start(json: &str) -> Self {
        Self::start_with(json, |builder| builder).await
    }

    /// Like [`Self::start`], with a builder adjustment for injected providers.
    pub async fn start_with<F>(json: &str, configure: F) -> Self
    where
        F: FnOnce(InstanceBuilder) -> InstanceBuilder,
    {
        let config = Config::from_json(json).expect("config");
        let instance = configure(Instance::builder(config)).build().expect("build");
        let bound = instance.bind().await.expect("bind");
        let addrs = bound
            .local_addrs()
            .map(|bound| BoundAddress {
                tag: bound.tag.to_owned(),
                network: bound.network,
                addr: bound.addr,
            })
            .collect();
        let handle = bound.handle();
        let task = TestTask::spawn("marmo serve", bound.serve());
        Self {
            addrs,
            handle,
            task,
        }
    }

    /// Returns the first bound address.
    pub fn address(&self) -> SocketAddr {
        self.addrs.first().expect("inbound").addr
    }

    /// Returns the bound address for a network, if present.
    pub fn address_for(&self, network: Network) -> Option<SocketAddr> {
        self.addrs
            .iter()
            .find(|address| address.network == network)
            .map(|address| address.addr)
    }

    /// Returns a point-in-time metrics snapshot.
    pub fn metrics(&self) -> MetricsSnapshot {
        self.handle.metrics()
    }

    /// Requests shutdown and waits for the serve task to drain.
    pub async fn stop(self) {
        self.handle.shutdown();
        match timeout(Duration::from_secs(10), self.task.finish()).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => panic!("serve failed: {error:?}"),
            Ok(Err(error)) => panic!("serve task failed: {error}"),
            Err(_) => panic!("serve timeout"),
        }
    }
}
