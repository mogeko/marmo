//! Injected process-identity routing over loopback.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use marmo::{
    config::Config,
    instance::{BuildError, Instance},
    provider::{ProcessInfo, ProcessRequest, ProcessResolver},
};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PROCESS_ROUTE: &str = r#"{
  "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 5 },
  "inbounds": [
    { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
  ],
  "outbounds": [{ "tag": "proxy", "protocol": "direct" }],
  "route": {
    "rules": [{ "process_name": ["curl"], "outbound": "reject" }],
    "final": "direct"
  }
}"#;

const DIRECT: &str = r#"{
  "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 5 },
  "inbounds": [
    { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
  ],
  "route": { "final": "direct" }
}"#;

struct FixedResolver {
    name: Option<&'static str>,
    calls: AtomicUsize,
}

impl FixedResolver {
    fn new(name: Option<&'static str>) -> Arc<Self> {
        Arc::new(Self {
            name,
            calls: AtomicUsize::new(0),
        })
    }
}

impl ProcessResolver for FixedResolver {
    fn resolve(&self, _request: &ProcessRequest) -> Option<ProcessInfo> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.name
            .map(|name| ProcessInfo::new(Some(Arc::from(name)), None))
    }
}

#[tokio::test]
async fn matches_an_injected_process_name() {
    let (echo, echo_task) = tcp_echo().await;
    let resolver = FixedResolver::new(Some("curl"));
    let instance = MarmoInstance::start_with(PROCESS_ROUTE, |builder| {
        builder.process_resolver(resolver.clone())
    })
    .await;
    let (_client, status) = socks5_connect_status(instance.address(), echo).await;
    assert_ne!(status, 0, "reject rule should not connect");

    instance.stop().await;
    echo_task.shutdown().await;
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn unknown_process_fails_open() {
    let (echo, echo_task) = tcp_echo().await;
    let resolver = FixedResolver::new(None);
    let instance = MarmoInstance::start_with(PROCESS_ROUTE, |builder| {
        builder.process_resolver(resolver.clone())
    })
    .await;

    let mut client = socks5_connect(instance.address(), echo).await;
    client.write_all(b"hello").await.expect("write");
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"hello");

    instance.stop().await;
    echo_task.shutdown().await;
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn resolver_is_not_called_without_process_rules() {
    let (echo, echo_task) = tcp_echo().await;
    let resolver = FixedResolver::new(Some("curl"));
    let instance =
        MarmoInstance::start_with(DIRECT, |builder| builder.process_resolver(resolver.clone()))
            .await;

    let mut client = socks5_connect(instance.address(), echo).await;
    client.write_all(b"?").await.expect("write");
    let mut buffer = [0_u8; 1];
    client.read_exact(&mut buffer).await.expect("read");

    instance.stop().await;
    echo_task.shutdown().await;
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn process_rules_without_a_resolver_fail_build() {
    let config = Config::from_json(PROCESS_ROUTE).expect("config");
    match Instance::builder(config).build() {
        Err(BuildError::MissingProcessResolver) => {}
        Ok(_) => panic!("build unexpectedly succeeded"),
        Err(other) => panic!("unexpected build error: {other:?}"),
    }
}
