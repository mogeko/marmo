//! Public `Instance` lifecycle tests over loopback.

mod support;

use support::*;

use std::time::Duration;

use marmo::{
    config::Config,
    instance::{BindError, BoundInstance, BuildError, Instance},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const DIRECT: &str = r#"{
  "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 5 },
  "inbounds": [
    { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
  ],
  "outbounds": [
    { "tag": "proxy", "protocol": "direct" }
  ],
  "route": { "final": "direct" }
}"#;

const REJECT: &str = r#"{
  "limits": { "handshake_timeout_s": 2 },
  "inbounds": [
    { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
  ],
  "route": { "final": "reject" }
}"#;

async fn start_bound(json: &str) -> BoundInstance {
    let config = Config::from_json(json).expect("config");
    Instance::builder(config)
        .build()
        .expect("build")
        .bind()
        .await
        .expect("bind")
}

#[tokio::test]
async fn relays_through_socks5_connect() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(b"hello").await.expect("write");
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"hello");

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_on_a_multi_thread_runtime() {
    let (echo, echo_task) = tcp_echo().await;
    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(b"multi").await.expect("write");
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"multi");

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn silent_handshake_hits_the_absolute_deadline() {
    let json = r#"{
      "limits": { "handshake_timeout_s": 1, "idle_timeout_s": 5 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let instance = MarmoInstance::start(json).await;
    let address = instance.address();
    let handle = instance.handle.clone();
    let mut client = TcpStream::connect(address).await.expect("connect");
    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(3), client.read(&mut buffer))
        .await
        .expect("handshake timeout");
    assert!(matches!(result, Ok(0) | Err(_)));
    assert!(handle.metrics().timeouts_handshake >= 1);
    instance.stop().await;
}

#[tokio::test]
async fn routes_to_a_configured_outbound() {
    let (echo, echo_task) = tcp_echo().await;
    let json = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [{{ "tag": "proxy", "protocol": "direct" }}],
          "route": {{
            "rules": [{{ "port": [{}], "outbound": "proxy" }}],
            "final": "reject"
          }}
        }}"#,
        echo.port()
    );
    let instance = MarmoInstance::start(&json).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(b"ok").await.expect("write");
    let mut buffer = [0_u8; 2];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ok");

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn rejects_when_route_rejects() {
    let instance = MarmoInstance::start(REJECT).await;
    let address = instance.address();
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(
        socks5_connect_on(&mut client, "127.0.0.1:9".parse().expect("addr")).await,
        2
    );

    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(1), client.read(&mut buffer)).await;
    assert!(matches!(result, Ok(Ok(0)) | Ok(Err(_))));
    instance.stop().await;
}

#[tokio::test]
async fn idle_timeout_closes_the_relay() {
    let (echo, echo_task) = tcp_echo().await;
    let json = r#"{
      "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 1 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let instance = MarmoInstance::start(json).await;
    let address = instance.address();
    let handle = instance.handle.clone();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(3), client.read(&mut buffer))
        .await
        .expect("idle close");
    assert!(matches!(result, Ok(0) | Err(_)));
    assert!(handle.metrics().timeouts_idle >= 1);

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn zero_idle_timeout_keeps_the_relay_open() {
    let (echo, echo_task) = tcp_echo().await;
    let json = r#"{
      "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 0 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let instance = MarmoInstance::start(json).await;
    let address = instance.address();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.write_all(b"z").await.expect("write");
    let mut buffer = [0_u8; 1];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"z");

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn connection_limit_rejects_extra_clients() {
    let (echo, echo_task) = tcp_echo().await;
    let json = r#"{
      "limits": { "max_connections": 1, "handshake_timeout_s": 2 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let instance = MarmoInstance::start(json).await;
    let address = instance.address();
    let handle = instance.handle.clone();

    let mut first = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut first, echo).await, 0);
    first.write_all(b"x").await.expect("write");
    let mut echo_buffer = [0_u8; 1];
    first.read_exact(&mut echo_buffer).await.expect("echo");

    let mut second = TcpStream::connect(address).await.expect("connect");
    let mut method = [0_u8; 2];
    let result = timeout(Duration::from_secs(1), second.read_exact(&mut method)).await;
    assert!(matches!(result, Ok(Err(_)) | Err(_)));
    assert_eq!(handle.metrics().connections_rejected, 1);

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn external_shutdown_stops_serve() {
    let bound = start_bound(DIRECT).await;
    let (shutdown, wait) = tokio::sync::oneshot::channel();
    let serve = tokio::spawn(bound.serve_with_shutdown(async move {
        let _ = wait.await;
    }));
    shutdown.send(()).expect("shutdown");
    timeout(Duration::from_secs(2), serve)
        .await
        .expect("serve timeout")
        .expect("join")
        .expect("serve");
}

#[tokio::test]
async fn instance_serve_stops_via_handle() {
    let config = Config::from_json(DIRECT).expect("config");
    let instance = Instance::builder(config).build().expect("build");
    let handle = instance.handle();
    assert!(!handle.is_shutdown());
    let _ = instance.metrics();

    let serve = tokio::spawn(instance.serve());
    handle.shutdown();
    timeout(Duration::from_secs(2), serve)
        .await
        .expect("serve timeout")
        .expect("join")
        .expect("serve");
    assert!(handle.is_shutdown());
}

#[tokio::test]
async fn instance_serve_with_shutdown_stops() {
    let config = Config::from_json(DIRECT).expect("config");
    let instance = Instance::builder(config).build().expect("build");
    let (shutdown, wait) = tokio::sync::oneshot::channel();

    let serve = tokio::spawn(instance.serve_with_shutdown(async move {
        let _ = wait.await;
    }));
    shutdown.send(()).expect("shutdown");
    timeout(Duration::from_secs(2), serve)
        .await
        .expect("serve timeout")
        .expect("join")
        .expect("serve");
}

#[tokio::test]
async fn bind_failure_rolls_back_earlier_listeners() {
    let occupied = TcpListener::bind(("127.0.0.1", 0)).await.expect("occupied");
    let occupied_address = occupied.local_addr().expect("occupied addr");
    let good = TcpListener::bind(("127.0.0.1", 0)).await.expect("good");
    let good_port = good.local_addr().expect("good addr").port();
    drop(good);

    let json = format!(
        r#"{{
          "inbounds": [
            {{ "tag": "first", "protocol": "socks5", "listen": "127.0.0.1:{good_port}" }},
            {{ "tag": "second", "protocol": "socks5", "listen": "127.0.0.1:{}" }}
          ],
          "route": {{ "final": "direct" }}
        }}"#,
        occupied_address.port()
    );
    let config = Config::from_json(&json).expect("config");
    let error = match Instance::builder(config)
        .build()
        .expect("build")
        .bind()
        .await
    {
        Ok(_) => panic!("bind unexpectedly succeeded"),
        Err(error) => error,
    };

    match error {
        BindError::Inbound { inbound, .. } => assert_eq!(inbound, "second"),
        other => panic!("unexpected bind error: {other:?}"),
    }
    TcpListener::bind(("127.0.0.1", good_port))
        .await
        .expect("first listener should be closed");
    drop(occupied);
}

#[tokio::test]
async fn shutdown_cancels_an_in_flight_relay() {
    let target = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let target_address = target.local_addr().expect("addr");
    let target_task = TestTask::spawn("target", async move {
        let (mut stream, _) = target.accept().await.expect("accept");
        let mut buffer = [0_u8; 1];
        let _ = stream.read(&mut buffer).await;
    });

    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();
    let handle = instance.handle.clone();
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, target_address).await, 0);
    handle.shutdown();

    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(2), client.read(&mut buffer))
        .await
        .expect("shutdown timeout");
    assert!(matches!(result, Ok(0) | Err(_)));

    let metrics = handle.clone();
    instance.stop().await;
    target_task.finish().await.expect("target task");
    assert_eq!(metrics.metrics().connections_active, 0);
}

#[tokio::test]
async fn connection_permit_is_released_after_close() {
    let (echo, echo_task) = tcp_echo().await;
    let json = r#"{
      "limits": { "max_connections": 1, "handshake_timeout_s": 2 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let instance = MarmoInstance::start(json).await;
    let address = instance.address();
    let handle = instance.handle.clone();

    let mut first = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut first, echo).await, 0);
    first.write_all(b"x").await.expect("write");
    let mut byte = [0_u8; 1];
    first.read_exact(&mut byte).await.expect("echo");
    drop(first);

    let metrics = handle.clone();
    wait_until(
        || metrics.metrics().connections_active == 0,
        "connection close",
    )
    .await;

    let mut second = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut second, echo).await, 0);
    second.write_all(b"y").await.expect("write");
    second.read_exact(&mut byte).await.expect("echo");

    instance.stop().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn zero_max_connections_rejects_every_client() {
    let json = r#"{
      "limits": { "max_connections": 0, "handshake_timeout_s": 2 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let instance = MarmoInstance::start(json).await;
    let address = instance.address();
    let handle = instance.handle.clone();

    let mut client = TcpStream::connect(address).await.expect("connect");
    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(1), client.read(&mut buffer)).await;
    assert!(matches!(result, Ok(Ok(0)) | Ok(Err(_))));

    let metrics = handle.metrics();
    assert_eq!(metrics.connections_accepted, 0);
    assert_eq!(metrics.connections_rejected, 1);
    instance.stop().await;
}

#[tokio::test]
async fn shutdown_stops_the_listener() {
    let instance = MarmoInstance::start(DIRECT).await;
    let address = instance.address();
    instance.stop().await;
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn local_addrs_report_tags_and_network() {
    let bound = start_bound(DIRECT).await;
    let addrs: Vec<_> = bound.local_addrs().collect();
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs[0].tag, "socks");
    assert_eq!(addrs[0].network, marmo::net::Network::Tcp);
    assert_ne!(addrs[0].addr.port(), 0);
}

#[test]
fn build_without_a_runtime_fails() {
    let config = Config::from_json(DIRECT).expect("config");
    match Instance::builder(config).build() {
        Err(BuildError::NoRuntime) => {}
        Ok(_) => panic!("build unexpectedly succeeded"),
        Err(other) => panic!("unexpected build error: {other:?}"),
    }
}

#[tokio::test]
async fn builds_selector_outbounds() {
    let config = Config::from_json(
        r#"{
          "outbounds": [
            { "tag": "d", "protocol": "direct" },
            { "tag": "s", "protocol": "selector", "nodes": ["d"], "strategy": "manual" }
          ],
          "route": { "final": "d" }
        }"#,
    )
    .expect("config");
    assert!(Instance::builder(config).build().is_ok());
}

#[tokio::test]
async fn selector_falls_back_after_a_dead_node() {
    let (echo, echo_task) = tcp_echo().await;
    let dead = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let dead_address = dead.local_addr().expect("addr");
    let dead_task = TestTask::spawn("dead target", async move {
        let _ = dead.accept().await;
    });
    let json = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [
            {{ "tag": "dead", "protocol": "http", "server": "127.0.0.1:{}" }},
            {{ "tag": "direct", "protocol": "direct" }},
            {{ "tag": "group", "protocol": "selector",
               "nodes": ["dead", "direct"], "strategy": "fallback" }}
          ],
          "route": {{ "final": "group" }}
        }}"#,
        dead_address.port()
    );
    let instance = MarmoInstance::start(&json).await;
    let address = instance.address();
    let handle = instance.handle.clone();

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(b"fallback").await.expect("write");
    let mut buffer = [0_u8; 8];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"fallback");

    drop(client);
    let metrics = handle.clone();
    wait_until(
        || {
            let snapshot = metrics.metrics();
            snapshot.connections_active == 0
                && snapshot.bytes_client_to_remote >= 8
                && snapshot.bytes_remote_to_client >= 8
        },
        "relay metrics",
    )
    .await;
    instance.stop().await;
    let snapshot = metrics.metrics();
    assert!(snapshot.connections_accepted >= 1);
    assert_eq!(snapshot.connections_active, 0);
    assert_eq!(snapshot.connections_rejected, 0);
    assert!(snapshot.bytes_client_to_remote >= 8);
    assert!(snapshot.bytes_remote_to_client >= 8);
    dead_task.shutdown().await;
    echo_task.shutdown().await;
}

#[tokio::test]
async fn selector_health_probes_run_and_update_metrics() {
    let (echo, echo_task) = tcp_echo().await;
    let json = format!(
        r#"{{
          "limits": {{ "handshake_timeout_s": 2, "idle_timeout_s": 5 }},
          "inbounds": [
            {{ "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }}
          ],
          "outbounds": [
            {{ "tag": "direct", "protocol": "direct" }},
            {{ "tag": "group", "protocol": "selector", "nodes": ["direct"],
               "strategy": "least_latency",
               "health_check": {{ "target": "127.0.0.1:{}", "interval_s": 1, "timeout_s": 1 }} }}
          ],
          "route": {{ "final": "group" }}
        }}"#,
        echo.port()
    );
    let instance = MarmoInstance::start(&json).await;
    let address = instance.address();
    let handle = instance.handle.clone();
    let metrics = handle.clone();
    wait_until(|| metrics.metrics().health_probes >= 1, "health probe").await;
    assert_eq!(metrics.metrics().health_failures, 0);

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect_on(&mut client, echo).await, 0);
    client.write_all(b"h").await.expect("write");
    let mut buffer = [0_u8; 1];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"h");

    instance.stop().await;
    echo_task.shutdown().await;
}

struct EmptyDomains;

impl marmo::provider::DomainSet for EmptyDomains {
    fn contains(&self, _domain: &str) -> bool {
        false
    }
}

struct EmptyIps;

impl marmo::provider::IpSet for EmptyIps {
    fn contains(&self, _address: std::net::IpAddr) -> bool {
        false
    }
}

const RULE_SETS: &str = r#"{
  "outbounds": [{ "tag": "a", "protocol": "direct" }],
  "route": {
    "rules": [
      { "domain_set": ["sites"], "outbound": "a" },
      { "geoip": ["ips"], "outbound": "a" }
    ],
    "final": "direct"
  }
}"#;

#[tokio::test]
async fn builds_with_injected_rule_sets() {
    let config = Config::from_json(RULE_SETS).expect("config");
    match Instance::builder(config).build() {
        Err(BuildError::Routing(marmo::routing::RoutingError::UnknownDomainSet { path, tag })) => {
            assert_eq!(path, "route.rules[0].domain_set[0]");
            assert_eq!(tag, "sites");
        }
        Ok(_) => panic!("build unexpectedly succeeded"),
        Err(other) => panic!("unexpected: {other:?}"),
    }

    let config = Config::from_json(RULE_SETS).expect("config");
    let instance = Instance::builder(config)
        .domain_set("sites", std::sync::Arc::new(EmptyDomains))
        .ip_set("ips", std::sync::Arc::new(EmptyIps))
        .build()
        .expect("build");
    drop(instance);
}

#[tokio::test]
async fn rejects_duplicate_rule_set_tags() {
    let config = Config::from_json(RULE_SETS).expect("config");
    let result = Instance::builder(config)
        .domain_set("sites", std::sync::Arc::new(EmptyDomains))
        .domain_set("sites", std::sync::Arc::new(EmptyDomains))
        .build();
    assert!(matches!(result, Err(BuildError::RuleSet { .. })));
}
