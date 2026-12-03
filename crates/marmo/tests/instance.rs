//! Public `Instance` lifecycle tests over loopback.

use std::net::SocketAddr;
use std::time::Duration;

use marmo::{BindError, BoundInstance, BuildError, Config, Instance, InstanceHandle, ServeError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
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

async fn echo_server() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("addr");
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    (address, task)
}

async fn start(
    json: &str,
) -> (
    SocketAddr,
    InstanceHandle,
    JoinHandle<Result<(), ServeError>>,
) {
    let config = Config::from_json(json).expect("config");
    let instance = Instance::builder(config).build().expect("build");
    let bound = instance.bind().await.expect("bind");
    let address = bound.local_addrs().next().expect("inbound").addr;
    let handle = bound.handle();
    let task = tokio::spawn(bound.serve());
    (address, handle, task)
}

async fn start_bound(json: &str) -> BoundInstance {
    let config = Config::from_json(json).expect("config");
    Instance::builder(config)
        .build()
        .expect("build")
        .bind()
        .await
        .expect("bind")
}

async fn stop(handle: InstanceHandle, task: JoinHandle<Result<(), ServeError>>) {
    handle.shutdown();
    timeout(Duration::from_secs(2), task)
        .await
        .expect("serve timeout")
        .expect("join")
        .expect("serve");
}

async fn wait_until<F: Fn() -> bool>(condition: F, what: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn socks5_connect(client: &mut TcpStream, target: SocketAddr) -> u8 {
    client.write_all(&[5, 1, 0]).await.expect("greeting");
    let mut method = [0_u8; 2];
    client.read_exact(&mut method).await.expect("method");
    assert_eq!(method, [5, 0]);

    let SocketAddr::V4(target) = target else {
        panic!("test target must be IPv4");
    };
    let mut request = Vec::with_capacity(10);
    request.extend_from_slice(&[5, 1, 0, 1]);
    request.extend_from_slice(&target.ip().octets());
    request.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&request).await.expect("request");

    let mut reply = [0_u8; 10];
    client.read_exact(&mut reply).await.expect("reply");
    assert_eq!(reply[0], 5);
    reply[1]
}

#[tokio::test]
async fn relays_through_socks5_connect() {
    let (echo, echo_task) = echo_server().await;
    let (address, handle, serve) = start(DIRECT).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, echo).await, 0);
    client.write_all(b"hello").await.expect("write");
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"hello");

    stop(handle, serve).await;
    echo_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relays_on_a_multi_thread_runtime() {
    let (echo, echo_task) = echo_server().await;
    let (address, handle, serve) = start(DIRECT).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, echo).await, 0);
    client.write_all(b"multi").await.expect("write");
    let mut buffer = [0_u8; 5];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"multi");

    stop(handle, serve).await;
    echo_task.abort();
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
    let (address, handle, serve) = start(json).await;
    let mut client = TcpStream::connect(address).await.expect("connect");
    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(3), client.read(&mut buffer))
        .await
        .expect("handshake timeout");
    assert!(matches!(result, Ok(0) | Err(_)));
    assert!(handle.metrics().timeouts_handshake >= 1);
    stop(handle, serve).await;
}

#[tokio::test]
async fn routes_to_a_configured_outbound() {
    let (echo, echo_task) = echo_server().await;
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
    let (address, handle, serve) = start(&json).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, echo).await, 0);
    client.write_all(b"ok").await.expect("write");
    let mut buffer = [0_u8; 2];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"ok");

    stop(handle, serve).await;
    echo_task.abort();
}

#[tokio::test]
async fn rejects_when_route_rejects() {
    let (address, handle, serve) = start(REJECT).await;
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(
        socks5_connect(&mut client, "127.0.0.1:9".parse().expect("addr")).await,
        2
    );

    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(1), client.read(&mut buffer)).await;
    assert!(matches!(result, Ok(Ok(0)) | Ok(Err(_))));
    stop(handle, serve).await;
}

#[tokio::test]
async fn idle_timeout_closes_the_relay() {
    let (echo, echo_task) = echo_server().await;
    let json = r#"{
      "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 1 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let (address, handle, serve) = start(json).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, echo).await, 0);
    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(3), client.read(&mut buffer))
        .await
        .expect("idle close");
    assert!(matches!(result, Ok(0) | Err(_)));
    assert!(handle.metrics().timeouts_idle >= 1);

    stop(handle, serve).await;
    echo_task.abort();
}

#[tokio::test]
async fn zero_idle_timeout_keeps_the_relay_open() {
    let (echo, echo_task) = echo_server().await;
    let json = r#"{
      "limits": { "handshake_timeout_s": 2, "idle_timeout_s": 0 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let (address, handle, serve) = start(json).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, echo).await, 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.write_all(b"z").await.expect("write");
    let mut buffer = [0_u8; 1];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"z");

    stop(handle, serve).await;
    echo_task.abort();
}

#[tokio::test]
async fn connection_limit_rejects_extra_clients() {
    let (echo, echo_task) = echo_server().await;
    let json = r#"{
      "limits": { "max_connections": 1, "handshake_timeout_s": 2 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let (address, handle, serve) = start(json).await;

    let mut first = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut first, echo).await, 0);
    first.write_all(b"x").await.expect("write");
    let mut echo_buffer = [0_u8; 1];
    first.read_exact(&mut echo_buffer).await.expect("echo");

    let mut second = TcpStream::connect(address).await.expect("connect");
    let mut method = [0_u8; 2];
    let result = timeout(Duration::from_secs(1), second.read_exact(&mut method)).await;
    assert!(matches!(result, Ok(Err(_)) | Err(_)));
    assert_eq!(handle.metrics().connections_rejected, 1);

    stop(handle, serve).await;
    echo_task.abort();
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
    let target_task = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.expect("accept");
        let mut buffer = [0_u8; 1];
        let _ = stream.read(&mut buffer).await;
    });

    let (address, handle, serve) = start(DIRECT).await;
    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, target_address).await, 0);
    handle.shutdown();

    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(2), client.read(&mut buffer))
        .await
        .expect("shutdown timeout");
    assert!(matches!(result, Ok(0) | Err(_)));

    let metrics = handle.clone();
    stop(handle, serve).await;
    target_task.await.expect("target task");
    assert_eq!(metrics.metrics().connections_active, 0);
}

#[tokio::test]
async fn connection_permit_is_released_after_close() {
    let (echo, echo_task) = echo_server().await;
    let json = r#"{
      "limits": { "max_connections": 1, "handshake_timeout_s": 2 },
      "inbounds": [
        { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:0" }
      ],
      "route": { "final": "direct" }
    }"#;
    let (address, handle, serve) = start(json).await;

    let mut first = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut first, echo).await, 0);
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
    assert_eq!(socks5_connect(&mut second, echo).await, 0);
    second.write_all(b"y").await.expect("write");
    second.read_exact(&mut byte).await.expect("echo");

    stop(handle, serve).await;
    echo_task.abort();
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
    let (address, handle, serve) = start(json).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    let mut buffer = [0_u8; 1];
    let result = timeout(Duration::from_secs(1), client.read(&mut buffer)).await;
    assert!(matches!(result, Ok(Ok(0)) | Ok(Err(_))));

    let metrics = handle.metrics();
    assert_eq!(metrics.connections_accepted, 0);
    assert_eq!(metrics.connections_rejected, 1);
    stop(handle, serve).await;
}

#[tokio::test]
async fn shutdown_stops_the_listener() {
    let (address, handle, serve) = start(DIRECT).await;
    stop(handle, serve).await;
    assert!(TcpStream::connect(address).await.is_err());
}

#[tokio::test]
async fn local_addrs_report_tags_and_network() {
    let bound = start_bound(DIRECT).await;
    let addrs: Vec<_> = bound.local_addrs().collect();
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs[0].tag, "socks");
    assert_eq!(addrs[0].network, marmo::Network::Tcp);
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
    let (echo, echo_task) = echo_server().await;
    let dead = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let dead_address = dead.local_addr().expect("addr");
    let dead_task = tokio::spawn(async move {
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
    let (address, handle, serve) = start(&json).await;

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, echo).await, 0);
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
    stop(handle, serve).await;
    let snapshot = metrics.metrics();
    assert!(snapshot.connections_accepted >= 1);
    assert_eq!(snapshot.connections_active, 0);
    assert_eq!(snapshot.connections_rejected, 0);
    assert!(snapshot.bytes_client_to_remote >= 8);
    assert!(snapshot.bytes_remote_to_client >= 8);
    dead_task.abort();
    echo_task.abort();
}

#[tokio::test]
async fn selector_health_probes_run_and_update_metrics() {
    let (echo, echo_task) = echo_server().await;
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
    let (address, handle, serve) = start(&json).await;
    let metrics = handle.clone();
    wait_until(|| metrics.metrics().health_probes >= 1, "health probe").await;
    assert_eq!(metrics.metrics().health_failures, 0);

    let mut client = TcpStream::connect(address).await.expect("connect");
    assert_eq!(socks5_connect(&mut client, echo).await, 0);
    client.write_all(b"h").await.expect("write");
    let mut buffer = [0_u8; 1];
    client.read_exact(&mut buffer).await.expect("read");
    assert_eq!(&buffer, b"h");

    stop(handle, serve).await;
    echo_task.abort();
}

struct EmptyDomains;

impl marmo::DomainSet for EmptyDomains {
    fn contains(&self, _domain: &str) -> bool {
        false
    }
}

struct EmptyIps;

impl marmo::IpSet for EmptyIps {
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
        Err(BuildError::Routing(marmo::RoutingError::UnknownDomainSet { path, tag })) => {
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
