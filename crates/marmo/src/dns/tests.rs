use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::Notify;

    use super::*;

    type Reply = Result<DnsAnswer, DnsError>;

    struct Fake {
        calls: AtomicUsize,
        replies: Mutex<VecDeque<Reply>>,
        delay: Duration,
    }

    impl Fake {
        fn new(replies: Vec<Reply>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                replies: Mutex::new(replies.into()),
                delay: Duration::ZERO,
            })
        }

        fn delayed(delay: Duration) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                replies: Mutex::new(VecDeque::new()),
                delay,
            })
        }
    }

    impl DnsResolver for Fake {
        fn resolve<'a>(&'a self, _name: &'a str) -> DnsFuture<'a, Result<DnsAnswer, DnsError>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
                self.replies
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .pop_front()
                    .unwrap_or(Err(DnsError::Unavailable))
            })
        }
    }

    struct Blocking {
        started: Arc<Notify>,
        release: Arc<Notify>,
    }

    impl DnsResolver for Blocking {
        fn resolve<'a>(&'a self, _name: &'a str) -> DnsFuture<'a, Result<DnsAnswer, DnsError>> {
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                Ok(answer(&["127.0.0.1"], 60))
            })
        }
    }

    fn answer(addresses: &[&str], ttl_s: u64) -> DnsAnswer {
        DnsAnswer::new(
            addresses
                .iter()
                .map(|address| address.parse().expect("ip"))
                .collect(),
            Duration::from_secs(ttl_s),
        )
    }

    fn policy(timeout_ms: u64, capacity: usize, max_inflight: usize) -> Policy {
        Policy {
            timeout: Duration::from_millis(timeout_ms),
            capacity,
            min_ttl: Duration::ZERO,
            max_ttl: Duration::from_secs(3600),
            negative_ttl: Duration::from_secs(30),
            max_inflight,
        }
    }

    fn runtime(plan: Plan, policy: Policy) -> Arc<DnsRuntime> {
        Arc::new(DnsRuntime::new(plan, policy, Metrics::new(None)))
    }

    fn injected(resolver: Arc<dyn DnsResolver>) -> Plan {
        Plan::Injected(resolver)
    }

    #[tokio::test]
    async fn caches_positive_answers() {
        let fake = Fake::new(vec![
            Ok(answer(&["127.0.0.1"], 60)),
            Ok(answer(&["127.0.0.2"], 60)),
        ]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 8, 4),
        );

        let first = runtime.resolve("example.com").await.expect("first");
        let second = runtime.resolve("example.com").await.expect("second");
        assert_eq!(&*first, &[IpAddr::from([127, 0, 0, 1])]);
        assert_eq!(&*second, &[IpAddr::from([127, 0, 0, 1])]);
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        let snapshot = runtime.metrics.snapshot();
        assert_eq!(snapshot.dns_queries, 1);
        assert_eq!(snapshot.dns_cache_hits, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn expires_positive_answers() {
        let fake = Fake::new(vec![
            Ok(DnsAnswer::new(
                vec![IpAddr::from([127, 0, 0, 1])],
                Duration::from_millis(5),
            )),
            Ok(answer(&["127.0.0.2"], 60)),
        ]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 8, 4),
        );

        runtime.resolve("example.com").await.expect("first");
        tokio::time::sleep(Duration::from_millis(20)).await;
        runtime.resolve("example.com").await.expect("second");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_churn_keeps_the_eviction_queue_bounded() {
        let mut answers = Vec::new();
        for _ in 0..6 {
            answers.push(Ok(DnsAnswer::new(
                vec![IpAddr::from([127, 0, 0, 1])],
                Duration::from_millis(1),
            )));
        }
        let fake = Fake::new(answers);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 2, 4),
        );

        for _ in 0..3 {
            runtime.resolve("a.test").await.expect("a");
            runtime.resolve("b.test").await.expect("b");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let cache = runtime
            .cache
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        assert!(cache.entries.len() <= 2);
        assert!(cache.order.len() <= 2);
    }

    #[tokio::test]
    async fn evicts_the_oldest_entry_at_capacity() {
        let fake = Fake::new(vec![
            Ok(answer(&["127.0.0.1"], 60)),
            Ok(answer(&["127.0.0.2"], 60)),
            Ok(answer(&["127.0.0.3"], 60)),
        ]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 1, 4),
        );

        runtime.resolve("a.test").await.expect("a");
        runtime.resolve("b.test").await.expect("b");
        runtime.resolve("a.test").await.expect("a again");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn disabled_cache_still_queries() {
        let fake = Fake::new(vec![
            Ok(answer(&["127.0.0.1"], 60)),
            Ok(answer(&["127.0.0.1"], 60)),
        ]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 0, 4),
        );

        runtime.resolve("example.com").await.expect("first");
        runtime.resolve("example.com").await.expect("second");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        assert_eq!(runtime.metrics.snapshot().dns_cache_hits, 0);
    }

    #[tokio::test]
    async fn caches_negative_answers() {
        let fake = Fake::new(vec![Err(DnsError::NotFound), Err(DnsError::NotFound)]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 8, 4),
        );

        assert!(matches!(
            runtime.resolve("example.com").await,
            Err(DnsError::NotFound)
        ));
        assert!(matches!(
            runtime.resolve("example.com").await,
            Err(DnsError::NotFound)
        ));
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.metrics.snapshot().dns_failures, 0);
    }

    #[tokio::test]
    async fn does_not_cache_transport_errors() {
        let fake = Fake::new(vec![Err(DnsError::Unavailable), Err(DnsError::Unavailable)]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 8, 4),
        );

        assert!(matches!(
            runtime.resolve("example.com").await,
            Err(DnsError::Unavailable)
        ));
        assert!(matches!(
            runtime.resolve("example.com").await,
            Err(DnsError::Unavailable)
        ));
        assert_eq!(fake.calls.load(Ordering::SeqCst), 2);
        assert_eq!(runtime.metrics.snapshot().dns_failures, 2);
    }

    #[tokio::test]
    async fn uses_fallback_after_a_transport_error() {
        let primary = Fake::new(vec![Err(DnsError::Unavailable)]);
        let fallback = Fake::new(vec![Ok(answer(&["127.0.0.1"], 60))]);
        let runtime = runtime(
            Plan::Builtin {
                primary: Arc::clone(&primary) as Arc<dyn DnsResolver>,
                fallback: Some(Arc::clone(&fallback) as Arc<dyn DnsResolver>),
            },
            policy(100, 8, 4),
        );

        let addresses = runtime.resolve("example.com").await.expect("resolve");
        assert_eq!(&*addresses, &[IpAddr::from([127, 0, 0, 1])]);
        assert_eq!(primary.calls.load(Ordering::SeqCst), 1);
        assert_eq!(fallback.calls.load(Ordering::SeqCst), 1);
        assert_eq!(runtime.metrics.snapshot().dns_fallbacks, 1);
    }

    #[tokio::test]
    async fn does_not_fall_back_on_not_found() {
        let primary = Fake::new(vec![Err(DnsError::NotFound)]);
        let fallback = Fake::new(vec![Ok(answer(&["127.0.0.1"], 60))]);
        let runtime = runtime(
            Plan::Builtin {
                primary: Arc::clone(&primary) as Arc<dyn DnsResolver>,
                fallback: Some(Arc::clone(&fallback) as Arc<dyn DnsResolver>),
            },
            policy(100, 8, 4),
        );

        assert!(matches!(
            runtime.resolve("example.com").await,
            Err(DnsError::NotFound)
        ));
        assert_eq!(fallback.calls.load(Ordering::SeqCst), 0);
        assert_eq!(runtime.metrics.snapshot().dns_fallbacks, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn times_out_a_slow_lookup() {
        let fake: Arc<dyn DnsResolver> = Fake::delayed(Duration::from_millis(50));
        let runtime = runtime(injected(fake), policy(1, 8, 4));

        assert!(matches!(
            runtime.resolve("example.com").await,
            Err(DnsError::Timeout)
        ));
    }

    #[tokio::test]
    async fn rejects_when_in_flight_is_saturated() {
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let resolver: Arc<dyn DnsResolver> = Arc::new(Blocking {
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        });
        let runtime = runtime(injected(resolver), policy(500, 8, 1));

        let first = tokio::spawn({
            let runtime = Arc::clone(&runtime);
            async move { runtime.resolve("first.test").await }
        });
        started.notified().await;
        assert!(matches!(
            runtime.resolve("second.test").await,
            Err(DnsError::Busy)
        ));
        release.notify_one();
        assert!(first.await.expect("first task").is_ok());
    }

    #[tokio::test]
    async fn deduplicates_and_caps_addresses() {
        let mut text = Vec::new();
        for octet in 1..=20 {
            text.push(format!("127.0.0.{octet}"));
        }
        let addresses: Vec<&str> = text.iter().map(String::as_str).collect();
        let mut with_duplicate = addresses.clone();
        with_duplicate.push("127.0.0.1");
        let fake = Fake::new(vec![Ok(answer(&with_duplicate, 60))]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 8, 4),
        );

        let resolved = runtime.resolve("example.com").await.expect("resolve");
        assert_eq!(resolved.len(), MAX_ADDRESSES);
        let mut unique = resolved.to_vec();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), MAX_ADDRESSES);
    }

    #[tokio::test]
    async fn normalizes_case_and_trailing_dot() {
        let fake = Fake::new(vec![Ok(answer(&["127.0.0.1"], 60))]);
        let runtime = runtime(
            injected(Arc::clone(&fake) as Arc<dyn DnsResolver>),
            policy(100, 8, 4),
        );

        runtime.resolve("Example.COM.").await.expect("first");
        runtime.resolve("example.com").await.expect("second");
        assert_eq!(fake.calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn build_rejects_conflicting_resolver_and_servers() {
        let config = DnsConfig {
            servers: vec![DnsServer {
                protocol: DnsProtocol::Udp,
                address: "1.1.1.1:53".into(),
                server_name: None,
                path: None,
            }],
            ..DnsConfig::default()
        };
        let fake: Arc<dyn DnsResolver> = Fake::new(Vec::new());
        let result = DnsRuntime::build(Some(&config), Some(fake), Metrics::new(None));
        assert!(matches!(result, Err(DnsBuildError::Conflict)));
    }

    #[test]
    fn build_accepts_injected_policy_only() {
        let config = DnsConfig::default();
        let fake: Arc<dyn DnsResolver> = Fake::new(Vec::new());
        let result = DnsRuntime::build(Some(&config), Some(fake), Metrics::new(None));
        assert!(result.expect("build").is_some());
    }

    #[test]
    fn build_requires_servers_without_injection() {
        let config = DnsConfig::default();
        let result = DnsRuntime::build(Some(&config), None, Metrics::new(None));
        assert!(matches!(result, Err(DnsBuildError::Config(_))));
    }

    #[test]
    fn rejects_an_invalid_tls_server_name() {
        let server = DnsServer {
            protocol: DnsProtocol::Tls,
            address: "1.1.1.1:853".into(),
            server_name: Some("example.com:443".into()),
            path: None,
        };
        assert!(matches!(
            name_server(&server),
            Err(DnsBuildError::Config(_))
        ));
    }

    #[test]
    fn build_is_none_without_config_or_injection() {
        assert!(
            DnsRuntime::build(None, None, Metrics::new(None))
                .expect("build")
                .is_none()
        );
    }
