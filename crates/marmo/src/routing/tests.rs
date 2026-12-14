use super::rule::matches_suffix;
use crate::config::Config;
use crate::provider::process::ProcessInfo;
use crate::provider::ruleset::{DomainSet, IpSet, RuleSets};
use marmo_net::{Cidr, Endpoint, Network};

use super::*;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

struct TestDomainSet(Vec<&'static str>);

impl DomainSet for TestDomainSet {
    fn contains(&self, domain: &str) -> bool {
        self.0.contains(&domain)
    }
}

struct TestIpSet(Vec<Cidr>);

impl IpSet for TestIpSet {
    fn contains(&self, address: IpAddr) -> bool {
        self.0.iter().any(|cidr| cidr.contains(address))
    }
}

fn router(json: &str) -> Router {
    let config = Config::from_json(json).expect("config");
    Router::compile(&config).expect("router")
}

fn metadata(domain: Option<&str>, destination: Endpoint, network: Network) -> Metadata<'_> {
    Metadata {
        network,
        source: Endpoint::from_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
        destination,
        domain,
        inbound: None,
        process: None,
    }
}

fn domain(name: &str, port: u16) -> Endpoint {
    Endpoint::from_domain(name, port).expect("domain")
}

fn ip(last: u8, port: u16) -> Endpoint {
    Endpoint::from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), port)
}

const ROUTES: &str = r#"{
      "outbounds": [
        { "tag": "proxy", "protocol": "direct" },
        { "tag": "blocked", "protocol": "direct" },
        { "tag": "group", "protocol": "selector", "nodes": ["proxy"], "strategy": "manual" }
      ],
      "route": {
        "rules": [
          { "domain": ["exact.example"], "outbound": "blocked" },
          { "domain_suffix": ["example.com"], "outbound": "proxy" },
          { "ip_cidr": ["10.0.0.0/8"], "port": [443], "network": "tcp", "outbound": "group" }
        ],
        "final": "direct"
      }
    }"#;

#[test]
fn suffix_matches_on_label_boundaries() {
    assert!(matches_suffix("example.com", "example.com"));
    assert!(matches_suffix("www.example.com", "example.com"));
    assert!(matches_suffix("www.example.com", ".example.com"));
    assert!(!matches_suffix("notexample.com", "example.com"));
    assert!(!matches_suffix("example.com.evil", "example.com"));
    assert!(matches_suffix("WWW.Example.COM", "example.com"));
}

#[test]
fn suffix_matching_is_utf8_safe() {
    // `DomainName` accepts internationalized names, so a suffix comparison
    // must not slice through a multi-byte character.
    assert!(!matches_suffix("é", "a"));
    assert!(!matches_suffix("答え", "a"));
    assert!(!matches_suffix("éxample.com", "example.com"));
    assert!(matches_suffix("ése.example", "example"));
    assert!(matches_suffix("é", "é"));
}

#[test]
fn metadata_debug_redacts_the_routing_domain() {
    let metadata = metadata(Some("secret.example"), ip(1, 443), Network::Tcp);
    let text = format!("{metadata:?}");
    assert!(!text.contains("secret.example"));
    assert!(text.contains("domain_present: true"));
}

#[test]
fn idn_domains_and_rules_are_canonicalized() {
    let router = router(
        r#"{
              "outbounds": [{ "tag": "a", "protocol": "direct" }],
              "route": {
                "rules": [{ "domain_suffix": ["例え.テスト"], "outbound": "a" }],
                "final": "direct"
              }
            }"#,
    );
    let metadata = metadata(None, domain("例え.テスト", 443), Network::Tcp);
    assert_eq!(
        router.route(&metadata),
        Action::Route(OutboundId::from_index(0))
    );
}

#[test]
fn non_ascii_domain_does_not_panic_suffix_route() {
    let router = router(ROUTES);
    let unicode = metadata(None, domain("é", 443), Network::Tcp);
    assert_eq!(router.route(&unicode), Action::Direct);

    let lookalike = metadata(None, domain("éxample.com", 443), Network::Tcp);
    assert_eq!(router.route(&lookalike), Action::Direct);
}

#[test]
fn trailing_dot_does_not_bypass_domain_rules() {
    let router = router(ROUTES);
    let mut metadata = metadata(None, ip(9, 443), Network::Tcp);
    metadata.domain = Some("WWW.Example.COM.");
    assert_eq!(
        router.route(&metadata),
        Action::Route(OutboundId::from_index(0))
    );
}

#[test]
fn routes_by_suffix_and_exact_domain() {
    let router = router(ROUTES);
    let suffix = metadata(None, domain("www.example.com", 443), Network::Tcp);
    assert_eq!(
        router.route(&suffix),
        Action::Route(OutboundId::from_index(0))
    );

    let exact = metadata(None, domain("exact.example", 443), Network::Tcp);
    assert_eq!(
        router.route(&exact),
        Action::Route(OutboundId::from_index(1))
    );

    let no_match = metadata(None, domain("notexample.com", 443), Network::Tcp);
    assert_eq!(router.route(&no_match), Action::Direct);
}

#[test]
fn metadata_domain_overrides_ip_destination() {
    let router = router(ROUTES);
    let metadata = metadata(Some("www.example.com"), ip(9, 443), Network::Tcp);
    assert_eq!(
        router.route(&metadata),
        Action::Route(OutboundId::from_index(0))
    );
}

#[test]
fn cidr_port_and_network_are_anded() {
    let router = router(ROUTES);
    let match_all = metadata(None, ip(1, 443), Network::Tcp);
    assert_eq!(
        router.route(&match_all),
        Action::Route(OutboundId::from_index(2))
    );

    let wrong_port = metadata(None, ip(1, 80), Network::Tcp);
    assert_eq!(router.route(&wrong_port), Action::Direct);

    let wrong_network = metadata(None, ip(1, 443), Network::Udp);
    assert_eq!(router.route(&wrong_network), Action::Direct);

    let outside = metadata(
        None,
        Endpoint::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443),
        Network::Tcp,
    );
    assert_eq!(router.route(&outside), Action::Direct);
}

#[test]
fn cidr_does_not_match_domains() {
    let router = router(ROUTES);
    let metadata = metadata(None, domain("10.0.0.1", 443), Network::Tcp);
    assert_eq!(router.route(&metadata), Action::Direct);
}

#[test]
fn first_match_wins() {
    let router = router(
        r#"{
              "outbounds": [
                { "tag": "a", "protocol": "direct" },
                { "tag": "b", "protocol": "direct" }
              ],
              "route": {
                "rules": [
                  { "domain_suffix": ["example.com"], "outbound": "a" },
                  { "domain_suffix": ["www.example.com"], "outbound": "b" }
                ],
                "final": "direct"
              }
            }"#,
    );
    let metadata = metadata(None, domain("www.example.com", 443), Network::Tcp);
    assert_eq!(
        router.route(&metadata),
        Action::Route(OutboundId::from_index(0))
    );
}

#[test]
fn empty_rule_matches_everything() {
    let router = router(
        r#"{
              "outbounds": [{ "tag": "a", "protocol": "direct" }],
              "route": {
                "rules": [{ "outbound": "a" }],
                "final": "reject"
              }
            }"#,
    );
    let metadata = metadata(None, ip(1, 80), Network::Udp);
    assert_eq!(
        router.route(&metadata),
        Action::Route(OutboundId::from_index(0))
    );
}

#[test]
fn final_reject_is_reported() {
    let router = router(
        r#"{
              "route": { "final": "reject" }
            }"#,
    );
    let metadata = metadata(None, ip(1, 80), Network::Tcp);
    assert_eq!(router.route(&metadata), Action::Reject(RejectReason::Rule));
}

#[test]
fn rejects_unknown_targets_and_cidrs() {
    let mut config = Config::from_json(ROUTES).expect("config");
    config.inner.route.rules[0].outbound = "missing".into();
    match Router::compile(&config) {
        Err(RoutingError::UnknownOutbound { path, tag }) => {
            assert_eq!(path, "route.rules[0].outbound");
            assert_eq!(tag, "missing");
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut config = Config::from_json(ROUTES).expect("config");
    config.inner.route.rules[2].ip_cidr = Some(vec!["nope".into()]);
    match Router::compile(&config) {
        Err(RoutingError::InvalidCidr { path, value }) => {
            assert_eq!(path, "route.rules[2].ip_cidr[0]");
            assert_eq!(value, "nope");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn matches_keyword_port_range_inbound_and_sets() {
    let config = Config::from_json(
        r#"{
              "inbounds": [
                { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:1" }
              ],
              "outbounds": [
                { "tag": "keyword", "protocol": "direct" },
                { "tag": "range", "protocol": "direct" },
                { "tag": "inbound", "protocol": "direct" },
                { "tag": "sites", "protocol": "direct" },
                { "tag": "geo", "protocol": "direct" }
              ],
              "route": {
                "rules": [
                  { "domain_keyword": ["tracker"], "outbound": "keyword" },
                  { "port_range": [[8000, 9000]], "outbound": "range" },
                  { "inbound": ["socks"], "outbound": "inbound" },
                  { "domain_set": ["sites"], "outbound": "sites" },
                  { "geoip": ["geo"], "outbound": "geo" }
                ],
                "final": "direct"
              }
            }"#,
    )
    .expect("config");

    let mut sets = RuleSets::new();
    sets.add_domain("sites", Arc::new(TestDomainSet(vec!["set.example"])))
        .expect("domain set");
    sets.add_ip(
        "geo",
        Arc::new(TestIpSet(vec![Cidr::parse("10.0.0.0/8").expect("cidr")])),
    )
    .expect("ip set");
    let router = Router::compile_with_sets(&config, &sets).expect("router");

    let keyword = metadata(None, domain("ads.tracker.example", 443), Network::Tcp);
    assert_eq!(
        router.route(&keyword),
        Action::Route(OutboundId::from_index(0))
    );

    let range = metadata(None, ip(1, 8500), Network::Tcp);
    assert_eq!(
        router.route(&range),
        Action::Route(OutboundId::from_index(1))
    );

    let mut inbound = metadata(None, ip(1, 443), Network::Tcp);
    inbound.inbound = Some("socks");
    assert_eq!(
        router.route(&inbound),
        Action::Route(OutboundId::from_index(2))
    );

    let sites = metadata(None, domain("set.example", 443), Network::Tcp);
    assert_eq!(
        router.route(&sites),
        Action::Route(OutboundId::from_index(3))
    );

    let mut upper = metadata(None, ip(1, 443), Network::Tcp);
    upper.domain = Some("SET.Example");
    assert_eq!(
        router.route(&upper),
        Action::Route(OutboundId::from_index(3))
    );

    let geo = metadata(None, ip(5, 443), Network::Tcp);
    assert_eq!(router.route(&geo), Action::Route(OutboundId::from_index(4)));

    let missed = metadata(
        None,
        Endpoint::from_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443),
        Network::Tcp,
    );
    assert_eq!(router.route(&missed), Action::Direct);
}

#[test]
fn keyword_range_and_inbound_are_anded() {
    let router = router(
        r#"{
              "inbounds": [
                { "tag": "socks", "protocol": "socks5", "listen": "127.0.0.1:1" }
              ],
              "outbounds": [{ "tag": "a", "protocol": "direct" }],
              "route": {
                "rules": [{
                  "domain_keyword": ["example"],
                  "port_range": [[443, 443]],
                  "inbound": ["socks"],
                  "outbound": "a"
                }],
                "final": "direct"
              }
            }"#,
    );
    let mut matched = metadata(None, domain("www.example.com", 443), Network::Tcp);
    matched.inbound = Some("socks");
    assert_eq!(
        router.route(&matched),
        Action::Route(OutboundId::from_index(0))
    );

    let mut wrong_inbound = metadata(None, domain("www.example.com", 443), Network::Tcp);
    wrong_inbound.inbound = Some("other");
    assert_eq!(router.route(&wrong_inbound), Action::Direct);

    let wrong_port = metadata(None, domain("www.example.com", 80), Network::Tcp);
    assert_eq!(router.route(&wrong_port), Action::Direct);
}

#[test]
fn unknown_rule_sets_are_reported_with_paths() {
    let config = Config::from_json(
        r#"{
              "outbounds": [{ "tag": "a", "protocol": "direct" }],
              "route": {
                "rules": [
                  { "domain_set": ["missing"], "outbound": "a" },
                  { "geoip": ["missing"], "outbound": "a" }
                ],
                "final": "direct"
              }
            }"#,
    )
    .expect("config");

    match Router::compile(&config) {
        Err(RoutingError::UnknownDomainSet { path, tag }) => {
            assert_eq!(path, "route.rules[0].domain_set[0]");
            assert_eq!(tag, "missing");
        }
        other => panic!("unexpected: {other:?}"),
    }

    let mut sets = RuleSets::new();
    sets.add_domain("missing", Arc::new(TestDomainSet(Vec::new())))
        .expect("domain set");
    match Router::compile_with_sets(&config, &sets) {
        Err(RoutingError::UnknownIpSet { path, tag }) => {
            assert_eq!(path, "route.rules[1].geoip[0]");
            assert_eq!(tag, "missing");
        }
        other => panic!("unexpected: {other:?}"),
    }
}

struct SwappableDomainSet(RwLock<&'static str>);

impl DomainSet for SwappableDomainSet {
    fn contains(&self, domain: &str) -> bool {
        *self.0.read().expect("set lock") == domain
    }
}

struct CountingDomainSet(AtomicUsize);

impl DomainSet for CountingDomainSet {
    fn contains(&self, _domain: &str) -> bool {
        self.0.fetch_add(1, Ordering::SeqCst);
        true
    }
}

#[test]
fn unreferenced_sets_are_not_queried() {
    let config = Config::from_json(
        r#"{
              "outbounds": [{ "tag": "a", "protocol": "direct" }],
              "route": { "final": "direct" }
            }"#,
    )
    .expect("config");
    let set = Arc::new(CountingDomainSet(AtomicUsize::new(0)));
    let mut sets = RuleSets::new();
    sets.add_domain("unused", set.clone()).expect("domain set");
    let router = Router::compile_with_sets(&config, &sets).expect("router");
    let metadata = metadata(None, domain("example.com", 443), Network::Tcp);
    assert_eq!(router.route(&metadata), Action::Direct);
    assert_eq!(set.0.load(Ordering::SeqCst), 0);
}

#[test]
fn provider_data_can_change_without_recompiling() {
    let config = Config::from_json(
        r#"{
              "outbounds": [{ "tag": "a", "protocol": "direct" }],
              "route": {
                "rules": [{ "domain_set": ["sites"], "outbound": "a" }],
                "final": "direct"
              }
            }"#,
    )
    .expect("config");
    let set = Arc::new(SwappableDomainSet(RwLock::new("one.example")));
    let mut sets = RuleSets::new();
    sets.add_domain("sites", set.clone()).expect("domain set");
    let router = Router::compile_with_sets(&config, &sets).expect("router");

    let first = metadata(None, domain("one.example", 443), Network::Tcp);
    assert_eq!(
        router.route(&first),
        Action::Route(OutboundId::from_index(0))
    );

    *set.0.write().expect("set lock") = "two.example";
    assert_eq!(router.route(&first), Action::Direct);
    let second = metadata(None, domain("two.example", 443), Network::Tcp);
    assert_eq!(
        router.route(&second),
        Action::Route(OutboundId::from_index(0))
    );
}

#[test]
fn matches_process_name_and_path() {
    let router = router(
        r#"{
              "outbounds": [
                { "tag": "name", "protocol": "direct" },
                { "tag": "path", "protocol": "direct" }
              ],
              "route": {
                "rules": [
                  { "process_name": ["curl"], "outbound": "name" },
                  { "process_path": ["/usr/bin/git"], "outbound": "path" }
                ],
                "final": "direct"
              }
            }"#,
    );
    assert!(router.needs_process());

    let mut by_name = metadata(None, ip(1, 443), Network::Tcp);
    by_name.process = Some(ProcessInfo::new(Some(Arc::from("curl")), None));
    assert_eq!(
        router.route(&by_name),
        Action::Route(OutboundId::from_index(0))
    );

    let mut by_path = metadata(None, ip(1, 443), Network::Tcp);
    by_path.process = Some(ProcessInfo::new(
        Some(Arc::from("git")),
        Some(Arc::from("/usr/bin/git")),
    ));
    assert_eq!(
        router.route(&by_path),
        Action::Route(OutboundId::from_index(1))
    );

    let unknown = metadata(None, ip(1, 443), Network::Tcp);
    assert_eq!(router.route(&unknown), Action::Direct);
}

#[test]
fn domains_are_compared_case_insensitively() {
    let router = router(
        r#"{
              "outbounds": [{ "tag": "a", "protocol": "direct" }],
              "route": {
                "rules": [{ "domain_suffix": ["EXAMPLE.COM"], "outbound": "a" }],
                "final": "direct"
              }
            }"#,
    );
    let metadata = metadata(None, domain("WWW.Example.COM", 443), Network::Tcp);
    assert_eq!(
        router.route(&metadata),
        Action::Route(OutboundId::from_index(0))
    );
}
