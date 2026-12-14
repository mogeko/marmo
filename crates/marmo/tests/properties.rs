//! Property tests for parsing boundaries that see untrusted text.

use marmo::{
    config::Config,
    net::{Endpoint, Network},
    routing::{Metadata, Router},
};
use marmo_proto::mux::{NETWORK_TCP, encode_new_meta, parse_meta};
use proptest::prelude::*;

const ROUTES: &str = r#"{
    "outbounds": [{ "tag": "a", "protocol": "direct" }],
    "route": {
        "rules": [{ "domain_suffix": ["a", "example.com"], "outbound": "a" }],
        "final": "direct"
    }
}"#;

proptest! {
    #[test]
    fn config_never_panics(text in "\\PC{0,2048}") {
        let _ = Config::from_json(&text);
    }

    #[test]
    fn endpoint_never_panics(text in "\\PC{0,128}") {
        let _ = Endpoint::parse(&text);
    }

    #[test]
    fn routing_compiles_or_errors(text in "\\PC{0,2048}") {
        if let Ok(config) = Config::from_json(&text) {
            let _ = Router::compile(&config);
        }
    }

    #[test]
    fn endpoint_text_round_trips(label in "[a-z0-9]{1,20}", port in any::<u16>()) {
        let text = format!("{label}.example:{port}");
        let endpoint = Endpoint::parse(&text).expect("endpoint");
        let reparsed = Endpoint::parse(&endpoint.to_string()).expect("reparse");
        prop_assert_eq!(endpoint, reparsed);
    }

    #[test]
    fn mux_new_metadata_round_trips(
        session in any::<u16>(),
        label in "[a-z0-9]{1,20}",
        port in any::<u16>(),
    ) {
        let target = Endpoint::from_domain(&label, port).expect("target");
        let mut out = [0_u8; 1024];
        let length = encode_new_meta(session, &target, NETWORK_TCP, &mut out).expect("encode");
        let meta = parse_meta(&out[..length]).expect("parse");
        prop_assert_eq!(meta.session, session);
        prop_assert_eq!(meta.target.as_ref(), Some(&target));
    }

    #[test]
    fn routing_never_panics_on_an_inbound_domain(domain in "\\PC{0,253}") {
        let config = Config::from_json(ROUTES).expect("routes");
        let router = Router::compile(&config).expect("router");
        let metadata = Metadata {
            network: Network::Tcp,
            source: Endpoint::from_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 1),
            destination: Endpoint::from_ip(
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                443,
            ),
            domain: Some(&domain),
            inbound: None,
            process: None,
        };
        let _ = router.route(&metadata);
    }
}
