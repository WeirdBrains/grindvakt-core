//! Provider failures read as plain sentences naming the provider, the zone and the record.
#![cfg(feature = "digitalocean")]
use grindvakt_core::provider::{DigitalOceanProvider, DnsProvider};
use grindvakt_core::record::{Record, RecordKind};
use grindvakt_core::{Error, SecretString, apply, plan};
use serde_json::json;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client(server: &MockServer) -> DigitalOceanProvider {
    DigitalOceanProvider::new(
        &SecretString::from("do_test_token".to_string()),
        Some(&server.uri()),
    )
    .unwrap()
}

async fn status(code: u16) -> (MockServer, DigitalOceanProvider) {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/domains/example.com/records"))
        .respond_with(ResponseTemplate::new(code))
        .mount(&server)
        .await;
    let c = client(&server);
    (server, c)
}

#[tokio::test]
async fn two_a_records_name_digitalocean_and_both_ids() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/domains/example.com/records"))
        .and(query_param("type", "A"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "domain_records": [
                {"id": 111, "type": "A", "name": "alien", "data": "203.0.113.9", "ttl": 300},
                {"id": 112, "type": "A", "name": "alien", "data": "203.0.113.9", "ttl": 300},
            ],
            "links": {}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/domains/example.com/records"))
        .and(query_param("type", "CNAME"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"domain_records": [], "links": {}})),
        )
        .mount(&server)
        .await;
    let c = client(&server);
    let p = plan(
        &c,
        "example.com",
        &[Record::a("alien", "203.0.113.9".parse().unwrap())],
    )
    .await
    .unwrap();
    let e = apply(&c, &p).await.unwrap_err().to_string();
    assert!(
        e.starts_with(
            "DigitalOcean has 2 A records for alien.example.com, but Grindvakt expects at most 1:"
        ),
        "{e}"
    );
    assert!(e.contains("record id 111: 203.0.113.9 (ttl 300)"), "{e}");
    assert!(e.contains("record id 112: 203.0.113.9 (ttl 300)"), "{e}");
    assert!(e.contains("open the DigitalOcean DNS dashboard"), "{e}");
}

#[tokio::test]
async fn rejected_token_names_provider_zone_and_record() {
    let (_s, c) = status(401).await;
    let e = c
        .list("example.com", "www", RecordKind::A)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Auth { .. }));
    let m = e.to_string();
    assert!(
        m.contains("DigitalOcean did not accept Grindvakt's access token"),
        "{m}"
    );
    assert!(
        m.contains("looking up the A records for www in example.com"),
        "{m}"
    );
    assert!(!m.contains("do_test_token"), "{m}");
}

#[tokio::test]
async fn missing_domain_says_to_check_the_account() {
    let (_s, c) = status(404).await;
    let m = c
        .list("example.com", "@", RecordKind::A)
        .await
        .unwrap_err()
        .to_string();
    assert!(m.contains("404 (not found)"), "{m}");
    assert!(
        m.contains("check that the domain is added to this DigitalOcean account"),
        "{m}"
    );
}

#[tokio::test]
async fn throttling_says_wait_and_nothing_changed() {
    let (_s, c) = status(429).await;
    let m = c
        .list("example.com", "www", RecordKind::A)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        m.contains("DigitalOcean says Grindvakt is sending too many requests"),
        "{m}"
    );
    assert!(m.contains("Wait a few minutes"), "{m}");
}

#[tokio::test]
async fn a_server_error_names_what_was_being_done() {
    let (_s, c) = status(500).await;
    let m = c
        .list("example.com", "www", RecordKind::A)
        .await
        .unwrap_err()
        .to_string();
    assert!(m.contains("unexpected status 500"), "{m}");
    assert!(
        m.contains("while looking up the A records for www in example.com"),
        "{m}"
    );
}

#[tokio::test]
async fn an_unreachable_service_says_to_check_the_connection() {
    let c = DigitalOceanProvider::new(
        &SecretString::from("do_test_token".to_string()),
        Some("http://127.0.0.1:1"),
    )
    .unwrap();
    let e = c
        .list("example.com", "www", RecordKind::A)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Network(_)), "{e}");
    let m = e.to_string();
    assert!(
        m.contains("DigitalOcean did not answer while looking up"),
        "{m}"
    );
    assert!(m.contains("Check your internet connection"), "{m}");
}
