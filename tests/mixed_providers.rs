//! One setup with DigitalOcean and DNSimple records, against mock APIs: each zone is read
//! once, changes are written record by record, ambiguity stays per record, dry runs write
//! nothing, and deleting at the provider.
#![cfg(all(feature = "standalone", feature = "dnsimple", feature = "digitalocean"))]
use grindvakt_core::SecretString;
use grindvakt_core::config::{Config, Provider};
use grindvakt_core::provider::{AnyProvider, DnsProvider, SnapshotCache, build};
use grindvakt_core::sync::{ProviderSet, SyncMode, find_for_delete, sync_all};
use serde_json::json;
use std::net::Ipv4Addr;
use wiremock::matchers::{
    body_json, method, path, path_regex, query_param, query_param_is_missing,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

const IP: &str = "203.0.113.7";

fn config(do_uri: &str, ds_uri: &str) -> Config {
    Config::from_toml_str(&format!(
        r#"
provider = "digitalocean"
zone = "example.com"

[providers.digitalocean]
api_base_url = "{do_uri}"

[providers.dnsimple]
account_id = 1234
api_base_url = "{ds_uri}"

[[records]]
name = "home"

[[records]]
name = "www"
type = "cname"
target = "home.example.com"

[[records]]
name = "new"

[[records]]
name = "site"
zone = "example.net"
provider = "dnsimple"
type = "cname"
target = "home.example.com"

[[records]]
name = "dup"
zone = "example.net"
provider = "dnsimple"
"#
    ))
    .unwrap()
}

fn ds_rec(id: u64, name: &str, kind: &str, content: &str) -> serde_json::Value {
    json!({
        "id": id, "zone_id": "example.net", "parent_id": null, "name": name,
        "content": content, "ttl": 300, "priority": null, "type": kind,
        "regions": null, "system_record": false,
        "created_at": "2020-01-01T00:00:00Z", "updated_at": "2020-01-01T00:00:00Z"
    })
}

fn rl(t: ResponseTemplate) -> ResponseTemplate {
    t.insert_header("X-RateLimit-Limit", "4000")
        .insert_header("X-RateLimit-Remaining", "3999")
        .insert_header("X-RateLimit-Reset", "1700000000")
}

/// DigitalOcean's zone: home has an old address, www is already right, plus an MX.
async fn do_zone(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v2/domains/example.com/records"))
        .and(query_param_is_missing("type"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "domain_records": [
                {"id": 10, "type": "A", "name": "home", "data": "198.51.100.4", "ttl": 300},
                {"id": 11, "type": "CNAME", "name": "www", "data": "home.example.com.", "ttl": 300},
                {"id": 12, "type": "MX", "name": "@", "data": "mail.example.com.", "ttl": 300},
            ],
            "links": {}
        })))
        .expect(1)
        .mount(server)
        .await;
}

/// DNSimple's zone: two A records for dup, nothing for site.
async fn ds_zone(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path_regex(".*/1234/zones/example.net/records$"))
        .respond_with(rl(ResponseTemplate::new(200).set_body_json(json!({
            "data": [ds_rec(20, "dup", "A", "198.51.100.4"), ds_rec(21, "dup", "A", "198.51.100.9")],
            "pagination": {"current_page": 1, "per_page": 100, "total_entries": 2, "total_pages": 1}
        }))))
        .expect(1)
        .mount(server)
        .await;
}

fn providers(cfg: &Config) -> ProviderSet<AnyProvider> {
    let mut set = ProviderSet::new();
    for p in Provider::ALL {
        let token = SecretString::from(format!("{p}-token"));
        set.insert(p, build(cfg, p, &token).unwrap());
    }
    set
}

async fn ip() -> grindvakt_core::Result<Ipv4Addr> {
    Ok(IP.parse().unwrap())
}

#[tokio::test]
async fn one_pass_over_two_providers() {
    let dos = MockServer::start().await;
    let dss = MockServer::start().await;
    do_zone(&dos).await;
    ds_zone(&dss).await;
    Mock::given(method("PATCH"))
        .and(path("/v2/domains/example.com/records/10"))
        .and(body_json(json!({"data": IP, "ttl": 300})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"domain_record": {}})))
        .expect(1)
        .mount(&dos)
        .await;
    Mock::given(method("POST"))
        .and(path("/v2/domains/example.com/records"))
        .and(body_json(
            json!({"type": "A", "name": "new", "data": IP, "ttl": 300}),
        ))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"domain_record": {}})))
        .expect(1)
        .mount(&dos)
        .await;
    Mock::given(method("POST"))
        .and(path_regex(".*/1234/zones/example.net/records$"))
        .and(body_json(json!({"name": "site", "type": "CNAME", "content": "home.example.com", "ttl": 300, "priority": null})))
        .respond_with(rl(ResponseTemplate::new(201).set_body_json(json!({"data": ds_rec(42, "site", "CNAME", "home.example.com")}))))
        .expect(1)
        .mount(&dss)
        .await;

    let cfg = config(&dos.uri(), &dss.uri());
    let specs = cfg.select::<&str>(&[]).unwrap();
    let report = sync_all(&specs, &providers(&cfg), ip, SyncMode::Apply).await;
    let labels: Vec<_> = report.results.iter().map(|r| r.status.label()).collect();
    assert_eq!(
        labels,
        [
            "updated",
            "no change",
            "created",
            "created",
            "needs attention"
        ]
    );
    assert_eq!(report.exit_code(), 1);
    let text = report.to_string();
    assert!(
        text.contains("4 of 5 records are fine. 1 needs attention:"),
        "{text}"
    );
    assert!(
        text.contains("DNSimple has 2 A records for dup.example.net"),
        "{text}"
    );
    assert!(text.contains("record id 20: 198.51.100.4"), "{text}");
    // The expect(1)s check one read per zone and one write per change when the servers drop.
}

#[tokio::test]
async fn dry_run_reads_but_never_writes() {
    let dos = MockServer::start().await;
    let dss = MockServer::start().await;
    do_zone(&dos).await;
    ds_zone(&dss).await;
    for s in [&dos, &dss] {
        for m in ["POST", "PATCH", "PUT", "DELETE"] {
            Mock::given(method(m))
                .respond_with(ResponseTemplate::new(500))
                .expect(0)
                .mount(s)
                .await;
        }
    }
    let cfg = config(&dos.uri(), &dss.uri());
    let specs = cfg.select(&["home", "site", "www"]).unwrap();
    let report = sync_all(&specs, &providers(&cfg), ip, SyncMode::DryRun).await;
    let labels: Vec<_> = report.results.iter().map(|r| r.status.label()).collect();
    assert_eq!(labels, ["would update", "no change", "would create"]);
    assert_eq!(report.exit_code(), 0);
}

#[tokio::test]
async fn a_rejected_token_fails_only_its_provider() {
    let dos = MockServer::start().await;
    let dss = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(401).set_body_json(
                json!({"id": "unauthorized", "message": "Unable to authenticate you"}),
            ),
        )
        .mount(&dos)
        .await;
    ds_zone(&dss).await;
    let cfg = config(&dos.uri(), &dss.uri());
    let specs = cfg.select(&["home", "www", "dup"]).unwrap();
    let report = sync_all(&specs, &providers(&cfg), ip, SyncMode::DryRun).await;
    let labels: Vec<_> = report.results.iter().map(|r| r.status.label()).collect();
    assert_eq!(labels, ["failed", "failed", "needs attention"]);
    assert_eq!(report.exit_code(), 1);
    assert!(
        report
            .to_string()
            .contains("DigitalOcean did not accept Grindvakt's access token")
    );
}

#[tokio::test]
async fn delete_at_digitalocean() {
    let dos = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/domains/example.com/records"))
        .and(query_param("type", "CNAME"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "domain_records": [{"id": 11, "type": "CNAME", "name": "www", "data": "home.example.com.", "ttl": 300}],
            "links": {}
        })))
        .mount(&dos)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/v2/domains/example.com/records/11"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&dos)
        .await;
    let cfg = config(&dos.uri(), "http://127.0.0.1:9");
    let spec = &cfg.select(&["www"]).unwrap()[0];
    let p = build(
        &cfg,
        Provider::Digitalocean,
        &SecretString::from("t".to_string()),
    )
    .unwrap();
    let found = find_for_delete(&p, spec).await.unwrap().unwrap();
    assert_eq!(found.id, 11);
    p.delete(&spec.zone, found.id).await.unwrap();
}

#[tokio::test]
async fn delete_at_dnsimple() {
    let dss = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path_regex(".*/1234/zones/example.net/records/42$"))
        .respond_with(rl(ResponseTemplate::new(204)))
        .expect(1)
        .mount(&dss)
        .await;
    let cfg = config("http://127.0.0.1:9", &dss.uri());
    let p = build(
        &cfg,
        Provider::Dnsimple,
        &SecretString::from("t".to_string()),
    )
    .unwrap();
    p.delete("example.net", 42).await.unwrap();
}

#[tokio::test]
async fn snapshots_answer_lookups_and_cname_checks() {
    let dos = MockServer::start().await;
    do_zone(&dos).await;
    let cfg = config(&dos.uri(), "http://127.0.0.1:9");
    let p = build(
        &cfg,
        Provider::Digitalocean,
        &SecretString::from("t".to_string()),
    )
    .unwrap();
    let cache = SnapshotCache::new(&p);
    let www = cache
        .list(
            "example.com",
            "www",
            grindvakt_core::record::RecordKind::Cname,
        )
        .await
        .unwrap();
    assert_eq!(www[0].value.content(), "home.example.com");
    assert_eq!(cache.types_at("example.com", "").await.unwrap(), vec!["MX"]);
    assert!(
        cache
            .list(
                "example.com",
                "nothing",
                grindvakt_core::record::RecordKind::A
            )
            .await
            .unwrap()
            .is_empty()
    );
}
