//! Error messages read as plain sentences: what happened, where, and what to do next.
mod common;
use common::{Memory, existing};
use grindvakt_core::plan::Change;
use grindvakt_core::record::{Record, RecordValue};
use grindvakt_core::{Error, apply, plan, provider_label};
use std::time::Duration;

fn v4(s: &str) -> RecordValue {
    RecordValue::A(s.parse().unwrap())
}

#[tokio::test]
async fn identical_duplicates_are_explained() {
    let zone = Memory::with(vec![
        existing(7, "alien", v4("203.0.113.9"), 300),
        existing(8, "alien", v4("203.0.113.9"), 300),
    ]);
    let want = [Record::a("alien", "203.0.113.9".parse().unwrap())];
    let p = plan(&zone, "example.com", &want).await.unwrap();
    let Change::Ambiguous { reason } = &p.actions[0].change else {
        panic!("{p}");
    };
    assert!(
        reason.contains("has 2 A records for alien.example.com, but Grindvakt expects at most 1"),
        "{reason}"
    );
    assert!(
        reason.contains("record id 7: 203.0.113.9 (ttl 300)"),
        "{reason}"
    );
    assert!(
        reason.contains("record id 8: 203.0.113.9 (ttl 300)"),
        "{reason}"
    );
    assert!(
        reason.contains("same data, so a DNS lookup shows only one"),
        "{reason}"
    );
    assert!(
        reason.contains("could replace the wrong record"),
        "{reason}"
    );
    assert!(
        reason.contains(
            "DNS dashboard, delete the extra A records so only one remain, then run the sync again"
        ),
        "{reason}"
    );

    // The error that apply gives is that message alone, with no internal prefix.
    let e = apply(&zone, &p).await.unwrap_err();
    assert!(matches!(&e, Error::Ambiguous(m) if m == reason), "{e}");
    assert_eq!(e.to_string(), *reason);
    assert!(zone.writes().is_empty());
}

#[tokio::test]
async fn duplicate_cnames_are_explained() {
    let zone = Memory::with(vec![
        existing(1, "www", RecordValue::Cname("a.example.net".into()), 300),
        existing(2, "www", RecordValue::Cname("b.example.net".into()), 300),
    ]);
    let want = [Record::cname("www", "c.example.net".to_string())];
    let p = plan(&zone, "example.com", &want).await.unwrap();
    let Change::Ambiguous { reason } = &p.actions[0].change else {
        panic!("{p}");
    };
    assert!(
        reason.contains("has 2 CNAME records for www.example.com"),
        "{reason}"
    );
    assert!(
        reason.contains("record id 1: a.example.net (ttl 300)"),
        "{reason}"
    );
    assert!(
        reason.contains("record id 2: b.example.net (ttl 300)"),
        "{reason}"
    );
    assert!(!reason.contains("same data"), "{reason}");
}

#[tokio::test]
async fn a_cname_beside_other_records_says_what_to_delete() {
    let zone = Memory::with(vec![existing(3, "www", v4("203.0.113.1"), 300)]);
    let want = [Record::cname("www", "home.example.net".to_string())];
    let p = plan(&zone, "example.com", &want).await.unwrap();
    let Change::Ambiguous { reason } = &p.actions[0].change else {
        panic!("{p}");
    };
    assert!(
        reason.contains("www.example.com already has A records"),
        "{reason}"
    );
    assert!(reason.contains("never deletes records"), "{reason}");
    assert!(reason.contains("DNS dashboard"), "{reason}");
}

#[test]
fn provider_names_read_naturally() {
    assert_eq!(provider_label("digitalocean"), "DigitalOcean");
    assert_eq!(provider_label("dnsimple"), "DNSimple");
    assert_eq!(provider_label("other"), "other");
}

#[test]
fn errors_say_what_to_do() {
    let auth = Error::Auth {
        provider: "digitalocean".into(),
        message:
            "it answered 401 Unauthorized while looking up the A records for www in example.com"
                .into(),
    };
    let m = auth.to_string();
    assert!(
        m.starts_with("DigitalOcean did not accept Grindvakt's access token"),
        "{m}"
    );
    assert!(m.contains("store a new token"), "{m}");

    let limited = Error::RateLimited {
        provider: "dnsimple".into(),
        retry_after: Some(Duration::from_secs(30)),
    };
    let m = limited.to_string();
    assert!(
        m.contains("DNSimple says Grindvakt is sending too many requests"),
        "{m}"
    );
    assert!(m.contains("30 seconds"), "{m}");
    assert!(m.contains("changed nothing"), "{m}");

    let m = Error::Network("DigitalOcean did not answer".into()).to_string();
    assert!(m.contains("Check your internet connection"), "{m}");

    let m = Error::WrongSecret.to_string();
    assert!(
        m.contains("did not unlock the vault") && m.contains("try again"),
        "{m}"
    );

    let m = Error::Locked("lock file /tmp/x".into()).to_string();
    assert!(
        m.contains("Another Grindvakt run is already working"),
        "{m}"
    );
}

#[cfg(feature = "standalone")]
#[test]
fn a_missing_settings_file_says_to_run_init() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let e = grindvakt_core::config::AppConfig::load(&path)
        .unwrap_err()
        .to_string();
    assert!(e.contains("there is no settings file at"), "{e}");
    assert!(e.contains("run grindvakt init"), "{e}");
    assert!(!e.contains("os error"), "{e}");
}

#[cfg(feature = "standalone")]
#[test]
fn bad_settings_name_the_file_and_the_fix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "provider = \"dnsimple\"\nzone = \"\"\nname = \"www\"\n[schedule]\ninterval_secs = 300\n",
    )
    .unwrap();
    let e = grindvakt_core::config::AppConfig::load(&path)
        .unwrap_err()
        .to_string();
    assert!(e.contains("config.toml is not usable"), "{e}");
    assert!(e.contains("zone is empty; set it to your domain"), "{e}");
    assert_eq!(
        e.matches("problem with the Grindvakt settings").count(),
        1,
        "{e}"
    );
}
