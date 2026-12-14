#![cfg(feature = "standalone")]
//! `sync_all` against in-memory zones: dry runs, partial failure, one IP lookup, `--only`,
//! missing tokens, rate limits, the summary and the exit codes.
mod common;
use common::{Memory, existing};
use grindvakt_core::Error;
use grindvakt_core::config::{Config, Provider, RecordEntry};
use grindvakt_core::record::RecordValue;
use grindvakt_core::sync::{
    ProviderSet, RecordStatus, SyncMode, SyncReport, find_for_delete, sync_all,
};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn config() -> Config {
    let mut c = Config {
        zone: Some("example.com".into()),
        provider: Provider::Digitalocean,
        ..Config::default()
    };
    c.add_record(RecordEntry::a("home")).unwrap();
    c.add_record(RecordEntry::cname("www", "home.example.com"))
        .unwrap();
    c.add_record(
        RecordEntry::a("@")
            .with_zone("example.net")
            .with_provider(Provider::Dnsimple),
    )
    .unwrap();
    c
}

fn set(d: Memory, s: Memory) -> ProviderSet<Memory> {
    let mut p = ProviderSet::new();
    p.insert(Provider::Digitalocean, d);
    p.insert(Provider::Dnsimple, s);
    p
}

async fn run(
    cfg: &Config,
    only: &[&str],
    p: &ProviderSet<Memory>,
    mode: SyncMode,
    calls: &AtomicUsize,
) -> SyncReport {
    let specs = cfg.select(only).unwrap();
    sync_all(
        &specs,
        p,
        async || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(ip("203.0.113.7"))
        },
        mode,
    )
    .await
}

fn statuses(r: &SyncReport) -> Vec<&'static str> {
    r.results.iter().map(|x| x.status.label()).collect()
}

#[tokio::test]
async fn dry_run_then_apply_then_nothing_to_do() {
    let cfg = config();
    let p = set(Memory::default(), Memory::default());
    let calls = AtomicUsize::new(0);

    let dry = run(&cfg, &[], &p, SyncMode::DryRun, &calls).await;
    assert_eq!(statuses(&dry), ["would create"; 3]);
    assert_eq!(dry.exit_code(), 0);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "one IP lookup for two A records"
    );
    let dp = p.get(Provider::Digitalocean).unwrap();
    assert!(dp.writes().is_empty());
    let text = dry.to_string();
    assert!(
        text.starts_with("Dry run: nothing will be changed.\nPublic IPv4: 203.0.113.7\n"),
        "{text}"
    );
    assert!(text.contains("RECORD"), "{text}");
    assert!(text.ends_with("All 3 records are fine."), "{text}");
    assert_eq!(
        dry.results[1].to_string(),
        "Dry run: would create CNAME www.example.com = home.example.com (ttl 300)"
    );

    let done = run(&cfg, &[], &p, SyncMode::Apply, &calls).await;
    assert_eq!(statuses(&done), ["created"; 3]);
    assert_eq!(
        dp.writes(),
        vec![
            "create \"home\" 203.0.113.7 300",
            "create \"www\" home.example.com 300"
        ]
    );
    assert_eq!(
        p.get(Provider::Dnsimple).unwrap().writes(),
        vec!["create \"\" 203.0.113.7 300"]
    );

    let again = run(&cfg, &[], &p, SyncMode::Apply, &calls).await;
    assert_eq!(statuses(&again), ["no change"; 3]);
    assert_eq!(again.exit_code(), 0);
    assert_eq!(
        again.results[0].to_string(),
        "No change: A home.example.com = 203.0.113.7"
    );
}

#[tokio::test]
async fn updates_report_the_old_value() {
    let cfg = config();
    let p = set(
        Memory::with(vec![existing(
            5,
            "home",
            RecordValue::A(ip("198.51.100.4")),
            300,
        )]),
        Memory::default(),
    );
    let calls = AtomicUsize::new(0);
    let r = run(&cfg, &["home"], &p, SyncMode::Apply, &calls).await;
    assert_eq!(r.results.len(), 1);
    assert!(
        matches!(&r.results[0].status, RecordStatus::Updated { prev } if prev == "198.51.100.4")
    );
    assert_eq!(
        r.results[0].to_string(),
        "Updated A home.example.com: 198.51.100.4 -> 203.0.113.7 (ttl 300)"
    );
    assert_eq!(
        p.get(Provider::Digitalocean).unwrap().writes(),
        vec!["update 5 203.0.113.7 300"]
    );
}

#[tokio::test]
async fn one_bad_record_does_not_stop_the_others() {
    let cfg = config();
    let p = set(
        Memory::with(vec![
            existing(1, "home", RecordValue::A(ip("198.51.100.4")), 300),
            existing(2, "home", RecordValue::A(ip("198.51.100.9")), 300),
        ]),
        Memory::default(),
    );
    let calls = AtomicUsize::new(0);
    let r = run(&cfg, &[], &p, SyncMode::Apply, &calls).await;
    assert_eq!(statuses(&r), ["needs attention", "created", "created"]);
    assert_eq!(r.exit_code(), 1);
    let text = r.to_string();
    assert!(
        text.contains("2 of 3 records are fine. 1 needs attention:"),
        "{text}"
    );
    assert!(
        text.contains("home.example.com (A):\n    memory has 2 A records for home.example.com"),
        "{text}"
    );
    assert!(text.contains("record id 1: 198.51.100.4"), "{text}");
    // Nothing was written for the ambiguous record.
    assert_eq!(
        p.get(Provider::Digitalocean).unwrap().writes(),
        vec!["create \"www\" home.example.com 300"]
    );
}

#[tokio::test]
async fn only_cnames_means_no_ip_lookup() {
    let cfg = config();
    let p = set(Memory::default(), Memory::default());
    let calls = AtomicUsize::new(0);
    let r = run(&cfg, &["www"], &p, SyncMode::Apply, &calls).await;
    assert_eq!(statuses(&r), ["created"]);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(r.ipv4, None);
}

#[tokio::test]
async fn a_failed_ip_lookup_fails_only_the_a_records() {
    let cfg = config();
    let p = set(Memory::default(), Memory::default());
    let specs = cfg.select::<&str>(&[]).unwrap();
    let r = sync_all(
        &specs,
        &p,
        async || Err(Error::AddressLookup("1 of 3 agreed".into())),
        SyncMode::Apply,
    )
    .await;
    assert_eq!(statuses(&r), ["failed", "created", "failed"]);
    assert_eq!(r.exit_code(), 1);
    let only_a = cfg.select(&["home"]).unwrap();
    let r = sync_all(
        &only_a,
        &p,
        async || Err(Error::AddressLookup("x".into())),
        SyncMode::Apply,
    )
    .await;
    assert_eq!(r.exit_code(), 2, "nothing could run");
    assert!(
        r.to_string()
            .contains("could not work out your public IP address")
    );
}

#[tokio::test]
async fn a_missing_token_fails_that_providers_records() {
    let cfg = config();
    let mut p = ProviderSet::new();
    p.insert(Provider::Digitalocean, Memory::default());
    p.unavailable(Provider::Dnsimple, Error::TokenMissing(Provider::Dnsimple));
    let calls = AtomicUsize::new(0);
    let r = run(&cfg, &[], &p, SyncMode::Apply, &calls).await;
    assert_eq!(statuses(&r), ["created", "created", "failed"]);
    assert_eq!(r.exit_code(), 1);
    let text = r.to_string();
    assert!(text.contains("No DNSimple access token is stored in the vault. Add one with: grindvakt provider token set dnsimple"), "{text}");

    // A provider missing from the set altogether counts the same.
    let empty: ProviderSet<Memory> = ProviderSet::new();
    let r = run(&cfg, &[], &empty, SyncMode::Apply, &calls).await;
    assert_eq!(statuses(&r), ["failed"; 3]);
    assert_eq!(r.exit_code(), 2);
}

#[tokio::test]
async fn rate_limits_skip_the_rest_of_that_provider() {
    let mut cfg = config();
    cfg.add_record(RecordEntry::a("vpn")).unwrap();
    cfg.add_record(RecordEntry::a("vpn").with_zone("example.org"))
        .unwrap();
    let d = Memory::default();
    d.rate_limit_writes.store(true, Ordering::SeqCst);
    let p = set(d, Memory::default());
    let calls = AtomicUsize::new(0);
    let r = run(&cfg, &[], &p, SyncMode::Apply, &calls).await;
    // home fails with the rate limit; www and vpn (same zone) and the example.org group are
    // skipped; the DNSimple record still syncs.
    assert_eq!(
        statuses(&r),
        ["failed", "skipped", "created", "skipped", "skipped"]
    );
    assert_eq!(r.exit_code(), 1);
    assert!(
        r.to_string()
            .contains("asked Grindvakt to slow down earlier in this run")
    );
}

#[tokio::test]
async fn no_records_means_nothing_ran() {
    let p: ProviderSet<Memory> = ProviderSet::new();
    let r = sync_all(&[], &p, async || Ok(ip("203.0.113.7")), SyncMode::Apply).await;
    assert_eq!(r.exit_code(), 2);
}

#[tokio::test]
async fn find_for_delete_refuses_duplicates() {
    let cfg = config();
    let specs = cfg.specs().unwrap();
    let none = Memory::default();
    assert!(find_for_delete(&none, &specs[0]).await.unwrap().is_none());
    let one = Memory::with(vec![existing(
        9,
        "www",
        RecordValue::Cname("home.example.com".into()),
        300,
    )]);
    assert_eq!(
        find_for_delete(&one, &specs[1]).await.unwrap().unwrap().id,
        9
    );
    let two = Memory::with(vec![
        existing(1, "home", RecordValue::A(ip("198.51.100.4")), 300),
        existing(2, "home", RecordValue::A(ip("198.51.100.9")), 300),
    ]);
    let e = find_for_delete(&two, &specs[0])
        .await
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("memory has 2 A records for home.example.com"),
        "{e}"
    );
    assert!(e.contains("deleted nothing"), "{e}");
    assert!(two.writes().is_empty());
}

#[cfg(feature = "weirdnet")]
#[tokio::test]
async fn a_weirdnet_link_record_follows_its_link() {
    let mut cfg = config();
    cfg.add_record(RecordEntry::weirdnet_link(
        "site",
        "weirdnet-morph://home.example.org/site/index",
    ))
    .unwrap();
    let p = set(Memory::default(), Memory::default());
    let calls = AtomicUsize::new(0);
    let r = run(&cfg, &["site"], &p, SyncMode::Apply, &calls).await;
    assert_eq!(statuses(&r), ["created"]);
    assert_eq!(r.results[0].want.as_deref(), Some("home.example.org"));
    let rec = p
        .get(Provider::Digitalocean)
        .unwrap()
        .records
        .lock()
        .unwrap()[0]
        .clone();
    assert_eq!(rec.value, RecordValue::Cname("home.example.org".into()));
}
