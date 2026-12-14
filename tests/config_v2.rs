#![cfg(feature = "standalone")]
//! The 2.x `config.toml`: `[[records]]`, defaults and overrides, 1.x files, validation and
//! record selection.
use grindvakt_core::Error;
use grindvakt_core::config::{
    CONFIG_VERSION, Config, ConfigFormat, Content, Provider, RecordEntry, RecordType,
    v1_backup_path,
};

const V2: &str = r#"
provider = "digitalocean"
zone = "example.com"
ttl = 300

[schedule]
interval_secs = 300

[providers.dnsimple]
account_id = 12345

[[records]]
name = "home"

[[records]]
name = "www"
type = "cname"
target = "home.example.com"

[[records]]
name = "site"
zone = "example.net"
provider = "dnsimple"
type = "cname"
target = "home.example.com"
ttl = 600
"#;

fn err(text: &str) -> String {
    Config::from_toml_str(text).unwrap_err().to_string()
}

fn v1(extra: &str) -> String {
    format!(
        "provider = \"dnsimple\"\nzone = \"example.com\"\nname = \"www\"\nttl = 300\n{extra}\n[schedule]\ninterval_secs = 300\n"
    )
}

fn records(body: &str) -> String {
    format!("zone = \"example.com\"\n{body}")
}

#[test]
fn records_take_defaults_and_overrides() {
    let c = Config::from_toml_str(V2).unwrap();
    assert_eq!(c.format(), ConfigFormat::V2);
    let s = c.specs().unwrap();
    assert_eq!(s.len(), 3);
    assert_eq!(
        (
            s[0].fqdn.as_str(),
            s[0].provider,
            s[0].ttl,
            s[0].content.clone()
        ),
        ("home.example.com", Provider::Digitalocean, 300, Content::A)
    );
    assert_eq!(s[1].fqdn, "www.example.com");
    assert_eq!(s[1].kind().as_str(), "CNAME");
    assert_eq!(
        (
            s[2].fqdn.as_str(),
            s[2].zone.as_str(),
            s[2].provider,
            s[2].ttl
        ),
        ("site.example.net", "example.net", Provider::Dnsimple, 600)
    );
    assert_eq!(
        c.provider_options(Provider::Dnsimple).account_id,
        Some(12345)
    );
    assert_eq!(c.provider_options(Provider::Digitalocean).account_id, None);
    assert_eq!(
        Config::providers_used(&s),
        vec![Provider::Dnsimple, Provider::Digitalocean]
    );
}

#[test]
fn saved_files_are_v2_and_read_back_the_same() {
    let c = Config::from_toml_str(V2).unwrap();
    let text = c.to_toml_string().unwrap();
    assert!(
        text.starts_with(&format!("config_version = {CONFIG_VERSION}\n")),
        "{text}"
    );
    assert!(text.contains("[[records]]"), "{text}");
    let again = Config::from_toml_str(&text).unwrap();
    assert_eq!(again, c);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    c.save(&path).unwrap();
    assert_eq!(Config::load(&path).unwrap(), c);
    assert_eq!(v1_backup_path(&path), dir.path().join("config.toml.v1.bak"));
}

#[test]
fn v1_files_load_as_one_record_and_migrate() {
    let a = Config::from_toml_str(&v1("account_id = 77\nsandbox = true")).unwrap();
    assert_eq!(a.format(), ConfigFormat::V1);
    assert_eq!(a.records, vec![RecordEntry::a("www")]);
    let ds = a.providers.get(Provider::Dnsimple);
    assert_eq!((ds.account_id, ds.sandbox), (Some(77), true));

    let migrated = Config::from_toml_str(&a.to_toml_string().unwrap()).unwrap();
    assert_eq!(migrated.format(), ConfigFormat::V2);
    assert_eq!(migrated.specs().unwrap(), a.specs().unwrap());
    assert_eq!(migrated.providers, a.providers);
    let text = migrated.to_toml_string().unwrap();
    assert!(!text.contains("\nname = \"www\"\nttl"), "{text}");
    assert!(
        text.contains("[providers.dnsimple]\naccount_id = 77\nsandbox = true"),
        "{text}"
    );

    let c = Config::from_toml_str(&v1(
        "record = \"cname\"\n[cname]\ntarget = \"Home.Example.org.\"",
    ))
    .unwrap();
    assert_eq!(c.format(), ConfigFormat::V1);
    assert_eq!(c.records[0], RecordEntry::cname("www", "Home.Example.org."));
    assert_eq!(c.records[0].record_type, RecordType::Cname);
}

#[test]
fn v1_cname_rules_still_apply() {
    assert!(err(&v1("record = \"cname\"")).contains("no [cname] section"));
    assert!(err(&v1("[cname]\ntarget = \"a.example.org\"")).contains("but record is not"));
    assert!(
        err(&v1(
            "record = \"cname\"\n[cname]\ntarget = \"a.example.org\"\nweirdnet_link = \"weirdnet-morph://a.example.org/x\""
        ))
        .contains("keep only one")
    );
    assert!(
        Config::from_toml_str(&v1(
            "record = \"cname\"\n[cname]\ntarget = \"a.example.org\"\nlink = \"x\""
        ))
        .is_err()
    );
    assert!(err(&v1("record = \"txt\"")).contains("not a record type"));
    let apex = err(
        "zone = \"example.com\"\nname = \"@\"\nrecord = \"cname\"\n[cname]\ntarget = \"a.example.org\"\n",
    );
    assert!(apex.contains("root of the domain"), "{apex}");
    assert!(
        err(&v1("record = \"cname\"\n[cname]\ntarget = \"nodots\"")).contains("full host name")
    );
}

#[test]
fn shapes_cannot_be_mixed() {
    let both = err(&format!(
        "{}\n[[records]]\nname = \"x\"\n",
        "zone = \"example.com\"\nname = \"www\""
    ));
    assert!(
        both.contains("top-level name and a [[records]] list"),
        "{both}"
    );
    assert!(both.contains("grindvakt config migrate"), "{both}");
    let stray = err(&records("record = \"cname\"\n[[records]]\nname = \"x\"\n"));
    assert!(
        stray.contains("only belong in old single-record settings"),
        "{stray}"
    );
}

#[test]
fn every_record_is_checked_and_named() {
    let cases = [
        (
            records("[[records]]\nname = \"www\"\n[[records]]\nname = \"WWW.example.com.\"\n"),
            "www.example.com is listed twice in config.toml (records 1 and 2)",
        ),
        (
            records(
                "[[records]]\nname = \"www\"\n[[records]]\nname = \"www\"\ntype = \"cname\"\ntarget = \"a.example.org\"\n",
            ),
            "www.example.com is set up as both a CNAME and an A record",
        ),
        (
            records("[[records]]\nname = \"@\"\ntype = \"cname\"\ntarget = \"a.example.org\"\n"),
            "record 1 (@) is a CNAME at the root of the domain",
        ),
        (
            records("[[records]]\nname = \"www\"\ntype = \"cname\"\n"),
            "record 1 (www) is a CNAME but has no target",
        ),
        (
            records(
                "[[records]]\nname = \"www\"\ntype = \"cname\"\ntarget = \"a.example.org\"\nweirdnet_link = \"weirdnet-morph://a.example.org/x\"\n",
            ),
            "record 1 (www) has both target and weirdnet_link",
        ),
        (
            records(
                "[[records]]\nname = \"home\"\n[[records]]\nname = \"www\"\ntarget = \"a.example.org\"\n",
            ),
            "record 2 (www) is an A record but sets target",
        ),
        (
            "[[records]]\nname = \"home\"\n".to_string(),
            "record 1 (home) has no zone",
        ),
        (
            records("[[records]]\nname = \"home\"\nttl = 30\n"),
            "record 1 (home) has a ttl below the minimum of 60 seconds",
        ),
        (
            records("[[records]]\nname = \"bad..name\"\n"),
            "record 1 (bad..name) is not a valid record name",
        ),
        (
            records("[[records]]\nname = \"www\"\ntype = \"aaaa\"\n"),
            "AAAA (IPv6) records are not supported yet",
        ),
        (
            records("[[records]]\nname = \"www\"\nlink = \"x\"\n"),
            "unknown field",
        ),
        (
            "config_version = 3\n".to_string(),
            "written by a newer Grindvakt",
        ),
    ];
    for (text, want) in cases {
        let e = err(&text);
        assert!(e.contains(want), "{want:?} not in {e:?}");
        assert!(
            e.starts_with("There is a problem with the Grindvakt settings"),
            "{e}"
        );
    }
}

#[test]
fn an_empty_config_is_valid_and_add_record_validates() {
    let mut c = Config {
        zone: Some("example.com".into()),
        ..Config::default()
    };
    assert!(c.specs().unwrap().is_empty());
    c.add_record(RecordEntry::a("home")).unwrap();
    let e = c.add_record(RecordEntry::a("HOME")).unwrap_err();
    assert!(matches!(e, Error::Config(_)));
    assert_eq!(c.records.len(), 1, "a rejected record is not kept");
    c.add_record(
        RecordEntry::cname("www", "home.example.com").with_provider(Provider::Digitalocean),
    )
    .unwrap();
    assert_eq!(c.remove_record(0), RecordEntry::a("home"));
    assert_eq!(c.records.len(), 1);
}

#[test]
fn select_and_find_by_relative_or_full_name() {
    let c = Config::from_toml_str(&records(
        "[[records]]\nname = \"home\"\n[[records]]\nname = \"www\"\ntype = \"cname\"\ntarget = \"home.example.com\"\n[[records]]\nname = \"www\"\nzone = \"example.net\"\ntype = \"cname\"\ntarget = \"home.example.com\"\n",
    ))
    .unwrap();
    assert_eq!(c.select::<&str>(&[]).unwrap().len(), 3);
    let one = c.select(&["HOME.example.com."]).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].fqdn, "home.example.com");
    // A relative name selects it in every zone.
    assert_eq!(c.select(&["www"]).unwrap().len(), 2);
    assert_eq!(c.select(&["www.example.net", "home"]).unwrap().len(), 2);
    let e = c.select(&["ww"]).unwrap_err().to_string();
    assert!(e.contains("no record named \"ww\" in config.toml. Configured records: home.example.com, www.example.com, www.example.net"), "{e}");

    assert_eq!(c.find("home").unwrap(), 0);
    assert_eq!(c.find("www.example.net").unwrap(), 2);
    let e = c.find("www").unwrap_err().to_string();
    assert!(e.contains("matches records in more than one zone (www.example.com, www.example.net); use the full name"), "{e}");
}

#[cfg(feature = "weirdnet")]
#[test]
fn weirdnet_links_are_checked_without_echoing_invites() {
    let ok = Config::from_toml_str(&records(
        "[[records]]\nname = \"site\"\ntype = \"cname\"\nweirdnet_link = \"weirdnet-morph://home.example.org/site\"\n",
    ))
    .unwrap();
    assert!(matches!(ok.specs().unwrap()[0].content, Content::Cname(_)));
    for l in [
        "weirdnet://home.example.org/x",
        "weirdnet-morph://join/SECRETCODE",
        "weirdnet-morph://answer/SECRETCODE",
        "https://home.example.org/x",
        "weirdnet-morph://192.0.2.1/x",
    ] {
        let e = err(&records(&format!(
            "[[records]]\nname = \"site\"\ntype = \"cname\"\nweirdnet_link = \"{l}\"\n"
        )));
        assert!(e.contains("record 1 (site) has unusable content"), "{e}");
        assert!(!e.contains("SECRETCODE"), "{e}");
    }
}

#[cfg(not(feature = "weirdnet"))]
#[test]
fn links_need_the_feature() {
    let e = err(&records(
        "[[records]]\nname = \"site\"\ntype = \"cname\"\nweirdnet_link = \"weirdnet-morph://home.example.org/x\"\n",
    ));
    assert!(e.contains("cannot use Weirdnet links"), "{e}");
}
