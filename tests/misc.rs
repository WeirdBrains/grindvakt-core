//! Names, providers and the lock.
#![cfg(feature = "standalone")]
use grindvakt_core::Error;
use grindvakt_core::config::{Config, Provider, normalize_fqdn, relative_name, validate};
use grindvakt_core::lock::SingleInstanceLock;

#[test]
fn names_and_validation() {
    assert_eq!(normalize_fqdn("example.com", "@"), "example.com");
    assert_eq!(normalize_fqdn("example.com.", "www"), "www.example.com");
    assert_eq!(
        normalize_fqdn("example.com", "api.example.com."),
        "api.example.com"
    );
    assert_eq!(normalize_fqdn("example.com", ""), "example.com");
    assert_eq!(
        normalize_fqdn("example.com", "notexample.com"),
        "notexample.com.example.com"
    );
    assert_eq!(relative_name("example.com", "example.com"), "");
    assert_eq!(relative_name("example.com", "a.b.example.com."), "a.b");
    assert!(validate::is_valid_fqdn("example.com"));
    assert!(!validate::is_valid_fqdn("-bad.example.com"));
    assert!(!validate::is_valid_fqdn("a..b.com"));
    assert!(validate::is_valid_record_name("example.com", "@"));
    assert!(validate::is_valid_record_name("example.com", "home.office"));
    assert_eq!(Provider::Dnsimple.to_string(), "dnsimple");
    assert_eq!(
        "DigitalOcean".parse::<Provider>().unwrap(),
        Provider::Digitalocean
    );
    assert!("route53".parse::<Provider>().is_err());
    let bad = Config {
        ttl: 59,
        ..Config::default()
    };
    assert!(matches!(bad.validate(), Err(Error::Config(_))));
}

#[cfg(any(feature = "dnsimple", feature = "digitalocean"))]
#[test]
fn build_from_config() {
    let token = grindvakt_core::SecretString::from("t".to_string());
    let c = Config::default();
    for p in Provider::ALL {
        match grindvakt_core::provider::build(&c, p, &token) {
            Ok(built) => assert_eq!(
                grindvakt_core::provider::DnsProvider::name(&built),
                p.as_str()
            ),
            Err(e) => assert!(matches!(e, Error::Config(_)), "{e}"),
        }
    }
}

#[test]
fn second_lock_fails() {
    let d = tempfile::tempdir().unwrap();
    let a = SingleInstanceLock::acquire_data_dir(d.path()).unwrap();
    assert_eq!(a.path(), d.path().join("sync.lock"));
    assert!(matches!(
        SingleInstanceLock::acquire_data_dir(d.path()),
        Err(Error::Locked(_))
    ));
    drop(a);
    SingleInstanceLock::acquire_data_dir(d.path()).unwrap();
}
