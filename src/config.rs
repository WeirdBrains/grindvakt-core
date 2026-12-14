//! Provider names, record-name helpers, and (feature `standalone`) the Grindvakt app's own
//! config file.
//!
//! [`AppConfig`] is the TOML that the standalone Grindvakt app writes to `config.toml`.
//! Embedding apps normally keep their own settings and call [`crate::plan()`] directly; the
//! type is here so the Grindvakt app and tools that read its files (such as
//! [`crate::standalone::find_conflicts`]) agree on the format:
//!
//! ```toml
//! provider = "dnsimple"
//! account_id = 1234
//! zone = "example.net"
//! name = "home"
//! ttl = 300
//! sandbox = false
//!
//! [schedule]
//! interval_secs = 300
//! ```
//!
//! The record is an `A` record by default. `record = "cname"` makes it a `CNAME` instead, with
//! its content from a `[cname]` table: exactly one of `target` (a host name) or
//! `weirdnet_link` (a `weirdnet-<app>://<name>/<path>` link whose name becomes the target,
//! needs feature `weirdnet`):
//!
//! ```toml
//! provider = "digitalocean"
//! zone = "example.net"
//! name = "www"
//! record = "cname"
//!
//! [cname]
//! weirdnet_link = "weirdnet-morph://home.example.com/site"
//! ```

use crate::error::{Error, Result};
#[cfg(feature = "standalone")]
use crate::fs::{Privacy, atomic_write_private_with};
pub use crate::record::{DEFAULT_TTL, MIN_TTL};
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(feature = "standalone")]
use std::path::Path;
use std::str::FromStr;

/// File name the Grindvakt app uses for the config inside its data directory.
#[cfg(feature = "standalone")]
#[cfg_attr(docsrs, doc(cfg(feature = "standalone")))]
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// A supported DNS provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    /// DNSimple (<https://dnsimple.com>).
    #[default]
    Dnsimple,
    /// DigitalOcean DNS (<https://www.digitalocean.com>).
    Digitalocean,
}

impl Provider {
    /// Every provider, in a stable order.
    pub const ALL: [Provider; 2] = [Provider::Dnsimple, Provider::Digitalocean];

    /// The lowercase name used in config files and on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Dnsimple => "dnsimple",
            Provider::Digitalocean => "digitalocean",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dnsimple" => Ok(Provider::Dnsimple),
            "digitalocean" => Ok(Provider::Digitalocean),
            other => Err(Error::Config(format!(
                "{other:?} is not a DNS provider Grindvakt supports; choose dnsimple or digitalocean"
            ))),
        }
    }
}

#[cfg(feature = "standalone")]
#[cfg_attr(docsrs, doc(cfg(feature = "standalone")))]
/// When the standalone app runs: a calendar expression or a fixed interval. This crate only
/// stores it; it has no scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    /// A systemd `OnCalendar` expression (interpreted by the Grindvakt app, not this crate).
    #[serde(default)]
    pub calendar: Option<String>,
    /// Polling interval in seconds (at least 60).
    #[serde(default)]
    pub interval_secs: Option<u64>,
}

#[cfg(feature = "standalone")]
impl Default for Schedule {
    fn default() -> Self {
        Self {
            calendar: None,
            interval_secs: Some(300),
        }
    }
}

#[cfg(feature = "standalone")]
#[cfg_attr(docsrs, doc(cfg(feature = "standalone")))]
/// Which kind of record the standalone app keeps current.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RecordType {
    /// An `A` record holding this machine's public IPv4 address.
    #[default]
    A,
    /// A `CNAME` record whose content comes from [`AppConfig::cname`].
    Cname,
}

#[cfg(feature = "standalone")]
impl RecordType {
    /// The lowercase name used in config files and on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            RecordType::A => "a",
            RecordType::Cname => "cname",
        }
    }
}

#[cfg(feature = "standalone")]
impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(feature = "standalone")]
impl FromStr for RecordType {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "a" => Ok(RecordType::A),
            "cname" => Ok(RecordType::Cname),
            other => Err(Error::Config(format!(
                "{other:?} is not a record type Grindvakt can manage; set record to \"a\" or \"cname\""
            ))),
        }
    }
}

#[cfg(feature = "standalone")]
#[cfg_attr(docsrs, doc(cfg(feature = "standalone")))]
/// The `[cname]` table: where a `CNAME` record's content comes from. Set exactly one field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CnameConfig {
    /// A full host name to point at, such as `home.example.com`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// A Weirdnet resource link, `weirdnet-<app>://<name>/<path>`; the name is the target.
    /// Needs feature `weirdnet`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weirdnet_link: Option<String>,
}

#[cfg(feature = "standalone")]
impl CnameConfig {
    /// The content source, or an [`Error::Config`] unless exactly one field is set.
    pub fn source(&self) -> Result<crate::cname::CnameSource> {
        match (&self.target, &self.weirdnet_link) {
            (Some(t), None) => Ok(crate::cname::CnameSource::Target(t.clone())),
            (None, Some(l)) => Ok(crate::cname::CnameSource::WeirdnetLink(l.clone())),
            (None, None) => Err(Error::Config(
                "the [cname] section needs either target (a host name such as home.example.com) or weirdnet_link".into(),
            )),
            (Some(_), Some(_)) => Err(Error::Config(
                "the [cname] section has both target and weirdnet_link; keep only one of them".into(),
            )),
        }
    }
}

#[cfg(feature = "standalone")]
#[cfg_attr(docsrs, doc(cfg(feature = "standalone")))]
/// The standalone Grindvakt app's configuration (`config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Active DNS provider.
    #[serde(default)]
    pub provider: Provider,
    /// DNSimple account id. When unset, DNSimple's `whoami` supplies it.
    #[serde(default)]
    pub account_id: Option<u64>,
    /// DNS zone, for example `example.com`.
    pub zone: String,
    /// Record name: `@` for the apex, a relative label such as `www`, or a full name.
    pub name: String,
    /// The kind of record to keep: `a` (the default) or `cname`.
    #[serde(default, skip_serializing_if = "is_default_record")]
    pub record: RecordType,
    /// Content of the `CNAME` record; required for, and only allowed with, `record = "cname"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cname: Option<CnameConfig>,
    /// TTL in seconds (at least [`MIN_TTL`]).
    #[serde(default = "default_ttl")]
    pub ttl: u32,
    /// Use the DNSimple sandbox API.
    #[serde(default)]
    pub sandbox: bool,
    /// Override the provider API base URL (tests and mocks).
    #[serde(default)]
    pub api_base_url: Option<String>,
    /// When to run.
    #[serde(default)]
    pub schedule: Schedule,
}

#[cfg(feature = "standalone")]
fn is_default_record(r: &RecordType) -> bool {
    *r == RecordType::A
}

#[cfg(feature = "standalone")]
fn default_ttl() -> u32 {
    DEFAULT_TTL
}

#[cfg(feature = "standalone")]
impl Default for AppConfig {
    fn default() -> Self {
        Self {
            provider: Provider::default(),
            account_id: None,
            zone: "example.com".to_string(),
            name: "@".to_string(),
            record: RecordType::A,
            cname: None,
            ttl: DEFAULT_TTL,
            sandbox: false,
            api_base_url: None,
            schedule: Schedule::default(),
        }
    }
}

#[cfg(feature = "standalone")]
impl AppConfig {
    /// Checks TTL, zone, name, and that a schedule is set with an interval of at least 60 s.
    /// (Calendar expressions are checked by the app that runs them.)
    pub fn validate(&self) -> Result<()> {
        if self.ttl < MIN_TTL {
            return Err(Error::Config(format!(
                "ttl (how long DNS answers may be cached) must be at least {MIN_TTL} seconds"
            )));
        }
        if self.zone.trim().is_empty() {
            return Err(Error::Config(
                "zone is empty; set it to your domain, such as example.com".into(),
            ));
        }
        if self.name.trim().is_empty() {
            return Err(Error::Config("name is empty; set it to the host to keep updated, such as home (for home.example.com)".into()));
        }
        if self.schedule.calendar.is_none() && self.schedule.interval_secs.is_none() {
            return Err(Error::Config(
                "the [schedule] section must set either calendar or interval_secs, so Grindvakt knows how often to sync".into(),
            ));
        }
        if !crate::record::is_valid_name(&self.zone, &self.name) {
            return Err(Error::Config(format!(
                "{:?} is not a valid record name; use letters, digits and hyphens, such as \"home\"",
                self.name
            )));
        }
        match (self.record, &self.cname) {
            (RecordType::A, Some(_)) => {
                return Err(Error::Config(
                    "the settings have a [cname] section but record is not \"cname\"; remove the section or set record = \"cname\"".into(),
                ));
            }
            (RecordType::A, None) => {}
            (RecordType::Cname, None) => {
                return Err(Error::Config(
                    "record is \"cname\" but there is no [cname] section; add one with target or weirdnet_link".into(),
                ));
            }
            (RecordType::Cname, Some(c)) => {
                if self
                    .record_fqdn()
                    .eq_ignore_ascii_case(self.zone.trim_end_matches('.'))
                {
                    return Err(Error::Config(
                        "a CNAME cannot be at the root of the domain; set name to a subdomain such as www".into(),
                    ));
                }
                c.source()?
                    .target()
                    .map_err(|e| Error::Config(inner_config_message(e)))?;
            }
        }
        Ok(())
    }

    /// The record's fully qualified name, without a trailing dot.
    pub fn record_fqdn(&self) -> String {
        normalize_fqdn(&self.zone, &self.name)
    }

    /// Parses and validates TOML.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let cfg: AppConfig = toml::from_str(text)
            .map_err(|e| Error::Config(format!("the settings could not be read: {e}")))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Serializes to the same pretty TOML the Grindvakt app writes.
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| Error::Config(e.to_string()))
    }

    /// Reads, parses and validates a config file.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::Config(format!(
                    "there is no settings file at {}; run grindvakt init to create one",
                    path.display()
                ))
            } else {
                Error::io(
                    format!("Could not read the settings file {}", path.display()),
                    e,
                )
            }
        })?;
        Self::from_toml_str(&text).map_err(|e| {
            Error::Config(format!(
                "{} is not usable: {}",
                path.display(),
                inner_config_message(e)
            ))
        })
    }

    /// Writes the config atomically, private to the current user
    /// (see [`crate::fs::atomic_write_private`]).
    pub fn save(&self, path: &Path) -> Result<()> {
        self.save_with(path, Privacy::CurrentUser)
    }

    /// [`AppConfig::save`] under an explicit [`Privacy`] policy, such as
    /// [`Privacy::Service`] for data a system service reads.
    pub fn save_with(&self, path: &Path, privacy: Privacy) -> Result<()> {
        let text = self.to_toml_string()?;
        atomic_write_private_with(path, text.as_bytes(), privacy)
    }
}

/// Joins a zone and a record name into one name without a trailing dot.
///
/// ```
/// use grindvakt_core::config::normalize_fqdn;
/// assert_eq!(normalize_fqdn("example.com", "@"), "example.com");
/// assert_eq!(normalize_fqdn("example.com.", "www"), "www.example.com");
/// assert_eq!(normalize_fqdn("example.com", "api.example.com."), "api.example.com");
/// ```
pub fn normalize_fqdn(zone: &str, name: &str) -> String {
    let z = zone.trim_end_matches('.').to_string();
    let n = name.trim().trim_end_matches('.');
    if n == "@" || n.is_empty() || n.eq_ignore_ascii_case(&z) {
        z
    } else if ends_with_zone(n, &z) {
        n.to_string()
    } else {
        format!("{}.", n) + &z
    }
}

/// The record name relative to its zone: `""` for the apex (DNSimple's convention).
///
/// ```
/// use grindvakt_core::config::relative_name;
/// assert_eq!(relative_name("example.com", "@"), "");
/// assert_eq!(relative_name("example.com", "home.example.com"), "home");
/// assert_eq!(relative_name("example.com", "www"), "www");
/// assert_eq!(relative_name("example.com", "notexample.com"), "notexample.com");
/// ```
pub fn relative_name(zone: &str, name: &str) -> String {
    let zone = zone.trim_end_matches('.').to_string();
    let name = name.trim().trim_end_matches('.');
    if name == "@" || name.is_empty() || name.eq_ignore_ascii_case(&zone) {
        String::new()
    } else if ends_with_zone(name, &zone) {
        name[..name.len() - zone.len() - 1].to_string()
    } else {
        name.to_string()
    }
}

/// `name` is `<something>.<zone>` (case-insensitive), not merely ending in the same letters.
fn ends_with_zone(name: &str, zone: &str) -> bool {
    name.len() > zone.len() + 1
        && name.is_char_boundary(name.len() - zone.len())
        && name.as_bytes()[name.len() - zone.len() - 1] == b'.'
        && name[name.len() - zone.len()..].eq_ignore_ascii_case(zone)
}

/// Input checks for domains and record names.
pub mod validate {
    use regex::Regex;
    use std::sync::LazyLock;

    static FQDN: LazyLock<Regex> = LazyLock::new(|| {
        let label = r"(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])";
        Regex::new(&format!("^({label}\\.)+[a-z{{2,}}A-Z{{2,}}]+$")).expect("static regex")
    });
    static LABEL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])$").expect("static regex")
    });

    /// A domain such as `example.com` (labels of letters, digits and hyphens; a dot needed).
    ///
    /// ```
    /// use grindvakt_core::config::validate::is_valid_fqdn;
    /// assert!(is_valid_fqdn("api.example.co.uk"));
    /// assert!(!is_valid_fqdn("bad_underscore.example.com"));
    /// ```
    pub fn is_valid_fqdn(s: &str) -> bool {
        FQDN.is_match(s.trim_end_matches('.'))
    }

    /// One DNS label of two or more characters.
    pub fn is_valid_label(label: &str) -> bool {
        LABEL.is_match(label)
    }

    /// `@`, relative labels such as `www` or `home.office`, or a full name inside `zone`.
    /// Stricter than [`crate::record::is_valid_name`] (no `_`, labels of two or more
    /// characters); kept for the Grindvakt app's interactive setup.
    pub fn is_valid_record_name(zone: &str, name: &str) -> bool {
        let n = name.trim();
        if n == "@" {
            return true;
        }
        if n.split('.')
            .all(|lbl| !lbl.is_empty() && is_valid_label(lbl))
        {
            return true;
        }
        is_valid_fqdn(n) && n.ends_with(zone.trim_end_matches('.'))
    }
}

/// The bare message of a [Error::Config], so nesting settings errors does not repeat the
/// "problem with the settings" lead-in.
#[cfg(feature = "standalone")]
fn inner_config_message(e: Error) -> String {
    match e {
        Error::Config(m) => m,
        other => other.to_string(),
    }
}
