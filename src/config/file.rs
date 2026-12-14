//! The standalone Grindvakt app's settings file, `config.toml` (feature `standalone`).
//!
//! Since 2.0 one file manages any number of records. Top-level `provider`, `zone` and `ttl`
//! are defaults that each `[[records]]` entry may override, so DNSimple and DigitalOcean
//! records can sit in one setup:
//!
//! ```toml
//! config_version = 2
//! provider = "digitalocean"
//! zone = "example.com"
//! ttl = 300
//!
//! [schedule]
//! interval_secs = 300
//!
//! [providers.dnsimple]
//! account_id = 12345
//!
//! [[records]]
//! name = "home"                 # type defaults to "a": this machine's public IPv4
//!
//! [[records]]
//! name = "www"
//! type = "cname"
//! target = "home.example.com"
//!
//! [[records]]
//! name = "site"
//! zone = "example.net"
//! provider = "dnsimple"
//! type = "cname"
//! weirdnet_link = "weirdnet-morph://home.example.com/site"   # needs feature weirdnet
//! ttl = 600
//! ```
//!
//! Files written by Grindvakt 1.x (one record, with a top-level `name`) still load
//! ([`ConfigFormat::V1`]). [`Config::save`] always writes the format above; the app keeps a
//! `config.toml.v1.bak` copy ([`v1_backup_path`]) the first time it rewrites an old file.
//!
//! ```
//! use grindvakt_core::config::{Config, ConfigFormat, Provider};
//! let old = Config::from_toml_str("provider = \"digitalocean\"\nzone = \"example.com\"\nname = \"home\"\n").unwrap();
//! assert_eq!(old.format(), ConfigFormat::V1);
//! let specs = old.specs().unwrap();
//! assert_eq!(specs[0].fqdn, "home.example.com");
//! assert_eq!(specs[0].provider, Provider::Digitalocean);
//! let new = Config::from_toml_str(&old.to_toml_string().unwrap()).unwrap();
//! assert_eq!(new.format(), ConfigFormat::V2);
//! assert_eq!(new.records, old.records);
//! ```

use super::{Provider, inner_config_message, normalize_fqdn, relative_name};
use crate::cname::CnameSource;
use crate::error::{Error, Result};
use crate::fs::{Privacy, atomic_write_private_with};
use crate::provider::ProviderOptions;
use crate::record::{DEFAULT_TTL, MIN_TTL, RecordKind};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// The format version [`Config::save`] writes (`config_version = 2`).
pub const CONFIG_VERSION: u32 = 2;

/// Where the app keeps the original of a 1.x config it rewrote: `config.toml.v1.bak` beside it.
pub fn v1_backup_path(config_path: &Path) -> PathBuf {
    let mut s = config_path.as_os_str().to_os_string();
    s.push(".v1.bak");
    PathBuf::from(s)
}

/// When the standalone app runs: a calendar expression or a fixed interval. One schedule
/// covers every record. This crate only stores it; it has no scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    /// A systemd `OnCalendar` expression (interpreted by the Grindvakt app, not this crate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calendar: Option<String>,
    /// Polling interval in seconds (at least 60).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
}

impl Default for Schedule {
    fn default() -> Self {
        Self {
            calendar: None,
            interval_secs: Some(300),
        }
    }
}

/// Which kind of record an entry keeps current.
///
/// `aaaa` is reserved for a later release; such entries are refused with a clear message for
/// now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RecordType {
    /// An `A` record holding this machine's public IPv4 address.
    #[default]
    A,
    /// A `CNAME` record pointing at `target` or at a Weirdnet link's host.
    Cname,
}

impl RecordType {
    /// The lowercase name used in config files and on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            RecordType::A => "a",
            RecordType::Cname => "cname",
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RecordType {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "a" => Ok(RecordType::A),
            "cname" => Ok(RecordType::Cname),
            "aaaa" => Err(Error::Config(
                "AAAA (IPv6) records are not supported yet; use type \"a\" or \"cname\"".into(),
            )),
            other => Err(Error::Config(format!(
                "{other:?} is not a record type Grindvakt can manage; use \"a\" or \"cname\""
            ))),
        }
    }
}

/// Settings for one provider (the `[providers.<name>]` tables).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSettings {
    /// DNSimple account id. When unset, DNSimple's `whoami` supplies it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<u64>,
    /// Use the DNSimple sandbox API.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandbox: bool,
    /// Override the provider API base URL (tests and mocks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
}

impl ProviderSettings {
    fn is_empty(&self) -> bool {
        *self == ProviderSettings::default()
    }
}

/// The `[providers]` table: per-provider settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvidersConfig {
    /// `[providers.dnsimple]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnsimple: Option<ProviderSettings>,
    /// `[providers.digitalocean]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digitalocean: Option<ProviderSettings>,
}

impl ProvidersConfig {
    /// The settings for `p` (defaults when the table is absent).
    pub fn get(&self, p: Provider) -> ProviderSettings {
        match p {
            Provider::Dnsimple => self.dnsimple.clone(),
            Provider::Digitalocean => self.digitalocean.clone(),
        }
        .unwrap_or_default()
    }

    /// The settings for `p`, creating the table if needed.
    pub fn get_mut(&mut self, p: Provider) -> &mut ProviderSettings {
        match p {
            Provider::Dnsimple => self.dnsimple.get_or_insert_with(Default::default),
            Provider::Digitalocean => self.digitalocean.get_or_insert_with(Default::default),
        }
    }

    fn is_empty(&self) -> bool {
        self.dnsimple
            .as_ref()
            .is_none_or(ProviderSettings::is_empty)
            && self
                .digitalocean
                .as_ref()
                .is_none_or(ProviderSettings::is_empty)
    }

    fn tidy(&mut self) {
        if self
            .dnsimple
            .as_ref()
            .is_some_and(ProviderSettings::is_empty)
        {
            self.dnsimple = None;
        }
        if self
            .digitalocean
            .as_ref()
            .is_some_and(ProviderSettings::is_empty)
        {
            self.digitalocean = None;
        }
    }
}

/// One `[[records]]` entry as written in the file. Unset fields fall back to the top-level
/// defaults; [`Config::specs`] resolves them into [`RecordSpec`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordEntry {
    /// `@` for the apex, a relative label such as `www`, or a full name.
    pub name: String,
    /// `a` (the default) or `cname`.
    #[serde(
        rename = "type",
        default,
        skip_serializing_if = "is_default_record",
        deserialize_with = "de_record_type"
    )]
    pub record_type: RecordType,
    /// CNAME only: a full host name to point at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// CNAME only: a Weirdnet resource link, `weirdnet-<app>://<name>/<path>`; its name is the
    /// target. Needs feature `weirdnet`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weirdnet_link: Option<String>,
    /// The zone, when not the top-level one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// The provider, when not the top-level one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<Provider>,
    /// TTL in seconds, when not the top-level one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

fn is_default_record(r: &RecordType) -> bool {
    *r == RecordType::A
}

fn de_record_type<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<RecordType, D::Error> {
    let s = String::deserialize(d)?;
    s.parse::<RecordType>()
        .map_err(|e| serde::de::Error::custom(inner_config_message(e)))
}

impl RecordEntry {
    /// An `A` record for this machine's public IPv4 address.
    pub fn a(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            record_type: RecordType::A,
            target: None,
            weirdnet_link: None,
            zone: None,
            provider: None,
            ttl: None,
        }
    }

    /// A `CNAME` pointing at `target`.
    pub fn cname(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            record_type: RecordType::Cname,
            target: Some(target.into()),
            ..Self::a(name)
        }
    }

    /// A `CNAME` whose target is a Weirdnet link's host.
    pub fn weirdnet_link(name: impl Into<String>, link: impl Into<String>) -> Self {
        Self {
            record_type: RecordType::Cname,
            weirdnet_link: Some(link.into()),
            ..Self::a(name)
        }
    }

    /// Sets the zone override.
    pub fn with_zone(mut self, zone: impl Into<String>) -> Self {
        self.zone = Some(zone.into());
        self
    }

    /// Sets the provider override.
    pub fn with_provider(mut self, provider: Provider) -> Self {
        self.provider = Some(provider);
        self
    }

    /// Sets the TTL override.
    pub fn with_ttl(mut self, ttl: u32) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// What this entry's CNAME content comes from (`None` when neither field is set).
    pub fn cname_source(&self) -> Option<CnameSource> {
        match (&self.target, &self.weirdnet_link) {
            (Some(t), _) => Some(CnameSource::Target(t.clone())),
            (None, Some(l)) => Some(CnameSource::WeirdnetLink(l.clone())),
            (None, None) => None,
        }
    }

    /// The content in words: the target or link of a CNAME, `public IPv4` for an A record.
    pub fn content_text(&self) -> String {
        match self.record_type {
            RecordType::A => "public IPv4".to_string(),
            RecordType::Cname => self
                .weirdnet_link
                .clone()
                .or_else(|| self.target.clone())
                .unwrap_or_default(),
        }
    }
}

/// What a record holds.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Content {
    /// This machine's public IPv4 address, looked up at sync time.
    A,
    /// A CNAME target (a host name or a Weirdnet link), resolved at sync time.
    Cname(CnameSource),
}

/// One record with every default applied: what a sync keeps current.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordSpec {
    /// Its position in the file, from 1.
    pub index: usize,
    /// Its zone, lowercase, without a trailing dot.
    pub zone: String,
    /// Its name as written in the entry.
    pub name: String,
    /// Its full name, lowercase, without a trailing dot.
    pub fqdn: String,
    /// The provider that hosts the zone.
    pub provider: Provider,
    /// What it holds.
    pub content: Content,
    /// TTL in seconds.
    pub ttl: u32,
}

impl RecordSpec {
    /// The DNS type.
    pub fn kind(&self) -> RecordKind {
        match self.content {
            Content::A => RecordKind::A,
            Content::Cname(_) => RecordKind::Cname,
        }
    }

    /// The name relative to its zone (`""` for the apex).
    pub fn relative_name(&self) -> String {
        relative_name(&self.zone, &self.name).to_ascii_lowercase()
    }

    /// Whether `query` names this record: its full name, or its name relative to its zone
    /// (case-insensitive, trailing dot ignored).
    pub fn matches(&self, query: &str) -> bool {
        let q = canon(query);
        if q.is_empty() {
            return false;
        }
        q == self.fqdn
            || q == canon(&self.name)
            || (q == "@" && self.fqdn == self.zone)
            || q == self.relative_name()
    }
}

fn canon(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Which shape the file was in when it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFormat {
    /// A Grindvakt 1.x single-record file (top-level `name`). Saving rewrites it as
    /// [`ConfigFormat::V2`].
    V1,
    /// The `[[records]]` format (or a new, empty config).
    V2,
}

/// The standalone Grindvakt app's configuration (`config.toml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Default provider for records that do not set one.
    pub provider: Provider,
    /// Default zone for records that do not set one.
    pub zone: Option<String>,
    /// Default TTL in seconds (at least [`MIN_TTL`]).
    pub ttl: u32,
    /// When to run (one schedule for every record).
    pub schedule: Schedule,
    /// Per-provider settings.
    pub providers: ProvidersConfig,
    /// The records, in file order.
    pub records: Vec<RecordEntry>,
    /// The shape the file was in when it was read ([`ConfigFormat::V2`] for a new config).
    /// Saving always writes the 2.x shape.
    pub format: ConfigFormat,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            provider: Provider::default(),
            zone: None,
            ttl: DEFAULT_TTL,
            schedule: Schedule::default(),
            providers: ProvidersConfig::default(),
            records: Vec::new(),
            format: ConfigFormat::V2,
        }
    }
}

/// Everything either format may contain.
#[derive(Deserialize)]
struct RawConfig {
    #[serde(default)]
    config_version: Option<u32>,
    #[serde(default)]
    provider: Option<Provider>,
    #[serde(default)]
    zone: Option<String>,
    #[serde(default)]
    ttl: Option<u32>,
    #[serde(default)]
    schedule: Option<Schedule>,
    #[serde(default)]
    providers: Option<ProvidersConfig>,
    #[serde(default)]
    records: Option<Vec<RecordEntry>>,
    // 1.x single-record keys.
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    record: Option<String>,
    #[serde(default)]
    cname: Option<LegacyCname>,
    #[serde(default)]
    account_id: Option<u64>,
    #[serde(default)]
    sandbox: Option<bool>,
    #[serde(default)]
    api_base_url: Option<String>,
}

/// The 1.x `[cname]` table.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyCname {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    weirdnet_link: Option<String>,
}

/// What [`Config::save`] writes.
#[derive(Serialize)]
struct FileOut<'a> {
    config_version: u32,
    provider: Provider,
    #[serde(skip_serializing_if = "Option::is_none")]
    zone: Option<&'a str>,
    ttl: u32,
    schedule: &'a Schedule,
    #[serde(skip_serializing_if = "ProvidersConfig::is_empty")]
    providers: &'a ProvidersConfig,
    records: &'a [RecordEntry],
}

impl Config {
    /// The shape the file was in when it was read.
    pub fn format(&self) -> ConfigFormat {
        self.format
    }

    /// Parses TOML in either format, and validates it.
    pub fn from_toml_str(text: &str) -> Result<Self> {
        let raw: RawConfig = toml::from_str(text)
            .map_err(|e| Error::Config(format!("the settings could not be read: {e}")))?;
        let cfg = Self::from_raw(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn from_raw(raw: RawConfig) -> Result<Self> {
        if let Some(v) = raw.config_version
            && v > CONFIG_VERSION
        {
            return Err(Error::Config(format!(
                "the settings file is format version {v}, written by a newer Grindvakt; update Grindvakt to use it"
            )));
        }
        let provider = raw.provider.unwrap_or_default();
        let mut providers = raw.providers.unwrap_or_default();
        // 1.x keeps provider settings at the top level; they belong to the default provider.
        if raw.account_id.is_some() || raw.sandbox.is_some() || raw.api_base_url.is_some() {
            let s = providers.get_mut(provider);
            if s.account_id.is_none() {
                s.account_id = raw.account_id;
            }
            if s.api_base_url.is_none() {
                s.api_base_url = raw.api_base_url;
            }
            s.sandbox |= raw.sandbox.unwrap_or(false);
        }
        providers.tidy();
        let mut cfg = Config {
            provider,
            zone: raw.zone.filter(|z| !z.trim().is_empty()),
            ttl: raw.ttl.unwrap_or(DEFAULT_TTL),
            schedule: raw.schedule.unwrap_or_default(),
            providers,
            records: Vec::new(),
            format: ConfigFormat::V2,
        };
        match (raw.name, raw.records) {
            (Some(_), Some(_)) => Err(Error::Config(
                "config.toml has a top-level name and a [[records]] list. Use one: move name into a [[records]] entry, or run grindvakt config migrate".into(),
            )),
            (Some(name), None) => {
                // 1.x: one record.
                let record_type = match raw.record.as_deref() {
                    None => RecordType::A,
                    Some(r) => r.parse()?,
                };
                let mut entry = RecordEntry {
                    record_type,
                    ..RecordEntry::a(name)
                };
                match (record_type, raw.cname) {
                    (RecordType::A, Some(_)) => {
                        return Err(Error::Config(
                            "the settings have a [cname] section but record is not \"cname\"; remove the section or set record = \"cname\"".into(),
                        ));
                    }
                    (RecordType::Cname, None) => {
                        return Err(Error::Config(
                            "record is \"cname\" but there is no [cname] section; add one with target or weirdnet_link".into(),
                        ));
                    }
                    (_, Some(c)) => {
                        entry.target = c.target;
                        entry.weirdnet_link = c.weirdnet_link;
                    }
                    (RecordType::A, None) => {}
                }
                if cfg.zone.is_none() {
                    return Err(Error::Config(
                        "zone is empty; set it to your domain, such as example.com".into(),
                    ));
                }
                cfg.records.push(entry);
                cfg.format = ConfigFormat::V1;
                Ok(cfg)
            }
            (None, records) => {
                if raw.record.is_some() || raw.cname.is_some() {
                    return Err(Error::Config(
                        "record and [cname] only belong in old single-record settings; set type, target or weirdnet_link inside a [[records]] entry instead".into(),
                    ));
                }
                cfg.records = records.unwrap_or_default();
                Ok(cfg)
            }
        }
    }

    /// Serializes to the TOML the Grindvakt app writes (always the `[[records]]` format).
    pub fn to_toml_string(&self) -> Result<String> {
        let out = FileOut {
            config_version: CONFIG_VERSION,
            provider: self.provider,
            zone: self.zone.as_deref(),
            ttl: self.ttl,
            schedule: &self.schedule,
            providers: &self.providers,
            records: &self.records,
        };
        toml::to_string_pretty(&out).map_err(|e| Error::Config(e.to_string()))
    }

    /// Reads, parses and validates a config file in either format.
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

    /// Validates, then writes the config atomically in the `[[records]]` format, private to
    /// the current user (see [`crate::fs::atomic_write_private`]). Keeping a copy of a 1.x
    /// file is the caller's job (see [`v1_backup_path`]).
    pub fn save(&self, path: &Path) -> Result<()> {
        self.save_with(path, Privacy::CurrentUser)
    }

    /// [`Config::save`] under an explicit [`Privacy`] policy, such as [`Privacy::Service`] for
    /// data a system service reads.
    pub fn save_with(&self, path: &Path, privacy: Privacy) -> Result<()> {
        self.validate()?;
        let text = self.to_toml_string()?;
        atomic_write_private_with(path, text.as_bytes(), privacy)
    }

    /// Checks the defaults, the schedule and every record, including names listed twice and a
    /// CNAME next to another record at one name. Errors name the record by number and name.
    pub fn validate(&self) -> Result<()> {
        if self.ttl < MIN_TTL {
            return Err(Error::Config(format!(
                "ttl (how long DNS answers may be cached) must be at least {MIN_TTL} seconds"
            )));
        }
        if self.schedule.calendar.is_none() && self.schedule.interval_secs.is_none() {
            return Err(Error::Config(
                "the [schedule] section must set either calendar or interval_secs, so Grindvakt knows how often to sync".into(),
            ));
        }
        let specs = self.specs()?;
        for (i, a) in specs.iter().enumerate() {
            for b in &specs[i + 1..] {
                if a.fqdn != b.fqdn {
                    continue;
                }
                if a.kind() == b.kind() {
                    return Err(Error::Config(format!(
                        "{} is listed twice in config.toml (records {} and {}). Remove one of them",
                        a.fqdn, a.index, b.index
                    )));
                }
                return Err(Error::Config(format!(
                    "{} is set up as both a CNAME and an A record in config.toml (records {} and {}). A name with a CNAME can't have other records, so keep only one",
                    a.fqdn, a.index, b.index
                )));
            }
        }
        Ok(())
    }

    /// Every record with the defaults applied, in file order. Fails with [`Error::Config`]
    /// naming the first record that is not usable.
    pub fn specs(&self) -> Result<Vec<RecordSpec>> {
        self.records
            .iter()
            .enumerate()
            .map(|(i, e)| self.spec_for(i + 1, e))
            .collect()
    }

    fn spec_for(&self, index: usize, e: &RecordEntry) -> Result<RecordSpec> {
        let label = |what: String| {
            Error::Config(format!(
                "record {index} ({}) {what}",
                if e.name.trim().is_empty() {
                    "with no name"
                } else {
                    e.name.trim()
                }
            ))
        };
        if e.name.trim().is_empty() {
            return Err(label(
                "has an empty name; set it to the host to keep updated, such as home (for home.example.com)".into(),
            ));
        }
        let zone = e
            .zone
            .as_deref()
            .or(self.zone.as_deref())
            .map(|z| z.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|z| !z.is_empty())
            .ok_or_else(|| {
                label("has no zone; set zone in the record or at the top of the file, such as zone = \"example.com\"".into())
            })?;
        if !crate::record::is_valid_name(&zone, &e.name) {
            return Err(label(
                "is not a valid record name; use letters, digits and hyphens, such as \"home\""
                    .into(),
            ));
        }
        let ttl = e.ttl.unwrap_or(self.ttl);
        if ttl < MIN_TTL {
            return Err(label(format!(
                "has a ttl below the minimum of {MIN_TTL} seconds"
            )));
        }
        let fqdn = normalize_fqdn(&zone, &e.name).to_ascii_lowercase();
        let content = match e.record_type {
            RecordType::A => {
                if e.target.is_some() || e.weirdnet_link.is_some() {
                    return Err(label(
                        "is an A record but sets target or weirdnet_link; remove them or set type = \"cname\"".into(),
                    ));
                }
                Content::A
            }
            RecordType::Cname => {
                let src = match (&e.target, &e.weirdnet_link) {
                    (Some(_), Some(_)) => {
                        return Err(label(
                            "has both target and weirdnet_link; keep only one of them".into(),
                        ));
                    }
                    (None, None) => {
                        return Err(label(
                            "is a CNAME but has no target (a host name such as home.example.com) or weirdnet_link".into(),
                        ));
                    }
                    _ => e.cname_source().expect("one is set"),
                };
                if fqdn == zone {
                    return Err(label(
                        "is a CNAME at the root of the domain, which DNS does not allow; use a subdomain such as www".into(),
                    ));
                }
                src.target().map_err(|err| {
                    label(format!("has unusable content: {}", inner_message(err)))
                })?;
                Content::Cname(src)
            }
        };
        Ok(RecordSpec {
            index,
            zone,
            name: e.name.trim().to_string(),
            fqdn,
            provider: e.provider.unwrap_or(self.provider),
            content,
            ttl,
        })
    }

    /// The records named by `only` (full or relative names; every match counts), or all of
    /// them when `only` is empty. An unknown name is an [`Error::Config`] listing the
    /// configured records.
    pub fn select<S: AsRef<str>>(&self, only: &[S]) -> Result<Vec<RecordSpec>> {
        let specs = self.specs()?;
        if only.is_empty() {
            return Ok(specs);
        }
        for q in only {
            if !specs.iter().any(|s| s.matches(q.as_ref())) {
                return Err(Error::Config(format!(
                    "no record named {:?} in config.toml. Configured records: {}",
                    q.as_ref(),
                    names_text(&specs)
                )));
            }
        }
        Ok(specs
            .into_iter()
            .filter(|s| only.iter().any(|q| s.matches(q.as_ref())))
            .collect())
    }

    /// The one record `query` names, as an index into [`Config::records`]. Fails when nothing
    /// matches, or when a relative name matches records in more than one zone.
    pub fn find(&self, query: &str) -> Result<usize> {
        let specs = self.specs()?;
        let hits: Vec<&RecordSpec> = specs.iter().filter(|s| s.matches(query)).collect();
        match hits.as_slice() {
            [one] => Ok(one.index - 1),
            [] => Err(Error::Config(format!(
                "no record named {query:?} in config.toml. Configured records: {}",
                names_text(&specs)
            ))),
            many => Err(Error::Config(format!(
                "{query:?} matches records in more than one zone ({}); use the full name",
                many.iter()
                    .map(|s| s.fqdn.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    /// Adds a record, leaving the config unchanged if the result would not be valid.
    pub fn add_record(&mut self, entry: RecordEntry) -> Result<()> {
        self.records.push(entry);
        if let Err(e) = self.validate() {
            self.records.pop();
            return Err(e);
        }
        Ok(())
    }

    /// Removes and returns record `index` (an index into [`Config::records`]).
    pub fn remove_record(&mut self, index: usize) -> RecordEntry {
        self.records.remove(index)
    }

    /// The providers the given records use, each once, in a stable order.
    pub fn providers_used(specs: &[RecordSpec]) -> Vec<Provider> {
        Provider::ALL
            .into_iter()
            .filter(|p| specs.iter().any(|s| s.provider == *p))
            .collect()
    }

    /// The built-in provider options for `p`, from `[providers.<p>]`.
    pub fn provider_options(&self, p: Provider) -> ProviderOptions {
        let s = self.providers.get(p);
        ProviderOptions {
            sandbox: s.sandbox,
            base_url: s.api_base_url,
            account_id: s.account_id,
        }
    }
}

fn names_text(specs: &[RecordSpec]) -> String {
    if specs.is_empty() {
        "none yet".to_string()
    } else {
        specs
            .iter()
            .map(|s| s.fqdn.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The message of an error without its lead-in.
fn inner_message(e: Error) -> String {
    match e {
        Error::Config(m) | Error::InvalidRecord(m) => m,
        other => other.to_string(),
    }
}
