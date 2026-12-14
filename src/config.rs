//! Provider names, record-name helpers, and (feature `standalone`) the Grindvakt app's own
//! config file.
//!
//! With feature `standalone`, [`Config`] is the Grindvakt app's own `config.toml`: any number
//! of `A` and `CNAME` records (`[[records]]`), each with its own zone and provider or the
//! top-level defaults. Embedding apps normally keep their own settings and call
//! [`crate::plan()`] directly; the type is here so the Grindvakt app and tools that read its
//! files (such as `standalone::find_conflicts`) agree on the format.

use crate::error::{Error, Result};
pub use crate::record::{DEFAULT_TTL, MIN_TTL};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// File name the Grindvakt app uses for the config inside its data directory.
#[cfg(feature = "standalone")]
#[cfg_attr(docsrs, doc(cfg(feature = "standalone")))]
pub const CONFIG_FILE_NAME: &str = "config.toml";

/// A supported DNS provider.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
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
mod file;
#[cfg(feature = "standalone")]
pub use file::*;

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
