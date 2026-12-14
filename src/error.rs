//! The crate's error type.

use crate::config::Provider;
use std::time::Duration;

/// Everything that can go wrong in `grindvakt-core`.
///
/// The variants are meant to be matched by a UI: [`Error::Auth`], [`Error::RateLimited`],
/// [`Error::Ambiguous`], [`Error::NoGlobalAddress`], [`Error::Network`] and
/// [`Error::Provider`] each call for a different message. Messages never contain secrets
/// (tokens, passwords, recovery words or keys) or request URLs.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The provider rejected the token (HTTP 401/403, or an account that is not in good
    /// standing).
    #[error(
        "{} did not accept Grindvakt's access token ({message}). Nothing was changed. Check that the token has not expired or been revoked and that it may edit DNS records for this domain, then store a new token and try again.",
        provider_label(provider)
    )]
    Auth {
        /// Provider name, such as `dnsimple`.
        provider: String,
        /// What the provider said.
        message: String,
    },
    /// The provider is throttling requests (HTTP 429).
    #[error("{} says Grindvakt is sending too many requests, so it stopped and changed nothing{}. Wait a few minutes and try again.", provider_label(provider), .retry_after.map(|d| format!(" (it asked for a pause of {} seconds)", d.as_secs())).unwrap_or_default())]
    RateLimited {
        /// Provider name.
        provider: String,
        /// How long the provider asked us to wait, when it said.
        retry_after: Option<Duration>,
    },
    /// The provider or address sources could not be reached (DNS, connect, TLS, timeout).
    #[error(
        "Could not reach the internet service Grindvakt needs: {0}. Nothing was changed. Check your internet connection (and any VPN or firewall) and try again."
    )]
    Network(String),
    /// A provider API call failed or returned something unexpected.
    #[error(
        "{} gave an answer Grindvakt did not expect: {message}. Nothing was changed. Try again in a few minutes; if it keeps happening, check the {p} status page.",
        provider_label(provider),
        p = provider_label(provider)
    )]
    Provider {
        /// Provider name.
        provider: String,
        /// What went wrong (status code or error text; never the token).
        message: String,
    },
    /// Planning found records it will not guess about (for example two `A` records where
    /// one is wanted); nothing was changed.
    #[error("{0}")]
    Ambiguous(String),
    /// There is no globally routable address to publish: the sources agree on a private,
    /// CGNAT or otherwise non-global address, or (for IPv6) there is no IPv6 connectivity.
    /// A peer-to-peer app should fall back to relays.
    #[error("Grindvakt could not find a public internet address to publish: {0}")]
    NoGlobalAddress(String),
    /// Address sources answered but did not agree (no strict majority).
    #[error(
        "Grindvakt could not work out your public IP address because the lookup services disagreed ({0}). Nothing was changed. Try again in a minute; if you use a VPN or proxy, check that it is not changing your address between requests."
    )]
    AddressLookup(String),
    /// A record you asked for is invalid (name, TTL or TXT value).
    #[error("A DNS record Grindvakt was asked to set is not valid: {0}")]
    InvalidRecord(String),
    /// A configuration value is missing or out of range.
    #[error("There is a problem with the Grindvakt settings: {0}")]
    Config(String),
    /// Reading, writing or locking a file failed.
    #[error("{context}: {source}")]
    Io {
        /// What was being done, including the path.
        context: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// A path was refused for safety (symlink, reparse point, wrong owner or insecure ACL).
    #[error(
        "Grindvakt refused to use a file or folder that is not private enough or not what it should be: {0}. Move or remove it (or fix its owner and permissions) and try again."
    )]
    InsecurePath(String),
    /// Another process holds the single-instance lock.
    #[error(
        "Another Grindvakt run is already working on this record ({0}). Wait for it to finish, then try again. If no other Grindvakt is running, that lock is stale and can be deleted."
    )]
    Locked(String),
    /// The password or recovery phrase is wrong, or the vault was tampered with.
    #[error(
        "That password or recovery phrase did not unlock the vault (or the vault file was changed). Check for typos and try again; the recovery phrase is the 24 words you saved when you set Grindvakt up."
    )]
    WrongSecret,
    /// The recovery phrase is not 24 valid BIP39 English words.
    #[error(
        "That is not a valid recovery phrase: {0}. It is the 24 words shown when you created the vault, separated by spaces."
    )]
    InvalidRecoveryPhrase(String),
    /// The vault file has an unsupported version or out-of-bounds KDF parameters.
    #[error(
        "Grindvakt cannot open this vault file: {0}. It was probably written by a newer or different version; update Grindvakt or restore a backup."
    )]
    UnsupportedVault(String),
    /// The vault file could not be parsed or decoded.
    #[error(
        "The vault file is damaged and cannot be read ({0}). Restore it from a backup, or run init again to create a new vault and enter your token again."
    )]
    CorruptVault(String),
    /// The vault has no token stored for this provider.
    #[error("No {} access token is stored in the vault. Add one with the provider command (grindvakt provider) and try again.", provider_label(&.0.to_string()))]
    TokenMissing(Provider),
    /// A cryptographic primitive failed (for example, no system randomness).
    #[error(
        "Grindvakt could not complete a security operation ({0}). Nothing was changed. Try again; if it keeps failing, the system random-number source or the vault may be unavailable."
    )]
    Crypto(String),
}

/// `Result` with [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub(crate) fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Error::Io {
            context: context.into(),
            source,
        }
    }

    /// A [`Error::Provider`] error, for your own [`crate::provider::DnsProvider`]s.
    pub fn provider(provider: impl Into<String>, message: impl std::fmt::Display) -> Self {
        Error::Provider {
            provider: provider.into(),
            message: message.to_string(),
        }
    }

    /// Whether retrying later could help (network trouble, throttling, provider 5xx-type
    /// failures). Auth, ambiguity, bad input and missing addresses are not retryable.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Error::Network(_)
                | Error::RateLimited { .. }
                | Error::Provider { .. }
                | Error::AddressLookup(_)
        )
    }
}

impl From<std::io::Error> for Error {
    fn from(source: std::io::Error) -> Self {
        Error::Io {
            context: "I/O".into(),
            source,
        }
    }
}

#[cfg(feature = "vault")]
impl From<weirdnet_keys::KeysError> for Error {
    fn from(e: weirdnet_keys::KeysError) -> Self {
        match e {
            weirdnet_keys::KeysError::Unlock(_) => Error::WrongSecret,
            other => Error::Crypto(other.to_string()),
        }
    }
}

/// Attach context to `std::io::Result`.
#[allow(dead_code)]
pub(crate) trait IoContext<T> {
    fn ctx(self, f: impl FnOnce() -> String) -> Result<T>;
}

impl<T> IoContext<T> for std::io::Result<T> {
    fn ctx(self, f: impl FnOnce() -> String) -> Result<T> {
        self.map_err(|e| Error::io(f(), e))
    }
}

/// The provider's name as people write it (DNSimple, DigitalOcean), for messages.
pub fn provider_label(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "dnsimple" => "DNSimple".into(),
        "digitalocean" => "DigitalOcean".into(),
        _ => name.to_string(),
    }
}
