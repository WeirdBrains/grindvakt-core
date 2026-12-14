# grindvakt-core

[![crates.io](https://img.shields.io/crates/v/grindvakt-core.svg)](https://crates.io/crates/grindvakt-core)
[![docs.rs](https://docs.rs/grindvakt-core/badge.svg)](https://docs.rs/grindvakt-core)
[![CI](https://github.com/WeirdBrains/grindvakt-core/actions/workflows/ci.yml/badge.svg)](https://github.com/WeirdBrains/grindvakt-core/actions/workflows/ci.yml)

**The engine of [Grindvakt](https://grindvakt.weirdbrains.com/), the dynamic DNS updater,
as a library.** It keeps **A, AAAA, TXT and CNAME** records on **DNSimple** or
**DigitalOcean** pointed at where your machine is, including the libp2p `_dnsaddr` TXT
record a peer-to-peer node publishes and aliases such as `www` → `home`. Use it to add "keep my name pointed at me" to your own
program (a browser, a home server dashboard, a node) without running the Grindvakt service.

```toml
[dependencies]
grindvakt-core = "1.1.0"
```

## What it does

1. **Finds your public addresses, IPv4 and IPv6 separately.** `ip::discover` asks several
   independent HTTPS echo services per family (each request forced onto that family) and
   accepts an address only when at least two, and a strict majority of those that answered,
   agree. When there is nothing worth publishing (CGNAT, private-only, no IPv6) it returns
   `Error::NoGlobalAddress`, so a peer-to-peer app knows to use relays. Addresses you already
   know (for example from libp2p AutoNAT) need no lookup; `ip::require_global` checks them.
2. **Plans.** `plan(&provider, zone, &records)` reads the zone and returns a `Plan`: for each
   wanted record `Noop`, `Create`, `Update`, or `Ambiguous` when it will not guess (two A
   records where one is wanted). The plan is the dry run; print it.
3. **Applies.** `apply(&provider, &plan)` writes it, and refuses the whole plan if anything
   is ambiguous. Running it again changes nothing.

TXT records are matched by their key (the text up to `=`, such as `dnsaddr=`), so your
`_dnsaddr` records never touch an SPF or site-verification record at the same name.
A name has at most one CNAME, which is kept, retargeted or created:

```rust
use grindvakt_core::record::Record;
let alias = Record::cname("www", "home.example.com"); // trailing dot optional
```

A CNAME must be alone at its name, so the plan is `Ambiguous` (and `apply` refuses it)
when a CNAME is wanted where other records exist (any type, `MX` included), when an
A/AAAA/TXT record is wanted where a CNAME exists, or when one plan asks for both. CNAMEs
cannot sit at the zone apex, and targets must be full host names. DigitalOcean gets the
trailing dot it requires; DNSimple gets the bare name. Nothing is ever deleted.

## What the caller owns

* **Secrets:** tokens come in as `SecretString`. Keep them in your own keyring, or use the
  optional `vault`.
* **Paths:** every file path is an argument. Nothing defaults to `~/.grindvakt` unless you
  turn on `standalone`.
* **Timing:** there is no scheduler. Call `plan`/`apply` when your app wants to (on start,
  on a network change, every few minutes while open).
* **UI:** errors are typed so you can explain them: `Error::Auth`, `Error::RateLimited`
  (with `retry_after`), `Error::Ambiguous`, `Error::NoGlobalAddress`, `Error::Network`,
  `Error::Provider`, `Error::InvalidRecord`. Their messages are plain sentences (what went wrong,
  where, what to do next) that an app can show as they are, and never contain tokens or
  request URLs. `provider_label` gives a provider's display name.

No CLI, no prompts, no global state, no spawned processes.

## Quick start

```rust,no_run
use grindvakt_core::{apply, ip, plan, provider, record::Record, Error, SecretString};

#[tokio::main]
async fn main() -> grindvakt_core::Result<()> {
    let token = SecretString::from(String::from("from your keyring"));
    let dns = provider::digitalocean(&token)?; // or provider::dnsimple(&token, None)?

    let addrs = match ip::discover(ip::Family::Both, &ip::Sources::default()).await {
        Ok(a) => a,
        Err(Error::NoGlobalAddress(why)) => {
            println!("nothing to publish ({why}); using relays");
            return Ok(());
        }
        Err(e) => return Err(e),
    };

    let peer = "12D3KooW...";
    let mut want = Vec::new();
    if let Some(v4) = addrs.v4 {
        want.push(Record::a("home", v4));
        want.push(Record::txt("_dnsaddr.home", format!("dnsaddr=/dns4/home.example.com/tcp/4747/p2p/{peer}")));
    }
    if let Some(v6) = addrs.v6 {
        want.push(Record::aaaa("home", v6));
        want.push(Record::txt("_dnsaddr.home", format!("dnsaddr=/dns6/home.example.com/tcp/4747/p2p/{peer}")));
    }

    let p = plan(&dns, "example.com", &want).await?;
    println!("{p}"); // e.g. "create AAAA home.example.com = 2606:4700::7 (ttl=300)"
    apply(&dns, &p).await?;
    Ok(())
}
```

### Your own provider

`provider::DnsProvider` has a name and four async methods (`list`, `create`, `update`,
`delete`), with `Send` futures, plus an optional `snapshot` that reads a whole zone at once. Implement it to drive another DNS host or a fake for tests; `plan` and
`apply` work with any implementation:

```rust
use grindvakt_core::provider::DnsProvider;
use grindvakt_core::record::{ExistingRecord, RecordKind, RecordValue};

struct MyHost;
impl DnsProvider for MyHost {
    fn name(&self) -> &str { "myhost" }
    async fn list(&self, zone: &str, name: &str, kind: RecordKind) -> grindvakt_core::Result<Vec<ExistingRecord>> {
        Ok(vec![]) // call your API; names are zone-relative, "" for the apex
    }
    async fn create(&self, zone: &str, name: &str, value: &RecordValue, ttl: u32) -> grindvakt_core::Result<()> {
        Ok(())
    }
    async fn update(&self, zone: &str, id: u64, value: &RecordValue, ttl: u32) -> grindvakt_core::Result<()> {
        Ok(())
    }
    async fn delete(&self, zone: &str, id: u64) -> grindvakt_core::Result<()> {
        Ok(()) // only called when a user asks for a record to be deleted
    }
}
```

### Vault (feature `vault`)

```rust
use grindvakt_core::config::Provider;
use grindvakt_core::vault::{KdfParams, RecoveryPhrase, Tokens, Vault};
use grindvakt_core::{ExposeSecret, SecretString};

# fn main() -> grindvakt_core::Result<()> {
let password = SecretString::from("correct horse battery staple".to_string());
let mut tokens = Tokens::default();
tokens.set(Provider::Digitalocean, SecretString::from("do-token".to_string()));

// Use Vault::create (default Argon2id cost) in real code; testing() just keeps this fast.
let (mut vault, words) = Vault::create_with_kdf(&password, &tokens, KdfParams::testing())?;
// Show `words.expose_words()` to the user once. It is never stored.

let dek = vault.unlock_with_password(&password)?;
assert_eq!(vault.token(&dek, Provider::Digitalocean)?.expose_secret(), "do-token");

// Forgot the password? The 24 words reset it.
let typed = RecoveryPhrase::parse(words.expose_words())?;
vault.reset_password_with_recovery(&typed, &SecretString::from("new password".to_string()))?;
# Ok(()) }
```

A random 256-bit data key encrypts the token JSON with XChaCha20-Poly1305. That key is wrapped
twice, under Argon2id(password) (64 MiB, 3 passes, 1 lane by default; bounds are enforced when
loading so a hostile file can't demand unbounded work) and under HKDF-SHA256(recovery-phrase
entropy). Every AEAD call binds `grindvakt-vault-v1`. All primitives come from
[`weirdnet-keys`](https://crates.io/crates/weirdnet-keys). The file is byte-compatible with
every Grindvakt 0.x release in both directions; the tests prove it against fixtures written by
Grindvakt v0.7.0.

### Many records in one setup (feature `standalone`)

The standalone Grindvakt app keeps any number of `A` and `CNAME` records from one
`config.toml`. `config::Config` reads it: top-level `provider`, `zone` and `ttl` are defaults,
each `[[records]]` entry may override them, so DNSimple and DigitalOcean records mix in one
file, and per-provider settings live in `[providers.<name>]` tables:

```toml
config_version = 2
provider = "digitalocean"
zone = "example.com"
ttl = 300

[schedule]
interval_secs = 300

[providers.dnsimple]
account_id = 12345

[[records]]
name = "home"                  # type defaults to "a": this machine's public IPv4

[[records]]
name = "www"
type = "cname"
target = "home.example.com"

[[records]]
name = "site"
zone = "example.net"
provider = "dnsimple"
type = "cname"
weirdnet_link = "weirdnet-morph://home.example.com/site"
```

Grindvakt 1.x files (one record with a top-level `name`) still load, as
`ConfigFormat::V1`; `Config::save` always writes the format above, and
`config::v1_backup_path` names the `config.toml.v1.bak` copy the app keeps when it rewrites an
old file. Validation covers the whole file and names the record: a name listed twice, a CNAME
next to an A record, a CNAME at the apex, a missing zone or content.

`sync::sync_all` syncs the selected records in one pass: one public IPv4 lookup (only when an
`A` record is selected), one read per zone (`provider::SnapshotCache` over
`DnsProvider::snapshot`), one plan per zone, then one write per change. A failing record does
not stop the others, and each gets a `RecordResult`; the `SyncReport` prints a summary table
and gives the exit code (0 all fine, 1 some need attention, 2 nothing could run):

```rust,no_run
# #[cfg(all(feature = "standalone", feature = "digitalocean", feature = "dnsimple", feature = "public-ip"))]
# async fn run(path: &std::path::Path, do_token: grindvakt_core::SecretString) -> grindvakt_core::Result<()> {
use grindvakt_core::config::{Config, Provider};
use grindvakt_core::sync::{ProviderSet, SyncMode, sync_all};
use grindvakt_core::{Error, ip, provider};

let cfg = Config::load(path)?;
let specs = cfg.select(&["www"])?; // or &[] for every record
let mut providers = ProviderSet::new();
providers.insert(Provider::Digitalocean, provider::build(&cfg, Provider::Digitalocean, &do_token)?);
providers.unavailable(Provider::Dnsimple, Error::TokenMissing(Provider::Dnsimple));

let ipv4 = async || {
    ip::discover(ip::Family::V4, &ip::Sources::default()).await?.v4
        .ok_or_else(|| Error::NoGlobalAddress("no public IPv4".into()))
};
let report = sync_all(&specs, &providers, ipv4, SyncMode::DryRun).await;
println!("{report}");
std::process::exit(report.exit_code().into());
# }
```

`sync::find_for_delete` finds the one provider record behind a config entry so an app can
delete it on request (it refuses when there are duplicates); syncing itself never deletes.

### Next to a standalone Grindvakt (feature `standalone`)

An app that manages `home.example.com` must not fight a standalone Grindvakt that manages the
same name. `standalone::find_conflicts(&["home.example.com"])` reads the standalone app's
config from its default location (either format, every record) and reports installs that
would conflict, and whether one is syncing right now.

### CNAME content from a Weirdnet link (feature `weirdnet`)

A CNAME's content is a `cname::CnameSource`: a fixed target name, or a Weirdnet resource link
`weirdnet-<app>://<name>/<path>` whose name becomes the target. The link is parsed by
[`weirdnet-schemes`](https://crates.io/crates/weirdnet-schemes) (`Link::parse`); this crate only
decides what it accepts: a resource link on a first-party `weirdnet-<app>` scheme whose name is
a full DNS host name. Invitation links (`join/`, `answer/`), user ids and other names without a
dot, IP addresses, ports, credentials, the bare `weirdnet://` scheme and other apps' schemes are
refused, and an error never repeats an invitation code. Nothing is looked up: the target comes
from the link text alone.

```rust
use grindvakt_core::cname::{CnameSource, weirdnet_link_target};
use grindvakt_core::record::Record;

let link = "weirdnet-morph://Home.Example.com/notes/a.md";
assert_eq!(weirdnet_link_target(link)?, "home.example.com");
assert!(weirdnet_link_target("weirdnet-morph://join/CODE").is_err());

let target = CnameSource::WeirdnetLink(link.into()).target()?;
let alias = Record::cname("www", target);
# Ok::<(), grindvakt_core::Error>(())
```

In the standalone `config.toml` a record takes it as `type = "cname"` with exactly one of
`target` or `weirdnet_link` (see above). Without the feature, a record with `weirdnet_link` is
refused with a clear error.

Each pass resolves the content again, so changing the link retargets the record. The CNAME
rules above still apply (not at the apex, alone at its name, nothing is deleted).

## Examples

All of these run offline; the provider examples start a local mock API.

| example | shows |
|---|---|
| `embed_in_app` | a browser-like host: token from its keyring, addresses from its network stack, a dry-run preview, apply, typed errors for the UI, falling back to relays on CGNAT |
| `dns_plan_dry_run` | A, AAAA, `_dnsaddr` TXT and a `www` CNAME planned against a DNSimple mock, leaving an SPF record alone and refusing a CNAME beside an MX record |
| `ip_discovery` | IPv4/IPv6 discovery, majority voting, `NoGlobalAddress` (`-- --live` asks the real sources) |
| `vault_roundtrip` | create a vault, unlock by password and by recovery words, reset the password, add a token |
| `config_load` | load a 1.x or 2.x standalone `config.toml`, add records at another zone and provider, save it in the 2.x format |

```sh
cargo run --example embed_in_app
```

## Features

| feature | default | adds |
|---|---|---|
| `dnsimple` | yes | `provider::DnsimpleProvider` (official `dnsimple` crate, rustls) |
| `digitalocean` | yes | `provider::DigitalOceanProvider` (reqwest, rustls) |
| `public-ip` | yes | `ip::discover` (reqwest, rustls) |
| `vault` | no | `vault`: encrypted token file with password and recovery phrase |
| `standalone` | no | multi-record `config::Config`, `paths`, `sync::sync_all`, `standalone::find_conflicts`, `lock::SingleInstanceLock::acquire` |
| `weirdnet` | no | `cname::weirdnet_link_target`, and Weirdnet links as `CnameSource` and `[cname] weirdnet_link` (weirdnet-schemes) |

`default-features = false` has **no network code**: records, the planner, the provider trait,
the address rules, private file writes and the lock. The network features need a Tokio
runtime.

## Mobile

Every feature builds for Android and iOS (CI checks `aarch64-linux-android` and
`aarch64-apple-ios`). TLS is rustls only, no OpenSSL. On Android, initialize
`rustls-platform-verifier` from your app before the first HTTPS call, as that crate
documents. Phones usually sit behind carrier NAT, so expect `NoGlobalAddress` there and use
relays.

## Security notes

* Secrets are `secrecy::SecretString` (re-exported) and are wiped on drop; vault keys,
  recovery phrases and token sets print as `<redacted>`.
* Wrong passwords, wrong recovery words and tampering all give the same `Error::WrongSecret`.
* Files are written to a temp file, fsynced, renamed, and the directory fsynced; symlinks and
  reparse points are refused.
* Private means `fs::Privacy::CurrentUser` by default (Unix `0700/0600`; Windows a protected
  DACL for you and SYSTEM), so an ordinary app can keep files in its own profile directory.
  `Privacy::Service` applies the Grindvakt service rules (SYSTEM, Administrators and
  LocalService only) and refuses directories an ordinary user owns.
  `Privacy::ServiceAccount("Name")` does the same for a service's own virtual account
  (`NT SERVICE\Name`, SID from `fs::service_sid`) instead of LocalService, and
  `fs::repair_private_tree` re-applies a policy to a whole existing tree (for example to move
  files a LocalService install wrote to the new account).
* This crate has not had an independent security audit.

## Platforms and MSRV

Linux, macOS, Windows, Android and iOS. Rust **1.99** or newer, edition 2024.

## Versioning

`grindvakt-core` is versioned **in lockstep with the Grindvakt app**: crate X.Y.Z is exactly
the library inside Grindvakt vX.Y.Z. Every Grindvakt release publishes `grindvakt-core` X.Y.Z
to crates.io first (both repos release with the shared WeirdBrains script,
`scripts/weirdnet_release.py`), and the app's release refuses to tag vX.Y.Z until that version is
live on crates.io and the app depends on `=X.Y.Z`. Semver applies to this crate's public API;
because of the lockstep, a minor or patch version may contain no library changes. The vault
and config formats are stable; changing them would take a major version and a migration path.

## License

BSD-3-Clause. See [LICENSE](LICENSE).
