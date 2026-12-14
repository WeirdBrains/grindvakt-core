# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions match Grindvakt app
releases one for one.

## [Unreleased]

## [2.0.4] - 2026-12-14

### Changed

- Dependencies updated. Yanked versions in the lockfile replaced: serde, serde_core and serde_derive 1.0.229 (now 1.0.230), pin-project-lite 0.2.17 (now 0.2.19), weirdnet-keys 0.1.0 (now 0.1.2) and weirdnet-schemes 0.1.0 (now 0.1.1).
- Major requirement bumps: `windows` 0.58 to 0.101 (Windows only; `LocalFree` and `SetNamedSecurityInfoW` now take `Option` arguments and `BOOL` moved to `windows::core`, with no change in behavior), `toml` 0.8 to 0.9, `directories` 5 to 6, `base64` 0.21 to 0.23 and, for tests, `serial_test` 3 to 4. Minimums raised for `regex` (1.13) and `serde_json` (1.0.157). Every other dependency moved to its newest compatible release.

### Added

- Dependency update: yanked serde, pin-project-lite, weirdnet-keys and weirdnet-schemes versions replaced; windows 0.101, toml 0.9, directories 6, base64 0.23.

## [2.0.3] - 2026-12-14

### Added

- Version bump to stay in step with Grindvakt 2.0.3, whose 2.0.0 to 2.0.2 releases stopped at their Windows gates and never published installers. No code changes since 2.0.0.

## [2.0.2] - 2026-12-14

### Added

- Version bump to stay in step with Grindvakt 2.0.2, whose 2.0.0 and 2.0.1 releases stopped at their Windows test gate and never published installers. No code changes since 2.0.0.

## [2.0.1] - 2026-12-14

### Added

- Version bump to stay in step with Grindvakt 2.0.1, whose 2.0.0 release stopped at its Windows test gate and never published installers. No code changes since 2.0.0.

## [2.0.0] - 2026-12-14

### Added

- Many records in one setup: `config::Config` reads a `[[records]]` list where each record sets its name, type (`a` or `cname`), target or Weirdnet link, and optionally its own zone, provider and TTL. DigitalOcean and DNSimple records can mix in one file; per-provider settings live in `[providers.<name>]`.
- `sync::sync_all`: one pass over every selected record with one IPv4 lookup, one read per zone and one write per change. A failing record does not stop the others. Returns a `SyncReport` with a `RecordResult` per record, a summary table and an exit code (0, 1 or 2).
- `DnsProvider::snapshot` (reads a whole zone; optional) and `provider::SnapshotCache`, which answers a pass's lookups from one read per zone.
- `DnsProvider::delete` and `sync::find_for_delete`, for deleting a record when the user asks; syncing never deletes.
- `lock::SingleInstanceLock::acquire_data_dir`: one lock per data directory.

### Changed

- **Breaking:** `AppConfig`, `CnameConfig`, `sync::sync_once`, `sync::sync_cname_once`, `SyncOutcome` and `CnameOutcome` are removed in favor of `Config`, `RecordEntry`/`RecordSpec` and `sync_all`. `DnsProvider` implementations must add `delete`. `provider::build` takes the provider to build.
- Grindvakt 1.x config files still load and are rewritten in the new format only when saved.

### Migrating from 1.x

- Load with `Config::load` instead of `AppConfig::load`; `cfg.format()` says whether the file was a 1.x file. Its one record is `cfg.records[0]`; `cfg.specs()` gives every record with defaults applied (zone, provider, TTL, full name).
- Replace `sync_once(&cfg, &provider, ip, mode)` and `sync_cname_once(&cfg, &provider, mode)` with `sync_all(&cfg.select(&[])?, &providers, async || Ok(ip), mode)`, where `providers` is a `ProviderSet` holding a client per provider. Read results from `report.results` (`RecordStatus::Created`, `Updated { prev }`, ...), not from the removed outcome enums.
- `provider::build(&cfg, &token)` becomes `provider::build(&cfg, kind, &token)`; `account_id`, `sandbox` and `api_base_url` come from `cfg.providers`.
- Your own `DnsProvider`: add `async fn delete(&self, zone: &str, id: u64)`. `snapshot` is optional.
- `Error::Locked` now talks about a setup rather than one record; `Error::TokenMissing` names the exact command to add the token.

## [1.3.2] - 2026-12-14

### Changed

- Version bump to stay in step with Grindvakt 1.3.2, whose 1.3.1 release stopped at its macOS test gate and never published installers. No code changes since 1.3.1.

## [1.3.1] - 2026-12-14

### Added

- `provider_label`: the provider's name as people write it (`DNSimple`, `DigitalOcean`), used in messages.

### Changed

- Every error message now reads as plain sentences for the person running the app: what went wrong, where (provider, domain, record, file) and what to do next. No message contains a token, password or recovery word. This covers all `Error` variants, the DNSimple and DigitalOcean providers (401, 402, 403, 404, 429, 5xx and network failures now say what Grindvakt was doing, such as "looking up the A records for www in example.com"), settings loading and validation (a missing settings file says to run `grindvakt init`), the public IP lookup, CNAME and Weirdnet link parsing, record validation, the vault (wrong password, damaged file, missing token) and file-permission checks.
- Ambiguity refusals name the provider, say how many records of that type exist for the name, list every record's id, value and TTL, say that Grindvakt will not pick one to overwrite, and tell you to delete the extras in the provider's DNS dashboard and sync again. Identical duplicates are called out, because a DNS lookup shows only one of them. CNAME conflicts say what to delete. `apply` returns that text alone as `Error::Ambiguous`, without the earlier "ambiguous A name:" prefix.
- `Error::Ambiguous` now displays its message as is, with no "refusing to modify records:" prefix.

## [1.3.0] - 2026-11-20

### Added

- Feature `weirdnet` (off by default): a Weirdnet resource link
  (`weirdnet-<app>://<name>/<path>`, parsed by weirdnet-schemes) can be a CNAME's content; its
  name is the target. Invitation links, user ids, IP addresses and the bare `weirdnet://` scheme
  are refused.
- `cname::CnameSource` (fixed target or Weirdnet link) and `cname::weirdnet_link_target`.
- `config::RecordType`, `config::CnameConfig` and `AppConfig` fields `record` (default `a`) and
  `cname`: `record = "cname"` with a `[cname]` table holding exactly one of `target` or
  `weirdnet_link`. Existing configs are unchanged.
- `sync::sync_cname_once` and `sync::CnameOutcome`: plan and apply the config's CNAME.

## [1.2.0] - 2026-11-12

### Added

- `fs::Privacy::ServiceAccount(name)`: private to SYSTEM, Administrators and the service's
  virtual account `NT SERVICE\<name>` (Windows), owned by SYSTEM or Administrators. Grindvakt
  1.2.0 runs its Windows service under `NT SERVICE\Grindvakt` with it. On Unix it is owner-only,
  like the other variants.
- `fs::service_sid(name)`: the `S-1-5-80-…` SID of a service's virtual account, computed (it
  exists whether or not the service is installed).
- `fs::repair_private_tree(path, privacy)`: re-applies a privacy policy to every directory and
  file under an existing tree (refusing symlinks and reparse points) and returns how many entries
  it fixed. On Windows it also gives Administrators ownership of entries owned by an account the
  policy doesn't accept, such as LocalService.

### Changed

- Releases use the shared WeirdBrains release script (`scripts/weirdnet_release.py` with
  `release.toml`) instead of `scripts/release.py`; the gates and the crates.io publish are the same.

## [1.1.4] - 2026-11-12

### Changed

- No library or API changes. Released to keep the version in lockstep with Grindvakt 1.1.4,
  which fixes its Windows service install. CI pins actions/checkout 7.0.1 by SHA, installs Rust
  with rustup and runs with a read-only token.

## [1.1.3] - 2026-11-12

### Changed

- No library or API changes. Released to keep the version in lockstep with Grindvakt 1.1.3,
  whose macOS installer is now Apple Silicon only.

## [1.1.2] - 2026-11-12

### Changed

- No library or API changes. Released to keep the version in lockstep with Grindvakt 1.1.2,
  which adds the license to its macOS and Windows installers and hardens its release workflow.

## [1.1.1] - 2026-11-11

### Changed

- No library or API changes. Released to keep the version in lockstep with Grindvakt 1.1.1,
  which is now BSD-3-Clause and public like this crate.

## [1.1.0] - 2026-11-11

### Added

- CNAME records: `Record::cname`, `RecordKind::Cname`, `RecordValue::Cname` and
  `record::normalize_target`. A name's single CNAME is kept, retargeted or created;
  targets are compared case-insensitively without the trailing dot.
- CNAME exclusivity in `plan`: wanting a CNAME where records of any other type exist,
  wanting A/AAAA/TXT where a CNAME exists, or wanting both in one plan is `Ambiguous`, so
  `apply` refuses it. Nothing is deleted.
- CNAME validation: no CNAME at the zone apex, targets must be full host names and not the
  record itself, and two CNAMEs at one name are rejected.
- `DnsProvider::types_at`, with a default built on `list`; DNSimple and DigitalOcean report
  every record type at a name. DigitalOcean CNAME data is written with the trailing dot it
  requires and read back from absolute, relative or `@` forms.
- `RecordKind::ALL`.

### Changed

- `plan` now also lists CNAME records for each name with A/AAAA/TXT records wanted, and
  every record type for each name with a CNAME wanted.

## [1.0.0] - 2026-11-11

### Added

- First release: the Grindvakt dynamic DNS engine as a library.
- A, AAAA and TXT records, several per run, including libp2p `_dnsaddr` TXT.
- Plan/apply split with dry runs, idempotent writes and ambiguity checks.
- Separate IPv4 and IPv6 discovery with `NoGlobalAddress` for CGNAT or private-only networks.
- `DnsProvider` trait with DNSimple and DigitalOcean implementations.
- Typed errors for auth, rate limits, ambiguity, missing addresses, network and provider failures.
- Optional encrypted token vault, byte-compatible with Grindvakt 0.x.
- Optional standalone support: the app's config file, paths, single-record sync and conflict detection.
- Per-user or service-grade private file writes on Unix and Windows.
- Android and iOS builds.
