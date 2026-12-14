# Handoff

A running log of finished work, newest first. Each entry says what changed, the commits, the checks run, what was not tested, what is left and what is next.

## 2026-12-14: 2.0.4 dependency update

**What changed**: `cargo update` plus requirement bumps. Yanked lockfile entries fixed: serde/serde_core/serde_derive 1.0.229 to 1.0.230, pin-project-lite 0.2.17 to 0.2.19, weirdnet-keys 0.1.0 to 0.1.2, weirdnet-schemes 0.1.0 to 0.1.1 (no yanked crates left, checked against the crates.io index). Major bumps: `windows` 0.58 to 0.101 (small API changes in `src/fs.rs`: `LocalFree(Some(..))`, `SetNamedSecurityInfoW` takes `Option<PSID>` for owner and group, `BOOL` comes from `windows::core`; the owner is passed only when it is being set and the group is `None`, the same as before), `toml` 0.8 to 0.9, `directories` 5 to 6, `base64` 0.21 to 0.23, `serial_test` 3 to 4 (dev). `regex` and `serde_json` minimums raised. Nothing skipped.

**Commits**: the `deps: update dependencies` commit with this entry, then `release: v2.0.4` (tag v2.0.4).

**Checks run**: Linux: fmt, clippy -D warnings (all features, no default features, each feature alone), tests (all features, no default features), every example, `RUSTDOCFLAGS=-D warnings cargo doc`, release build, plus the release script's check list. Windows: fmt, clippy -D warnings (all features and no default features, `--locked`), tests (all features and no default features). The Grindvakt app was built and tested against this checkout on Linux and Windows before release.

**Not tested**: Android and iOS `cargo check` run in CI only; live DigitalOcean and DNSimple (mocks only).

**What's left / next**: release the Grindvakt app 2.0.4, pinned to `grindvakt-core =2.0.4`.

## 2026-12-14: 2.0.3 lockstep bump

**What changed**: version 2.0.3 with no code changes. The Grindvakt app's 2.0.2 release failed its Windows clippy gate (an import only used by a Unix-only test), so no 2.0.0 to 2.0.2 installers exist; the app ships as 2.0.3 and this crate moves in lockstep. 2.0.0 to 2.0.2 stay on crates.io unchanged.

**Commits**: the `release: v2.0.3` commit (tag v2.0.3) and this entry, same push. **Checks run**: the release script's check list. **Not tested**: nothing new.

## 2026-12-14: 2.0.2 lockstep bump

**What changed**: version 2.0.2 with no code changes. The Grindvakt app's 2.0.1 release stopped at its Windows test gate again (the Windows data-dir policy rejects a test's temp folder), so no 2.0.0 or 2.0.1 installers exist; the app ships as 2.0.2 and this crate moves in lockstep. 2.0.0 and 2.0.1 stay on crates.io unchanged.

**Commits**: the `release: v2.0.2` commit (tag v2.0.2) and this entry, same push. **Checks run**: the release script's check list. **Not tested**: nothing new.

## 2026-12-14: 2.0.1 lockstep bump

**What changed**: version 2.0.1 with no code changes. The Grindvakt app's 2.0.0 release stopped at its Windows test gate (a test used a temp folder without the protected permissions the Windows data dir needs), so no 2.0.0 installers were published. The app ships as 2.0.1 and this crate moves in lockstep (the app pins `grindvakt-core =X.Y.Z`). grindvakt-core 2.0.0 stays on crates.io and is unchanged.

**Commits**: the `release: v2.0.1` commit (tag v2.0.1) and this entry, same push. **Checks run**: the release script's check list. **Not tested**: nothing new. **What's left / next**: none; see the 2.0.0 entry below.

## 2026-12-14: 2.0.0, many records in one setup

**What changed**

- `config::Config` replaces `AppConfig`: defaults (`provider`, `zone`, `ttl`, `[schedule]`), per-provider settings in `[providers.dnsimple]`/`[providers.digitalocean]`, and a `[[records]]` list (name, `type` a|cname, `target` or `weirdnet_link`, optional `zone`/`provider`/`ttl`). Validation refuses a name listed twice and a CNAME next to an A record at the same name; `aaaa` is refused with "not supported yet". 1.x files load as one record (`ConfigFormat::V1`); saving always writes the 2.x format (`config_version = 2`). The app decides when to save; the crate never rewrites a file on load.
- `sync::sync_all` replaces `sync_once`/`sync_cname_once`: CNAME targets resolved first, one IPv4 lookup and only when an A record is selected, records grouped by (provider, zone) with one `SnapshotCache` read per zone, writes per record, a failure in one record never stops the others, and a provider that answers 429 has its remaining records skipped. `SyncReport` renders the summary table and gives the exit code (0 all fine, 1 some need attention, 2 nothing ran). A comment marks where an AAAA pass would flag "no IPv6".
- `DnsProvider` gains required `delete` and optional `snapshot` (DigitalOcean and DNSimple implement both); `sync::find_for_delete` refuses to pick among duplicates. `provider::build` takes the provider kind.
- `SingleInstanceLock::acquire_data_dir` (`sync.lock` in the data dir); `standalone::find_conflicts` reads both config formats and every record and still sees a running 1.x per-record lock.
- Wording: "so only one remains" (was "remain"); `TokenMissing` names the command to add the token; `Locked` talks about the setup.
- README, crate docs and the CHANGELOG (with a "Migrating from 1.x" porting guide) updated.

**Commits**: the 2.0 work and this entry in one commit, then `release: v2.0.0` (tag v2.0.0).

**Checks run**: `cargo fmt --check`; clippy -D warnings with all features, with no default features, and with each feature alone (dnsimple, digitalocean, public-ip, vault, standalone, weirdnet); tests with all features, no default features and the standalone/weirdnet/vault combinations; every example; doc tests; `RUSTDOCFLAGS=-D warnings cargo doc`. New tests: `tests/config_v2.rs` (parsing, defaults, migration, validation), `tests/sync_all.rs` (in-memory: partial failure, exit codes, `select`, rate limiting, dry run), `tests/mixed_providers.rs` (wiremock DigitalOcean + DNSimple in one pass with one zone read each, dry run with no writes, a rejected token, delete at both providers, duplicates refused). The Grindvakt app 2.0 was built and tested against this checkout on Linux, Windows and macOS (clippy) before release.

**Not tested**: live DigitalOcean and DNSimple APIs (mocks only).

**What's left**: AAAA records. **Next**: release the Grindvakt app 2.0.0, which pins `grindvakt-core =2.0.0`.

## 2026-12-14: 1.3.2 lockstep bump

**What changed**: version 1.3.2 with no code changes. The Grindvakt app's 1.3.1 release failed its macOS test gate (a macOS-only test still matched the old Keychain wording), so no 1.3.1 installers were published; the app is released as 1.3.2 and this crate moves in lockstep (the app pins `grindvakt-core =X.Y.Z`, same version).

**Commits**: the `release: v1.3.2` commit (tag v1.3.2) and this handoff entry, same push.

**Checks run**: the release script's check list. **Not tested**: nothing new. **What's left / next**: none; see the 1.3.1 entry below for the error-message work.

## 2026-12-14: plain-language error messages (1.3.1)

**What changed**

- Every error message now says, in plain words, what went wrong, where (provider, domain, record name, settings or vault file) and what to do next. All `Error` variants were rewritten, and so were the messages raised by the DNSimple and DigitalOcean providers (401/402/403/404/429/5xx and network failures now say what Grindvakt was doing, e.g. "looking up the A records for www in example.com"), settings loading and validation (a missing settings file says to run `grindvakt init`), the public IP lookup, CNAME and Weirdnet link parsing, record validation, the vault (wrong password, damaged file, missing token) and file-permission checks. No message includes a token, password, recovery word or request URL.
- Ambiguity refusals ("more records than expected") name the provider, give the count, list every record's id, value and TTL, say Grindvakt will not pick one to overwrite, and tell you to delete the extras in the provider's DNS dashboard and sync again. Identical duplicates are called out (a DNS lookup shows only one of them). CNAME conflicts say which records to delete. `apply` returns that text alone as `Error::Ambiguous`.
- New `provider_label` (`DNSimple`, `DigitalOcean`).
- README and CHANGELOG updated.

**Commits**: 45de98a (messages, tests, changelog); the handoff and README commit and the `release: v1.3.1` commit (tag v1.3.1) follow it in the same push.

**Checks run**: `cargo fmt --check`; `cargo clippy --all-targets -D warnings` with all features and with no default features; `cargo test --all-features` (all green). New tests: `tests/friendly_messages.rs` (duplicate A and CNAME records, CNAME conflicts, error wording, missing and bad settings file) and `tests/friendly_provider_messages.rs` (DigitalOcean duplicates, 401, 404, 429, 5xx, unreachable service). Existing tests that matched the old wording were updated. The release script runs its own check list when it cuts the release.

**Not tested**: the live DigitalOcean and DNSimple APIs (mock servers only); the Windows-only code (compiled by the MSI build in the app repo); non-English text.

**Finding behind this work**: a user hit "found 2 A records for <name>, expected at most 1" and could not tell it meant two records at the provider. The 1.3.0 diff does not touch listing, planning or provider code, and the same refusal exists since 1.0.0 (and in app 0.7.0), so it was not a 1.3.0 regression: the zone really had two A records. Likely origin, not confirmed against the user's account: apps 0.3.0 to 0.7.0 listed DigitalOcean records with the `name` query filter set to the relative name, but DigitalOcean's filter wants a fully qualified name, so a lookup could find nothing and the app created the record again. 1.0.0 matches names on the client instead. In 1.x a record is only created when the exact-name list is empty, and the app holds a single-instance lock per record.

**What's left**: nothing for this change. **Next**: consider re-listing just before a create inside `apply` as a guard against two writers racing (app 0.x did this for DNSimple only); move the "DNS name vs user id" check into weirdnet-schemes.
