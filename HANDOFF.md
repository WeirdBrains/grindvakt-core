# Handoff

A running log of finished work, newest first. Each entry says what changed, the commits, the checks run, what was not tested, what is left and what is next.

## 2026-12-14: 1.3.2 lockstep bump

**What changed**: version 1.3.2 with no code changes. The Grindvakt app's 1.3.1 release failed its macOS test gate (a macOS-only test still matched the old Keychain wording), so no 1.3.1 installers were published; the app is released as 1.3.2 and this crate moves in lockstep (the app pins \`grindvakt-core =X.Y.Z\`, same version).

**Commits**: the \`release: v1.3.2\` commit (tag v1.3.2) and this handoff entry, same push.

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
