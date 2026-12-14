//! The standalone Grindvakt app's sync pass (feature `standalone`): every selected record of a
//! [`Config`](crate::config::Config), across zones and providers, in one pass.
//!
//! [`sync_all`] looks up the public IPv4 address once (only when an `A` record is selected),
//! reads each zone once ([`SnapshotCache`]), plans each zone's records together with
//! [`crate::plan()`] and writes record by record. A record that fails, or that the zone makes
//! ambiguous (such as two `A` records where one is wanted), does not stop the others; every
//! record gets a [`RecordResult`] and the [`SyncReport`] gives the summary and exit code.
//!
//! ```
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
//! use grindvakt_core::config::{Config, Provider, RecordEntry};
//! use grindvakt_core::sync::{ProviderSet, SyncMode, sync_all};
//! # struct Empty;
//! # impl grindvakt_core::provider::DnsProvider for Empty {
//! #     fn name(&self) -> &str { "memory" }
//! #     async fn list(&self, _: &str, _: &str, _: grindvakt_core::record::RecordKind) -> grindvakt_core::Result<Vec<grindvakt_core::record::ExistingRecord>> { Ok(vec![]) }
//! #     async fn create(&self, _: &str, _: &str, _: &grindvakt_core::record::RecordValue, _: u32) -> grindvakt_core::Result<()> { Ok(()) }
//! #     async fn update(&self, _: &str, _: u64, _: &grindvakt_core::record::RecordValue, _: u32) -> grindvakt_core::Result<()> { Ok(()) }
//! #     async fn delete(&self, _: &str, _: u64) -> grindvakt_core::Result<()> { Ok(()) }
//! # }
//! let mut cfg = Config { zone: Some("example.com".into()), ..Config::default() };
//! cfg.add_record(RecordEntry::a("home")).unwrap();
//! cfg.add_record(RecordEntry::cname("www", "home.example.com")).unwrap();
//!
//! let mut providers = ProviderSet::new();
//! providers.insert(Provider::Dnsimple, Empty);
//! let specs = cfg.select::<&str>(&[]).unwrap();
//! let ip = async || Ok("203.0.113.7".parse().unwrap());
//! let report = sync_all(&specs, &providers, ip, SyncMode::DryRun).await;
//! assert_eq!(report.exit_code(), 0);
//! println!("{report}");
//! # });
//! ```

use crate::config::{Content, Provider, RecordSpec};
use crate::error::{Error, Result, provider_label};
use crate::plan::{Change, describe_records, plan};
use crate::provider::{DnsProvider, SnapshotCache};
use crate::record::{ExistingRecord, Record, RecordKind};
use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;

/// Whether to change DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncMode {
    /// Plan only; report what would change.
    DryRun,
    /// Create or update records.
    Apply,
}

/// The providers a sync may use: a client for each provider that has a token, or the reason
/// it has none (records at that provider then fail with that reason).
#[derive(Debug)]
pub struct ProviderSet<P> {
    slots: Vec<(Provider, std::result::Result<P, Arc<Error>>)>,
}

impl<P> Default for ProviderSet<P> {
    fn default() -> Self {
        Self { slots: Vec::new() }
    }
}

impl<P> ProviderSet<P> {
    /// An empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Uses `provider` for records at `kind`.
    pub fn insert(&mut self, kind: Provider, provider: P) {
        self.slots.retain(|(k, _)| *k != kind);
        self.slots.push((kind, Ok(provider)));
    }

    /// Records at `kind` fail with `why`, such as [`Error::TokenMissing`].
    pub fn unavailable(&mut self, kind: Provider, why: Error) {
        self.slots.retain(|(k, _)| *k != kind);
        self.slots.push((kind, Err(Arc::new(why))));
    }

    /// The client for `kind`, or why there is none.
    pub fn get(&self, kind: Provider) -> std::result::Result<&P, Arc<Error>> {
        match self.slots.iter().find(|(k, _)| *k == kind) {
            Some((_, Ok(p))) => Ok(p),
            Some((_, Err(e))) => Err(e.clone()),
            None => Err(Arc::new(Error::TokenMissing(kind))),
        }
    }
}

/// What happened to one record.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum RecordStatus {
    /// Already correct.
    Unchanged,
    /// The record was created.
    Created,
    /// The record was changed from `prev`.
    Updated {
        /// Its old data.
        prev: String,
    },
    /// Dry run: the record would be created.
    WouldCreate,
    /// Dry run: the record would be changed from `prev`.
    WouldUpdate {
        /// Its current data.
        prev: String,
    },
    /// The zone's records don't allow a safe decision (for example two `A` records where one
    /// is wanted, or a CNAME next to other records). Nothing was changed for this record.
    NeedsAttention {
        /// Why, and what to do.
        reason: String,
    },
    /// Something went wrong (no token, a bad link, the IP lookup or a provider call failed).
    Failed {
        /// The error.
        error: Arc<Error>,
    },
    /// Not attempted this pass, such as after the provider asked Grindvakt to slow down.
    Skipped {
        /// Why.
        reason: String,
    },
}

impl RecordStatus {
    /// Whether the record is fine: unchanged, written, or (dry run) would be written.
    pub fn is_ok(&self) -> bool {
        matches!(
            self,
            RecordStatus::Unchanged
                | RecordStatus::Created
                | RecordStatus::Updated { .. }
                | RecordStatus::WouldCreate
                | RecordStatus::WouldUpdate { .. }
        )
    }

    /// Whether the record could not even be checked (failed or skipped).
    pub fn did_not_run(&self) -> bool {
        matches!(
            self,
            RecordStatus::Failed { .. } | RecordStatus::Skipped { .. }
        )
    }

    /// Whether DNS was (or, in a dry run, would be) changed.
    pub fn changes_dns(&self) -> bool {
        matches!(
            self,
            RecordStatus::Created
                | RecordStatus::Updated { .. }
                | RecordStatus::WouldCreate
                | RecordStatus::WouldUpdate { .. }
        )
    }

    /// A short word for the summary table: "no change", "updated", "would create", ...
    pub fn label(&self) -> &'static str {
        match self {
            RecordStatus::Unchanged => "no change",
            RecordStatus::Created => "created",
            RecordStatus::Updated { .. } => "updated",
            RecordStatus::WouldCreate => "would create",
            RecordStatus::WouldUpdate { .. } => "would update",
            RecordStatus::NeedsAttention { .. } => "needs attention",
            RecordStatus::Failed { .. } => "failed",
            RecordStatus::Skipped { .. } => "skipped",
        }
    }

    /// The explanation for a record that is not fine.
    pub fn problem(&self) -> Option<String> {
        match self {
            RecordStatus::NeedsAttention { reason } | RecordStatus::Skipped { reason } => {
                Some(reason.clone())
            }
            RecordStatus::Failed { error } => Some(error.to_string()),
            _ => None,
        }
    }
}

/// One record's result.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RecordResult {
    /// Full name, lowercase, without a trailing dot.
    pub fqdn: String,
    /// DNS type.
    pub kind: RecordKind,
    /// Zone.
    pub zone: String,
    /// Provider.
    pub provider: Provider,
    /// TTL wanted.
    pub ttl: u32,
    /// The data wanted, when it could be worked out (the IP address or CNAME target).
    pub want: Option<String>,
    /// What happened.
    pub status: RecordStatus,
}

impl RecordResult {
    fn new(spec: &RecordSpec, status: RecordStatus) -> Self {
        Self {
            fqdn: spec.fqdn.clone(),
            kind: spec.kind(),
            zone: spec.zone.clone(),
            provider: spec.provider,
            ttl: spec.ttl,
            want: None,
            status,
        }
    }

    /// What the record holds now, as far as this pass knows.
    pub fn now_text(&self) -> String {
        match &self.status {
            RecordStatus::Unchanged => self.want.clone().unwrap_or_default(),
            RecordStatus::Updated { prev } | RecordStatus::WouldUpdate { prev } => prev.clone(),
            RecordStatus::Created | RecordStatus::WouldCreate => "(none)".into(),
            _ => "-".into(),
        }
    }
}

impl fmt::Display for RecordResult {
    /// The log line for this record.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (kind, fqdn, ttl) = (self.kind, &self.fqdn, self.ttl);
        let want = self.want.as_deref().unwrap_or("?");
        match &self.status {
            RecordStatus::Unchanged => write!(f, "No change: {kind} {fqdn} = {want}"),
            RecordStatus::Created => write!(f, "Created {kind} {fqdn} = {want} (ttl {ttl})"),
            RecordStatus::Updated { prev } => {
                write!(f, "Updated {kind} {fqdn}: {prev} -> {want} (ttl {ttl})")
            }
            RecordStatus::WouldCreate => {
                write!(
                    f,
                    "Dry run: would create {kind} {fqdn} = {want} (ttl {ttl})"
                )
            }
            RecordStatus::WouldUpdate { prev } => write!(
                f,
                "Dry run: would update {kind} {fqdn}: {prev} -> {want} (ttl {ttl})"
            ),
            RecordStatus::NeedsAttention { reason } => write!(
                f,
                "Needs attention: {kind} {fqdn}: {}",
                reason.lines().next().unwrap_or_default()
            ),
            RecordStatus::Failed { error } => write!(f, "Failed: {kind} {fqdn}: {error}"),
            RecordStatus::Skipped { reason } => write!(f, "Skipped: {kind} {fqdn}: {reason}"),
        }
    }
}

/// The result of a whole pass.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SyncReport {
    /// Dry run or not.
    pub mode: SyncMode,
    /// The public IPv4 address used for `A` records, when one was looked up.
    pub ipv4: Option<Ipv4Addr>,
    /// One result per selected record, in config order.
    pub results: Vec<RecordResult>,
}

impl SyncReport {
    /// Records that are fine.
    pub fn fine(&self) -> usize {
        self.results.iter().filter(|r| r.status.is_ok()).count()
    }

    /// Records that are not fine.
    pub fn problems(&self) -> impl Iterator<Item = &RecordResult> {
        self.results.iter().filter(|r| !r.status.is_ok())
    }

    /// The process exit code: 0 when every record is fine, 2 when nothing could run (no
    /// records, or every record failed or was skipped), 1 otherwise (some records need
    /// attention).
    pub fn exit_code(&self) -> u8 {
        if self.results.is_empty() || self.results.iter().all(|r| r.status.did_not_run()) {
            2
        } else if self.results.iter().all(|r| r.status.is_ok()) {
            0
        } else {
            1
        }
    }

    /// The summary table: one row per record.
    pub fn table(&self) -> String {
        let head = ["RECORD", "TYPE", "NOW", "AFTER", "RESULT"];
        let rows: Vec<[String; 5]> = self
            .results
            .iter()
            .map(|r| {
                [
                    r.fqdn.clone(),
                    r.kind.to_string(),
                    r.now_text(),
                    r.want.clone().unwrap_or_else(|| "-".into()),
                    r.status.label().to_string(),
                ]
            })
            .collect();
        let mut width = head.map(str::len);
        for row in &rows {
            for (w, cell) in width.iter_mut().zip(row) {
                *w = (*w).max(cell.chars().count());
            }
        }
        let line = |cells: [&str; 5]| {
            let mut s = String::from(" ");
            for (i, c) in cells.iter().enumerate() {
                s.push(' ');
                if i == 4 {
                    s.push_str(c);
                } else {
                    s.push_str(&format!("{c:<w$}", w = width[i]));
                    s.push(' ');
                }
            }
            s.trim_end().to_string()
        };
        let mut out = vec![line(head)];
        for row in &rows {
            out.push(line([&row[0], &row[1], &row[2], &row[3], &row[4]]));
        }
        out.join("\n")
    }
}

impl fmt::Display for SyncReport {
    /// The summary Grindvakt prints after a sync: the table, a count, and every problem.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mode == SyncMode::DryRun {
            writeln!(f, "Dry run: nothing will be changed.")?;
        }
        if let Some(ip) = self.ipv4 {
            writeln!(f, "Public IPv4: {ip}")?;
        }
        if self.results.is_empty() {
            return write!(f, "No records were selected, so there was nothing to sync.");
        }
        writeln!(f)?;
        writeln!(f, "{}", self.table())?;
        writeln!(f)?;
        let total = self.results.len();
        let bad: Vec<&RecordResult> = self.problems().collect();
        if bad.is_empty() {
            return write!(
                f,
                "{} {total} {} fine.",
                if total == 1 { "The" } else { "All" },
                if total == 1 {
                    "record is"
                } else {
                    "records are"
                }
            );
        }
        write!(
            f,
            "{} of {total} {} fine. {} {} attention:",
            self.fine(),
            if total == 1 {
                "record is"
            } else {
                "records are"
            },
            bad.len(),
            if bad.len() == 1 { "needs" } else { "need" }
        )?;
        for r in bad {
            write!(f, "\n\n  {} ({}):", r.fqdn, r.kind)?;
            for l in r.status.problem().unwrap_or_default().lines() {
                write!(f, "\n    {l}")?;
            }
        }
        Ok(())
    }
}

/// Syncs every record in `specs` (from [`crate::config::Config::select`]) and reports on each.
///
/// `ipv4` is called at most once, and only when an `A` record is selected; if it fails, the
/// `A` records fail and the CNAMEs still sync. Each zone is read once through a
/// [`SnapshotCache`] and planned as a whole; changes are written one by one, and a failed
/// write does not stop the next one. When a provider says Grindvakt is sending too many
/// requests, its remaining records are skipped for this pass. Nothing is written in
/// [`SyncMode::DryRun`]. Records are never deleted.
pub async fn sync_all<P, F>(
    specs: &[RecordSpec],
    providers: &ProviderSet<P>,
    ipv4: F,
    mode: SyncMode,
) -> SyncReport
where
    P: DnsProvider + Sync,
    F: AsyncFnOnce() -> Result<Ipv4Addr>,
{
    let mut results: Vec<RecordResult> = specs
        .iter()
        .map(|s| {
            RecordResult::new(
                s,
                RecordStatus::Skipped {
                    reason: String::new(),
                },
            )
        })
        .collect();
    let mut pending = vec![true; specs.len()];
    let mut wanted: Vec<Option<Record>> = vec![None; specs.len()];

    // CNAME targets come from the text alone (a host name or a Weirdnet link).
    for (i, spec) in specs.iter().enumerate() {
        // An AAAA record would look up IPv6 in the same pass and be marked as needing
        // attention (not failed) when the machine has no global IPv6 address.
        if let Content::Cname(src) = &spec.content {
            match src.target() {
                Ok(t) => {
                    results[i].want = Some(t.clone());
                    wanted[i] = Some(Record::cname(spec.name.clone(), t).with_ttl(spec.ttl));
                }
                Err(e) => {
                    results[i].status = RecordStatus::Failed { error: Arc::new(e) };
                    pending[i] = false;
                }
            }
        }
    }

    // One IPv4 lookup, only when an A record is selected.
    let mut ip_used = None;
    if specs.iter().any(|s| matches!(s.content, Content::A)) {
        match ipv4().await {
            Ok(ip) => {
                ip_used = Some(ip);
                for (i, spec) in specs.iter().enumerate() {
                    if matches!(spec.content, Content::A) {
                        results[i].want = Some(ip.to_string());
                        wanted[i] = Some(Record::a(spec.name.clone(), ip).with_ttl(spec.ttl));
                    }
                }
            }
            Err(e) => {
                let e = Arc::new(e);
                for (i, spec) in specs.iter().enumerate() {
                    if matches!(spec.content, Content::A) {
                        results[i].status = RecordStatus::Failed { error: e.clone() };
                        pending[i] = false;
                    }
                }
            }
        }
    }

    // Group by provider and zone, in config order.
    let mut groups: Vec<(Provider, String, Vec<usize>)> = Vec::new();
    for (i, spec) in specs.iter().enumerate() {
        if !pending[i] {
            continue;
        }
        match groups
            .iter_mut()
            .find(|(p, z, _)| *p == spec.provider && *z == spec.zone)
        {
            Some(g) => g.2.push(i),
            None => groups.push((spec.provider, spec.zone.clone(), vec![i])),
        }
    }

    let mut slowed: Vec<Provider> = Vec::new();
    for (kind, zone, members) in groups {
        let provider = match providers.get(kind) {
            Ok(p) => p,
            Err(e) => {
                for &i in &members {
                    results[i].status = RecordStatus::Failed { error: e.clone() };
                }
                continue;
            }
        };
        if slowed.contains(&kind) {
            for &i in &members {
                results[i].status = skipped_rate_limited(kind);
            }
            continue;
        }
        let cache = SnapshotCache::new(provider);
        let want: Vec<Record> = members
            .iter()
            .map(|&i| {
                wanted[i]
                    .clone()
                    .expect("pending records have a wanted value")
            })
            .collect();
        let p = match plan(&cache, &zone, &want).await {
            Ok(p) => p,
            Err(e) => {
                if matches!(e, Error::RateLimited { .. }) {
                    slowed.push(kind);
                }
                let e = Arc::new(e);
                for &i in &members {
                    results[i].status = RecordStatus::Failed { error: e.clone() };
                }
                continue;
            }
        };
        for (action, &i) in p.actions.iter().zip(&members) {
            let status = match &action.change {
                Change::Noop => RecordStatus::Unchanged,
                Change::Ambiguous { reason } => RecordStatus::NeedsAttention {
                    reason: reason.clone(),
                },
                Change::Create if mode == SyncMode::DryRun => RecordStatus::WouldCreate,
                Change::Update { prev, .. } if mode == SyncMode::DryRun => {
                    RecordStatus::WouldUpdate {
                        prev: prev.content(),
                    }
                }
                _ if slowed.contains(&kind) => skipped_rate_limited(kind),
                Change::Create => {
                    let r = &action.record;
                    match cache.create(&p.zone, &r.name, &r.value, r.ttl).await {
                        Ok(()) => RecordStatus::Created,
                        Err(e) => failed(e, kind, &mut slowed),
                    }
                }
                Change::Update { id, prev, .. } => {
                    let r = &action.record;
                    match cache.update(&p.zone, *id, &r.value, r.ttl).await {
                        Ok(()) => RecordStatus::Updated {
                            prev: prev.content(),
                        },
                        Err(e) => failed(e, kind, &mut slowed),
                    }
                }
                #[allow(unreachable_patterns)]
                _ => RecordStatus::NeedsAttention {
                    reason: "Grindvakt does not know how to apply this change".into(),
                },
            };
            results[i].status = status;
        }
    }

    SyncReport {
        mode,
        ipv4: ip_used,
        results,
    }
}

fn failed(e: Error, kind: Provider, slowed: &mut Vec<Provider>) -> RecordStatus {
    if matches!(e, Error::RateLimited { .. }) && !slowed.contains(&kind) {
        slowed.push(kind);
    }
    RecordStatus::Failed { error: Arc::new(e) }
}

fn skipped_rate_limited(kind: Provider) -> RecordStatus {
    RecordStatus::Skipped {
        reason: format!(
            "{} asked Grindvakt to slow down earlier in this run, so this record was skipped. The next sync tries it again.",
            provider_label(kind.as_str())
        ),
    }
}

/// The provider's record for `spec`, for deleting it (the app's
/// `record remove --delete-at-provider`): `None` when there is none. When there is more than
/// one, nothing should be deleted and the error lists them all.
pub async fn find_for_delete<P: DnsProvider + ?Sized>(
    provider: &P,
    spec: &RecordSpec,
) -> Result<Option<ExistingRecord>> {
    let mut recs = provider
        .list(&spec.zone, &spec.relative_name(), spec.kind())
        .await?;
    recs.sort_by_key(|r| r.id);
    match recs.len() {
        0 => Ok(None),
        1 => Ok(recs.pop()),
        n => {
            let label = provider_label(provider.name());
            let refs: Vec<&ExistingRecord> = recs.iter().collect();
            Err(Error::Ambiguous(format!(
                "{label} has {n} {} records for {}:\n{}\nGrindvakt will not choose which one to delete, so it deleted nothing and left config.toml as it was. Delete the extra records in the {label} DNS dashboard first, then try again.",
                spec.kind(),
                spec.fqdn,
                describe_records(&refs)
            )))
        }
    }
}
