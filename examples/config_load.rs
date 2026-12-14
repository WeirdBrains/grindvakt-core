//! Load, validate, change and save a Grindvakt `config.toml`.
//!
//! `cargo run --example config_load [path/to/config.toml]`
//! Without a path it uses the bundled v0.7.0 fixture (a 1.x single-record file) and writes
//! the edited copy, in the 2.x `[[records]]` format, to a temp dir.

use grindvakt_core::config::{Config, Provider, RecordEntry};
use std::path::PathBuf;

fn main() -> grindvakt_core::Result<()> {
    let path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v0.7.0/config.toml")
        });
    let mut cfg = Config::load(&path)?;
    println!("loaded {} ({:?} format)", path.display(), cfg.format());
    println!("  default provider: {}", cfg.provider);
    for spec in cfg.specs()? {
        println!(
            "  record: {} {} at {} (ttl {})",
            spec.kind(),
            spec.fqdn,
            spec.provider,
            spec.ttl
        );
    }
    println!("  schedule: {:?}", cfg.schedule);

    // Add a CNAME in the same zone, and one at another provider. add_record validates.
    cfg.add_record(RecordEntry::cname("www", "home.example.net"))?;
    cfg.add_record(
        RecordEntry::cname("docs", "home.example.net")
            .with_zone("example.org")
            .with_provider(Provider::Digitalocean)
            .with_ttl(600),
    )?;

    let out = std::env::temp_dir().join(format!("grindvakt-core-example-{}", std::process::id()));
    let file = out.join("config.toml");
    cfg.save(&file)?; // atomic, owner-only, always the [[records]] format
    println!(
        "saved edited copy to {}:\n{}",
        file.display(),
        std::fs::read_to_string(&file).unwrap()
    );
    let _ = std::fs::remove_dir_all(&out);
    Ok(())
}
