//! CLI `sigma-bincache` — binary package cache manager.

use clap::{Parser, Subcommand};
use sigmaos_bin_cache::{BinCache, CacheError, CacheKey, Signature};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "sigma-bincache", about = "SigmaOS binary package cache")]
struct Cli {
    /// Cache root (default: ~/.cache/sigmaos/bin-cache).
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Store a payload file into the cache.
    Put {
        package: String,
        version: String,
        arch: String,
        source_rev: String,
        toolchain: String,
        /// Payload file to cache.
        file: PathBuf,
        #[arg(long)]
        flags_hash: Option<String>,
        #[arg(long)]
        key_id: Option<String>,
        #[arg(long)]
        signature: Option<String>,
    },
    /// Fetch a cached payload to stdout/file.
    Get {
        slug: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List entries.
    List {
        #[arg(long)]
        package: Option<String>,
    },
    /// Show entry metadata.
    Show { slug: String },
    /// Cache statistics (entries, bytes, hits, signed).
    Stats,
    /// Evict an entry.
    Evict { slug: String },
    /// Require signatures on fetch.
    RequireSigs { on: bool },
}

fn root(cli: &Option<PathBuf>) -> PathBuf {
    cli.clone()
        .or_else(BinCache::default_root)
        .unwrap_or_else(|| PathBuf::from("bin-cache"))
}

fn load(root: &std::path::Path) -> Result<BinCache, CacheError> {
    BinCache::load(&root.join("index.json"))
}

fn save(root: &std::path::Path, c: &BinCache) -> Result<(), CacheError> {
    c.save(&root.join("index.json"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();
    let cli = Cli::parse();
    let r = root(&cli.root);
    std::fs::create_dir_all(&r)?;
    match cli.command {
        Commands::Put {
            package,
            version,
            arch,
            source_rev,
            toolchain,
            file,
            flags_hash,
            key_id,
            signature,
        } => {
            let mut c = load(&r)?;
            let payload = std::fs::read(&file)?;
            let key = CacheKey {
                package,
                version,
                arch,
                source_rev,
                toolchain,
                flags_hash: flags_hash.unwrap_or_else(|| "default".into()),
            };
            let sig = match (key_id, signature) {
                (Some(k), Some(b)) => Some(Signature {
                    key_id: k,
                    blob: b,
                    signed_unix: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                }),
                _ => None,
            };
            let slug = c.put(key, &payload, "sigma-bincache", sig, 0)?;
            c.store_payload(&r, &slug, &payload)?;
            save(&r, &c)?;
            println!("cached {} ({} bytes)", slug, payload.len());
        }
        Commands::Get { slug, out } => {
            let mut c = load(&r)?;
            let bytes = c.get(&r, &slug)?;
            match out {
                Some(p) => {
                    std::fs::write(&p, &bytes)?;
                    println!("wrote {} bytes to {}", bytes.len(), p.display());
                }
                None => {
                    use std::io::Write;
                    std::io::stdout().write_all(&bytes)?;
                }
            }
            save(&r, &c)?;
        }
        Commands::List { package } => {
            let c = load(&r)?;
            for e in c.entries.values() {
                if let Some(p) = &package {
                    if &e.key.package != p {
                        continue;
                    }
                }
                println!(
                    "{} {} ({}, sig={}) hits={}",
                    e.key.slug(),
                    e.key.version,
                    e.key.arch,
                    e.signature.is_some(),
                    e.hits
                );
            }
        }
        Commands::Show { slug } => {
            let c = load(&r)?;
            match c.entries.get(&slug) {
                Some(e) => println!("{}", serde_json::to_string_pretty(e)?),
                None => {
                    eprintln!("{}: not found", slug);
                    std::process::exit(1);
                }
            }
        }
        Commands::Stats => {
            let c = load(&r)?;
            let n = c.entries.len();
            let bytes: u64 = c.entries.values().map(|e| e.size).sum();
            let hits: u64 = c.entries.values().map(|e| e.hits).sum();
            let signed = c.entries.values().filter(|e| e.signature.is_some()).count();
            println!("entries: {}", n);
            println!("payload bytes: {}", bytes);
            println!("total hits: {}", hits);
            println!("signed: {}", signed);
            println!("require_signatures: {}", c.require_signatures);
        }
        Commands::Evict { slug } => {
            let mut c = load(&r)?;
            c.evict(&r, &slug)?;
            save(&r, &c)?;
            println!("evicted {}", slug);
        }
        Commands::RequireSigs { on } => {
            let mut c = load(&r)?;
            c.require_signatures = on;
            save(&r, &c)?;
            println!("require_signatures = {}", on);
        }
    }
    Ok(())
}
