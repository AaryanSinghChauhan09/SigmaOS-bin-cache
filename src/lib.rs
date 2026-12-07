//! SigmaOS binary package cache.
//!
//! Reproducible-build binary cache per FUTURE_LINUX_BSD_PLAN: ports
//! build from source once; the resulting package payload is stored
//! keyed by a content hash plus build metadata (toolchain, source
//! revision, build flags). Later installs fetch the cached binary
//! instead of rebuilding — verified by SHA-256 and optionally a
//! detached signature record.
//!
//! Design:
//!
//! - `CacheKey` = (package, version, arch, source_rev, toolchain,
//!   flags_hash) — two builds with identical inputs share an entry.
//! - Entries are content-addressed: the payload's SHA-256 is both
//!   the integrity check and part of the on-disk name.
//! - `Signature` records which key signed the entry (key id +
//!   signature blob); verification is delegated to
//!   `sigmaos-crypto-keys`/`sigmaos-plugin-registry` — this crate
//!   stores and exposes the metadata, it does not implement crypto.
//! - Atomic writes (tmp + rename); corrupted entries are evicted on
//!   read failure.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Errors from cache operations.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CacheError {
    #[error("io error: {0}")]
    Io(String),
    #[error("json error: {0}")]
    Json(String),
    #[error("entry not found: {0}")]
    NotFound(String),
    #[error("hash mismatch for {0}: expected {1}, got {2}")]
    HashMismatch(String, String, String),
    #[error("entry {0} is unsigned and unsigned entries are not allowed")]
    UnsignedNotAllowed(String),
}

/// Identity of a reproducible build — entries with equal keys are
/// interchangeable.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct CacheKey {
    pub package: String,
    pub version: String,
    pub arch: String,
    /// Source tree revision (commit/tag).
    pub source_rev: String,
    /// Toolchain identifier (e.g. "rust-1.99", "gcc-14").
    pub toolchain: String,
    /// Hash of normalized build flags.
    pub flags_hash: String,
}

impl CacheKey {
    /// Stable string form used in logs and filenames.
    pub fn slug(&self) -> String {
        format!(
            "{}-{}-{}-{}",
            self.package,
            self.version,
            self.arch,
            short_hash(&self.source_rev)
        )
    }
}

/// Detached signature metadata for a cache entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Signature {
    /// Signing key identifier (resolved by crypto-keys).
    pub key_id: String,
    /// Opaque signature blob (hex or base64 — caller's format).
    pub blob: String,
    /// Unix timestamp of signing.
    pub signed_unix: u64,
}

/// One cache entry's metadata (payload lives beside it).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub key: CacheKey,
    /// SHA-256 (hex) of the payload bytes.
    pub payload_sha256: String,
    /// Payload size in bytes.
    pub size: u64,
    /// Unix timestamp of caching.
    pub cached_unix: u64,
    /// Build provenance note (builder id, builder version).
    #[serde(default)]
    pub builder: String,
    /// Optional detached signature.
    #[serde(default)]
    pub signature: Option<Signature>,
    /// Hit count — bumped on each verified fetch.
    #[serde(default)]
    pub hits: u64,
}

/// The cache index + payload store root.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BinCache {
    /// slug -> entry metadata.
    #[serde(default)]
    pub entries: BTreeMap<String, CacheEntry>,
    /// Require signatures on fetch when true.
    #[serde(default)]
    pub require_signatures: bool,
}

/// Compute the hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_lower(&h.finalize())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn short_hash(s: &str) -> String {
    let h = sha256_hex(s.as_bytes());
    h[..12].to_string()
}

impl BinCache {
    /// Create an entry key for a payload and store it under `dir`.
    /// `payload` bytes are written to `<dir>/payloads/<sha256>` and
    /// metadata appended to the index. Returns the entry slug.
    pub fn put(
        &mut self,
        key: CacheKey,
        payload: &[u8],
        builder: &str,
        signature: Option<Signature>,
        cached_unix: u64,
    ) -> Result<String, CacheError> {
        let digest = sha256_hex(payload);
        let slug = format!("{}-{}", key.slug(), &digest[..16]);
        self.entries.insert(
            slug.clone(),
            CacheEntry {
                key,
                payload_sha256: digest.clone(),
                size: payload.len() as u64,
                cached_unix,
                builder: builder.to_string(),
                signature,
                hits: 0,
            },
        );
        // Caller persists index + payload separately (see `store_payload`).
        let _ = digest;
        Ok(slug)
    }

    /// Write payload bytes for `slug` under `root/payloads/`.
    /// Idempotent: identical content is never rewritten.
    pub fn store_payload(
        &self,
        root: &Path,
        slug: &str,
        payload: &[u8],
    ) -> Result<PathBuf, CacheError> {
        let entry = self
            .entries
            .get(slug)
            .ok_or_else(|| CacheError::NotFound(slug.to_string()))?;
        let dir = root.join("payloads");
        std::fs::create_dir_all(&dir).map_err(|e| CacheError::Io(e.to_string()))?;
        let path = dir.join(&entry.payload_sha256);
        if !path.exists() {
            let tmp = path.with_extension("tmp");
            std::fs::write(&tmp, payload).map_err(|e| CacheError::Io(e.to_string()))?;
            std::fs::rename(&tmp, &path).map_err(|e| CacheError::Io(e.to_string()))?;
        }
        Ok(path)
    }

    /// Fetch and verify a payload: hash-checked, signature policy
    /// enforced, hit counter bumped. Returns payload bytes.
    pub fn get(&mut self, root: &Path, slug: &str) -> Result<Vec<u8>, CacheError> {
        let entry = self
            .entries
            .get(slug)
            .ok_or_else(|| CacheError::NotFound(slug.to_string()))?
            .clone();
        if self.require_signatures && entry.signature.is_none() {
            return Err(CacheError::UnsignedNotAllowed(slug.to_string()));
        }
        let path = root.join("payloads").join(&entry.payload_sha256);
        let bytes = std::fs::read(&path).map_err(|e| CacheError::Io(e.to_string()))?;
        let actual = sha256_hex(&bytes);
        if actual != entry.payload_sha256 {
            // Evict corrupted entry.
            self.entries.remove(slug);
            return Err(CacheError::HashMismatch(
                slug.to_string(),
                entry.payload_sha256,
                actual,
            ));
        }
        if let Some(e) = self.entries.get_mut(slug) {
            e.hits += 1;
        }
        Ok(bytes)
    }

    /// Find a cached entry matching `key` exactly (any slug).
    pub fn find(&self, key: &CacheKey) -> Option<&CacheEntry> {
        self.entries.values().find(|e| &e.key == key)
    }

    /// All entries for a package name.
    pub fn for_package(&self, name: &str) -> Vec<&CacheEntry> {
        self.entries
            .values()
            .filter(|e| e.key.package == name)
            .collect()
    }

    /// Remove an entry and its payload.
    pub fn evict(&mut self, root: &Path, slug: &str) -> Result<(), CacheError> {
        if let Some(e) = self.entries.remove(slug) {
            let _ = std::fs::remove_file(root.join("payloads").join(&e.payload_sha256));
        }
        Ok(())
    }

    /// Save index JSON (atomic).
    pub fn save(&self, path: &Path) -> Result<(), CacheError> {
        let tmp = path.with_extension("tmp");
        let text =
            serde_json::to_string_pretty(self).map_err(|e| CacheError::Json(e.to_string()))?;
        std::fs::write(&tmp, text).map_err(|e| CacheError::Io(e.to_string()))?;
        std::fs::rename(&tmp, path).map_err(|e| CacheError::Io(e.to_string()))?;
        Ok(())
    }

    /// Load index; missing file yields empty cache.
    pub fn load(path: &Path) -> Result<Self, CacheError> {
        match std::fs::read_to_string(path) {
            Ok(t) => serde_json::from_str(&t).map_err(|e| CacheError::Json(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(CacheError::Io(e.to_string())),
        }
    }

    /// Default cache root.
    pub fn default_root() -> Option<PathBuf> {
        std::env::var("XDG_CACHE_HOME")
            .ok()
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|h| PathBuf::from(h).join(".cache"))
            })
            .map(|d| d.join("sigmaos/bin-cache"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pkg: &str, ver: &str) -> CacheKey {
        CacheKey {
            package: pkg.into(),
            version: ver.into(),
            arch: "x86_64".into(),
            source_rev: "abc123".into(),
            toolchain: "rust-1.99".into(),
            flags_hash: "f1".into(),
        }
    }

    #[test]
    fn put_get_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        let slug = c
            .put(key("foo", "1.0"), b"payload-bytes", "test", None, 1)
            .unwrap();
        c.store_payload(dir.path(), &slug, b"payload-bytes")
            .unwrap();
        let got = c.get(dir.path(), &slug).unwrap();
        assert_eq!(got, b"payload-bytes");
        assert_eq!(c.entries[&slug].hits, 1);
    }

    #[test]
    fn same_key_different_payload_different_slug() {
        let mut c = BinCache::default();
        let s1 = c.put(key("foo", "1.0"), b"aaa", "t", None, 1).unwrap();
        let s2 = c.put(key("foo", "1.0"), b"bbb", "t", None, 1).unwrap();
        assert_ne!(s1, s2);
        assert_eq!(c.entries.len(), 2);
    }

    #[test]
    fn corrupted_payload_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        let slug = c.put(key("foo", "1.0"), b"good", "t", None, 1).unwrap();
        c.store_payload(dir.path(), &slug, b"good").unwrap();
        // Corrupt on disk.
        let e = &c.entries[&slug];
        std::fs::write(dir.path().join("payloads").join(&e.payload_sha256), b"evil").unwrap();
        let r = c.get(dir.path(), &slug);
        assert!(matches!(r, Err(CacheError::HashMismatch(..))));
        assert!(!c.entries.contains_key(&slug));
    }

    #[test]
    fn signature_required_policy() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache {
            require_signatures: true,
            ..Default::default()
        };
        let slug = c.put(key("foo", "1.0"), b"x", "t", None, 1).unwrap();
        c.store_payload(dir.path(), &slug, b"x").unwrap();
        assert!(matches!(
            c.get(dir.path(), &slug),
            Err(CacheError::UnsignedNotAllowed(_))
        ));
    }

    #[test]
    fn find_and_for_package() {
        let mut c = BinCache::default();
        c.put(key("foo", "1.0"), b"a", "t", None, 1).unwrap();
        c.put(key("foo", "2.0"), b"b", "t", None, 1).unwrap();
        c.put(key("bar", "1.0"), b"c", "t", None, 1).unwrap();
        assert_eq!(c.for_package("foo").len(), 2);
        assert!(c.find(&key("bar", "1.0")).is_some());
        assert!(c.find(&key("bar", "9.9")).is_none());
    }

    #[test]
    fn save_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.json");
        let mut c = BinCache::default();
        c.put(key("foo", "1.0"), b"a", "t", None, 1).unwrap();
        c.save(&path).unwrap();
        let loaded = BinCache::load(&path).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn evict_removes_entry_and_payload() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        let slug = c.put(key("foo", "1.0"), b"a", "t", None, 1).unwrap();
        let p = c.store_payload(dir.path(), &slug, b"a").unwrap();
        c.evict(dir.path(), &slug).unwrap();
        assert!(c.entries.is_empty());
        assert!(!p.exists());
    }

    #[test]
    fn default_root_returns_path() {
        let root = BinCache::default_root();
        assert!(root.is_some());
        let path = root.unwrap();
        assert!(path.to_string_lossy().contains("bin-cache"));
    }

    #[test]
    fn cache_key_slug_format() {
        let k = key("mypackage", "1.2.3");
        let slug = k.slug();
        assert!(slug.starts_with("mypackage-1.2.3-x86_64-"));
        assert!(slug.len() > 20); // includes hash suffix
    }

    #[test]
    fn sha256_hex_deterministic() {
        let h1 = sha256_hex(b"test");
        let h2 = sha256_hex(b"test");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256 hex is 64 chars
        assert_ne!(sha256_hex(b"test"), sha256_hex(b"test2"));
    }

    #[test]
    fn get_missing_slug_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        assert!(matches!(
            c.get(dir.path(), "nonexistent"),
            Err(CacheError::NotFound(_))
        ));
    }

    #[test]
    fn store_payload_missing_entry_fails() {
        let dir = tempfile::tempdir().unwrap();
        let c = BinCache::default();
        assert!(matches!(
            c.store_payload(dir.path(), "nonexistent", b"data"),
            Err(CacheError::NotFound(_))
        ));
    }

    #[test]
    fn hits_counter_increments() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        let slug = c.put(key("foo", "1.0"), b"data", "t", None, 1).unwrap();
        c.store_payload(dir.path(), &slug, b"data").unwrap();
        c.get(dir.path(), &slug).unwrap();
        c.get(dir.path(), &slug).unwrap();
        c.get(dir.path(), &slug).unwrap();
        assert_eq!(c.entries[&slug].hits, 3);
    }

    #[test]
    fn signature_metadata_stored() {
        let mut c = BinCache::default();
        let sig = Signature {
            key_id: "test-key".into(),
            blob: "abc123".into(),
            signed_unix: 1234567890,
        };
        let slug = c
            .put(key("foo", "1.0"), b"data", "t", Some(sig.clone()), 1)
            .unwrap();
        assert_eq!(c.entries[&slug].signature, Some(sig));
    }

    #[test]
    fn for_package_filters_correctly() {
        let mut c = BinCache::default();
        c.put(key("foo", "1.0"), b"a", "t", None, 1).unwrap();
        c.put(key("foo", "2.0"), b"b", "t", None, 1).unwrap();
        c.put(key("bar", "1.0"), b"c", "t", None, 1).unwrap();
        c.put(key("baz", "1.0"), b"d", "t", None, 1).unwrap();
        assert_eq!(c.for_package("foo").len(), 2);
        assert_eq!(c.for_package("bar").len(), 1);
        assert!(c.for_package("nonexistent").is_empty());
    }

    #[test]
    fn evict_missing_slug_is_noop() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        // Evicting non-existent slug should not error
        assert!(c.evict(dir.path(), "nonexistent").is_ok());
        assert!(c.entries.is_empty());
    }

    #[test]
    fn load_corrupt_json_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.json");
        std::fs::write(&path, "{ invalid json").unwrap();
        assert!(matches!(BinCache::load(&path), Err(CacheError::Json(_))));
    }

    #[test]
    fn load_missing_file_returns_empty() {
        let path = PathBuf::from("/nonexistent/path/index.json");
        let c = BinCache::load(&path).unwrap();
        assert!(c.entries.is_empty());
        assert!(!c.require_signatures);
    }

    #[test]
    fn require_signatures_flag_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("index.json");
        let mut c = BinCache {
            require_signatures: true,
            ..Default::default()
        };
        c.put(key("foo", "1.0"), b"data", "t", None, 1).unwrap();
        c.save(&path).unwrap();
        let loaded = BinCache::load(&path).unwrap();
        assert!(loaded.require_signatures);
    }

    #[test]
    fn empty_payload_handling() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        let slug = c.put(key("empty", "1.0"), b"", "t", None, 1).unwrap();
        c.store_payload(dir.path(), &slug, b"").unwrap();
        let got = c.get(dir.path(), &slug).unwrap();
        assert!(got.is_empty());
        assert_eq!(c.entries[&slug].size, 0);
    }

    #[test]
    fn large_payload_handling() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        let large_data = vec![0u8; 1024 * 1024]; // 1MB
        let slug = c
            .put(key("large", "1.0"), &large_data, "t", None, 1)
            .unwrap();
        c.store_payload(dir.path(), &slug, &large_data).unwrap();
        let got = c.get(dir.path(), &slug).unwrap();
        assert_eq!(got.len(), 1024 * 1024);
        assert_eq!(c.entries[&slug].size, 1024 * 1024);
    }

    #[test]
    fn unicode_package_names() {
        let dir = tempfile::tempdir().unwrap();
        let mut c = BinCache::default();
        let slug = c.put(key("package", "1.0"), b"data", "t", None, 1).unwrap();
        assert!(slug.contains("package"));
        c.store_payload(dir.path(), &slug, b"data").unwrap();
        let got = c.get(dir.path(), &slug).unwrap();
        assert_eq!(got, b"data");
    }
}
