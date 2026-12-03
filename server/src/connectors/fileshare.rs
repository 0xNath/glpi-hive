//! Incremental local / NFS / SMB directory scanner for `glpi-hive`.
//!
//! Tracks `(relative_path, mtime_secs, sha256)` so unchanged files are skipped and
//! deleted files are pruned from the RAG index. Enforces a strict file-size cap and
//! skips symlinks to prevent directory traversal outside the configured root.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::acl::Visibility;
use crate::connectors::{ConnectorError, SyncReport};
use crate::rag::{ChunkStore, ChunkerConfig, SourceMetadata, chunk_text, sha256_hex, strip_html};

/// Default maximum file size read by the file-share connector (2 MiB).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Configuration for a single local / NFS / SMB directory source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileShareSourceConfig {
    pub name: String,
    pub root_path: PathBuf,
    pub entities_id: i64,
    #[serde(default)]
    pub groups: HashSet<i64>,
    #[serde(default = "default_visibility")]
    pub visibility: Visibility,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default = "default_extensions")]
    pub allowed_extensions: Vec<String>,
}

fn default_visibility() -> Visibility {
    Visibility::Internal
}

fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}

fn default_extensions() -> Vec<String> {
    vec![
        "txt".to_owned(),
        "md".to_owned(),
        "csv".to_owned(),
        "json".to_owned(),
        "log".to_owned(),
        "html".to_owned(),
        "htm".to_owned(),
    ]
}

/// Persisted fingerprint for an indexed file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileFingerprint {
    pub mtime_secs: u64,
    pub sha256: String,
}

/// Incremental directory scanner with deletion pruning.
#[derive(Debug, Clone)]
pub struct FileShareConnector {
    config: FileShareSourceConfig,
    state: HashMap<String, FileFingerprint>,
}

impl FileShareConnector {
    pub fn new(config: FileShareSourceConfig) -> Self {
        Self {
            config,
            state: HashMap::new(),
        }
    }

    pub fn state(&self) -> &HashMap<String, FileFingerprint> {
        &self.state
    }

    fn source_id(&self, rel_path: &str) -> String {
        format!("fileshare:{}:{rel_path}", self.config.name)
    }

    fn is_extension_allowed(&self, path: &Path) -> bool {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return false;
        };
        let ext_lower = ext.to_ascii_lowercase();
        self.config
            .allowed_extensions
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&ext_lower))
    }

    fn extract_text(path: &Path, bytes: &[u8]) -> String {
        let raw = String::from_utf8_lossy(bytes);
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if ext == "html" || ext == "htm" {
            strip_html(&raw)
        } else {
            raw.into_owned()
        }
    }

    /// Scan `root_path` incrementally, upsert modified/new files, and prune deleted ones.
    pub fn sync(
        &mut self,
        store: &mut dyn ChunkStore,
        chunker: &ChunkerConfig,
    ) -> Result<SyncReport, ConnectorError> {
        if !self.config.root_path.is_dir() {
            return Err(ConnectorError::Config(format!(
                "fileshare root '{}' is not a directory",
                self.config.root_path.display()
            )));
        }

        let mut report = SyncReport::default();
        let mut seen_rel_paths: HashSet<String> = HashSet::new();
        let mut dirs_to_visit: Vec<PathBuf> = vec![self.config.root_path.clone()];

        while let Some(dir) = dirs_to_visit.pop() {
            for entry_res in fs::read_dir(&dir)? {
                let entry = entry_res?;
                let file_type = entry.file_type()?;
                // Skip symlinks to prevent escaping root_path.
                if file_type.is_symlink() {
                    continue;
                }
                let path = entry.path();
                if file_type.is_dir() {
                    dirs_to_visit.push(path);
                    continue;
                }
                if !file_type.is_file() {
                    continue;
                }

                report.scanned += 1;

                if !self.is_extension_allowed(&path) {
                    report.skipped_unsupported += 1;
                    continue;
                }

                let meta = entry.metadata()?;
                if meta.len() > self.config.max_file_bytes {
                    report.skipped_too_large += 1;
                    continue;
                }

                let rel_path = path
                    .strip_prefix(&self.config.root_path)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                seen_rel_paths.insert(rel_path.clone());

                let mtime_secs = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);

                let bytes = fs::read(&path)?;
                let hash = sha256_hex(&bytes);

                if let Some(prev) = self.state.get(&rel_path)
                    && prev.mtime_secs == mtime_secs
                    && prev.sha256 == hash
                {
                    report.skipped_unchanged += 1;
                    continue;
                }

                let text = Self::extract_text(&path, &bytes);
                let title = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&rel_path)
                    .to_owned();
                let source_id = self.source_id(&rel_path);
                let source_meta = SourceMetadata {
                    source_id: source_id.clone(),
                    title,
                    url_or_path: path.to_string_lossy().into_owned(),
                    entities_id: self.config.entities_id,
                    groups: self.config.groups.clone(),
                    visibility: self.config.visibility,
                    content_hash: hash.clone(),
                };

                let chunks = chunk_text(&text, &source_meta, chunker)?;
                store.upsert_source(&source_id, chunks)?;
                self.state.insert(
                    rel_path,
                    FileFingerprint {
                        mtime_secs,
                        sha256: hash,
                    },
                );
                report.indexed += 1;
            }
        }

        // Prune files that were deleted since the previous sync.
        let deleted: Vec<String> = self
            .state
            .keys()
            .filter(|rel| !seen_rel_paths.contains(*rel))
            .cloned()
            .collect();

        for rel in deleted {
            let source_id = self.source_id(&rel);
            let _ = store.delete_source(&source_id)?;
            self.state.remove(&rel);
            report.pruned_deleted += 1;
        }

        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::acl::AccessScope;
    use crate::rag::InMemoryChunkStore;

    #[test]
    fn incremental_sync_skips_unchanged_redacts_secrets_and_prunes_deleted() {
        let dir = TempDir::new().expect("tempdir");
        let md_path = dir.path().join("runbook.md");
        let html_path = dir.path().join("kb.html");
        let bin_path = dir.path().join("ignore.exe");
        let big_path = dir.path().join("huge.txt");

        fs::write(
            &md_path,
            "# VPN Runbook\npassword=HiddenPass123\nRestart wireguard.",
        )
        .unwrap();
        fs::write(
            &html_path,
            "<html><head><style>body{color:red}</style></head><body><h1>DNS Fix</h1><script>alert(1)</script><p>Flush resolver cache.</p></body></html>",
        )
        .unwrap();
        fs::write(&bin_path, b"\x00\x01\x02").unwrap();
        fs::write(&big_path, vec![b'A'; 4096]).unwrap();

        let cfg = FileShareSourceConfig {
            name: "it-docs".to_owned(),
            root_path: dir.path().to_path_buf(),
            entities_id: 3,
            groups: HashSet::from([12]),
            visibility: Visibility::Internal,
            max_file_bytes: 1024,
            allowed_extensions: default_extensions(),
        };

        let mut connector = FileShareConnector::new(cfg);
        let mut store = InMemoryChunkStore::new();
        let chunker = ChunkerConfig::default();

        // 1. Initial sync
        let r1 = connector.sync(&mut store, &chunker).expect("sync 1");
        assert_eq!(r1.scanned, 4);
        assert_eq!(r1.indexed, 2);
        assert_eq!(r1.skipped_unsupported, 1);
        assert_eq!(r1.skipped_too_large, 1);
        assert_eq!(r1.pruned_deleted, 0);

        // Verify secret redaction & HTML stripping
        let scope = AccessScope {
            user_id: 1,
            entities: HashSet::from([3]),
            groups: HashSet::from([12]),
            can_see_private: false,
            is_technician: true,
        };
        let hits = store.search("wireguard", None, &scope, 5);
        assert_eq!(hits.len(), 1);
        assert!(!hits[0].item.chunk.text.contains("HiddenPass123"));

        let html_hits = store.search("resolver cache", None, &scope, 5);
        assert_eq!(html_hits.len(), 1);
        assert!(!html_hits[0].item.chunk.text.contains("alert(1)"));

        // 2. Second sync with no changes -> skips unchanged
        let r2 = connector.sync(&mut store, &chunker).expect("sync 2");
        assert_eq!(r2.indexed, 0);
        assert_eq!(r2.skipped_unchanged, 2);

        // 3. Delete runbook.md -> pruned from store
        fs::remove_file(&md_path).unwrap();
        let r3 = connector.sync(&mut store, &chunker).expect("sync 3");
        assert_eq!(r3.pruned_deleted, 1);
        assert!(store.search("wireguard", None, &scope, 5).is_empty());
    }
}
